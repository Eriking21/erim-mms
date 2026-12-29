#pragma once

// Optional header-only erim-tls bridge for IEC 62351-3 (MMS over TLS).
// Zero DLL->DLL imports, zero resolve_decl_idx(), zero blocking waits.
// Resolves tls.dll exports strictly via HostResolver; returns 0 when tls.dll
// is not loaded and enforces fail-closed behavior when TLS is required.

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <string_view>

#include "device_plugin.hpp"
#include "primitives.hxx"

#if defined(ERIM_MMS_HAS_TLS_DRIVER) && ERIM_MMS_HAS_TLS_DRIVER  // erim:allow-check
#    include "tls_driver.hpp"
#endif

namespace erim::mms
{
    inline constexpr uint16_t kMmsDefaultPort         = 102u;
    inline constexpr uint16_t kMmsDefaultTlsPort      = 3782u;
    inline constexpr uint32_t kMmsTlsDefaultTimeoutMs = 5000u;
    inline constexpr const char* kMmsTlsDeviceUrl     = "tls://mms";

    enum class MmsTlsBackend : uint8_t {
        Plain       = 0u,
        DriverTls   = 1u,
        LegacyTls   = 2u,
        Unavailable = 3u
    };

    enum class MmsTlsSessTag : uint8_t { Tls = 0u };

    struct MmsTlsBindings {
        std::atomic<uint8_t> connect_idx{0u};
        std::atomic<uint8_t> upgrade_idx{0u};
        std::atomic<uint8_t> send_idx{0u};
        std::atomic<uint8_t> recv_idx{0u};
        std::atomic<uint8_t> close_idx{0u};
        std::atomic<uint8_t> status_idx{0u};

        void clear() noexcept {
            connect_idx.store(0u, std::memory_order_release);
            upgrade_idx.store(0u, std::memory_order_release);
            send_idx.store(0u, std::memory_order_release);
            recv_idx.store(0u, std::memory_order_release);
            close_idx.store(0u, std::memory_order_release);
            status_idx.store(0u, std::memory_order_release);
        }

        [[nodiscard]] bool has_connect() const noexcept {
            return connect_idx.load(std::memory_order_acquire) != 0u
                   && send_idx.load(std::memory_order_acquire) != 0u
                   && recv_idx.load(std::memory_order_acquire) != 0u
                   && close_idx.load(std::memory_order_acquire) != 0u;
        }

        [[nodiscard]] bool has_upgrade() const noexcept {
            return upgrade_idx.load(std::memory_order_acquire) != 0u
                   && send_idx.load(std::memory_order_acquire) != 0u
                   && recv_idx.load(std::memory_order_acquire) != 0u
                   && close_idx.load(std::memory_order_acquire) != 0u;
        }

        [[nodiscard]] bool has_status() const noexcept {
            return status_idx.load(std::memory_order_acquire) != 0u;
        }
    };

    struct MmsTlsOptions {
        bool required{false};
        bool allow_insecure{false};
        bool has_pin{false};
        uint32_t timeout_ms{kMmsTlsDefaultTimeoutMs};
        const uint8_t* pin_sha256{nullptr};
        const char* alpn{nullptr};
        const char* sni{nullptr};
    };

    [[nodiscard]] inline bool
    mms_tls_driver_available(const MmsTlsBindings& b) noexcept {
        return b.has_connect() && b.has_upgrade();
    }

    // Strict backend selector:
    //   - plaintext requests stay Plain.
    //   - TLS requests prefer erim-tls (DriverTls) when bound.
    //   - fallback to LegacyTls only when explicitly permitted by caller.
    //   - otherwise fail-closed (Unavailable).
    [[nodiscard]] inline MmsTlsBackend select_mms_tls_backend(
        bool tls_required,
        const MmsTlsBindings& b,
        bool allow_legacy_fallback = false
    ) noexcept {
        if (!tls_required) return MmsTlsBackend::Plain;
        if (mms_tls_driver_available(b)) return MmsTlsBackend::DriverTls;
        if (allow_legacy_fallback) return MmsTlsBackend::LegacyTls;
        return MmsTlsBackend::Unavailable;
    }

    [[nodiscard]] inline bool parse_mms_tls_scheme(
        std::string_view proto, bool& out_is_server, bool& out_use_tls
    ) noexcept {
        if (proto == "mms-server" || proto == "mms-config") {
            out_is_server = true;
            out_use_tls   = false;
            return true;
        }
        if (proto == "mms-tls-server" || proto == "mmstls-server"
            || proto == "iec62351-server") {
            out_is_server = true;
            out_use_tls   = true;
            return true;
        }
        if (proto == "mms-tls" || proto == "mmstls" || proto == "iec62351") {
            out_is_server = false;
            out_use_tls   = true;
            return true;
        }
        if (proto == "mms") {
            out_is_server = false;
            out_use_tls   = false;
            return true;
        }
        return false;
    }

    // Optional HostResolver binding for "tls" (connect, upgrade, send, recv,
    // close, status). Stores 0 when tls.dll is absent; never fails driver load.
    inline bool bind_mms_tls_imports(
        const erim::hotlib::HostResolver* r, MmsTlsBindings& out
    ) noexcept {
        if (!r || !r->resolve_decl) {
            out.clear();
            return true;
        }
#if defined(ERIM_MMS_HAS_TLS_DRIVER) && ERIM_MMS_HAS_TLS_DRIVER  // erim:allow-check
        constexpr auto kDeclConnect =
            erim::kDeclOf<"connect", erim::tls::TlsConnectReq>;
        constexpr auto kDeclUpgrade =
            erim::kDeclOf<"upgrade", erim::tls::TlsUpgradeReq>;
        constexpr auto kDeclSend = erim::kDeclOf<"send", erim::tls::TlsSendReq>;
        constexpr auto kDeclRecv = erim::kDeclOf<"recv", erim::tls::TlsRecvReq>;
        constexpr auto kDeclClose =
            erim::kDeclOf<"close", erim::tls::TlsCloseReq>;
        constexpr auto kDeclStatus =
            erim::kDeclOf<"status", erim::tls::TlsStatsReq>;

        const uint8_t c_idx =
            r->resolve_decl(r->ctx, "tls", kDeclConnect.data);
        const uint8_t u_idx =
            r->resolve_decl(r->ctx, "tls", kDeclUpgrade.data);
        const uint8_t s_idx = r->resolve_decl(r->ctx, "tls", kDeclSend.data);
        const uint8_t r_idx = r->resolve_decl(r->ctx, "tls", kDeclRecv.data);
        const uint8_t x_idx = r->resolve_decl(r->ctx, "tls", kDeclClose.data);
        const uint8_t st_idx =
            r->resolve_decl(r->ctx, "tls", kDeclStatus.data);

        if (c_idx != 0u && u_idx != 0u && s_idx != 0u && r_idx != 0u
            && x_idx != 0u) {
            out.connect_idx.store(c_idx, std::memory_order_release);
            out.upgrade_idx.store(u_idx, std::memory_order_release);
            out.send_idx.store(s_idx, std::memory_order_release);
            out.recv_idx.store(r_idx, std::memory_order_release);
            out.close_idx.store(x_idx, std::memory_order_release);
            out.status_idx.store(st_idx, std::memory_order_release);
        }
        else {
            out.clear();
        }
#else
        out.clear();
#endif
        return true;
    }

#if defined(ERIM_MMS_HAS_TLS_DRIVER) && ERIM_MMS_HAS_TLS_DRIVER  // erim:allow-check
    // Strict certificate + hostname verification by default.
    // Skip-verify is only enabled when opts.allow_insecure is explicitly true.
    [[nodiscard]] inline uint32_t
    build_mms_tls_flags(const MmsTlsOptions& opts) noexcept {
        uint32_t flags = erim::tls::kTlsFlagNone;
        if (opts.allow_insecure) flags |= erim::tls::kTlsFlagSkipVerify;
        if (opts.has_pin && opts.pin_sha256 != nullptr) {
            flags |= erim::tls::kTlsFlagPinPubkey;
        }
        return flags;
    }

    [[nodiscard]] inline bool submit_mms_tls_connect(
        const MmsTlsBindings& b,
        const char* host,
        uint16_t port,
        const MmsTlsOptions& opts,
        erim::tls::TlsSessionResult* out_res,
        std::atomic<uint32_t>* out_done,
        const char* device_url = kMmsTlsDeviceUrl
    ) noexcept {
        const uint8_t idx = b.connect_idx.load(std::memory_order_acquire);
        if (idx == 0u || !host || !out_res || !out_done || !device_url) {
            return false;
        }
        erim::tls::TlsLib tls_lib{};
        tls_lib.connect.idx = idx;

        erim::tls::TlsConnectReq req{};
        req.host       = host;
        req.sni        = opts.sni ? opts.sni : host;
        req.alpn       = opts.alpn;
        req.port       = (port != 0u) ? port : kMmsDefaultTlsPort;
        req.flags      = build_mms_tls_flags(opts);
        req.timeout_ms = opts.timeout_ms;
        req.pin_sha256 = (opts.has_pin) ? opts.pin_sha256 : nullptr;
        req.out_res    = out_res;
        req.out_done   = out_done;

        return erim::Routine<erim::unified::IO_POOL>()
            .connect<MmsTlsSessTag::Tls>(device_url, 2u)
            .call<MmsTlsSessTag::Tls>(tls_lib.connect, req)
            .deliver();
    }

    // Hands an unregistered OS socket to tls.dll (IoRegister is called
    // unconditionally by tls.dll, which takes ownership of the socket).
    // Clears io_handle_inout to kInvalidIoHandle only when delivery succeeds.
    [[nodiscard]] inline bool submit_mms_tls_upgrade(
        const MmsTlsBindings& b,
        erim::unified::IoHandle& io_handle_inout,
        const char* sni,
        const MmsTlsOptions& opts,
        erim::tls::TlsSessionResult* out_res,
        std::atomic<uint32_t>* out_done,
        const char* device_url = kMmsTlsDeviceUrl
    ) noexcept {
        const uint8_t idx = b.upgrade_idx.load(std::memory_order_acquire);
        if (idx == 0u || io_handle_inout == erim::unified::kInvalidIoHandle
            || !out_res || !out_done || !device_url) {
            return false;
        }
        erim::tls::TlsLib tls_lib{};
        tls_lib.upgrade.idx = idx;

        erim::tls::TlsUpgradeReq req{};
        req.io_handle  = io_handle_inout;
        req.sni        = opts.sni ? opts.sni : sni;
        req.alpn       = opts.alpn;
        req.flags      = build_mms_tls_flags(opts);
        req.timeout_ms = opts.timeout_ms;
        req.pin_sha256 = (opts.has_pin) ? opts.pin_sha256 : nullptr;
        req.out_res    = out_res;
        req.out_done   = out_done;

        const bool ok = erim::Routine<erim::unified::IO_POOL>()
                            .connect<MmsTlsSessTag::Tls>(device_url, 2u)
                            .call<MmsTlsSessTag::Tls>(tls_lib.upgrade, req)
                            .deliver();
        if (ok) io_handle_inout = erim::unified::kInvalidIoHandle;
        return ok;
    }

    [[nodiscard]] inline bool submit_mms_tls_send(
        const MmsTlsBindings& b,
        uint32_t session_id,
        const uint8_t* data,
        uint32_t len,
        uint32_t timeout_ms,
        erim::tls::TlsIoResult* out_res,
        std::atomic<uint32_t>* out_done,
        const char* device_url = kMmsTlsDeviceUrl
    ) noexcept {
        const uint8_t idx = b.send_idx.load(std::memory_order_acquire);
        if (idx == 0u || session_id == erim::tls::kInvalidSess || !data
            || len == 0u || !out_res || !out_done || !device_url) {
            return false;
        }
        erim::tls::TlsLib tls_lib{};
        tls_lib.send.idx = idx;

        erim::tls::TlsSendReq req{};
        req.data       = data;
        req.out_res    = out_res;
        req.out_done   = out_done;
        req.session_id = session_id;
        req.len        = len;
        req.flags      = erim::tls::kTlsSendNone;
        req.timeout_ms = timeout_ms;

        return erim::Routine<erim::unified::IO_POOL>()
            .connect<MmsTlsSessTag::Tls>(device_url, 2u)
            .call<MmsTlsSessTag::Tls>(tls_lib.send, req)
            .deliver();
    }

    [[nodiscard]] inline bool submit_mms_tls_recv(
        const MmsTlsBindings& b,
        uint32_t session_id,
        uint8_t* buf,
        uint32_t cap,
        uint32_t timeout_ms,
        erim::tls::TlsIoResult* out_res,
        std::atomic<uint32_t>* out_done,
        const char* device_url = kMmsTlsDeviceUrl
    ) noexcept {
        const uint8_t idx = b.recv_idx.load(std::memory_order_acquire);
        if (idx == 0u || session_id == erim::tls::kInvalidSess || !buf
            || cap == 0u || !out_res || !out_done || !device_url) {
            return false;
        }
        erim::tls::TlsLib tls_lib{};
        tls_lib.recv.idx = idx;

        erim::tls::TlsRecvReq req{};
        req.buf        = buf;
        req.out_res    = out_res;
        req.out_done   = out_done;
        req.session_id = session_id;
        req.cap        = cap;
        req.timeout_ms = timeout_ms;

        return erim::Routine<erim::unified::IO_POOL>()
            .connect<MmsTlsSessTag::Tls>(device_url, 2u)
            .call<MmsTlsSessTag::Tls>(tls_lib.recv, req)
            .deliver();
    }

    [[nodiscard]] inline bool submit_mms_tls_close(
        const MmsTlsBindings& b,
        uint32_t session_id,
        uint32_t* out_status,
        std::atomic<uint32_t>* out_done,
        const char* device_url = kMmsTlsDeviceUrl
    ) noexcept {
        const uint8_t idx = b.close_idx.load(std::memory_order_acquire);
        if (idx == 0u || session_id == erim::tls::kInvalidSess || !device_url) {
            return false;
        }
        erim::tls::TlsLib tls_lib{};
        tls_lib.close.idx = idx;

        erim::tls::TlsCloseReq req{};
        req.out_status = out_status;
        req.out_done   = out_done;
        req.session_id = session_id;

        return erim::Routine<erim::unified::IO_POOL>()
            .connect<MmsTlsSessTag::Tls>(device_url, 2u)
            .call<MmsTlsSessTag::Tls>(tls_lib.close, req)
            .deliver();
    }

    [[nodiscard]] inline bool submit_mms_tls_status(
        const MmsTlsBindings& b,
        erim::tls::TlsStats* out_stats,
        std::atomic<uint32_t>* out_done,
        const char* device_url = kMmsTlsDeviceUrl
    ) noexcept {
        const uint8_t idx = b.status_idx.load(std::memory_order_acquire);
        if (idx == 0u || !out_stats || !out_done || !device_url) {
            return false;
        }
        erim::tls::TlsLib tls_lib{};
        tls_lib.status.idx = idx;

        erim::tls::TlsStatsReq req{};
        req.out      = out_stats;
        req.out_done = out_done;

        return erim::Routine<erim::unified::IO_POOL>()
            .connect<MmsTlsSessTag::Tls>(device_url, 2u)
            .call<MmsTlsSessTag::Tls>(tls_lib.status, req)
            .deliver();
    }
#endif
}  // namespace erim::mms
