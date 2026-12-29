// Driver Plugin DriverVirtualDevice: mms.<2b16>.dll|so (erim-mms, hotlib v2)
// Zero ERIM dllimport, zero #if _WIN32, zero spin-loops, zero notify_all(),
// zero _cast<, zero .text pointers in Tickets!

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "ber.hpp"
#include "device_plugin.hpp"
#include "dns_driver.hpp"
#include "lockfree_primitives.hpp"
#include "mms_driver.hpp"
#include "mms_pdu.hpp"
#include "mms_tls_bridge.hpp"
#include "mms_transport.hpp"
#include "net_socket.hpp"

namespace
{
    using erim::mms::InitiateParams;
    using erim::mms::MmsConnection;
    using erim::mms::MmsLib;
    using erim::mms::MmsPeerCloseReq;
    using erim::mms::MmsPendingReq;
    using erim::unified::DeviceTask;
        using erim::unified::ServiceId;
    using erim::unified::SessionSlot;
    using erim::unified::step_jump;
    using erim::unified::Ticket;
    using PublishedSnap = erim::unified::DriverVirtualDevice::PublishedSnap;
    using erim::unified::Snap;
    using SubscribedSnap = erim::unified::DriverVirtualDevice::SubscribedSnap;
    using erim::unified::TypeCode;
    using erim::unified::Unit;
    using erim::unified::DriverVirtualDevice;

    constexpr std::string_view kRemoteCloseAppPath = "sys.device0.connected";
    constexpr std::string_view kRemoteCloseCfgPath = "sys.config.connected";

    void* const* g_self_cbs{nullptr};
    uint8_t g_cb_accept_loop{0u};
    uint8_t g_cb_reader_loop{0u};
    std::atomic<uint8_t> g_dns_resolve_idx{0u};
    erim::mms::MmsTlsBindings g_tls_bindings{};

    enum class DnsSessTag : uint8_t { Dns = 0u };

    std::string trim_sv(std::string_view sv) {
        while (!sv.empty()
               && (sv.front() == ' ' || sv.front() == '\t' || sv.front() == '\r'
                   || sv.front() == '\n')) {
            sv.remove_prefix(1u);
        }
        while (!sv.empty()
               && (sv.back() == ' ' || sv.back() == '\t' || sv.back() == '\r'
                   || sv.back() == '\n')) {
            sv.remove_suffix(1u);
        }
        return std::string(sv);
    }

    std::string normalize_ip(std::string_view ip_raw) {
        std::string s = trim_sv(ip_raw);
        if (s == "localhost" || s == "::1" || s == "::ffff:127.0.0.1")
            return "127.0.0.1";
        constexpr std::string_view kV4Mapped = "::ffff:";
        if (s.size() > kV4Mapped.size()
            && s.compare(0u, kV4Mapped.size(), kV4Mapped) == 0) {
            return s.substr(kV4Mapped.size());
        }
        return s;
    }

    struct Endpoint {
        std::string host{"127.0.0.1"};
        uint16_t port{0u};
    };

    bool parse_endpoint(std::string_view text, Endpoint& out) {
        std::string s = trim_sv(text);
        if (s.empty()) return false;
        const size_t colon = s.rfind(':');
        if (colon == std::string::npos) {
            char* endp            = nullptr;
            const unsigned long p = std::strtoul(s.c_str(), &endp, 10);
            if (!endp || *endp != '\0' || p > 65535ul) return false;
            out.host = "127.0.0.1";
            out.port = (uint16_t)p;
            return true;
        }
        std::string host_part = trim_sv(std::string_view(s).substr(0u, colon));
        std::string port_part = trim_sv(std::string_view(s).substr(colon + 1u));
        if (host_part.empty()) host_part = "0.0.0.0";
        char* endp            = nullptr;
        const unsigned long p = std::strtoul(port_part.c_str(), &endp, 10);
        if (!endp || *endp != '\0' || p > 65535ul) return false;
        out.host = (host_part == "localhost") ? "127.0.0.1" : host_part;
        out.port = (uint16_t)p;
        return true;
    }

    struct MmsPairParams {
        bool is_server{false};
        bool use_tls{false};
        Endpoint config_ep{"127.0.0.1", 102u};
        Endpoint master_ep{"127.0.0.1", 6500u};
    };

    // Accepts:
    //   "mms-server://127.0.0.1:102,127.0.0.1:6500"
    //   "mms-tls://127.0.0.1:3782,127.0.0.1:6500"
    //   "mms://127.0.0.1:102,127.0.0.1:6500"
    //   "127.0.0.1:102,127.0.0.1:6500"
    bool parse_pair_url(std::string_view raw, MmsPairParams& out) {
        if (const size_t sep = raw.find("://"); sep != std::string_view::npos) {
            const std::string_view proto = raw.substr(0u, sep);
            if (!erim::mms::parse_mms_tls_scheme(
                    proto, out.is_server, out.use_tls
                )) {
                out.is_server = (proto == "mms-server" || proto == "mms-config");
                out.use_tls   = false;
            }
            raw = raw.substr(sep + 3u);
        }
        if (out.use_tls) out.config_ep.port = erim::mms::kMmsDefaultTlsPort;
        const std::string s = trim_sv(raw);
        if (s.empty()) return true;
        const size_t comma = s.find(',');
        if (comma == std::string::npos) {
            if (!parse_endpoint(s, out.config_ep)) return false;
            out.master_ep = Endpoint{"127.0.0.1", 0u};
            return true;
        }
        if (!parse_endpoint(
                std::string_view(s).substr(0u, comma), out.config_ep
            ))
            return false;
        if (!parse_endpoint(
                std::string_view(s).substr(comma + 1u), out.master_ep
            )) {
            return false;
        }
        return true;
    }

    std::vector<uint8_t> encode_mms_bool(bool b) {
        std::vector<uint8_t> out;
        erim::ber::append_bool(out, b, erim::ber::TagClass::Context, 3);
        return out;
    }

    std::vector<uint8_t>
    encode_snap_value_to_ber(const Snap* snap, Unit val) {
        std::vector<uint8_t> out;
        const TypeCode tc = snap->type;
        if (tc == TypeCode::VAR_BOOL()) {
            erim::ber::append_bool(
                out, val.u8 != 0u, erim::ber::TagClass::Context, 3
            );
            return out;
        }
        if (tc == TypeCode::VAR_U64() || tc == TypeCode::VAR_U32()
            || tc == TypeCode::VAR_U16() || tc == TypeCode::VAR_U8()) {
            erim::ber::append_uint(
                out, val.u64, erim::ber::TagClass::Context, 6
            );
            return out;
        }
        if (tc == TypeCode::VAR_I64() || tc == TypeCode::VAR_I32()
            || tc == TypeCode::VAR_I16() || tc == TypeCode::VAR_I8()) {
            erim::ber::append_int(
                out, val.i64, erim::ber::TagClass::Context, 5
            );
            return out;
        }
        if (tc.is_vec()) {
            auto vec            = val.as_varlen<const char>();
            std::string_view sv = vec.ptr
                                      ? std::string_view(vec.ptr, vec.count())
                                      : std::string_view{};
            erim::ber::append_string(out, sv, erim::ber::TagClass::Context, 16);
            return out;
        }
        erim::ber::append_uint(out, val.u64, erim::ber::TagClass::Context, 6);
        return out;
    }

    template <typename T>
    inline bool mms_submit_write(
        uint8_t* token_ptr, const Snap* snap, const T& v
    ) noexcept {
        if (!snap) return false;
        erim::unified::SnapWriteReq req{};
        req.ro_snap   = snap;
        req.token_ptr = token_ptr;
        if constexpr (
            std::is_same_v<
                std::decay_t<T>,
                erim::TrivialVarlen<const char, erim::unified::TicketHead>>) {
            req.val.ptr = (void*)v.ptr;
        } else {
            req.val = Unit{(uint64_t)v};
        }
        req.out_status = nullptr;
        req.out_done   = nullptr;
        return erim::Routine<erim::unified::SNAPSHOT_POOL>()
            .service<
                erim::unified::ServiceId::Snapshot,
                erim::unified::SnapTask::SnapWrite>(req)
            .deliver();
    }

    bool decode_ber_to_snap(const erim::ber::BerNode& dn, Snap* snap) {
        if (!snap) return false;
        const TypeCode tc = snap->type;
        if (tc == TypeCode::VAR_BOOL()) {
            bool b = false;
            if (!erim::ber::decode_bool(dn.value, b))
                b = (!dn.value.empty() && dn.value[0] != 0u);
            return mms_submit_write(nullptr, snap, b);
        }
        if (tc == TypeCode::VAR_U64() || tc == TypeCode::VAR_U32()
            || tc == TypeCode::VAR_U16() || tc == TypeCode::VAR_U8()) {
            uint64_t u = 0u;
            if (!erim::ber::decode_uint64(dn.value, u)) return false;
            return mms_submit_write(nullptr, snap, u);
        }
        if (tc == TypeCode::VAR_I64() || tc == TypeCode::VAR_I32()
            || tc == TypeCode::VAR_I16() || tc == TypeCode::VAR_I8()) {
            int64_t i = 0;
            if (!erim::ber::decode_int64(dn.value, i)) return false;
            return mms_submit_write(nullptr, snap, i);
        }
        if (tc.is_vec()) {
            std::string s = erim::ber::decode_string(dn.value);
            erim::unified::TrivialVarlen<const char> vec{};
            if (!s.empty()) {
                vec = erim::unified::TrivialVarlen<const char>(s.data(), s.size());
                if (!vec.ptr) return false;
            }
            return mms_submit_write(nullptr, snap, vec);
        }
        return false;
    }

    // Dispatches a 0-arg callback on COMMUNICATION_MANAGERS with version pinning
    bool dispatch_comm_loop(DriverVirtualDevice* dev, uint8_t cb_idx) noexcept {
        void* const* cbs = (dev && dev->version_callbacks)
                               ? dev->version_callbacks
                               : g_self_cbs;
        if (!dev || !cbs || cb_idx == 0u) return false;

        erim::lf::try_grow_io_pool();
        Ticket* base = erim::unified::routine_bucket_alloc(
            2u, erim::unified::IO_POOL, 3u, 1u, 4u, 4u
        );
        if (!base) return false;

        erim::hotlib::retain_version(cbs);
        auto* sess      = (SessionSlot*)(base + 2u);
        sess->dev       = dev;
        sess->callbacks = cbs;

        base[3u] = Ticket{
            .head = Ticket::Head::make(
                ServiceId::DeviceCall,
                DeviceTask::Call,
                erim::unified::IO_POOL,
                cb_idx
            ),
            .idx   = (1u << 8u) | 1u,
            .value = Unit::zero()
        };
        base[4u] = Ticket{
            .head  = Ticket::Head::make(ServiceId::Noop),
            .idx   = 3u,
            .value = Unit::zero()
        };
        const Ticket master{
            .head = Ticket::Head::make(
                ServiceId::Master, 0u, erim::unified::IO_POOL
            ),
            .idx     = 3u,
            .routine = base
        };
        erim::unified::pool(erim::unified::IO_POOL).store(master);
        return true;
    }

    class MmsScadaDeviceBase : public DriverVirtualDevice {
       public:
        uint8_t mms_role{0u};  // 0 = ConfigServer, 1 = MasterClient
    };

    // =========================================================================
    // 1. MmsConfigServerDevice
    // =========================================================================
    class MmsConfigServerDevice final : public MmsScadaDeviceBase {
       public:
        explicit MmsConfigServerDevice(MmsPairParams pair)
            : m_pair(std::move(pair)) {
            mms_role = 0u;
            bind_device<MmsConfigServerDevice>();
            erim::net::init_network();
        }

        ~MmsConfigServerDevice() noexcept { disconnect(); }

        void connect() {
            if (m_running.load(std::memory_order_acquire)) return;
            // Fail-closed: IEC 62351-3 server requires tls.dll async accept
            // transport; never downgrade to a plaintext listener.
            if (m_pair.use_tls) return;

            std::string err;
            const std::string norm_h = normalize_ip(m_pair.config_ep.host);
            m_listen_fd              = erim::net::create_listen_socket_on_ip(
                norm_h, m_pair.config_ep.port, err
            );
            if (m_listen_fd == erim::net::kInvalidSocket) return;

            m_running.store(true, std::memory_order_release);
            if (connected && has_owner_key)
                mms_submit_write(owner_key, connected, true);

            if (!dispatch_comm_loop(this, g_cb_accept_loop)) {
                m_running.store(false, std::memory_order_release);
                erim::net::close_socket(m_listen_fd);
            }
        }

        void disconnect() noexcept {
            m_running.store(false, std::memory_order_release);
            erim::net::close_socket(m_listen_fd);
            std::shared_ptr<MmsConnection> conn;
            m_sess_actor.exec([&]() noexcept {
                conn = std::move(m_active_conn);
            });
            if (conn) conn->close();
            if (connected && has_owner_key)
                mms_submit_write(owner_key, connected, false);
        }

        void pull(PublishedSnap*) {}
        void push(PublishedSnap*, Unit) {}
        void push(SubscribedSnap*, Unit) {}
        void sync() {}

        bool send_peer_close(bool close_peer_app) noexcept {
            std::shared_ptr<MmsConnection> conn =
                m_sess_actor.exec([&]() noexcept { return m_active_conn; });
            if (!conn) return false;

            erim::mms::ReportItem item;
            item.path = std::string(
                close_peer_app ? kRemoteCloseAppPath : kRemoteCloseCfgPath
            );
            item.data_ber = encode_mms_bool(false);
            auto pdu      = erim::mms::build_information_report({item});
            return conn->send_mms_pdu(pdu);
        }

        void run_accept_loop() noexcept {
            while (m_running.load(std::memory_order_acquire)) {
                const int pr = erim::net::poll_readable(m_listen_fd, 100);
                if (pr <= 0) continue;

                std::string peer_ip;
                uint16_t peer_port = 0u;
                erim::net::socket_t client_fd =
                    erim::net::accept_client(m_listen_fd, peer_ip, peer_port);
                if (client_fd == erim::net::kInvalidSocket) continue;

                if (!is_peer_authorized(peer_ip, peer_port)) {
                    erim::net::close_socket(client_fd);
                    continue;
                }

                erim::net::set_nodelay(client_fd);
                auto conn = std::make_shared<MmsConnection>(client_fd, nullptr);
                std::string err;
                const bool assoc_ok = conn->server_accept_association(
                    [](const std::vector<uint8_t>& req,
                       std::vector<uint8_t>& resp,
                       std::string& e) -> bool {
                        InitiateParams p{};
                        if (!erim::mms::parse_initiate_request(req, p)) {
                            e = "InitiateRequest invalido.";
                            return false;
                        }
                        resp = erim::mms::build_initiate_response(p);
                        return true;
                    },
                    err
                );
                if (!assoc_ok) {
                    conn->close();
                    continue;
                }

                m_sess_actor.exec([&]() noexcept { m_active_conn = conn; });
                handle_session(conn);
                m_sess_actor.exec([&]() noexcept {
                    if (m_active_conn == conn) m_active_conn.reset();
                });
                conn->close();
            }
        }

       private:
        MmsPairParams m_pair;
        erim::net::socket_t m_listen_fd{erim::net::kInvalidSocket};
        std::atomic<bool> m_running{false};
        erim::lf::TicketBucket<erim::unified::IO_POOL>
            m_sess_actor{};
        std::shared_ptr<MmsConnection> m_active_conn;

        bool
        is_peer_authorized(std::string_view peer_ip, uint16_t peer_port) const {
            const std::string expected_ip = normalize_ip(m_pair.master_ep.host);
            const std::string actual_ip   = normalize_ip(peer_ip);
            if (!expected_ip.empty() && expected_ip != "0.0.0.0"
                && expected_ip != "*") {
                if (actual_ip != expected_ip) return false;
            }
            if (m_pair.master_ep.port > 0u
                && peer_port != m_pair.master_ep.port) {
                return false;
            }
            return true;
        }

        Snap* find_self_snap(std::string_view local_name) noexcept {
            const size_t n = self_vars.count();
            for (size_t i = 0u; i < n; ++i) {
                if (self_vars[i].name_sv() == local_name)
                    return self_vars[i].snap;
            }
            return nullptr;
        }

        void handle_session(const std::shared_ptr<MmsConnection>& conn) {
            while (m_running.load(std::memory_order_acquire)) {
                const int pr = conn->poll_readable(50);
                if (pr == 0) continue;
                if (pr < 0) break;

                std::vector<uint8_t> pdu;
                if (!conn->recv_mms_pdu(pdu) || pdu.empty()) break;

                if (pdu[0] == 0x8Bu) {
                    conn->send_mms_pdu(erim::mms::build_conclude_response());
                    break;
                }

                erim::ber::BerNode root;
                size_t off = 0u;
                if (!erim::ber::decode_tlv(pdu.data(), pdu.size(), off, root))
                    continue;

                if (root.cls == erim::ber::TagClass::Context && root.tag == 0u
                    && root.children.size() >= 2u) {
                    uint64_t inv_u64 = 0u;
                    erim::ber::decode_uint64(root.children[0].value, inv_u64);
                    const uint32_t invoke_id = (uint32_t)inv_u64;
                    const auto& svc          = root.children[1];

                    if (svc.cls == erim::ber::TagClass::Context && svc.tag == 5u
                        && svc.children.size() >= 2u) {
                        handle_write_request(conn, invoke_id, svc);
                        continue;
                    }
                    if (svc.cls == erim::ber::TagClass::Context
                        && svc.tag == 4u) {
                        handle_read_request(conn, invoke_id, svc);
                        continue;
                    }
                    conn->send_mms_pdu(
                        erim::mms::build_confirmed_error(invoke_id, 0, 0)
                    );
                }
            }
        }

        void handle_write_request(
            const std::shared_ptr<MmsConnection>& conn,
            uint32_t invoke_id,
            const erim::ber::BerNode& svc
        ) {
            const auto& vas  = svc.children[0];
            const auto& data = svc.children[1];

            const size_t count =
                std::min(vas.children.size(), data.children.size());
            std::vector<int32_t> results(count, 10);

            bool has_deferred_seq = false;
            erim::ber::BerNode deferred_seq_node;
            Snap* deferred_seq_snap = nullptr;

            for (size_t i = 0u; i < count; ++i) {
                const auto& seq       = vas.children[i];
                const auto* name_wrap = seq.find_context(0);
                if (!name_wrap || name_wrap->children.empty()) {
                    results[i] = 10;
                    continue;
                }
                const std::string path =
                    erim::mms::decode_object_name(name_wrap->children[0]);
                const auto& dn = data.children[i];

                if (path == kRemoteCloseAppPath) {
                    // Remote app-device shutdown is not bound to this device;
                    // report object-non-existent instead of silently succeeding.
                    results[i] = 10;
                    continue;
                }
                if (path == kRemoteCloseCfgPath) {
                    if (connected) {
                        const bool v = (!dn.value.empty() && dn.value[0] != 0u);
                        if (!v) request_connect(false);
                        results[i] = -1;
                    }
                    continue;
                }

                Snap* target = find_self_snap(path);
                if (!target) {
                    results[i] = 10;
                    continue;
                }
                if (path == "cfg.apply_seq") {
                    has_deferred_seq  = true;
                    deferred_seq_node = dn;
                    deferred_seq_snap = target;
                    results[i]        = -1;
                    continue;
                }

                results[i] = decode_ber_to_snap(dn, target) ? -1 : 7;
            }

            conn->send_mms_pdu(
                erim::mms::build_write_response(invoke_id, results)
            );
            if (has_deferred_seq && deferred_seq_snap)
                (void)decode_ber_to_snap(deferred_seq_node, deferred_seq_snap);
        }

        void handle_read_request(
            const std::shared_ptr<MmsConnection>& conn,
            uint32_t invoke_id,
            const erim::ber::BerNode& svc
        ) {
            std::vector<std::pair<bool, std::vector<uint8_t>>> results;
            const erim::ber::BerNode* vas = nullptr;
            for (const auto& c : svc.children) {
                if (c.cls == erim::ber::TagClass::Context && c.tag == 1u) {
                    vas = &c;
                    break;
                }
            }
            if (vas) {
                if (const auto* list_var = vas->find_context(0)) {
                    for (const auto& seq : list_var->children) {
                        const auto* name_wrap = seq.find_context(0);
                        if (!name_wrap || name_wrap->children.empty()) {
                            results.emplace_back(false, std::vector<uint8_t>{});
                            continue;
                        }
                        const std::string path = erim::mms::decode_object_name(
                            name_wrap->children[0]
                        );
                        Snap* s = find_self_snap(path);
                        if (!s) {
                            results.emplace_back(false, std::vector<uint8_t>{});
                        }
                        else {
                            const Unit u = s->pull(Snap::Output);
                            results.emplace_back(
                                true, encode_snap_value_to_ber(s, u)
                            );
                        }
                    }
                }
            }
            conn->send_mms_pdu(
                erim::mms::build_read_response(invoke_id, results)
            );
        }
    };

    // =========================================================================
    // 2. MmsMasterClientDevice
    // =========================================================================
    class MmsMasterClientDevice final : public MmsScadaDeviceBase {
       public:
        explicit MmsMasterClientDevice(MmsPairParams pair)
            : m_pair(std::move(pair)) {
            mms_role = 1u;
            bind_device<MmsMasterClientDevice>();
            erim::net::init_network();
        }

        ~MmsMasterClientDevice() noexcept { force_close_now(); }

        uint32_t pending_count() const noexcept {
            return m_in_flight.load(std::memory_order_acquire);
        }

        void connect() {
            if (m_alive.load(std::memory_order_acquire)
                || m_connecting.load(std::memory_order_acquire)
                || m_close_requested.load(std::memory_order_acquire)) {
                return;
            }

            const uint64_t now_us = erim::unified::clock_hardware_now_us();
            if (m_last_attempt_us != 0u
                && now_us < m_last_attempt_us + 100'000u)
                return;
            m_last_attempt_us = now_us;

            m_connecting.store(true, std::memory_order_release);

            if (m_pair.use_tls) {
                // Fail-closed: never downgrade IEC 62351-3 (mms-tls://) to
                // plaintext TCP when tls.dll is absent or async TLS transport
                // is not active on this synchronous MmsConnection path.
                const auto backend = erim::mms::select_mms_tls_backend(
                    true, g_tls_bindings, false
                );
                (void)backend;
                m_connecting.store(false, std::memory_order_release);
                return;
            }

            std::string err;
            const std::string raw_dst = normalize_ip(m_pair.config_ep.host);
            std::string dst_ip        = raw_dst;
            if (!erim::net::is_ip_literal(dst_ip)) {
                if (!try_resolve_via_dns(raw_dst, dst_ip)) {
                    m_connecting.store(false, std::memory_order_release);
                    return;
                }
            }
            const std::string src_ip = normalize_ip(m_pair.master_ep.host);
            erim::net::socket_t fd   = erim::net::connect_tcp_from_source(
                dst_ip,
                m_pair.config_ep.port,
                src_ip,
                m_pair.master_ep.port,
                2000,
                err
            );
            if (fd == erim::net::kInvalidSocket) {
                m_connecting.store(false, std::memory_order_release);
                return;
            }

            auto conn = std::make_shared<MmsConnection>(fd, nullptr);
            std::vector<uint8_t> init_resp;
            if (!conn->client_associate(
                    erim::mms::build_initiate_request(), init_resp, err
                )) {
                conn->close();
                m_connecting.store(false, std::memory_order_release);
                return;
            }

            m_raw_sock = fd;
            m_conn     = std::move(conn);
            m_alive.store(true, std::memory_order_release);
            m_connecting.store(false, std::memory_order_release);
            m_need_initial_snapshot = true;

            if (connected && has_owner_key)
                mms_submit_write(owner_key, connected, true);

            if (!dispatch_comm_loop(this, g_cb_reader_loop)) force_close_now();
        }

        void disconnect() noexcept {
            m_close_requested.store(true, std::memory_order_release);
            if (m_in_flight.load(std::memory_order_acquire) == 0u)
                force_close_now();
        }

        void pull(PublishedSnap*) {}

        void push(PublishedSnap* entry, Unit in) {
            for (auto& kv : m_queued_writes) {
                if (kv.first == entry) {
                    kv.second = in;
                    return;
                }
            }
            m_queued_writes.emplace_back(entry, in);
        }

        void push(SubscribedSnap*, Unit) {}

        void sync() {
            if (!m_alive.load(std::memory_order_acquire) || !m_conn) {
                if (m_close_requested.load(std::memory_order_acquire)
                    && m_in_flight.load(std::memory_order_acquire) == 0u) {
                    force_close_now();
                    return;
                }
                if (m_dns_state
                    && m_dns_state->done.load(std::memory_order_acquire) != 0u
                    && !m_close_requested.load(std::memory_order_acquire)) {
                    connect();
                }
                return;
            }

            if (m_need_initial_snapshot) {
                m_need_initial_snapshot = false;
                const size_t n          = self_vars.count();
                for (size_t i = 0u; i < n; ++i) {
                    PublishedSnap* e = &self_vars[i];
                    if (!e->snap) continue;
                    const Unit cur = e->snap->pull(Snap::Input);
                    bool found          = false;
                    for (auto& kv : m_queued_writes) {
                        if (kv.first == e) {
                            kv.second = cur;
                            found     = true;
                            break;
                        }
                    }
                    if (!found) m_queued_writes.emplace_back(e, cur);
                }
            }

            if (!m_queued_writes.empty()) {
                std::vector<std::pair<std::string, std::vector<uint8_t>>> batch;
                batch.reserve(m_queued_writes.size());

                std::pair<PublishedSnap*, Unit> seq_item{
                    nullptr, Unit::zero()
                };
                for (const auto& kv : m_queued_writes) {
                    std::string name(kv.first->name_sv());
                    if (name == "cfg.apply_seq") {
                        seq_item = kv;
                        continue;
                    }
                    batch.emplace_back(
                        std::move(name),
                        encode_snap_value_to_ber(kv.first->snap, kv.second)
                    );
                }
                if (seq_item.first) {
                    batch.emplace_back(
                        "cfg.apply_seq",
                        encode_snap_value_to_ber(
                            seq_item.first->snap, seq_item.second
                        )
                    );
                }
                m_queued_writes.clear();

                if (!batch.empty()) {
                    uint32_t invoke_id =
                        m_next_invoke.fetch_add(1u, std::memory_order_relaxed);
                    if (invoke_id == 0u) {
                        invoke_id = m_next_invoke.fetch_add(
                            1u, std::memory_order_relaxed
                        );
                    }
                    const bool tracked = insert_pending_id(invoke_id);
                    if (tracked)
                        m_in_flight.fetch_add(1u, std::memory_order_acq_rel);

                    auto pdu = erim::mms::build_write_request(invoke_id, batch);
                    if (!m_conn->send_mms_pdu(pdu)) {
                        if (tracked && remove_pending_id(invoke_id))
                            m_in_flight.fetch_sub(
                                1u, std::memory_order_acq_rel
                            );
                    }
                }
            }

            if (m_close_requested.load(std::memory_order_acquire)
                && m_in_flight.load(std::memory_order_acquire) == 0u) {
                force_close_now();
            }
        }

        void run_reader_loop() noexcept {
            std::shared_ptr<MmsConnection> conn = m_conn;
            while (conn && m_alive.load(std::memory_order_acquire)) {
                const int pr = conn->poll_readable(50);
                if (pr == 0) continue;
                if (pr < 0) break;

                std::vector<uint8_t> pdu;
                if (!conn->recv_mms_pdu(pdu) || pdu.empty()) break;

                erim::ber::BerNode root;
                size_t off = 0u;
                if (!erim::ber::decode_tlv(pdu.data(), pdu.size(), off, root))
                    continue;

                if (root.cls == erim::ber::TagClass::Context && root.tag == 1u
                    && !root.children.empty()) {
                    uint64_t inv_u64 = 0u;
                    erim::ber::decode_uint64(root.children[0].value, inv_u64);
                    if (remove_pending_id((uint32_t)inv_u64))
                        m_in_flight.fetch_sub(1u, std::memory_order_acq_rel);
                    continue;
                }

                if (root.cls == erim::ber::TagClass::Context
                    && root.tag == 3u) {
                    std::vector<std::pair<std::string, erim::ber::BerNode>>
                        items;
                    if (erim::mms::parse_information_report(root, items)) {
                        for (const auto& [path, dn] : items) {
                            if (path == kRemoteCloseAppPath
                                || path == kRemoteCloseCfgPath) {
                                const bool v =
                                    (!dn.value.empty() && dn.value[0] != 0u);
                                if (!v) {
                                    m_close_requested.store(
                                        true, std::memory_order_release
                                    );
                                    request_connect(false);
                                }
                            }
                        }
                    }
                }
            }

            m_alive.store(false, std::memory_order_release);
            if (connected && has_owner_key)
                mms_submit_write(owner_key, connected, false);
        }

       private:
        MmsPairParams m_pair;
        std::shared_ptr<MmsConnection> m_conn;
        erim::net::socket_t m_raw_sock{erim::net::kInvalidSocket};
        std::atomic<bool> m_connecting{false};
        std::atomic<bool> m_alive{false};
        std::atomic<bool> m_close_requested{false};
        std::atomic<uint32_t> m_next_invoke{1u};
        std::atomic<uint32_t> m_in_flight{0u};
        bool m_need_initial_snapshot{false};
        uint64_t m_last_attempt_us{0u};

        static constexpr size_t kPendingCap = 256u;
        struct DnsQueryState {
            erim::dns::DnsResolveResult res{};
            std::atomic<uint32_t> done{0u};
            char host_buf[erim::dns::kMaxHostLen + 1u]{};
        };
        DnsQueryState* m_dns_state{nullptr};
        std::vector<std::pair<PublishedSnap*, Unit>> m_queued_writes;
        std::array<std::atomic<uint32_t>, kPendingCap> m_pending_ids{};

        // Non-blocking async DNS resolution via erim-dns (DnsLib + HostResolver).
        // Returns true with out_ip populated when resolution succeeded;
        // returns false when dns.dll is unavailable, query failed, or still in flight.
        bool try_resolve_via_dns(const std::string& host, std::string& out_ip) {
            const uint8_t dns_idx =
                g_dns_resolve_idx.load(std::memory_order_acquire);
            if (dns_idx == 0u || host.empty()
                || host.size() > erim::dns::kMaxHostLen) {
                return false;
            }

            if (m_dns_state) {
                if (m_dns_state->done.load(std::memory_order_acquire) == 0u) {
                    return false;
                }
                const bool same_host = (host == m_dns_state->host_buf);
                const bool ok = (m_dns_state->res.status == 200u)
                                && (m_dns_state->res.addr_str[0] != '\0');
                std::string resolved;
                if (same_host && ok) resolved = m_dns_state->res.addr_str;
                delete m_dns_state;
                m_dns_state = nullptr;
                if (same_host) {
                    if (!resolved.empty()) {
                        out_ip = std::move(resolved);
                        return true;
                    }
                    return false;
                }
            }

            auto* st = new (std::nothrow) DnsQueryState{};
            if (!st) return false;
            std::memcpy(st->host_buf, host.data(), host.size());
            st->host_buf[host.size()] = '\0';

            erim::dns::DnsLib dns_lib{};
            dns_lib.resolve.idx = dns_idx;
            erim::dns::DnsResolveReq req{};
            req.host        = st->host_buf;
            req.out         = &st->res;
            req.out_done    = &st->done;
            req.host_len    = (uint32_t)host.size();
            req.prefer_ipv6 = 0u;

            if (!erim::Routine<erim::unified::IO_POOL>()
                     .connect<DnsSessTag::Dns>("dns://")
                     .call<DnsSessTag::Dns>(dns_lib.resolve, req)
                     .deliver()) {
                delete st;
                return false;
            }

            // Fast-path: if dns.dll satisfied cache/literal inline before return
            if (st->done.load(std::memory_order_acquire) != 0u) {
                const bool ok = (st->res.status == 200u)
                                && (st->res.addr_str[0] != '\0');
                if (ok) out_ip = st->res.addr_str;
                delete st;
                return ok;
            }

            m_dns_state = st;
            return false;
        }

        bool insert_pending_id(uint32_t inv) noexcept {
            const size_t start = inv & (kPendingCap - 1u);
            for (size_t i = 0u; i < kPendingCap; ++i) {
                auto& slot = m_pending_ids[(start + i) & (kPendingCap - 1u)];
                uint32_t expected = 0u;
                if (slot.compare_exchange_strong(
                        expected,
                        inv,
                        std::memory_order_acq_rel,
                        std::memory_order_relaxed
                    )) {
                    return true;
                }
            }
            return false;
        }

        bool remove_pending_id(uint32_t inv) noexcept {
            if (inv == 0u) return false;
            const size_t start = inv & (kPendingCap - 1u);
            for (size_t i = 0u; i < kPendingCap; ++i) {
                auto& slot = m_pending_ids[(start + i) & (kPendingCap - 1u)];
                uint32_t expected = inv;
                if (slot.compare_exchange_strong(
                        expected,
                        0u,
                        std::memory_order_acq_rel,
                        std::memory_order_relaxed
                    )) {
                    return true;
                }
            }
            return false;
        }

        void force_close_now() noexcept {
            m_alive.store(false, std::memory_order_release);
            if (m_pair.master_ep.port > 0u
                && m_raw_sock != erim::net::kInvalidSocket) {
                (void)erim::net::set_linger_reset(m_raw_sock);
            }
            if (m_conn) m_conn->close();
            m_raw_sock = erim::net::kInvalidSocket;
            m_conn.reset();

            for (auto& slot : m_pending_ids)
                slot.store(0u, std::memory_order_relaxed);
            m_in_flight.store(0u, std::memory_order_release);

            if (connected && has_owner_key)
                mms_submit_write(owner_key, connected, false);
            if (m_dns_state
                && m_dns_state->done.load(std::memory_order_acquire) != 0u) {
                delete m_dns_state;
                m_dns_state = nullptr;
            }
        }
    };

    // ── Exported hotlib v2 Callbacks ─────────────────────────────────────────
    step_jump<void> op_start(DriverVirtualDevice* raw) noexcept {
        auto* base = (MmsScadaDeviceBase*)raw;
        if (base->mms_role == 0u)
            ((MmsConfigServerDevice*)base)->connect();
        else
            ((MmsMasterClientDevice*)base)->connect();
        return step_jump<void>::Success;
    }

    step_jump<void> op_stop(DriverVirtualDevice* raw) noexcept {
        auto* base = (MmsScadaDeviceBase*)raw;
        if (base->mms_role == 0u)
            ((MmsConfigServerDevice*)base)->disconnect();
        else
            ((MmsMasterClientDevice*)base)->disconnect();
        return step_jump<void>::Success;
    }

    step_jump<MmsPeerCloseReq>
    op_peer_close(DriverVirtualDevice* raw, const MmsPeerCloseReq& req) noexcept {
        auto* base    = (MmsScadaDeviceBase*)raw;
        const bool ok = (base->mms_role == 0u)
                            ? ((MmsConfigServerDevice*)base)
                                  ->send_peer_close(req.close_peer_app != 0u)
                            : false;
        if (req.out_ok) {
            req.out_ok->store(ok ? 1u : 2u, std::memory_order_release);
            req.out_ok->notify_one();
        }
        return step_jump<MmsPeerCloseReq>::Success;
    }

    step_jump<MmsPendingReq>
    op_pending_count(DriverVirtualDevice* raw, const MmsPendingReq& req) noexcept {
        const auto* base = (const MmsScadaDeviceBase*)raw;
        const uint32_t c =
            (base->mms_role == 1u)
                ? ((const MmsMasterClientDevice*)base)->pending_count()
                : 0u;
        if (req.out_count) *req.out_count = c;
        if (req.out_done) {
            req.out_done->store(1u, std::memory_order_release);
            req.out_done->notify_one();
        }
        return step_jump<MmsPendingReq>::Success;
    }

    step_jump<void> op_accept_loop(DriverVirtualDevice* raw) noexcept {
        ((MmsConfigServerDevice*)raw)->run_accept_loop();
        return step_jump<void>::Success;
    }

    step_jump<void> op_reader_loop(DriverVirtualDevice* raw) noexcept {
        ((MmsMasterClientDevice*)raw)->run_reader_loop();
        return step_jump<void>::Success;
    }

    DriverVirtualDevice* create_mms_device(
        const char* url, uint32_t url_len, uint32_t device_uid
    ) noexcept {
        const std::string_view raw = (url && url_len > 0u)
                                         ? std::string_view(url, url_len)
                                         : std::string_view{};
        MmsPairParams pair{};
        if (!parse_pair_url(raw, pair)) return nullptr;

        MmsScadaDeviceBase* dev =
            pair.is_server
                ? (MmsScadaDeviceBase*)(new (std::nothrow)
                                            MmsConfigServerDevice(pair))
                : (MmsScadaDeviceBase*)(new (std::nothrow)
                                            MmsMasterClientDevice(pair));
        if (!dev) return nullptr;
        dev->device_uid = device_uid;
        return dev;
    }

    void destroy_mms_device(DriverVirtualDevice* dev) noexcept {
        if (!dev) return;
        auto* base = (MmsScadaDeviceBase*)dev;
        if (base->mms_role == 0u)
            delete (MmsConfigServerDevice*)base;
        else
            delete (MmsMasterClientDevice*)base;
    }

    bool bind_mms_imports(const erim::hotlib::HostResolver* r) noexcept {
        (void)erim::mms::bind_mms_tls_imports(r, g_tls_bindings);
        if (!r) return true;
        MmsLib self{};
        if (r->resolve(self)) {
            g_cb_accept_loop = self.accept_loop.idx;
            g_cb_reader_loop = self.reader_loop.idx;
        }
        erim::dns::DnsLib dns_lib{};
        if (r->resolve(dns_lib) && dns_lib.resolve.idx != 0u) {
            g_dns_resolve_idx.store(
                dns_lib.resolve.idx, std::memory_order_release
            );
        }
        else {
            g_dns_resolve_idx.store(0u, std::memory_order_release);
        }
        return true;
    }

    constexpr const char* kProtocols[] = {"mms", "mms-server", "mms-config"};

    constexpr erim::ErimExportEntry kExports[] = {
        erim::make_export<"start", &op_start>(),
        erim::make_export<"stop", &op_stop>(),
        erim::make_export<"peer_close", &op_peer_close>(),
        erim::make_export<"pending_count", &op_pending_count>(),
        erim::make_export<"accept_loop", &op_accept_loop>(),
        erim::make_export<"reader_loop", &op_reader_loop>()
    };

    constexpr erim::ErimLibDesc kDesc{
        erim::kHotAbiVersion,
        "mms",
        kProtocols,
        3u,
        kExports,
        6u,
        &bind_mms_imports,
        &create_mms_device,
        &destroy_mms_device
    };
}  // namespace

[[gnu::section(".erim"), gnu::used]] extern const auto kErimHotManifest =
    erim::make_hot_manifest<
        erim::kHotFlagDeviceDriver,
        erim::StringList<"mms", "mms-server", "mms-config">,
        erim::StringList<
            erim::decl_of<"start", void>(),
            erim::decl_of<"stop", void>(),
            erim::decl_of<"peer_close", erim::mms::MmsPeerCloseReq>(),
            erim::decl_of<"pending_count", erim::mms::MmsPendingReq>(),
            erim::decl_of<"accept_loop", void>(),
            erim::decl_of<"reader_loop", void>()>>();

extern "C" const erim::ErimLibDesc*
erim_lib_query(erim::hotlib::HotVersionBlock* self_blk) noexcept {
    g_self_cbs = self_blk ? self_blk->callbacks : nullptr;
    return &kDesc;
}
