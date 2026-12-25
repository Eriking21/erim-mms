// Driver Plugin VirtualDevice: drivers/mms.dll (erim-mms)
// Independente de qualquer host - depende apenas do contrato erim_snapshot/device_plugin.hpp.
// Implementa `config_device` (Server) e `master_device` (Client) sobre a pilha
// ISO 9506 MMS Class A de `erim-mms` (TCP -> TPKT -> COTP -> OSI -> BER PDU):
//   - conn_params: "<config_host:port>,<master_host:port>"
//     Ex.: "127.0.0.1:102,127.0.0.1:6500" ou "0.0.0.0:102,127.0.0.1:0"
//   - config_device valida o IP (e porta, se > 0) do master autorizado.
//   - master_device envia todas as configs via sync() em WriteRequest batch,
//     rastreia pending requests, e ao receber pedido cooperativo de fecho
//     (InformationReport -> pipe[Input]=false) guarda flag interna e so encerra
//     apos concluir todos os pending requests.

#if defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include "device_plugin.hpp"

#include "ber.hpp"
#include "lockfree_primitives.hpp"
#include "mms_pdu.hpp"
#include "mms_transport.hpp"
#include "net_socket.hpp"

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

namespace
{
    using erim::snapshot::SelfEntry;
    using erim::snapshot::Snap;
    using erim::snapshot::SubEntry;
    using erim::snapshot::TypeCode;
    using erim::snapshot::Unified_t;
    using erim::snapshot::VirtualDevice;
    using erim::mms::InitiateParams;
    using erim::mms::MmsConnection;
    using erim::snapshot::DeviceCreateParams;
    using erim::snapshot::DevicePluginDescriptor;
    using erim::snapshot::DevicePresetDesc;
    using erim::snapshot::DeviceRole;

    constexpr std::string_view kRemoteCloseAppPath = "sys.device0.connected";
    constexpr std::string_view kRemoteCloseCfgPath = "sys.config.connected";

    std::string trim_sv(std::string_view sv) {
        while (!sv.empty()
               && (sv.front() == ' ' || sv.front() == '\t'
                   || sv.front() == '\r' || sv.front() == '\n')) {
            sv.remove_prefix(1);
        }
        while (!sv.empty()
               && (sv.back() == ' ' || sv.back() == '\t'
                   || sv.back() == '\r' || sv.back() == '\n')) {
            sv.remove_suffix(1);
        }
        return std::string(sv);
    }

    std::string normalize_ip(std::string_view ip_raw) {
        std::string s = trim_sv(ip_raw);
        if (s == "localhost" || s == "::1" || s == "::ffff:127.0.0.1") {
            return "127.0.0.1";
        }
        constexpr std::string_view kV4Mapped = "::ffff:";
        if (s.size() > kV4Mapped.size()
            && s.compare(0, kV4Mapped.size(), kV4Mapped) == 0) {
            return s.substr(kV4Mapped.size());
        }
        return s;
    }

    struct Endpoint {
        std::string host{"127.0.0.1"};
        uint16_t    port{0};
    };

    bool parse_endpoint(std::string_view text, Endpoint& out) {
        std::string s = trim_sv(text);
        if (s.empty()) return false;
        auto colon = s.rfind(':');
        if (colon == std::string::npos) {
            // Apenas porta
            char*          endp = nullptr;
            unsigned long  p    = std::strtoul(s.c_str(), &endp, 10);
            if (!endp || *endp != '\0' || p > 65535ul) return false;
            out.host = "127.0.0.1";
            out.port = static_cast<uint16_t>(p);
            return true;
        }
        std::string host_part = trim_sv(std::string_view(s).substr(0, colon));
        std::string port_part = trim_sv(std::string_view(s).substr(colon + 1));
        if (host_part.empty()) host_part = "0.0.0.0";
        char*         endp = nullptr;
        unsigned long p    = std::strtoul(port_part.c_str(), &endp, 10);
        if (!endp || *endp != '\0' || p > 65535ul) return false;
        out.host = (host_part == "localhost") ? "127.0.0.1" : host_part;
        out.port = static_cast<uint16_t>(p);
        return true;
    }

    struct MmsPairParams {
        Endpoint config_ep{"127.0.0.1", 102};
        Endpoint master_ep{"127.0.0.1", 6500};
    };

    bool parse_pair_params(std::string_view raw, MmsPairParams& out) {
        std::string s = trim_sv(raw);
        if (s.empty()) return true; // defaults
        auto comma = s.find(',');
        if (comma == std::string::npos) {
            if (!parse_endpoint(s, out.config_ep)) return false;
            out.master_ep = Endpoint{"127.0.0.1", 0};
            return true;
        }
        if (!parse_endpoint(std::string_view(s).substr(0, comma), out.config_ep)) {
            return false;
        }
        if (!parse_endpoint(
                std::string_view(s).substr(comma + 1), out.master_ep
            )) {
            return false;
        }
        return true;
    }

    // ── Codec BER <-> Snap (ISO 9506 MMS Data tags: [3]=bool, [5]=int, [6]=uint, [16]=utf8)
    std::vector<uint8_t> encode_mms_bool(bool b) {
        std::vector<uint8_t> out;
        erim::ber::append_bool(out, b, erim::ber::TagClass::Context, 3);
        return out;
    }

    std::vector<uint8_t> encode_snap_value_to_ber(
        const Snap* snap,
        Unified_t val
    ) {
        std::vector<uint8_t> out;
        if (!snap) {
            erim::ber::append_bool(out, false, erim::ber::TagClass::Context, 3);
            return out;
        }
        const TypeCode tc = snap->type;
        if (tc == TypeCode::VAR_BOOL()) {
            erim::ber::append_bool(
                out, val.u8 != 0, erim::ber::TagClass::Context, 3
            );
            return out;
        }
        if (tc == TypeCode::VAR_U64() || tc == TypeCode::VAR_U32()
            || tc == TypeCode::VAR_U16() || tc == TypeCode::VAR_U8()) {
            erim::ber::append_uint(out, val.u64, erim::ber::TagClass::Context, 6);
            return out;
        }
        if (tc == TypeCode::VAR_I64() || tc == TypeCode::VAR_I32()
            || tc == TypeCode::VAR_I16() || tc == TypeCode::VAR_I8()) {
            erim::ber::append_int(out, val.i64, erim::ber::TagClass::Context, 5);
            return out;
        }
        if (tc.is_vec()) {
            auto vec = val.as_varlen<const char>();
            std::string_view sv =
                vec.ptr ? std::string_view(vec.ptr, vec.count())
                        : std::string_view{};
            erim::ber::append_string(out, sv, erim::ber::TagClass::Context, 16);
            return out;
        }
        erim::ber::append_uint(out, val.u64, erim::ber::TagClass::Context, 6);
        return out;
    }

    bool decode_ber_to_snap_pipe(
        const erim::ber::BerNode& dn,
        Snap* snap,
        Snap::Pipe /*pipe*/
    ) {
        if (!snap) return false;
        auto* dev = erim::snapshot::find_device(erim::snapshot::snap_owner_id(snap));
        if (!dev || !dev->has_owner_key) return false;
        const TypeCode tc = snap->type;
        if (tc == TypeCode::VAR_BOOL()) {
            bool b = false;
            if (!erim::ber::decode_bool(dn.value, b)) {
                b = (!dn.value.empty() && dn.value[0] != 0);
            }
            return erim::snapshot::submit_write(dev->owner_key, snap, b);
        }
        if (tc == TypeCode::VAR_U64() || tc == TypeCode::VAR_U32()
            || tc == TypeCode::VAR_U16() || tc == TypeCode::VAR_U8()) {
            uint64_t u = 0;
            if (!erim::ber::decode_uint64(dn.value, u)) return false;
            return erim::snapshot::submit_write(dev->owner_key, snap, u);
        }
        if (tc == TypeCode::VAR_I64() || tc == TypeCode::VAR_I32()
            || tc == TypeCode::VAR_I16() || tc == TypeCode::VAR_I8()) {
            int64_t i = 0;
            if (!erim::ber::decode_int64(dn.value, i)) return false;
            return erim::snapshot::submit_write(dev->owner_key, snap, i);
        }
        if (tc.is_vec()) {
            std::string s = erim::ber::decode_string(dn.value);
            erim::tickets::TrivialVarlen<const char> vec{};
            if (!s.empty()) {
                vec = erim::tickets::TrivialVarlen<const char>(s.data(), s.size());
                if (!vec.ptr) return false;
            }
            return erim::snapshot::submit_write(dev->owner_key, snap, vec);
        }
        return false;
    }

    // ── Socket helpers (bind especifico por IP + porta origem opcional) ───────
    erim::net::socket_t bind_listen_endpoint(
        const Endpoint& ep,
        std::string& err_out
    ) {
        std::string h = normalize_ip(ep.host);
        if (h.empty() || h == "0.0.0.0" || h == "*") {
            return erim::net::create_listen_socket(ep.port, err_out);
        }

        erim::net::socket_t fd =
            ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (fd == erim::net::kInvalidSocket) {
            err_out = "Falha ao criar socket TCP IPv4.";
            return erim::net::kInvalidSocket;
        }
        int opt = 1;
#if defined(_WIN32)
        ::setsockopt(
            fd,
            SOL_SOCKET,
            SO_REUSEADDR,
            reinterpret_cast<const char*>(&opt),
            sizeof(opt)
        );
#else
        ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
#endif
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port   = htons(ep.port);
        if (::inet_pton(AF_INET, h.c_str(), &addr.sin_addr) != 1) {
            erim::net::close_socket(fd);
            err_out = "IP invalido para listen: " + h;
            return erim::net::kInvalidSocket;
        }
        if (::bind(
                fd,
                reinterpret_cast<sockaddr*>(&addr),
                static_cast<int>(sizeof(addr))
            )
            != 0) {
            erim::net::close_socket(fd);
            err_out = "Falha em bind(" + h + ":" + std::to_string(ep.port) + ").";
            return erim::net::kInvalidSocket;
        }
        if (::listen(fd, 8) != 0) {
            erim::net::close_socket(fd);
            err_out = "Falha em listen().";
            return erim::net::kInvalidSocket;
        }
        return fd;
    }

    erim::net::socket_t connect_with_optional_source(
        const Endpoint& dest,
        const Endpoint& local_src,
        int timeout_ms,
        std::string& err_out
    ) {
        if (local_src.port == 0) {
            return erim::net::connect_tcp(
                dest.host, dest.port, timeout_ms, err_out
            );
        }

        erim::net::socket_t fd = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (fd == erim::net::kInvalidSocket) {
            err_out = "Falha ao criar socket TCP cliente.";
            return erim::net::kInvalidSocket;
        }
        int opt = 1;
#if defined(_WIN32)
        ::setsockopt(
            fd,
            SOL_SOCKET,
            SO_REUSEADDR,
            reinterpret_cast<const char*>(&opt),
            sizeof(opt)
        );
#else
        ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
#endif

        sockaddr_in src_addr{};
        src_addr.sin_family = AF_INET;
        src_addr.sin_port   = htons(local_src.port);
        std::string src_ip  = normalize_ip(local_src.host);
        if (src_ip.empty() || src_ip == "0.0.0.0" || src_ip == "*") {
            src_addr.sin_addr.s_addr = INADDR_ANY;
        }
        else if (::inet_pton(AF_INET, src_ip.c_str(), &src_addr.sin_addr) != 1) {
            erim::net::close_socket(fd);
            err_out = "IP origem invalido: " + src_ip;
            return erim::net::kInvalidSocket;
        }

        if (::bind(
                fd,
                reinterpret_cast<sockaddr*>(&src_addr),
                static_cast<int>(sizeof(src_addr))
            )
            != 0) {
            erim::net::close_socket(fd);
            err_out = "Falha em bind de origem " + src_ip + ":"
                    + std::to_string(local_src.port);
            return erim::net::kInvalidSocket;
        }

        sockaddr_in dst_addr{};
        dst_addr.sin_family = AF_INET;
        dst_addr.sin_port   = htons(dest.port);
        std::string dst_ip  = normalize_ip(dest.host);
        if (dst_ip == "0.0.0.0" || dst_ip == "*") dst_ip = "127.0.0.1";
        if (::inet_pton(AF_INET, dst_ip.c_str(), &dst_addr.sin_addr) != 1) {
            erim::net::close_socket(fd);
            err_out = "IP destino invalido: " + dst_ip;
            return erim::net::kInvalidSocket;
        }

        if (::connect(
                fd,
                reinterpret_cast<sockaddr*>(&dst_addr),
                static_cast<int>(sizeof(dst_addr))
            )
            != 0) {
            erim::net::close_socket(fd);
            err_out = "Falha ao conectar em " + dst_ip + ":"
                    + std::to_string(dest.port);
            return erim::net::kInvalidSocket;
        }

        erim::net::set_nodelay(fd);
        (void)timeout_ms;
        return fd;
    }

    // ── Base comum interna sem vtable nem RTTI ───────────────────────────────
    class MmsScadaDeviceBase : public VirtualDevice {
       public:
        uint8_t mms_role{0u}; // 0 = ConfigServer, 1 = MasterClient
    };

    // =========================================================================
    // 1. MmsConfigServerDevice (device 1 no shell/desktop)
    //    Dono das configuracoes; valida peer autorizado; mantem-se ativo para
    //    multiplos reloads ate que desconectem o canal.
    // =========================================================================
    class MmsConfigServerDevice final : public MmsScadaDeviceBase {
       public:
        MmsConfigServerDevice(MmsPairParams pair, Snap* app_conn)
            : m_pair(std::move(pair)), m_app_connected(app_conn) {
            mms_role = 0u;
            bind_device<MmsConfigServerDevice>();
            erim::net::init_network();
        }

        ~MmsConfigServerDevice() noexcept { disconnect(); }

        void connect() {
            if (m_running.load(std::memory_order_acquire)) return;

            std::string err;
            m_listen_fd = bind_listen_endpoint(m_pair.config_ep, err);
            if (m_listen_fd == erim::net::kInvalidSocket) {
                return;
            }

            m_running.store(true, std::memory_order_release);
            if (connected && has_owner_key) {
                erim::snapshot::submit_write(owner_key, connected, true);
            }
            m_accept_done.store(0u, std::memory_order_release);
            erim::snapshot::register_device_service();
            erim::tickets::pool(erim::tickets::PoolNumber::COMMUNICATION_MANAGERS).add_threads(1u);
            m_accept_routine[0]           = erim::tickets::Ticket{};
            m_accept_routine[0].value.ptr = (void*)this;
            m_accept_routine[1]           = erim::tickets::Ticket{
                .head  = erim::tickets::Ticket::Head::make(
                    erim::tickets::ServiceId::DeviceCall, 0u,
                    erim::tickets::PoolNumber::COMMUNICATION_MANAGERS
                ),
                .idx   = 1u,
                .value = {.ptr = (void*)&MmsConfigServerDevice::accept_thunk}
            };
            m_accept_routine[2] = erim::tickets::Ticket{};
            m_accept_routine.store(erim::tickets::PoolNumber::COMMUNICATION_MANAGERS);
        }

        void disconnect() {
            m_running.store(false, std::memory_order_release);
            erim::net::close_socket(m_listen_fd);
            while (m_accept_done.load(std::memory_order_acquire) == 0u) {}
            {
                std::shared_ptr<MmsConnection> conn;
                m_sess_actor.exec([&]() noexcept { conn = std::move(m_active_conn); });
                if (conn) {
                    conn->close();
                }
            }
            if (connected && has_owner_key) {
                erim::snapshot::submit_write(owner_key, connected, false);
            }
        }

        void pull(SelfEntry*) {}
        void push(SelfEntry*, Unified_t) {}
        void push(SubEntry*, Unified_t) {}
        void sync() {}

        // Solicita fecho cooperativo ao master_device (pedido ao dono, sem
        // bloquear esperando resposta) via InformationReport MMS!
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

       private:
        MmsPairParams                  m_pair;
        Snap*                          m_app_connected{nullptr};
        erim::net::socket_t            m_listen_fd{erim::net::kInvalidSocket};
        std::atomic<bool>              m_running{false};
        static erim::tickets::jump<0> accept_thunk(void* ctx) noexcept {
            auto* self = (MmsConfigServerDevice*)ctx;
            self->accept_loop();
            self->m_accept_done.store(1u, std::memory_order_release);
            return erim::tickets::jump<0>::Success;
        }

        erim::tickets::Ticket::Routine<3, 1, 0> m_accept_routine{};
        std::atomic<uint32_t>                   m_accept_done{1u};
        erim::lf::TicketBucket<erim::tickets::PoolNumber::COMMUNICATION_MANAGERS> m_sess_actor;
        std::shared_ptr<MmsConnection> m_active_conn;

        bool is_peer_authorized(
            std::string_view peer_ip,
            uint16_t peer_port
        ) const {
            std::string expected_ip = normalize_ip(m_pair.master_ep.host);
            std::string actual_ip   = normalize_ip(peer_ip);
            if (!expected_ip.empty() && expected_ip != "0.0.0.0"
                && expected_ip != "*") {
                if (actual_ip != expected_ip) return false;
            }
            if (m_pair.master_ep.port > 0
                && peer_port != m_pair.master_ep.port) {
                return false;
            }
            return true;
        }

        Snap* find_self_snap(std::string_view local_name) noexcept {
            const size_t n = self_vars.count();
            for (size_t i = 0; i < n; ++i) {
                if (self_vars[i].name_sv() == local_name) {
                    return self_vars[i].snap;
                }
            }
            return nullptr;
        }

        void accept_loop() {
            while (m_running.load(std::memory_order_acquire)) {
                int pr = erim::net::poll_readable(m_listen_fd, 100);
                if (pr <= 0) continue;

                std::string         peer_ip;
                uint16_t            peer_port = 0;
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
                bool        assoc_ok = conn->server_accept_association(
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

                // Trata sessao ate o master desconectar limpo ou server parar
                handle_session(conn);

                m_sess_actor.exec([&]() noexcept {
                    if (m_active_conn == conn) {
                        m_active_conn.reset();
                    }
                });
                conn->close();
            }
        }

        void handle_session(const std::shared_ptr<MmsConnection>& conn) {
            while (m_running.load(std::memory_order_acquire)) {
                int pr = conn->poll_readable(50);
                if (pr == 0) continue;
                if (pr < 0) break;

                std::vector<uint8_t> pdu;
                if (!conn->recv_mms_pdu(pdu) || pdu.empty()) break;

                // ConcludeRequest [8B]
                if (pdu[0] == 0x8B) {
                    conn->send_mms_pdu(erim::mms::build_conclude_response());
                    break;
                }

                erim::ber::BerNode root;
                size_t             off = 0;
                if (!erim::ber::decode_tlv(pdu.data(), pdu.size(), off, root)) {
                    continue;
                }

                // ConfirmedRequestPDU [A0]
                if (root.cls == erim::ber::TagClass::Context && root.tag == 0
                    && root.children.size() >= 2) {
                    uint64_t inv_u64 = 0;
                    erim::ber::decode_uint64(root.children[0].value, inv_u64);
                    uint32_t    invoke_id = static_cast<uint32_t>(inv_u64);
                    const auto& svc       = root.children[1];

                    // WriteRequest [A5]
                    if (svc.cls == erim::ber::TagClass::Context && svc.tag == 5
                        && svc.children.size() >= 2) {
                        handle_write_request(conn, invoke_id, svc);
                        continue;
                    }

                    // ReadRequest [A4]
                    if (svc.cls == erim::ber::TagClass::Context
                        && svc.tag == 4) {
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
            const auto& vas  = svc.children[0]; // listOfVariable [0]
            const auto& data = svc.children[1]; // listOfData [0]

            // Cada filho de listOfVariable [0] e SEQUENCE { name [0] ObjectName }
            const size_t         count =
                std::min(vas.children.size(), data.children.size());
            std::vector<int32_t> results(count, 10);

            // Adia `cfg.apply_seq` para o fim do lote para que o shell so
            // dispare a Fase 2 quando todos os outros snaps ja estiverem prontos
            bool               has_deferred_seq = false;
            erim::ber::BerNode deferred_seq_node;
            Snap*              deferred_seq_snap = nullptr;

            for (size_t i = 0; i < count; ++i) {
                const auto& seq       = vas.children[i];
                const auto* name_wrap = seq.find_context(0);
                if (!name_wrap || name_wrap->children.empty()) {
                    results[i] = 10;
                    continue;
                }
                std::string path =
                    erim::mms::decode_object_name(name_wrap->children[0]);
                const auto& dn = data.children[i];

                // Pedidos remotos de encerramento (device 0 ou config_device)
                if (path == kRemoteCloseAppPath) {
                    if (m_app_connected) {
                        bool v = (!dn.value.empty() && dn.value[0] != 0);
                        if (!v) {
                            if (auto* app_dev = erim::snapshot::find_device(0u)) {
                                app_dev->request_connect(false);
                            }
                        }
                        results[i] = -1;
                    }
                    continue;
                }
                if (path == kRemoteCloseCfgPath) {
                    if (connected) {
                        bool v = (!dn.value.empty() && dn.value[0] != 0);
                        if (!v) {
                            request_connect(false);
                        }
                        results[i] = -1;
                    }
                    continue;
                }

                Snap* target = find_self_snap(path);
                if (!target) {
                    results[i] = 10; // object-non-existent
                    continue;
                }
                if (path == "cfg.apply_seq") {
                    has_deferred_seq  = true;
                    deferred_seq_node = dn;
                    deferred_seq_snap = target;
                    results[i]        = -1;
                    continue;
                }

                if (decode_ber_to_snap_pipe(dn, target, Snap::Output)) {
                    results[i] = -1; // success
                }
                else {
                    results[i] = 7; // type-inconsistent
                }
            }

            // Envia WriteResponse ANTES/junto com apply_seq para concluir o
            // pending request do master_device
            conn->send_mms_pdu(
                erim::mms::build_write_response(invoke_id, results)
            );

            if (has_deferred_seq && deferred_seq_snap) {
                decode_ber_to_snap_pipe(
                    deferred_seq_node, deferred_seq_snap, Snap::Output
                );
            }
        }

        void handle_read_request(
            const std::shared_ptr<MmsConnection>& conn,
            uint32_t invoke_id,
            const erim::ber::BerNode& svc
        ) {
            std::vector<std::pair<bool, std::vector<uint8_t>>> results;
            const erim::ber::BerNode*                          vas = nullptr;
            for (const auto& c : svc.children) {
                if (c.cls == erim::ber::TagClass::Context && c.tag == 1) {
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
                        std::string path = erim::mms::decode_object_name(
                            name_wrap->children[0]
                        );
                        Snap* s = find_self_snap(path);
                        if (!s) {
                            results.emplace_back(false, std::vector<uint8_t>{});
                        }
                        else {
                            Unified_t u = s->pull(Snap::Output);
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
    // 2. MmsMasterClientDevice (device 0 no reload, ou device >= 2 desktop->desktop)
    //    Envia configs via sync() em WriteRequest batch, rastreia pending
    //    requests, e ao receber pedido cooperativo de fecho (InformationReport
    //    -> pipe[Input]=false) guarda flag interna e so fecha quando
    //    pending_requests == 0!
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
                || m_connecting.load(std::memory_order_acquire)) {
                return;
            }
            if (m_close_requested.load(std::memory_order_acquire)) {
                return;
            }

            // Throttle de tentativas de reconexao (100ms)
            const auto now = std::chrono::steady_clock::now();
            if (m_has_last_attempt
                && (now - m_last_attempt) < std::chrono::milliseconds(100)) {
                return;
            }
            m_last_attempt     = now;
            m_has_last_attempt = true;

            m_connecting.store(true, std::memory_order_release);

            std::string         err;
            erim::net::socket_t fd = connect_with_optional_source(
                m_pair.config_ep, m_pair.master_ep, 2000, err
            );
            if (fd == erim::net::kInvalidSocket) {
                m_connecting.store(false, std::memory_order_release);
                return;
            }

            auto conn = std::make_unique<MmsConnection>(fd, nullptr);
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

            if (connected && has_owner_key) {
                erim::snapshot::submit_write(owner_key, connected, true);
            }

            m_reader_done.store(0u, std::memory_order_release);
            erim::snapshot::register_device_service();
            erim::tickets::pool(erim::tickets::PoolNumber::COMMUNICATION_MANAGERS).add_threads(1u);
            m_reader_routine[0]           = erim::tickets::Ticket{};
            m_reader_routine[0].value.ptr = (void*)this;
            m_reader_routine[1]           = erim::tickets::Ticket{
                .head  = erim::tickets::Ticket::Head::make(
                    erim::tickets::ServiceId::DeviceCall, 0u,
                    erim::tickets::PoolNumber::COMMUNICATION_MANAGERS
                ),
                .idx   = 1u,
                .value = {.ptr = (void*)&MmsMasterClientDevice::reader_thunk}
            };
            m_reader_routine[2] = erim::tickets::Ticket{};
            m_reader_routine.store(erim::tickets::PoolNumber::COMMUNICATION_MANAGERS);
        }

        // Pedido cooperativo vs ordem:
        // Se ainda existem pending requests em voo, guarda flag e aguarda
        // drenar antes de fechar; se in_flight == 0, fecha imediatamente.
        void disconnect() {
            m_close_requested.store(true, std::memory_order_release);
            if (m_in_flight.load(std::memory_order_acquire) == 0u) {
                force_close_now();
            }
        }

        void pull(SelfEntry*) {}

        void push(SelfEntry* entry, Unified_t in) {
            if (!entry || !entry->snap) return;
            for (auto& kv : m_queued_writes) {
                if (kv.first == entry) {
                    kv.second = in;
                    return;
                }
            }
            m_queued_writes.emplace_back(entry, in);
        }

        void push(SubEntry*, Unified_t) {}

        void sync() {
            if (!m_alive.load(std::memory_order_acquire) || !m_conn) {
                if (m_close_requested.load(std::memory_order_acquire)
                    && m_in_flight.load(std::memory_order_acquire) == 0u) {
                    force_close_now();
                }
                return;
            }

            // No primeiro ciclo apos conectar, inclui todas as self_vars para
            // garantir entrega completa (inclusive campos limpos para "")
            if (m_need_initial_snapshot) {
                m_need_initial_snapshot = false;
                const size_t n          = self_vars.count();
                for (size_t i = 0; i < n; ++i) {
                    SelfEntry* e = &self_vars[i];
                    if (!e->snap) continue;
                    Unified_t cur = e->snap->pull(Snap::Input);
                    bool      found = false;
                    for (auto& kv : m_queued_writes) {
                        if (kv.first == e) {
                            kv.second = cur;
                            found     = true;
                            break;
                        }
                    }
                    if (!found) {
                        m_queued_writes.emplace_back(e, cur);
                    }
                }
            }

            if (!m_queued_writes.empty()) {
                std::vector<std::pair<std::string, std::vector<uint8_t>>> batch;
                batch.reserve(m_queued_writes.size());

                // Garante `cfg.apply_seq` no final do lote
                std::pair<SelfEntry*, Unified_t> seq_item{nullptr, Unified_t::zero()};
                for (const auto& kv : m_queued_writes) {
                    if (!kv.first || !kv.first->snap) continue;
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
                if (seq_item.first && seq_item.first->snap) {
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
                        m_next_invoke.fetch_add(1, std::memory_order_relaxed);
                    if (invoke_id == 0u) {
                        invoke_id = m_next_invoke.fetch_add(
                            1, std::memory_order_relaxed
                        );
                    }
                    const bool tracked = insert_pending_id(invoke_id);
                    if (tracked) {
                        m_in_flight.fetch_add(1, std::memory_order_acq_rel);
                    }

                    auto pdu = erim::mms::build_write_request(invoke_id, batch);
                    if (!m_conn->send_mms_pdu(pdu)) {
                        if (tracked && remove_pending_id(invoke_id)) {
                            m_in_flight.fetch_sub(1, std::memory_order_acq_rel);
                        }
                    }
                }
            }

            // Se recebeu pedido de fecho e todos os pending requests acabaram,
            // efetiva o encerramento limpo agora!
            if (m_close_requested.load(std::memory_order_acquire)
                && m_in_flight.load(std::memory_order_acquire) == 0u) {
                force_close_now();
            }
        }

       private:
        MmsPairParams                        m_pair;
        std::unique_ptr<MmsConnection>       m_conn;
        erim::net::socket_t                  m_raw_sock{erim::net::kInvalidSocket};
        std::atomic<bool>                    m_connecting{false};
        std::atomic<bool>                    m_alive{false};
        std::atomic<bool>                    m_close_requested{false};
        std::atomic<uint32_t>                m_next_invoke{1};
        std::atomic<uint32_t>                m_in_flight{0};
        static erim::tickets::jump<0> reader_thunk(void* ctx) noexcept {
            auto* self = (MmsMasterClientDevice*)ctx;
            self->reader_loop();
            self->m_reader_done.store(1u, std::memory_order_release);
            return erim::tickets::jump<0>::Success;
        }

        erim::tickets::Ticket::Routine<3, 1, 0> m_reader_routine{};
        std::atomic<uint32_t>                   m_reader_done{1u};
        bool                                 m_need_initial_snapshot{false};
        bool                                 m_has_last_attempt{false};
        std::chrono::steady_clock::time_point m_last_attempt{};

        static constexpr size_t kPendingCap = 256u;

        std::vector<std::pair<SelfEntry*, Unified_t>> m_queued_writes;
        std::array<std::atomic<uint32_t>, kPendingCap> m_pending_ids{};

        bool insert_pending_id(uint32_t inv) noexcept {
            const size_t start = inv & (kPendingCap - 1u);
            for (size_t i = 0; i < kPendingCap; ++i) {
                auto&    slot     = m_pending_ids[(start + i) & (kPendingCap - 1u)];
                uint32_t expected = 0u;
                if (slot.compare_exchange_strong(
                        expected, inv, std::memory_order_acq_rel, std::memory_order_relaxed
                    )) {
                    return true;
                }
            }
            return false;
        }

        bool remove_pending_id(uint32_t inv) noexcept {
            if (inv == 0u) return false;
            const size_t start = inv & (kPendingCap - 1u);
            for (size_t i = 0; i < kPendingCap; ++i) {
                auto&    slot     = m_pending_ids[(start + i) & (kPendingCap - 1u)];
                uint32_t expected = inv;
                if (slot.compare_exchange_strong(
                        expected, 0u, std::memory_order_acq_rel, std::memory_order_relaxed
                    )) {
                    return true;
                }
            }
            return false;
        }

        void force_close_now() noexcept {
            m_alive.store(false, std::memory_order_release);

            // Se usou porta origem fixa, aplica SO_LINGER(1, 0) apos drenar
            // pending requests para evitar TIME_WAIT em reloads consecutivos
            if (m_pair.master_ep.port > 0
                && m_raw_sock != erim::net::kInvalidSocket) {
                linger lg{};
                lg.l_onoff  = 1;
                lg.l_linger = 0;
#if defined(_WIN32)
                ::setsockopt(
                    m_raw_sock,
                    SOL_SOCKET,
                    SO_LINGER,
                    reinterpret_cast<const char*>(&lg),
                    sizeof(lg)
                );
#else
                ::setsockopt(m_raw_sock, SOL_SOCKET, SO_LINGER, &lg, sizeof(lg));
#endif
            }

            if (m_conn) {
                m_conn->close();
            }
            m_raw_sock = erim::net::kInvalidSocket;

            while (m_reader_done.load(std::memory_order_acquire) == 0u) {}
            m_conn.reset();

            for (auto& slot : m_pending_ids) {
                slot.store(0u, std::memory_order_relaxed);
            }
            m_in_flight.store(0, std::memory_order_release);

            if (connected && has_owner_key) {
                erim::snapshot::submit_write(owner_key, connected, false);
            }
        }

        void reader_loop() {
            while (m_alive.load(std::memory_order_acquire)) {
                if (!m_conn) break;
                int pr = m_conn->poll_readable(50);
                if (pr == 0) continue;
                if (pr < 0) break;

                std::vector<uint8_t> pdu;
                if (!m_conn->recv_mms_pdu(pdu) || pdu.empty()) break;

                erim::ber::BerNode root;
                size_t             off = 0;
                if (!erim::ber::decode_tlv(pdu.data(), pdu.size(), off, root)) {
                    continue;
                }

                // ConfirmedResponsePDU [A1] -> conclui pending request
                if (root.cls == erim::ber::TagClass::Context && root.tag == 1
                    && !root.children.empty()) {
                    uint64_t inv_u64 = 0;
                    erim::ber::decode_uint64(root.children[0].value, inv_u64);
                    uint32_t invoke_id = static_cast<uint32_t>(inv_u64);
                    if (remove_pending_id(invoke_id)) {
                        m_in_flight.fetch_sub(1, std::memory_order_acq_rel);
                    }
                    continue;
                }

                // UnconfirmedPDU [A3] -> InformationReport (pedido cooperativo
                // de desconexao/termino vindo do config_device!)
                if (root.cls == erim::ber::TagClass::Context
                    && root.tag == 3) {
                    std::vector<std::pair<std::string, erim::ber::BerNode>> items;
                    if (erim::mms::parse_information_report(root, items)) {
                        for (const auto& [path, dn] : items) {
                            if (path == kRemoteCloseAppPath
                                || path == kRemoteCloseCfgPath) {
                                bool v =
                                    (!dn.value.empty() && dn.value[0] != 0);
                                if (!v) {
                                    // Pedido ao dono: marca flag e escreve false
                                    // no pipe[Input]; so encerra apos drenar
                                    // todos os pending requests!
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

            // Se a ligacao caiu externamente sem pedido previo, reflete no
            // estado real `connected` (nao e apenas uma variavel!)
            m_alive.store(false, std::memory_order_release);
            if (connected && has_owner_key) {
                erim::snapshot::submit_write(owner_key, connected, false);
            }
        }
    };

    VirtualDevice* create_mms_device(
        const DeviceCreateParams* params,
        char* err_buf,
        size_t err_buf_cap
    ) noexcept {
        if (!params) {
            if (err_buf && err_buf_cap > 0) {
                std::snprintf(err_buf, err_buf_cap, "Parametros nulos.");
            }
            return nullptr;
        }

        MmsPairParams pair;
        std::string_view raw =
            (params->conn_params && params->conn_params_len > 0)
                ? std::string_view(params->conn_params, params->conn_params_len)
                : std::string_view{};
        if (!parse_pair_params(raw, pair)) {
            if (err_buf && err_buf_cap > 0) {
                std::snprintf(
                    err_buf,
                    err_buf_cap,
                    "Formato MMS invalido (use '<config_ip:porta>,<master_ip:porta>')."
                );
            }
            return nullptr;
        }

        MmsScadaDeviceBase* dev = nullptr;
        if (params->role == DeviceRole::Config) {
            dev = new (std::nothrow)
                MmsConfigServerDevice(pair, params->app_connected_snap);
        }
        else {
            dev = new (std::nothrow) MmsMasterClientDevice(pair);
        }

        if (!dev) {
            if (err_buf && err_buf_cap > 0) {
                std::snprintf(err_buf, err_buf_cap, "Sem memoria.");
            }
            return nullptr;
        }
        dev->device_uid = params->device_uid;
        dev->connected  = params->connected_snap;
        return dev;
    }

    uint32_t mms_pending_count(const VirtualDevice* dev) noexcept {
        if (!dev) return 0u;
        const auto* base = (const MmsScadaDeviceBase*)dev;
        return (base->mms_role == 1u)
            ? ((const MmsMasterClientDevice*)base)->pending_count()
            : 0u;
    }

    bool mms_request_peer_close(
        VirtualDevice* dev,
        bool close_peer_app
    ) noexcept {
        if (!dev) return false;
        auto* base = (MmsScadaDeviceBase*)dev;
        return (base->mms_role == 0u)
            ? ((MmsConfigServerDevice*)base)->send_peer_close(close_peer_app)
            : false;
    }

    const DevicePresetDesc kMmsPresets[] = {
        {"mms_localhost", "mms", "127.0.0.1:102,127.0.0.1:6500"},
    };

    const DevicePresetDesc* get_mms_presets(size_t* out_count) noexcept {
        if (out_count) *out_count = 1;
        return kMmsPresets;
    }

    const DevicePluginDescriptor kMmsDescriptor{
        .abi_version           = erim::snapshot::kDevicePluginAbiVersion,
        .driver_name           = "mms",
        .description           = "ISO 9506 MMS VirtualDevice (config_device Server / master_device Client)",
        .create_device         = &create_mms_device,
        .get_presets           = &get_mms_presets,
        .pending_request_count = &mms_pending_count,
        .request_peer_close    = &mms_request_peer_close,
    };
} // namespace

ERIM_DEVICE_PLUGIN_EXPORT const DevicePluginDescriptor*
erim_device_plugin_query() noexcept {
    return &kMmsDescriptor;
}
