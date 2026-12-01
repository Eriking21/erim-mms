#include "mms_daemon.hpp"
#include "activity_log.hpp"
#include "ber.hpp"
#include "ipc_channel.hpp"
#include "mms_pdu.hpp"
#include "mms_transport.hpp"
#include "net_socket.hpp"
#include "process_mgr.hpp"
#include "registry.hpp"
#include "tls_transport.hpp"

#include <chrono>
#include <map>
#include <memory>
#include <mutex>
#include <nlohmann/json.hpp>
#include <thread>

namespace erim::mms
{
    namespace
    {
        using json = nlohmann::json;

        struct ReportSubscription {
            std::string path;
            uint32_t    buf_tm_ms{100};
            uint64_t    last_sent_version{0};
            uint64_t    last_sent_ms{0};
        };

        struct ClientSession {
            uint64_t                                id{0};
            std::string                             peer;
            std::shared_ptr<MmsConnection>          conn;
            std::atomic<bool>                       alive{true};
            std::mutex                              sub_mtx;
            std::map<std::string, ReportSubscription> subs;
            std::map<std::string, uint32_t>         pending_buf_tm; // written via <path>$RP$BufTm before RptEna=true
        };

        std::string handle_ipc_json(
            std::string_view                                  req_text,
            const DaemonConfig&                               cfg,
            VmdStore&                                         vmd,
            std::atomic<bool>&                                stop_flag,
            const std::atomic<size_t>&                        client_count,
            const std::chrono::steady_clock::time_point&      started_at
        ) {
            uint16_t port        = cfg.port;
            bool     tls_enabled = cfg.tls;
            auto ok_json = [](json payload = json::object()) {
                payload["ok"] = true;
                return payload.dump();
            };
            auto err_json = [](const std::string& msg) {
                return json{{"ok", false}, {"error", msg}}.dump();
            };

            try {
                json req = json::parse(req_text);
                std::string op = req.value("op", std::string{});

                if (op == "ping" || op == "status") {
                    auto up = std::chrono::duration_cast<std::chrono::seconds>(
                        std::chrono::steady_clock::now() - started_at
                    ).count();
                    return ok_json({
                        {"role", "server"},
                        {"port", port},
                        {"dir", cfg.dir},
                        {"ipc_id", cfg.ipc_id},
                        {"pid", erim::proc::get_current_pid()},
                        {"tls", tls_enabled},
                        {"vars", vmd.leaf_count()},
                        {"clients", client_count.load()},
                        {"uptime_s", up}
                    });
                }
                if (op == "stop") {
                    erim::log::append_event(port, "IPC", "Shutdown solicitado via IPC");
                    stop_flag.store(true, std::memory_order_release);
                    return ok_json({{"message", "Daemon encerrando"}});
                }
                if (op == "add") {
                    std::string path      = req.value("path", std::string{});
                    std::string type      = req.value("type", std::string{});
                    uint32_t    report_ms = req.value("report_ms", uint32_t{0});
                    std::string err;
                    if (!vmd.add_var(path, type, report_ms, err)) return err_json(err);
                    erim::log::append_event(port, "VMD", "ADD " + path + ":" + type
                        + (report_ms > 0 ? (":" + std::to_string(report_ms) + "ms") : ""));
                    return ok_json({{"path", path}, {"type", type}, {"report_ms", report_ms}});
                }
                if (op == "remove") {
                    std::string path = req.value("path", std::string{});
                    std::string err;
                    if (!vmd.remove_var(path, err)) return err_json(err);
                    erim::log::append_event(port, "VMD", "REMOVE " + path);
                    return ok_json({{"removed", path}});
                }
                if (op == "get") {
                    json results = json::object();
                    for (const auto& p : req.value("paths", std::vector<std::string>{})) {
                        json        val;
                        std::string err;
                        if (!vmd.get_value_json(p, val, err)) return err_json(err);
                        results[p] = std::move(val);
                    }
                    return ok_json({{"values", std::move(results)}});
                }
                if (op == "set") {
                    json updated = json::object();
                    for (const auto& item : req.value("items", json::array())) {
                        std::string path = item.value("path", std::string{});
                        std::string val  = item.value("value", std::string{});
                        std::string err;
                        if (!vmd.set_value_text(path, val, err)) return err_json(err);
                        json new_val;
                        vmd.get_value_json(path, new_val, err);
                        updated[path] = std::move(new_val);
                        erim::log::append_event(port, "VMD", "SET " + path + "=" + val);
                    }
                    return ok_json({{"updated", std::move(updated)}});
                }
                if (op == "list") {
                    std::string prefix = req.value("prefix", std::string{});
                    auto        paths  = vmd.list_paths(prefix);
                    json        items  = json::array();
                    for (const auto& p : paths) {
                        json        info;
                        std::string err;
                        if (vmd.get_var_info_json(p, info, err)) items.push_back(std::move(info));
                    }
                    return ok_json({{"paths", paths}, {"items", std::move(items)}});
                }
                if (op == "info") {
                    std::string path = req.value("path", std::string{});
                    json        info;
                    std::string err;
                    if (!vmd.get_var_info_json(path, info, err)) return err_json(err);
                    return ok_json({{"info", std::move(info)}});
                }
                if (op == "load") {
                    std::string file = req.value("file", std::string{});
                    std::string err;
                    size_t      loaded = 0;
                    if (!vmd.load_asn1_file(file, err, loaded)) return err_json(err);
                    erim::log::append_event(port, "ASN1", "LOAD " + file + " (" + std::to_string(loaded) + " root defs)");
                    return ok_json({{"file", file}, {"loaded", loaded}});
                }
                if (op == "unload") {
                    std::string file = req.value("file", std::string{});
                    size_t      rem  = 0;
                    if (!vmd.unload_asn1_source(file, rem)) {
                        return err_json("Nenhum item carregado de '" + file + "' encontrado na AST");
                    }
                    erim::log::append_event(port, "ASN1", "UNLOAD " + file + " (" + std::to_string(rem) + " items)");
                    return ok_json({{"file", file}, {"removed", rem}});
                }
                if (op == "export") {
                    std::string mod  = req.value("module", std::string{"ErimMmsModel"});
                    std::string asn1 = vmd.export_asn1(mod);
                    return ok_json({{"asn1", std::move(asn1)}});
                }
                if (op == "logs") {
                    size_t limit = req.value("limit", size_t{50});
                    return ok_json({{"lines", erim::log::read_recent_lines(limit)}});
                }
                return err_json("Operacao IPC desconhecida: '" + op + "'");
            }
            catch (const std::exception& ex) {
                return err_json(std::string("Erro JSON IPC: ") + ex.what());
            }
        }

        void handle_mms_client(
            std::shared_ptr<ClientSession> session,
            uint16_t                       port,
            VmdStore&                      vmd,
            const std::atomic<bool>&       stop_flag
        ) {
            using namespace erim::ber;

            std::string err;
            auto responder = [&](const std::vector<uint8_t>& req, std::vector<uint8_t>& resp, std::string& rerr) -> bool {
                InitiateParams p;
                if (!parse_initiate_request(req, p)) {
                    rerr = "Initiate-RequestPDU invalido";
                    return false;
                }
                p.local_detail = std::min<uint32_t>(p.local_detail, 65535u);
                resp           = build_initiate_response(p);
                return true;
            };

            if (!session->conn->server_accept_association(responder, err)) {
                erim::log::append_event(port, "MMS", "Falha na associacao de " + session->peer + ": " + err);
                session->alive.store(false, std::memory_order_release);
                return;
            }

            erim::log::append_event(
                port,
                "MMS",
                "Associacao aceita de " + session->peer
                    + (session->conn->is_osi_mode() ? " (OSI completo)" : " (COTP direto)")
                    + (session->conn->is_tls() ? " [TLS]" : "")
            );

            while (!stop_flag.load(std::memory_order_acquire) && session->alive.load(std::memory_order_acquire)) {
                int pr = session->conn->poll_readable(100);
                if (pr < 0) break;
                if (pr == 0) continue;

                std::vector<uint8_t> pdu_bytes;
                if (!session->conn->recv_mms_pdu(pdu_bytes)) break;

                size_t  off = 0;
                BerNode root;
                if (!decode_tlv(pdu_bytes.data(), pdu_bytes.size(), off, root) || root.cls != TagClass::Context) {
                    continue;
                }

                // Conclude-RequestPDU [11]
                if (root.tag == 11) {
                    session->conn->send_mms_pdu(build_conclude_response());
                    break;
                }

                // Confirmed-RequestPDU [0]
                if (root.tag == 0 && root.children.size() >= 2) {
                    uint64_t invoke_id = 0;
                    decode_uint64(root.children[0].value, invoke_id);
                    const auto& svc = root.children[1];
                    if (svc.cls != TagClass::Context) continue;

                    uint32_t inv = static_cast<uint32_t>(invoke_id);

                    // Identify [82]
                    if (svc.tag == 82) {
                        session->conn->send_mms_pdu(build_identify_response(inv, "erimCompany", "erim-mms", "1.0.0"));
                    }
                    // GetNameList [1]
                    else if (svc.tag == 1) {
                        std::string filter;
                        if (const auto* scope = svc.find_context(1)) {
                            if (const auto* dom = scope->find_context(1)) {
                                filter = decode_string(dom->value);
                            }
                        }
                        auto names = vmd.list_paths(filter);
                        session->conn->send_mms_pdu(build_get_name_list_response(inv, names));
                    }
                    // GetVariableAccessAttributes [6]
                    else if (svc.tag == 6) {
                        std::string path;
                        if (const auto* nw = svc.find_context(0); nw && !nw->children.empty()) {
                            path = decode_object_name(nw->children[0]);
                        }
                        std::vector<uint8_t> tber;
                        std::string          terr;
                        if (vmd.get_var_type_ber(path, tber, terr)) {
                            session->conn->send_mms_pdu(build_get_var_attrs_response(inv, tber));
                        }
                        else {
                            session->conn->send_mms_pdu(build_confirmed_error(inv, 2, 10, terr));
                        }
                    }
                    // Read [4]
                    else if (svc.tag == 4) {
                        std::vector<std::string> req_paths;
                        if (const auto* vas_wrap = svc.find_context(1)) {
                            if (const auto* list_var = vas_wrap->find_context(0)) {
                                for (const auto& item_seq : list_var->children) {
                                    if (const auto* nw = item_seq.find_context(0); nw && !nw->children.empty()) {
                                        req_paths.push_back(decode_object_name(nw->children[0]));
                                    }
                                }
                            }
                        }
                        std::vector<std::pair<bool, std::vector<uint8_t>>> res;
                        for (const auto& p : req_paths) {
                            std::vector<uint8_t> data_ber;
                            std::string          rerr;
                            bool                 ok = vmd.get_value_ber(p, data_ber, rerr);
                            res.push_back({ok, std::move(data_ber)});
                        }
                        session->conn->send_mms_pdu(build_read_response(inv, res));
                    }
                    // Write [5] (handles normal variable writes AND IEC 61850 RCB $RP$BufTm / $RP$RptEna!)
                    else if (svc.tag == 5) {
                        std::vector<std::string> req_paths;
                        const BerNode*           list_data = nullptr;
                        // In WriteRequest: [0] variableAccessSpec (listOfVariable [0]), followed by [0] listOfData
                        if (svc.children.size() >= 2) {
                            const auto& vas_node = svc.children[0];
                            for (const auto& item_seq : vas_node.children) {
                                if (const auto* nw = item_seq.find_context(0); nw && !nw->children.empty()) {
                                    req_paths.push_back(decode_object_name(nw->children[0]));
                                }
                            }
                            list_data = &svc.children[1];
                        }

                        std::vector<int32_t> write_results;
                        for (size_t i = 0; i < req_paths.size(); ++i) {
                            if (!list_data || i >= list_data->children.size()) {
                                write_results.push_back(7); // type-inconsistent
                                continue;
                            }
                            const std::string& p  = req_paths[i];
                            const BerNode&     dn = list_data->children[i];

                            // Check IEC 61850 RCB subscription control: "<path>.RP.BufTm" or "<path>.RP.RptEna"
                            constexpr std::string_view kBufTmSuffix  = ".RP.BufTm";
                            constexpr std::string_view kRptEnaSuffix = ".RP.RptEna";

                            if (p.size() > kBufTmSuffix.size() && p.ends_with(kBufTmSuffix)) {
                                std::string base = p.substr(0, p.size() - kBufTmSuffix.size());
                                uint64_t    ms   = 0;
                                if (!decode_uint64(dn.value, ms) || ms <= 1u || ms > 0xFFFFFFFFu) {
                                    write_results.push_back(11); // object-value-invalid
                                    continue;
                                }
                                std::lock_guard<std::mutex> sl(session->sub_mtx);
                                session->pending_buf_tm[base] = static_cast<uint32_t>(ms);
                                if (auto it = session->subs.find(base); it != session->subs.end()) {
                                    it->second.buf_tm_ms = static_cast<uint32_t>(ms);
                                }
                                write_results.push_back(-1);
                                continue;
                            }

                            if (p.size() > kRptEnaSuffix.size() && p.ends_with(kRptEnaSuffix)) {
                                std::string base = p.substr(0, p.size() - kRptEnaSuffix.size());
                                bool        ena  = false;
                                if (!decode_bool(dn.value, ena)) {
                                    write_results.push_back(7);
                                    continue;
                                }
                                if (!ena) {
                                    std::lock_guard<std::mutex> sl(session->sub_mtx);
                                    std::string                 pref = base + ".";
                                    for (auto it = session->subs.begin(); it != session->subs.end();) {
                                        if (it->first == base || it->first.rfind(pref, 0) == 0) {
                                            it = session->subs.erase(it);
                                        }
                                        else {
                                            ++it;
                                        }
                                    }
                                    session->pending_buf_tm.erase(base);
                                    erim::log::append_event(port, "REPORT", session->peer + " UNSUB " + base);
                                    write_results.push_back(-1);
                                    continue;
                                }
                                // Enable subscription for leaf (or all leaves under node!)
                                auto targets = vmd.list_paths(base);
                                if (targets.empty()) {
                                    write_results.push_back(10); // object-non-existent
                                    continue;
                                }
                                std::lock_guard<std::mutex> sl(session->sub_mtx);
                                uint32_t                    override_ms = 0;
                                if (auto pit = session->pending_buf_tm.find(base); pit != session->pending_buf_tm.end()) {
                                    override_ms = pit->second;
                                }
                                bool any_enabled = false;
                                for (const auto& leaf_path : targets) {
                                    LeafSnapshot snap;
                                    if (!vmd.get_leaf_snapshot(leaf_path, snap)) continue;
                                    uint32_t eff_ms = override_ms > 0 ? override_ms : snap.report_buf_ms;
                                    if (eff_ms <= 1u) continue; // Variable has report=none and client gave no valid BufTm
                                    ReportSubscription sub;
                                    sub.path              = leaf_path;
                                    sub.buf_tm_ms         = eff_ms;
                                    sub.last_sent_version = snap.version; // Only send on FUTURE changes (on-change!)
                                    sub.last_sent_ms      = 0;            // First change fires immediately!
                                    session->subs[leaf_path] = std::move(sub);
                                    any_enabled = true;
                                    erim::log::append_event(
                                        port, "REPORT",
                                        session->peer + " SUB " + leaf_path + " (BufTm=" + std::to_string(eff_ms) + "ms)"
                                    );
                                }
                                write_results.push_back(any_enabled ? -1 : 3); // 3 = object-access-denied if no valid BufTm
                                continue;
                            }

                            // Regular VMD variable Write
                            std::string werr;
                            if (vmd.set_value_ber(p, dn, werr)) {
                                erim::log::append_event(port, "MMS", session->peer + " WRITE " + p);
                                write_results.push_back(-1);
                            }
                            else {
                                write_results.push_back(10);
                            }
                        }
                        session->conn->send_mms_pdu(build_write_response(inv, write_results));
                    }
                    else {
                        session->conn->send_mms_pdu(build_confirmed_error(inv, 1, 0, "Service not supported"));
                    }
                }
            }

            session->alive.store(false, std::memory_order_release);
            session->conn->close();
            erim::log::append_event(port, "MMS", "Associacao encerrada: " + session->peer);
        }
    } // namespace

    bool run_mms_daemon(
        const DaemonConfig&          cfg,
        const std::function<void()>& on_ready,
        std::string&                 err_out
    ) {
        if (!erim::net::init_network()) {
            err_out = "Falha ao inicializar rede";
            return false;
        }

        VmdStore vmd;
        for (const auto& f : cfg.load_files) {
            size_t loaded = 0;
            if (!vmd.load_asn1_file(f, err_out, loaded)) {
                erim::net::shutdown_network();
                return false;
            }
        }
        for (const auto& a : cfg.initial_adds) {
            if (!vmd.add_var(a.path, a.type, a.report_ms, err_out)) {
                erim::net::shutdown_network();
                return false;
            }
        }
        for (const auto& [k, v] : cfg.initial_sets) {
            if (!vmd.set_value_text(k, v, err_out)) {
                erim::net::shutdown_network();
                return false;
            }
        }

        erim::tls::TlsServerContext tls_ctx;
        if (cfg.tls) {
            if (!tls_ctx.initialize(err_out)) {
                erim::net::shutdown_network();
                return false;
            }
        }

        erim::net::socket_t listen_fd = erim::net::create_listen_socket(cfg.port, err_out);
        if (listen_fd == erim::net::kInvalidSocket) {
            erim::net::shutdown_network();
            return false;
        }

        std::error_code dir_ec;
        if (!cfg.dir.empty()) std::filesystem::create_directories(cfg.dir, dir_ec);

        std::string ipc_id = cfg.ipc_id.empty()
                           ? erim::reg::make_ipc_id("server", cfg.dir.empty() ? std::to_string(cfg.port) : cfg.dir)
                           : cfg.ipc_id;

        std::atomic<bool>   stop_flag{false};
        std::atomic<size_t> client_count{0};
        auto                started_at = std::chrono::steady_clock::now();

        // Start local IPC control server thread (Named Pipe / Unix Domain Socket)
        std::atomic<bool> ipc_ready{false};
        std::atomic<bool> ipc_failed{false};
        std::string       ipc_err;
        std::thread       ipc_thread([&]() {
            auto handler = [&](std::string_view req) {
                return handle_ipc_json(req, cfg, vmd, stop_flag, client_count, started_at);
            };
            ipc_ready.store(true, std::memory_order_release);
            if (!erim::ipc::run_ipc_server(ipc_id, stop_flag, handler, ipc_err)) {
                ipc_failed.store(true, std::memory_order_release);
                stop_flag.store(true, std::memory_order_release);
            }
        });

        std::this_thread::sleep_for(std::chrono::milliseconds(40));
        if (ipc_failed.load(std::memory_order_acquire)) {
            err_out = ipc_err;
            erim::net::close_socket(listen_fd);
            if (ipc_thread.joinable()) ipc_thread.join();
            erim::net::shutdown_network();
            return false;
        }

        // Register in instances.json and signal readiness to launcher
        erim::reg::DaemonRecord rec;
        rec.pid         = erim::proc::get_current_pid();
        rec.port        = cfg.port;
        rec.tls         = cfg.tls;
        rec.role        = "server";
        rec.ipc_id      = ipc_id;
        rec.dir         = cfg.dir;
        rec.is_temp_dir = cfg.is_temp_dir;
        rec.started_at  = erim::reg::current_timestamp();
        erim::reg::register_daemon(rec);
        erim::log::append_event(cfg.port, "DAEMON", std::string("Servidor MMS iniciado") + (cfg.tls ? " [TLS]" : "") + " dir=" + cfg.dir);

        if (on_ready) on_ready();

        // Active client sessions list + background BufTm on-change InformationReport scheduler
        std::mutex                                  sessions_mtx;
        std::vector<std::shared_ptr<ClientSession>> sessions;
        uint64_t                                    next_client_id = 1;

        std::thread report_thread([&]() {
            while (!stop_flag.load(std::memory_order_acquire) && !erim::proc::is_stop_requested()) {
                std::this_thread::sleep_for(std::chrono::milliseconds(5));
                uint64_t now_ms = VmdStore::steady_now_ms();

                std::vector<std::shared_ptr<ClientSession>> active;
                {
                    std::lock_guard<std::mutex> lock(sessions_mtx);
                    sessions.erase(
                        std::remove_if(sessions.begin(), sessions.end(), [](const auto& s) {
                            return !s->alive.load(std::memory_order_acquire);
                        }),
                        sessions.end()
                    );
                    active = sessions;
                }

                for (auto& s : active) {
                    std::vector<ReportItem> to_send;
                    {
                        std::lock_guard<std::mutex> sl(s->sub_mtx);
                        for (auto& [path, sub] : s->subs) {
                            LeafSnapshot snap;
                            if (!vmd.get_leaf_snapshot(path, snap)) continue;
                            if (snap.version == sub.last_sent_version) continue; // On-change only!
                            if (sub.last_sent_ms != 0 && (now_ms - sub.last_sent_ms) < sub.buf_tm_ms) {
                                continue; // Respect BufTm minimum interval
                            }
                            std::vector<uint8_t> data_ber;
                            VmdStore::encode_mms_scalar(snap.value, data_ber);
                            to_send.push_back({path, std::move(data_ber)});
                            sub.last_sent_version = snap.version;
                            sub.last_sent_ms      = now_ms;
                        }
                    }
                    if (!to_send.empty()) {
                        auto pdu = build_information_report(to_send);
                        if (!s->conn->send_mms_pdu(pdu)) {
                            s->alive.store(false, std::memory_order_release);
                        }
                    }
                }
            }
        });

        // Main TCP accept loop
        while (!stop_flag.load(std::memory_order_acquire) && !erim::proc::is_stop_requested()) {
            int pr = erim::net::poll_readable(listen_fd, 100);
            if (pr <= 0) continue;

            std::string peer_ip;
            uint16_t    peer_port = 0;
            auto        c_sock    = erim::net::accept_client(listen_fd, peer_ip, peer_port);
            if (c_sock == erim::net::kInvalidSocket) continue;

            std::string peer = peer_ip + ":" + std::to_string(peer_port);

            std::unique_ptr<erim::tls::TlsConnection> tls_conn;
            if (cfg.tls) {
                tls_conn = std::make_unique<erim::tls::TlsConnection>(tls_ctx, c_sock);
                std::string terr;
                if (!tls_conn->handshake_server(terr)) {
                    erim::log::append_event(cfg.port, "TLS", "Handshake falhou com " + peer + ": " + terr);
                    erim::net::close_socket(c_sock);
                    continue;
                }
            }

            auto sess   = std::make_shared<ClientSession>();
            sess->id    = next_client_id++;
            sess->peer  = peer;
            sess->conn  = std::make_shared<MmsConnection>(c_sock, std::move(tls_conn));
            {
                std::lock_guard<std::mutex> lock(sessions_mtx);
                sessions.push_back(sess);
            }
            client_count.fetch_add(1);

            std::thread([sess, port = cfg.port, &vmd, &stop_flag, &client_count]() {
                handle_mms_client(sess, port, vmd, stop_flag);
                client_count.fetch_sub(1);
            }).detach();
        }

        stop_flag.store(true, std::memory_order_release);
        erim::net::close_socket(listen_fd);
        {
            std::lock_guard<std::mutex> lock(sessions_mtx);
            for (auto& s : sessions) {
                s->alive.store(false, std::memory_order_release);
                s->conn->close();
            }
        }
        if (report_thread.joinable()) report_thread.join();
        if (ipc_thread.joinable()) ipc_thread.join();
        erim::reg::unregister_pid(rec.pid);
        if (cfg.is_temp_dir && !cfg.dir.empty()) {
            std::error_code ec;
            std::filesystem::remove_all(cfg.dir, ec);
        }
        erim::log::append_event(cfg.port, "DAEMON", "Servidor MMS encerrado");
        erim::net::shutdown_network();
        return true;
    }
} // namespace erim::mms
