#include "client_daemon.hpp"
#include "activity_log.hpp"
#include "ipc_channel.hpp"
#include "lockfree_primitives.hpp"
#include "mms_client.hpp"
#include "net_socket.hpp"
#include "process_mgr.hpp"
#include "registry.hpp"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <nlohmann/json.hpp>
#include <thread>

namespace erim::mms
{
    namespace
    {
        using json = nlohmann::json;

        struct ManagedConn {
            uint32_t                   id{0};
            std::string                host;
            uint16_t                   port{102};
            bool                       tls{false};
            std::string                alias;
            std::unique_ptr<MmsClient> client;
        };

        // Splits optional "#<id|alias>.<path>" prefix.
        // Returns {ref_without_hash, clean_path}. If no '#' prefix, ref is empty.
        std::pair<std::string, std::string> split_var_selector(std::string_view spec) {
            if (!spec.empty() && spec[0] == '#') {
                auto dot = spec.find('.');
                if (dot != std::string_view::npos && dot > 1) {
                    return {std::string(spec.substr(1, dot - 1)), std::string(spec.substr(dot + 1))};
                }
            }
            return {{}, std::string(spec)};
        }

        std::string strip_hash(std::string_view ref) {
            if (!ref.empty() && ref[0] == '#') return std::string(ref.substr(1));
            return std::string(ref);
        }

        std::vector<std::string> read_tail_file(const std::filesystem::path& p, size_t max_lines) {
            std::vector<std::string> lines;
            std::ifstream            fin(p);
            if (!fin) return lines;
            std::string line;
            while (std::getline(fin, line)) {
                if (!line.empty() && line.back() == '\r') line.pop_back();
                lines.push_back(std::move(line));
            }
            if (lines.size() > max_lines) {
                lines.erase(lines.begin(), lines.begin() + static_cast<ptrdiff_t>(lines.size() - max_lines));
            }
            return lines;
        }
        bool cli_resolve_hostname(
            std::string_view host,
            uint16_t port,
            int /*timeout_ms*/,
            uint8_t out_addr[16],
            bool& out_is_ipv6,
            char* err_buf,
            size_t err_cap
        ) noexcept {
            if (host.empty() || host.size() > 253u) {
                if (err_buf && err_cap > 0u) {
                    std::snprintf(err_buf, err_cap, "Hostname invalido");
                }
                return false;
            }
            char host_z[256]{};
            std::memcpy(host_z, host.data(), host.size());
            host_z[host.size()] = '\0';
            char port_z[16]{};
            std::snprintf(port_z, sizeof(port_z), "%u", (unsigned)port);

            addrinfo hints{};
            hints.ai_family   = AF_UNSPEC;
            hints.ai_socktype = SOCK_STREAM;
            hints.ai_protocol = IPPROTO_TCP;

            addrinfo* res = nullptr;
            const int rc  = ::getaddrinfo(host_z, port_z, &hints, &res);
            if (rc != 0 || !res) {
                if (err_buf && err_cap > 0u) {
                    std::snprintf(
                        err_buf, err_cap,
                        "Falha ao resolver endereco '%s' (code %d)", host_z, rc
                    );
                }
                return false;
            }

            bool found = false;
            for (addrinfo* p = res; p != nullptr; p = p->ai_next) {
                if (p->ai_family == AF_INET && p->ai_addrlen >= sizeof(sockaddr_in)) {
                    const auto* a4 = (const sockaddr_in*)(p->ai_addr);
                    std::memset(out_addr, 0, 16u);
                    std::memcpy(out_addr, &a4->sin_addr, 4u);
                    out_is_ipv6 = false;
                    found       = true;
                    break;
                }
                if (p->ai_family == AF_INET6 && p->ai_addrlen >= sizeof(sockaddr_in6)) {
                    const auto* a6 = (const sockaddr_in6*)(p->ai_addr);
                    std::memcpy(out_addr, &a6->sin6_addr, 16u);
                    out_is_ipv6 = true;
                    found       = true;
                    break;
                }
            }
            ::freeaddrinfo(res);
            if (!found && err_buf && err_cap > 0u) {
                std::snprintf(
                    err_buf, err_cap,
                    "Nenhum endereco IPv4/IPv6 encontrado para '%s'", host_z
                );
            }
            return found;
        }
    } // namespace

    bool run_client_daemon(
        const ClientDaemonConfig&    cfg,
        const std::function<void()>& on_ready,
        std::string&                 err_out
    ) {
        if (!erim::net::init_network()) {
            err_out = "Falha ao inicializar rede";
            return false;
        }
        erim::net::set_hostname_resolver(&cli_resolve_hostname);

        std::error_code ec;
        std::filesystem::path work_dir(cfg.dir);
        std::filesystem::create_directories(work_dir, ec);
        std::filesystem::path reports_log_path   = work_dir / "reports.log";
        std::filesystem::path reports_jsonl_path = work_dir / "reports.jsonl";

        std::string ipc_id = cfg.ipc_id.empty()
                           ? erim::reg::make_ipc_id("client", cfg.dir)
                           : cfg.ipc_id;

        erim::lf::TicketBucket<erim::unified::IO_POOL> pool_actor;
        erim::lf::TicketBucket<erim::unified::FILE_POOL>          log_file_actor;
        std::map<uint32_t, ManagedConn>    pool;
        uint32_t                           next_id = 1;
        std::atomic<uint64_t>              report_count{0};
        std::atomic<bool>                  stop_flag{false};
        auto                               started_at = std::chrono::steady_clock::now();

        auto connect_one = [&](const ClientTargetSpec& t, uint32_t& id_out, std::string& cerr) -> bool {
            // Check existing connection to same (host, port, tls) or conflicting alias
            for (auto& [id, mc] : pool) {
                if (mc.host == t.host && mc.port == t.port && mc.tls == t.tls && mc.client && mc.client->is_connected()) {
                    if (!t.alias.empty()) {
                        for (const auto& [oid, omc] : pool) {
                            if (oid != id && !omc.alias.empty() && omc.alias == t.alias) {
                                cerr = "Alias '" + t.alias + "' ja esta em uso pela conexao #" + std::to_string(oid);
                                return false;
                            }
                        }
                        mc.alias = t.alias;
                    }
                    id_out = id;
                    return true;
                }
                if (!t.alias.empty() && mc.alias == t.alias) {
                    cerr = "Alias '" + t.alias + "' ja esta em uso pela conexao #" + std::to_string(id);
                    return false;
                }
            }

            uint32_t    assigned_id = next_id++;
            auto        cli         = std::make_unique<MmsClient>();
            std::string target_str  = t.host + ":" + std::to_string(t.port);
            std::string alias_copy  = t.alias;

            cli->set_report_callback([assigned_id, alias_copy, target_str, port = t.port, reports_log_path, reports_jsonl_path, &log_file_actor, &report_count](
                                         const std::string& path, const json& val
                                     ) {
                report_count.fetch_add(1);
                std::string ts  = erim::reg::current_timestamp();
                std::string vs  = val.is_string() ? val.get<std::string>() : val.dump();
                std::string tag = "#" + std::to_string(assigned_id) + (alias_copy.empty() ? "" : (":" + alias_copy));

                erim::log::append_event(port, "CLIENT-REPORT", tag + " " + target_str + " | " + path + " = " + vs);

                std::string log_line = "[" + ts + "] [" + tag + " " + target_str + "] " + path + " = " + vs + "\n";
                std::string json_line = json{
                    {"ts", ts},
                    {"id", assigned_id},
                    {"alias", alias_copy},
                    {"target", target_str},
                    {"path", path},
                    {"value", val}
                }.dump() + "\n";

                log_file_actor.post([reports_log_path, reports_jsonl_path, log_line = std::move(log_line), json_line = std::move(json_line)]() {
                    {
                        std::ofstream fout(reports_log_path, std::ios::out | std::ios::app);
                        if (fout) fout << log_line;
                    }
                    {
                        std::ofstream jout(reports_jsonl_path, std::ios::out | std::ios::app);
                        if (jout) jout << json_line;
                    }
                });
            });

            if (!cli->connect(t.host, t.port, t.tls, cerr)) {
                return false;
            }

            ManagedConn mc;
            mc.id     = assigned_id;
            mc.host   = t.host;
            mc.port   = t.port;
            mc.tls    = t.tls;
            mc.alias  = t.alias;
            mc.client = std::move(cli);
            pool[assigned_id] = std::move(mc);
            id_out            = assigned_id;
            erim::log::append_event(
                t.port,
                "CLIENT-DAEMON",
                "Conectado #" + std::to_string(assigned_id)
                    + (t.alias.empty() ? "" : (" (" + t.alias + ")"))
                    + " -> " + target_str + (t.tls ? " [TLS]" : "")
            );
            return true;
        };

        auto resolve_conn = [&](std::string_view ref, uint32_t default_id, std::string& rerr) -> ManagedConn* {
            std::string clean = strip_hash(ref);
            if (!clean.empty()) {
                // Numeric ID?
                bool all_digits = true;
                for (char c : clean) {
                    if (!std::isdigit(static_cast<unsigned char>(c))) { all_digits = false; break; }
                }
                if (all_digits) {
                    uint32_t id = static_cast<uint32_t>(std::stoul(clean));
                    auto     it = pool.find(id);
                    if (it != pool.end() && it->second.client && it->second.client->is_connected()) {
                        return &it->second;
                    }
                    rerr = "Conexao #" + clean + " nao encontrada ou desconectada";
                    return nullptr;
                }
                // Alias lookup
                for (auto& [id, mc] : pool) {
                    if (mc.alias == clean && mc.client && mc.client->is_connected()) return &mc;
                }
                rerr = "Conexao com alias '#" + clean + "' nao encontrada";
                return nullptr;
            }

            if (default_id != 0) {
                auto it = pool.find(default_id);
                if (it != pool.end() && it->second.client && it->second.client->is_connected()) {
                    return &it->second;
                }
            }
            if (pool.size() == 1) {
                auto& mc = pool.begin()->second;
                if (mc.client && mc.client->is_connected()) return &mc;
            }
            if (pool.empty()) {
                rerr = "Nenhuma conexao MMS ativa neste client daemon (use -u <host:port[:alias]> ou 'connect')";
                return nullptr;
            }
            rerr = "Multiplas conexoes ativas: especifique #<id>.<var> ou #<alias>.<var> (veja --connections)";
            return nullptr;
        };

        // Connect any initial targets passed at launch
        const bool initial_ok = pool_actor.exec([&]() -> bool {
            for (const auto& t : cfg.initial_targets) {
                uint32_t id = 0;
                if (!connect_one(t, id, err_out)) {
                    for (auto& [_, mc] : pool) if (mc.client) mc.client->disconnect();
                    return false;
                }
            }
            return true;
        });
        if (!initial_ok) {
            erim::net::shutdown_network();
            return false;
        }

        auto ipc_handler = [&](std::string_view req_text) -> std::string {
            auto ok_json = [](json p = json::object()) { p["ok"] = true; return p.dump(); };
            auto err_json = [](const std::string& m) { return json{{"ok", false}, {"error", m}}.dump(); };

            try {
                json        req = json::parse(req_text);
                std::string op  = req.value("op", std::string{});

                if (op == "ping" || op == "status") {
                    return pool_actor.exec([&]() {
                        auto up = std::chrono::duration_cast<std::chrono::seconds>(
                            std::chrono::steady_clock::now() - started_at
                        ).count();
                        return ok_json({
                            {"role", "client"},
                            {"dir", cfg.dir},
                            {"ipc_id", ipc_id},
                            {"pid", erim::proc::get_current_pid()},
                            {"connections", pool.size()},
                            {"reports", report_count.load()},
                            {"uptime_s", up}
                        });
                    });
                }
                if (op == "stop") {
                    stop_flag.store(true, std::memory_order_release);
                    return ok_json({{"message", "Client daemon encerrando"}});
                }
                if (op == "connections") {
                    return pool_actor.exec([&]() {
                        json arr = json::array();
                        for (const auto& [id, mc] : pool) {
                            arr.push_back({
                                {"id", id},
                                {"url", mc.host},
                                {"port", mc.port},
                                {"tls", mc.tls},
                                {"alias", mc.alias},
                                {"connected", mc.client && mc.client->is_connected()}
                            });
                        }
                        return ok_json({{"connections", std::move(arr)}});
                    });
                }
                if (op == "connect") {
                    return pool_actor.exec([&]() {
                        json connected = json::array();
                        for (const auto& u : req.value("urls", json::array())) {
                            ClientTargetSpec t;
                            t.host  = u.value("host", std::string{});
                            t.port  = u.value("port", uint16_t{102});
                            t.tls   = u.value("tls", false);
                            t.alias = u.value("alias", std::string{});
                            uint32_t    id = 0;
                            std::string cerr;
                            if (!connect_one(t, id, cerr)) return err_json(cerr);
                            const auto& mc = pool[id];
                            connected.push_back({
                                {"id", id},
                                {"url", mc.host},
                                {"port", mc.port},
                                {"tls", mc.tls},
                                {"alias", mc.alias}
                            });
                        }
                        return ok_json({{"connected", std::move(connected)}});
                    });
                }
                if (op == "disconnect") {
                    return pool_actor.exec([&]() {
                        std::string ref = req.value("ref", std::string{});
                        if (ref == "all") {
                            size_t n = pool.size();
                            for (auto& [_, mc] : pool) if (mc.client) mc.client->disconnect();
                            pool.clear();
                            return ok_json({{"disconnected", n}});
                        }
                        std::string  rerr;
                        ManagedConn* mc = resolve_conn(ref, 0, rerr);
                        if (!mc) return err_json(rerr);
                        uint32_t id = mc->id;
                        if (mc->client) mc->client->disconnect();
                        pool.erase(id);
                        return ok_json({{"disconnected_id", id}});
                    });
                }

                uint32_t default_id = req.value("default_id", uint32_t{0});

                if (op == "identify") {
                    return pool_actor.exec([&]() {
                        std::string  rerr;
                        ManagedConn* mc = resolve_conn(req.value("ref", std::string{}), default_id, rerr);
                        if (!mc) return err_json(rerr);
                        ClientIdentifyInfo info;
                        if (!mc->client->identify(info, rerr)) return err_json(rerr);
                        return ok_json({
                            {"id", mc->id},
                            {"alias", mc->alias},
                            {"vendor", info.vendor},
                            {"model", info.model},
                            {"revision", info.revision}
                        });
                    });
                }
                if (op == "list") {
                    return pool_actor.exec([&]() {
                        std::string  rerr;
                        ManagedConn* mc = resolve_conn(req.value("ref", std::string{}), default_id, rerr);
                        if (!mc) return err_json(rerr);
                        std::vector<std::string> names;
                        if (!mc->client->get_name_list(names, rerr, req.value("prefix", std::string{}))) return err_json(rerr);
                        return ok_json({{"id", mc->id}, {"alias", mc->alias}, {"names", names}});
                    });
                }
                if (op == "info") {
                    return pool_actor.exec([&]() {
                        auto [sel, clean_path] = split_var_selector(req.value("path", std::string{}));
                        std::string  rerr;
                        ManagedConn* mc = resolve_conn(sel, default_id, rerr);
                        if (!mc) return err_json(rerr);
                        json attrs;
                        if (!mc->client->get_var_attrs(clean_path, attrs, rerr)) return err_json(rerr);
                        attrs["connection_id"] = mc->id;
                        attrs["alias"]         = mc->alias;
                        return ok_json({{"info", std::move(attrs)}});
                    });
                }
                if (op == "get") {
                    return pool_actor.exec([&]() {
                        // Group requested paths by resolved connection ID so multi-server --get works in one call!
                        struct ReqItem { std::string orig; std::string clean; };
                        std::map<uint32_t, std::vector<ReqItem>> by_conn;
                        for (const auto& raw_p : req.value("paths", std::vector<std::string>{})) {
                            auto [sel, clean_p] = split_var_selector(raw_p);
                            std::string  rerr;
                            ManagedConn* mc = resolve_conn(sel, default_id, rerr);
                            if (!mc) return err_json(rerr);
                            by_conn[mc->id].push_back({raw_p, clean_p});
                        }
                        json values = json::object();
                        for (const auto& [cid, items] : by_conn) {
                            std::vector<std::string> clean_paths;
                            for (const auto& it : items) clean_paths.push_back(it.clean);
                            json        sub_vals;
                            std::string rerr;
                            if (!pool[cid].client->read_vars(clean_paths, sub_vals, rerr)) return err_json(rerr);
                            for (const auto& it : items) {
                                values[it.orig] = sub_vals[it.clean];
                            }
                        }
                        return ok_json({{"values", std::move(values)}});
                    });
                }
                if (op == "set") {
                    return pool_actor.exec([&]() {
                        json updated = json::object();
                        for (const auto& item : req.value("items", json::array())) {
                            std::string raw_p = item.value("path", std::string{});
                            std::string val   = item.value("value", std::string{});
                            auto [sel, clean_p] = split_var_selector(raw_p);
                            std::string  rerr;
                            ManagedConn* mc = resolve_conn(sel, default_id, rerr);
                            if (!mc) return err_json(rerr);
                            if (!mc->client->write_var_text(clean_p, val, rerr)) return err_json(rerr);
                            updated[raw_p] = val;
                        }
                        return ok_json({{"updated", std::move(updated)}});
                    });
                }
                if (op == "report") {
                    return pool_actor.exec([&]() {
                        json results = json::array();
                        for (const auto& item : req.value("items", json::array())) {
                            std::string raw_p = item.value("path", std::string{});
                            bool        stop  = item.value("stop", false);
                            uint32_t    ms    = item.value("buf_tm_ms", uint32_t{0});
                            auto [sel, clean_p] = split_var_selector(raw_p);
                            std::string  rerr;
                            ManagedConn* mc = resolve_conn(sel, default_id, rerr);
                            if (!mc) return err_json(rerr);
                            if (!mc->client->configure_report(clean_p, stop, ms, rerr)) return err_json(rerr);
                            results.push_back({
                                {"id", mc->id},
                                {"alias", mc->alias},
                                {"path", clean_p},
                                {"stop", stop},
                                {"buf_tm_ms", ms}
                            });
                        }
                        return ok_json({{"reports", std::move(results)}, {"log_file", reports_log_path.string()}});
                    });
                }
                if (op == "logs") {
                    size_t limit = req.value("limit", size_t{80});
                    auto lines = log_file_actor.exec([&]() { return read_tail_file(reports_log_path, limit); });
                    return ok_json({{"file", reports_log_path.string()}, {"lines", std::move(lines)}});
                }
                if (op == "files") {
                    return pool_actor.exec([&]() {
                        std::string  rerr;
                        ManagedConn* mc = resolve_conn(req.value("ref", std::string{}), default_id, rerr);
                        if (!mc) return err_json(rerr);
                        std::vector<MmsFileEntry> entries;
                        if (!mc->client->file_directory(entries, rerr, req.value("filter", std::string{}))) return err_json(rerr);
                        json fl = json::array();
                        for (const auto& e : entries) fl.push_back({{"name", e.name}, {"size", e.size}});
                        return ok_json({{"id", mc->id}, {"alias", mc->alias}, {"files", std::move(fl)}});
                    });
                }
                if (op == "upload") {
                    return pool_actor.exec([&]() {
                        std::string  rerr;
                        ManagedConn* mc = resolve_conn(req.value("ref", std::string{}), default_id, rerr);
                        if (!mc) return err_json(rerr);
                        std::string local  = req.value("local", std::string{});
                        std::string remote = req.value("remote", std::string{});
                        if (remote.empty()) remote = std::filesystem::path(local).filename().string();
                        uint64_t bytes = 0;
                        if (!mc->client->upload_file(local, remote, bytes, rerr)) return err_json(rerr);
                        return ok_json({{"id", mc->id}, {"alias", mc->alias}, {"remote", remote}, {"bytes", bytes}});
                    });
                }
                if (op == "download") {
                    return pool_actor.exec([&]() {
                        std::string  rerr;
                        ManagedConn* mc = resolve_conn(req.value("ref", std::string{}), default_id, rerr);
                        if (!mc) return err_json(rerr);
                        std::string remote = req.value("remote", std::string{});
                        std::string local  = req.value("local", std::string{});
                        if (local.empty()) {
                            local = (std::filesystem::path(cfg.dir) / std::filesystem::path(remote).filename()).string();
                        }
                        uint64_t bytes = 0;
                        if (!mc->client->download_file(remote, local, bytes, rerr)) return err_json(rerr);
                        return ok_json({{"id", mc->id}, {"alias", mc->alias}, {"remote", remote}, {"local", local}, {"bytes", bytes}});
                    });
                }
                if (op == "delete_file") {
                    return pool_actor.exec([&]() {
                        std::string  rerr;
                        ManagedConn* mc = resolve_conn(req.value("ref", std::string{}), default_id, rerr);
                        if (!mc) return err_json(rerr);
                        std::string remote = req.value("remote", std::string{});
                        if (!mc->client->delete_file(remote, rerr)) return err_json(rerr);
                        return ok_json({{"id", mc->id}, {"alias", mc->alias}, {"deleted", remote}});
                    });
                }
                if (op == "get_file") {
                    return pool_actor.exec([&]() {
                        std::string raw_p = req.value("path", std::string{});
                        std::string local = req.value("local", std::string{});
                        auto [sel, clean_p] = split_var_selector(raw_p);
                        std::string  rerr;
                        ManagedConn* mc = resolve_conn(sel, default_id, rerr);
                        if (!mc) return err_json(rerr);
                        uint64_t bytes = 0;
                        if (!mc->client->read_var_to_file(clean_p, local, bytes, rerr)) return err_json(rerr);
                        return ok_json({{"id", mc->id}, {"alias", mc->alias}, {"path", clean_p}, {"local", local}, {"bytes", bytes}});
                    });
                }

                return err_json("Operacao IPC desconhecida no client daemon: '" + op + "'");
            }
            catch (const std::exception& ex) {
                return err_json(std::string("Erro JSON IPC (client): ") + ex.what());
            }
        };

        std::atomic<bool> ipc_failed{false};
        std::string       ipc_err;
        std::thread       ipc_thread([&]() {
            if (!erim::ipc::run_ipc_server(ipc_id, stop_flag, ipc_handler, ipc_err)) {
                ipc_failed.store(true, std::memory_order_release);
                stop_flag.store(true, std::memory_order_release);
            }
        });

        std::this_thread::sleep_for(std::chrono::milliseconds(40));
        if (ipc_failed.load(std::memory_order_acquire)) {
            err_out = ipc_err;
            pool_actor.exec([&]() {
                for (auto& [_, mc] : pool) if (mc.client) mc.client->disconnect();
            });
            if (ipc_thread.joinable()) ipc_thread.join();
            erim::net::shutdown_network();
            return false;
        }

        erim::reg::DaemonRecord rec;
        rec.pid         = erim::proc::get_current_pid();
        rec.port        = 0;
        rec.tls         = false;
        rec.role        = "client";
        rec.ipc_id      = ipc_id;
        rec.dir         = cfg.dir;
        rec.is_temp_dir = cfg.is_temp_dir;
        rec.started_at  = erim::reg::current_timestamp();
        erim::reg::register_daemon(rec);

        if (on_ready) on_ready();

        while (!stop_flag.load(std::memory_order_acquire) && !erim::proc::is_stop_requested()) {
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }

        stop_flag.store(true, std::memory_order_release);
        if (ipc_thread.joinable()) ipc_thread.join();
        pool_actor.exec([&]() {
            for (auto& [_, mc] : pool) {
                if (mc.client) mc.client->disconnect();
            }
            pool.clear();
        });
        erim::reg::unregister_pid(rec.pid);
        if (cfg.is_temp_dir && !cfg.dir.empty()) {
            std::error_code rem_ec;
            std::filesystem::remove_all(cfg.dir, rem_ec);
        }
        erim::net::shutdown_network();
        return true;
    }
} // namespace erim::mms
