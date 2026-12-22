#include "activity_log.hpp"
#include "cli.hpp"
#include "client_daemon.hpp"
#include "daemon_launcher.hpp"
#include "ipc_channel.hpp"
#include "mms_daemon.hpp"
#include "process_mgr.hpp"
#include "registry.hpp"
#include "vmd_ast.hpp"

#include <chrono>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <nlohmann/json.hpp>
#include <sstream>
#include <thread>

#if defined(_WIN32)
#include <io.h>
#else
#include <unistd.h>
#endif

namespace
{
    using json = nlohmann::json;

    bool is_stdin_piped() {
#if defined(_WIN32)
        return _isatty(_fileno(stdin)) == 0;
#else
        return isatty(STDIN_FILENO) == 0;
#endif
    }

    std::string trim(std::string_view s) {
        size_t b = 0;
        while (b < s.size() && std::isspace(static_cast<unsigned char>(s[b]))) ++b;
        size_t e = s.size();
        while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1]))) --e;
        return std::string(s.substr(b, e - b));
    }

    std::vector<std::string> split_commands(std::string_view line) {
        std::vector<std::string> cmds;
        std::string              cur;
        bool                     in_q = false;
        for (size_t i = 0; i < line.size(); ++i) {
            char c = line[i];
            if (c == '"' && (i == 0 || line[i - 1] != '\\')) {
                in_q = !in_q;
                cur.push_back(c);
            }
            else if (c == ';' && !in_q) {
                std::string t = trim(cur);
                if (!t.empty()) cmds.push_back(std::move(t));
                cur.clear();
            }
            else {
                cur.push_back(c);
            }
        }
        std::string t = trim(cur);
        if (!t.empty()) cmds.push_back(std::move(t));
        return cmds;
    }

    std::pair<std::string, std::string> split_cmd_head(std::string_view cmd) {
        size_t sp = 0;
        while (sp < cmd.size() && !std::isspace(static_cast<unsigned char>(cmd[sp]))) ++sp;
        std::string head(cmd.substr(0, sp));
        for (char& c : head) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        std::string arg = (sp < cmd.size()) ? trim(cmd.substr(sp + 1)) : std::string{};
        return {head, arg};
    }

    using erim::mms::ipc_call;
    using erim::mms::launch_client_daemon;
    using erim::mms::launch_server_daemon;

    int run_daemon_worker_from_stdin() {
        erim::proc::init_stop_signal();
        std::string payload = erim::proc::read_all_stdin_and_close();
        if (payload.empty()) {
            erim::proc::write_ready_stdout_and_close("ERR:Payload JSON vazio no stdin");
            return 1;
        }

        json j;
        try {
            j = json::parse(payload);
        }
        catch (const std::exception& ex) {
            erim::proc::write_ready_stdout_and_close(std::string("ERR:JSON invalido: ") + ex.what());
            return 1;
        }

        std::string role = j.value("role", std::string{"server"});
        if (role == "client") {
            erim::mms::ClientDaemonConfig cfg;
            cfg.dir         = j.value("dir", std::string{});
            cfg.is_temp_dir = j.value("is_temp_dir", false);
            if (cfg.dir.empty()) {
                cfg.dir         = erim::reg::normalize_dir(erim::reg::make_temp_dir("client-default"));
                cfg.is_temp_dir = true;
            }
            else {
                cfg.dir = erim::reg::normalize_dir(std::filesystem::path(cfg.dir));
            }
            cfg.ipc_id = j.value("ipc_id", erim::reg::make_ipc_id("client", cfg.dir));
            for (const auto& u : j.value("urls", json::array())) {
                cfg.initial_targets.push_back({
                    u.value("host", std::string{}),
                    u.value("port", uint16_t{102}),
                    u.value("tls", false),
                    u.value("alias", std::string{})
                });
            }

            std::string err;
            bool        signaled = false;
            bool        ok       = erim::mms::run_client_daemon(
                cfg,
                [&]() {
                    signaled = true;
                    erim::proc::write_ready_stdout_and_close("OK");
                },
                err
            );
            if (!ok && !signaled) {
                erim::proc::write_ready_stdout_and_close("ERR:" + err);
                return 1;
            }
            return ok ? 0 : 1;
        }

        erim::mms::DaemonConfig cfg;
        cfg.port        = j.value("port", uint16_t{102});
        cfg.tls         = j.value("tls", false);
        cfg.dir         = j.value("dir", std::string{});
        cfg.is_temp_dir = j.value("is_temp_dir", false);
        if (cfg.dir.empty()) {
            cfg.dir         = erim::reg::normalize_dir(erim::reg::make_temp_dir("server-" + std::to_string(cfg.port)));
            cfg.is_temp_dir = true;
        }
        else {
            cfg.dir = erim::reg::normalize_dir(std::filesystem::path(cfg.dir));
        }
        cfg.ipc_id     = j.value("ipc_id", erim::reg::make_ipc_id("server", cfg.dir));
        cfg.load_files = j.value("load", std::vector<std::string>{});
        for (const auto& a : j.value("add", json::array())) {
            cfg.initial_adds.push_back({
                a.value("path", std::string{}),
                a.value("type", std::string{}),
                a.value("report_ms", uint32_t{0})
            });
        }
        for (const auto& s : j.value("set", json::array())) {
            cfg.initial_sets.push_back({
                s.value("path", std::string{}),
                s.value("value", std::string{})
            });
        }

        std::string err;
        bool        signaled = false;
        bool        ok       = erim::mms::run_mms_daemon(
            cfg,
            [&]() {
                signaled = true;
                erim::proc::write_ready_stdout_and_close("OK");
            },
            err
        );
        if (!ok && !signaled) {
            erim::proc::write_ready_stdout_and_close("ERR:" + err);
            return 1;
        }
        return ok ? 0 : 1;
    }

    int handle_list_daemons(bool as_json) {
        auto records = erim::reg::load_active_records();
        if (as_json) {
            json arr = json::array();
            for (const auto& r : records) {
                json entry = {
                    {"role", r.role},
                    {"port", r.port},
                    {"tls", r.tls},
                    {"pid", r.pid},
                    {"ipc_id", r.ipc_id},
                    {"dir", r.dir},
                    {"temp", r.is_temp_dir},
                    {"started_at", r.started_at}
                };
                json        st;
                std::string ignore_err;
                if (ipc_call(r.ipc_id, {{"op", "status"}}, st, ignore_err)) {
                    if (r.role == "server") {
                        entry["vars"]    = st.value("vars", 0);
                        entry["clients"] = st.value("clients", 0);
                    }
                    else {
                        entry["connections"] = st.value("connections", 0);
                        entry["reports"]     = st.value("reports", 0);
                    }
                }
                arr.push_back(std::move(entry));
            }
            std::cout << arr.dump(2) << "\n";
            return 0;
        }

        std::cout << "\n=== Daemons erim-mms ativos ===\n";
        if (records.empty()) {
            std::cout << "  Nenhum daemon erim-mms rodando no momento.\n\n";
            return 0;
        }
        std::cout << "  " << std::left
                  << std::setw(8) << "PAPEL"
                  << std::setw(8) << "PORTA"
                  << std::setw(6) << "TLS"
                  << std::setw(10) << "PID"
                  << std::setw(14) << "ESTADO"
                  << "DIRETORIO\n";
        std::cout << "  " << std::string(96, '-') << "\n";
        for (const auto& r : records) {
            std::string port_s = (r.role == "server") ? std::to_string(r.port) : "-";
            std::string st_s   = "-";
            json        st;
            std::string ignore_err;
            if (ipc_call(r.ipc_id, {{"op", "status"}}, st, ignore_err)) {
                if (r.role == "server") {
                    st_s = std::to_string(st.value("vars", size_t{0})) + "v/"
                         + std::to_string(st.value("clients", size_t{0})) + "c";
                }
                else {
                    st_s = std::to_string(st.value("connections", size_t{0})) + "srv/"
                         + std::to_string(st.value("reports", uint64_t{0})) + "rpt";
                }
            }
            std::cout << "  " << std::left
                      << std::setw(8) << r.role
                      << std::setw(8) << port_s
                      << std::setw(6) << (r.role == "server" ? (r.tls ? "on" : "off") : "-")
                      << std::setw(10) << r.pid
                      << std::setw(14) << st_s
                      << r.dir << (r.is_temp_dir ? " (temp)" : "") << "\n";
        }
        std::cout << "\n";
        return 0;
    }

    void stop_one_record(const erim::reg::DaemonRecord& r) {
        json        resp;
        std::string ignore_err;
        ipc_call(r.ipc_id, {{"op", "stop"}}, resp, ignore_err);
        for (int i = 0; i < 20; ++i) {
            if (!erim::proc::is_erim_daemon_alive(r.pid)) break;
            std::this_thread::sleep_for(std::chrono::milliseconds(30));
        }
        if (erim::proc::is_erim_daemon_alive(r.pid)) {
            erim::proc::stop_process(r.pid);
        }
        erim::reg::unregister_pid(r.pid);
        if (r.is_temp_dir && !r.dir.empty()) {
            std::error_code ec;
            std::filesystem::remove_all(r.dir, ec);
        }
        std::cout << "[OK] Daemon " << r.role << " (PID " << r.pid
                  << (r.role == "server" ? (", porta " + std::to_string(r.port)) : "")
                  << ", dir=" << r.dir << ") encerrado.\n";
    }

    int handle_stop_daemons(std::string_view target) {
        auto records = erim::reg::load_active_records();
        if (target == "all") {
            if (records.empty()) {
                std::cout << "Nenhum daemon erim-mms ativo.\n";
                return 0;
            }
            for (const auto& r : records) stop_one_record(r);
            return 0;
        }

        // 1. Try matching by directory path
        if (auto by_dir = erim::reg::find_by_dir(target)) {
            stop_one_record(*by_dir);
            return 0;
        }

        // 2. Try numeric port (server) or PID (any)
        bool all_digits = !target.empty();
        for (char c : target) {
            if (!std::isdigit(static_cast<unsigned char>(c))) { all_digits = false; break; }
        }
        if (all_digits) {
            uint64_t num = std::stoull(std::string(target));
            if (num > 0 && num <= 65535u) {
                if (auto by_port = erim::reg::find_server_by_port(static_cast<uint16_t>(num))) {
                    stop_one_record(*by_port);
                    return 0;
                }
            }
            if (auto by_pid = erim::reg::find_by_pid(num)) {
                stop_one_record(*by_pid);
                return 0;
            }
        }

        std::cerr << "[ERRO] Nenhum daemon erim-mms encontrado para '" << target << "' (use dir, porta, PID ou 'all').\n";
        return 1;
    }

    // =========================================================================
    // SERVER MODE (local IPC administration)
    // =========================================================================
    bool exec_server_ipc_cmd(std::string_view ipc_id, uint16_t port, std::string_view raw_cmd, bool as_json, bool& exit_repl) {
        exit_repl        = false;
        auto [head, arg] = split_cmd_head(raw_cmd);
        if (head.empty()) return true;

        if (head == "quit" || head == "exit" || head == "detach") { exit_repl = true; return true; }
        if (head == "help" || head == "?") {
            std::cout << "Comandos IPC (modo server):\n"
                      << "  add <path:type[:none|<ms>],...>  Adiciona nos/variaveis na AST\n"
                      << "  remove <path1,path2,...>         Remove folha ou subarvore\n"
                      << "  get <path1,path2,...>            Le valores atuais\n"
                      << "  set <path:value,...>             Atualiza valores (dispara reports)\n"
                      << "  list [prefix]                    Lista variaveis da AST\n"
                      << "  info <path>                      Detalhes do no/variavel\n"
                      << "  load <arquivo.asn1>              Carrega definicoes ASN.1\n"
                      << "  unload <arquivo.asn1>            Descarrega definicoes ASN.1\n"
                      << "  export [arquivo.asn1|-]          Exporta a AST atual como .asn1\n"
                      << "  status                           Estado do daemon\n"
                      << "  logs                             Logs recentes\n"
                      << "  stop                             Encerra o daemon MMS\n"
                      << "  quit / detach                    Sai do console (daemon continua rodando)\n";
            return true;
        }

        std::string err;
        json        resp;

        if (head == "status") {
            if (!ipc_call(ipc_id, {{"op", "status"}}, resp, err)) { std::cerr << "[ERRO] " << err << "\n"; return false; }
            if (as_json) std::cout << resp.dump(2) << "\n";
            else {
                std::cout << "Server :" << resp.value("port", 0) << " | PID " << resp.value("pid", uint64_t{0})
                          << " | TLS=" << (resp.value("tls", false) ? "on" : "off")
                          << " | vars=" << resp.value("vars", 0)
                          << " | clientes=" << resp.value("clients", 0)
                          << " | dir=" << resp.value("dir", "") << "\n";
            }
            return true;
        }
        if (head == "stop" || head == "shutdown") {
            if (!ipc_call(ipc_id, {{"op", "stop"}}, resp, err)) { std::cerr << "[ERRO] " << err << "\n"; return false; }
            if (as_json) std::cout << resp.dump(2) << "\n";
            else std::cout << "[OK] Server daemon na porta " << port << " encerrando.\n";
            exit_repl = true;
            return true;
        }
        if (head == "add") {
            std::vector<erim::mms::DaemonAddSpec> adds;
            if (!erim::cli::parse_add_list(arg, adds, err)) { std::cerr << "[ERRO] " << err << "\n"; return false; }
            json out_arr = json::array();
            for (const auto& a : adds) {
                if (!ipc_call(ipc_id, {{"op", "add"}, {"path", a.path}, {"type", a.type}, {"report_ms", a.report_ms}}, resp, err)) {
                    std::cerr << "[ERRO] " << err << "\n";
                    return false;
                }
                out_arr.push_back(resp);
                if (!as_json) {
                    std::cout << "[OK] + " << a.path << " : " << a.type
                              << (a.report_ms > 0 ? (" (report BufTm=" + std::to_string(a.report_ms) + "ms)") : "") << "\n";
                }
            }
            if (as_json) std::cout << out_arr.dump(2) << "\n";
            return true;
        }
        if (head == "remove" || head == "rm") {
            std::vector<std::string> paths;
            if (!erim::cli::parse_csv_paths(arg, paths, err)) { std::cerr << "[ERRO] " << err << "\n"; return false; }
            for (const auto& p : paths) {
                if (!ipc_call(ipc_id, {{"op", "remove"}, {"path", p}}, resp, err)) { std::cerr << "[ERRO] " << err << "\n"; return false; }
                if (!as_json) std::cout << "[OK] - " << p << "\n";
            }
            if (as_json) std::cout << json{{"ok", true}, {"removed", paths}}.dump(2) << "\n";
            return true;
        }
        if (head == "get" || head == "read") {
            std::vector<std::string> paths;
            if (!erim::cli::parse_csv_paths(arg, paths, err)) { std::cerr << "[ERRO] " << err << "\n"; return false; }
            if (!ipc_call(ipc_id, {{"op", "get"}, {"paths", paths}}, resp, err)) { std::cerr << "[ERRO] " << err << "\n"; return false; }
            if (as_json) std::cout << resp["values"].dump(2) << "\n";
            else {
                for (const auto& p : paths) {
                    const auto& v = resp["values"][p];
                    std::cout << p << " = " << (v.is_string() ? v.get<std::string>() : v.dump()) << "\n";
                }
            }
            return true;
        }
        if (head == "set" || head == "write") {
            std::vector<std::pair<std::string, std::string>> pairs;
            if (!erim::cli::parse_set_list(arg, pairs, err)) { std::cerr << "[ERRO] " << err << "\n"; return false; }
            json items = json::array();
            for (const auto& [p, v] : pairs) items.push_back({{"path", p}, {"value", v}});
            if (!ipc_call(ipc_id, {{"op", "set"}, {"items", items}}, resp, err)) { std::cerr << "[ERRO] " << err << "\n"; return false; }
            if (as_json) std::cout << resp["updated"].dump(2) << "\n";
            else {
                for (const auto& [p, _] : pairs) {
                    const auto& v = resp["updated"][p];
                    std::cout << "[OK] " << p << " = " << (v.is_string() ? v.get<std::string>() : v.dump()) << "\n";
                }
            }
            return true;
        }
        if (head == "list" || head == "ls") {
            if (!ipc_call(ipc_id, {{"op", "list"}, {"prefix", arg}}, resp, err)) { std::cerr << "[ERRO] " << err << "\n"; return false; }
            if (as_json) std::cout << resp["items"].dump(2) << "\n";
            else {
                const auto& items = resp["items"];
                if (items.empty()) std::cout << "  (nenhuma variavel na AST)\n";
                for (const auto& it : items) {
                    uint32_t rms = it.value("report_ms", uint32_t{0});
                    std::cout << "  " << std::left << std::setw(34) << it.value("path", "")
                              << std::setw(14) << it.value("type", "")
                              << std::setw(12) << (rms > 0 ? (std::to_string(rms) + "ms") : "none");
                    if (it.contains("value")) {
                        const auto& v = it["value"];
                        std::cout << "= " << (v.is_string() ? v.get<std::string>() : v.dump());
                    }
                    std::cout << "\n";
                }
            }
            return true;
        }
        if (head == "info") {
            if (arg.empty()) { std::cerr << "[ERRO] Uso: info <path>\n"; return false; }
            if (!ipc_call(ipc_id, {{"op", "info"}, {"path", arg}}, resp, err)) { std::cerr << "[ERRO] " << err << "\n"; return false; }
            std::cout << resp["info"].dump(2) << "\n";
            return true;
        }
        if (head == "load") {
            if (arg.empty()) { std::cerr << "[ERRO] Uso: load <arquivo.asn1>\n"; return false; }
            if (!ipc_call(ipc_id, {{"op", "load"}, {"file", arg}}, resp, err)) { std::cerr << "[ERRO] " << err << "\n"; return false; }
            if (as_json) std::cout << resp.dump(2) << "\n";
            else std::cout << "[OK] Carregado '" << arg << "' (" << resp.value("loaded", 0) << " definicoes raiz).\n";
            return true;
        }
        if (head == "unload") {
            if (arg.empty()) { std::cerr << "[ERRO] Uso: unload <arquivo.asn1>\n"; return false; }
            if (!ipc_call(ipc_id, {{"op", "unload"}, {"file", arg}}, resp, err)) { std::cerr << "[ERRO] " << err << "\n"; return false; }
            if (as_json) std::cout << resp.dump(2) << "\n";
            else std::cout << "[OK] Descarregado '" << arg << "' (" << resp.value("removed", 0) << " itens removidos).\n";
            return true;
        }
        if (head == "export") {
            if (!ipc_call(ipc_id, {{"op", "export"}}, resp, err)) { std::cerr << "[ERRO] " << err << "\n"; return false; }
            std::string asn1 = resp.value("asn1", std::string{});
            if (arg.empty() || arg == "-") {
                if (as_json) std::cout << json{{"ok", true}, {"asn1", asn1}}.dump(2) << "\n";
                else std::cout << asn1;
            }
            else {
                std::ofstream fout(arg, std::ios::out | std::ios::trunc);
                if (!fout) { std::cerr << "[ERRO] Nao foi possivel gravar '" << arg << "'\n"; return false; }
                fout << asn1;
                if (as_json) std::cout << json{{"ok", true}, {"file", arg}}.dump(2) << "\n";
                else std::cout << "[OK] AST exportada para '" << arg << "'.\n";
            }
            return true;
        }
        if (head == "logs") {
            if (!ipc_call(ipc_id, {{"op", "logs"}, {"limit", 50}}, resp, err)) { std::cerr << "[ERRO] " << err << "\n"; return false; }
            if (as_json) std::cout << resp["lines"].dump(2) << "\n";
            else {
                for (const auto& l : resp["lines"]) std::cout << l.get<std::string>() << "\n";
            }
            return true;
        }

        std::cerr << "[ERRO] Comando desconhecido: '" << head << "' (digite 'help')\n";
        return false;
    }

    bool resolve_or_launch_server(const erim::cli::CliOptions& opts, std::string& ipc_id_out, uint16_t& port_out, std::string& dir_out) {
        if (!opts.dir.empty()) {
            if (auto rec = erim::reg::find_by_dir(opts.dir, "server"); rec && erim::ipc::is_ipc_alive(rec->ipc_id)) {
                ipc_id_out = rec->ipc_id;
                port_out   = rec->port;
                dir_out    = rec->dir;
                return true;
            }
        }
        if (opts.port_explicit || opts.dir.empty()) {
            if (auto rec = erim::reg::find_server_by_port(opts.port); rec && erim::ipc::is_ipc_alive(rec->ipc_id)) {
                ipc_id_out = rec->ipc_id;
                port_out   = rec->port;
                dir_out    = rec->dir;
                return true;
            }
        }

        erim::mms::DaemonConfig cfg;
        cfg.port        = opts.port;
        cfg.tls         = opts.tls;
        cfg.is_temp_dir = opts.dir.empty();
        cfg.dir         = opts.dir.empty()
                        ? erim::reg::normalize_dir(erim::reg::make_temp_dir("server-" + std::to_string(opts.port)))
                        : erim::reg::normalize_dir(std::filesystem::path(opts.dir));
        cfg.ipc_id      = erim::reg::make_ipc_id("server", cfg.dir);

        uint64_t    pid = 0;
        std::string err;
        if (!launch_server_daemon(cfg, pid, err)) {
            std::cerr << "[ERRO] Falha ao iniciar server daemon na porta " << cfg.port << ": " << err << "\n";
            return false;
        }
        if (!opts.json_output) {
            std::cout << "[OK] Server daemon iniciado na porta " << cfg.port << " (PID " << pid
                      << ", dir=" << cfg.dir << ")" << (cfg.tls ? " [TLS]" : "") << ".\n";
        }
        ipc_id_out = cfg.ipc_id;
        port_out   = cfg.port;
        dir_out    = cfg.dir;
        return true;
    }

    int run_server_mode(const erim::cli::CliOptions& opts) {
        std::string ipc_id;
        uint16_t    port = opts.port;
        std::string dir;
        if (!resolve_or_launch_server(opts, ipc_id, port, dir)) return 1;

        bool has_action = !opts.loads.empty() || !opts.adds.empty() || !opts.sets.empty()
                       || !opts.removes.empty() || !opts.unloads.empty() || !opts.gets.empty()
                       || !opts.export_target.empty() || !opts.cmd_line.empty() || opts.show_logs;

        if (has_action) {
            bool ok        = true;
            bool exit_repl = false;
            for (const auto& f : opts.loads) ok &= exec_server_ipc_cmd(ipc_id, port, "load " + f, opts.json_output, exit_repl);
            for (const auto& a : opts.adds) {
                std::string spec = a.path + ":" + a.type + (a.report_ms > 0 ? (":" + std::to_string(a.report_ms) + "ms") : "");
                ok &= exec_server_ipc_cmd(ipc_id, port, "add " + spec, opts.json_output, exit_repl);
            }
            if (!opts.sets.empty()) {
                std::string spec;
                for (size_t i = 0; i < opts.sets.size(); ++i) {
                    if (i > 0) spec += ",";
                    spec += opts.sets[i].first + ":" + opts.sets[i].second;
                }
                ok &= exec_server_ipc_cmd(ipc_id, port, "set " + spec, opts.json_output, exit_repl);
            }
            if (!opts.removes.empty()) {
                std::string spec;
                for (size_t i = 0; i < opts.removes.size(); ++i) {
                    if (i > 0) spec += ",";
                    spec += opts.removes[i];
                }
                ok &= exec_server_ipc_cmd(ipc_id, port, "remove " + spec, opts.json_output, exit_repl);
            }
            for (const auto& f : opts.unloads) ok &= exec_server_ipc_cmd(ipc_id, port, "unload " + f, opts.json_output, exit_repl);
            if (!opts.gets.empty()) {
                std::string spec;
                for (size_t i = 0; i < opts.gets.size(); ++i) {
                    if (i > 0) spec += ",";
                    spec += opts.gets[i];
                }
                ok &= exec_server_ipc_cmd(ipc_id, port, "get " + spec, opts.json_output, exit_repl);
            }
            if (!opts.export_target.empty()) ok &= exec_server_ipc_cmd(ipc_id, port, "export " + opts.export_target, opts.json_output, exit_repl);
            if (opts.show_logs) ok &= exec_server_ipc_cmd(ipc_id, port, "logs", opts.json_output, exit_repl);
            if (!opts.cmd_line.empty()) {
                for (const auto& cmd : split_commands(opts.cmd_line)) {
                    ok &= exec_server_ipc_cmd(ipc_id, port, cmd, opts.json_output, exit_repl);
                    if (exit_repl) break;
                }
            }
            return ok ? 0 : 1;
        }

        std::cout << "Conectado ao server daemon erim-mms (porta " << port << ", dir=" << dir << ") via IPC.\n"
                  << "Digite 'help' para comandos, 'quit' para sair (daemon continua) ou 'stop' para encerrar.\n";
        std::string line;
        while (true) {
            std::cout << "mms-srv:" << port << "> " << std::flush;
            if (!std::getline(std::cin, line)) break;
            bool exit_repl = false;
            for (const auto& cmd : split_commands(line)) {
                exec_server_ipc_cmd(ipc_id, port, cmd, opts.json_output, exit_repl);
                if (exit_repl) break;
            }
            if (exit_repl) break;
        }
        return 0;
    }

    // =========================================================================
    // CLIENT MODE (always via persistent multi-server Client Daemon + IPC!)
    // =========================================================================
    void print_connections_table(const json& conns, bool as_json) {
        if (as_json) {
            std::cout << conns.dump(2) << "\n";
            return;
        }
        std::cout << "\n=== Conexoes MMS ativas ===\n";
        if (conns.empty()) {
            std::cout << "  Nenhuma conexao ativa.\n\n";
            return;
        }
        std::cout << "  " << std::left
                  << std::setw(6) << "ID"
                  << std::setw(22) << "URL"
                  << std::setw(8) << "PORTA"
                  << std::setw(6) << "TLS"
                  << "ALIAS\n";
        std::cout << "  " << std::string(58, '-') << "\n";
        for (const auto& c : conns) {
            std::string id_s = "#" + std::to_string(c.value("id", 0));
            std::string al   = c.value("alias", std::string{});
            std::cout << "  " << std::left
                      << std::setw(6) << id_s
                      << std::setw(22) << c.value("url", "")
                      << std::setw(8) << c.value("port", 0)
                      << std::setw(6) << (c.value("tls", false) ? "on" : "off")
                      << (al.empty() ? "-" : al) << "\n";
        }
        std::cout << "\n";
    }

    bool exec_client_ipc_cmd(
        std::string_view ipc_id,
        std::string_view raw_cmd,
        bool             as_json,
        bool             default_tls,
        uint32_t&        active_conn_id,
        bool&            exit_repl
    ) {
        exit_repl        = false;
        auto [head, arg] = split_cmd_head(raw_cmd);
        if (head.empty()) return true;

        if (head == "quit" || head == "exit" || head == "detach") { exit_repl = true; return true; }
        if (head == "help" || head == "?") {
            std::cout << "Comandos do Client Daemon (pool multi-servidor MMS):\n"
                      << "  connections                      Lista | ID | URL | PORTA | TLS | ALIAS |\n"
                      << "  connect <host[:port][:alias],..> Abre nova(s) associacao(oes) MMS\n"
                      << "  disconnect <#id|alias|all>       Fecha associacao MMS\n"
                      << "  use <#id|alias>                  Define servidor padrao no REPL\n"
                      << "  identify [#id|alias]             Identify VMD do servidor\n"
                      << "  list [#id|alias] [prefix]        GetNameList de variaveis\n"
                      << "  info [#id|#alias.]<path>         GetVariableAccessAttributes\n"
                      << "  get / read <[#id|#alias.]p,...>  MMS ReadRequest (multi-servidor!)\n"
                      << "  set / write <[#id|#alias.]p:v,..> MMS WriteRequest\n"
                      << "  report <[#id|#alias.]p[:stop|<ms>],...> Subscreve/para InformationReport (BufTm)\n"
                      << "  logs                             Le reports gravados em <dir>/reports.log\n"
                      << "  status                           Estado do client daemon\n"
                      << "  stop                             Encerra client daemon e todas as conexoes\n"
                      << "  quit / detach                    Sai do console (client daemon continua gravando)\n";
            return true;
        }

        std::string err;
        json        resp;

        if (head == "status") {
            if (!ipc_call(ipc_id, {{"op", "status"}}, resp, err)) { std::cerr << "[ERRO] " << err << "\n"; return false; }
            if (as_json) std::cout << resp.dump(2) << "\n";
            else {
                std::cout << "Client daemon PID " << resp.value("pid", uint64_t{0})
                          << " | conexoes=" << resp.value("connections", 0)
                          << " | reports=" << resp.value("reports", uint64_t{0})
                          << " | dir=" << resp.value("dir", "") << "\n";
            }
            return true;
        }
        if (head == "stop" || head == "shutdown") {
            if (!ipc_call(ipc_id, {{"op", "stop"}}, resp, err)) { std::cerr << "[ERRO] " << err << "\n"; return false; }
            if (as_json) std::cout << resp.dump(2) << "\n";
            else std::cout << "[OK] Client daemon encerrando.\n";
            exit_repl = true;
            return true;
        }
        if (head == "connections" || head == "conns") {
            if (!ipc_call(ipc_id, {{"op", "connections"}}, resp, err)) { std::cerr << "[ERRO] " << err << "\n"; return false; }
            print_connections_table(resp["connections"], as_json);
            return true;
        }
        if (head == "connect") {
            std::vector<erim::mms::ClientTargetSpec> urls;
            if (!erim::cli::parse_url_list(arg, default_tls, urls, err)) { std::cerr << "[ERRO] " << err << "\n"; return false; }
            json arr = json::array();
            for (const auto& u : urls) arr.push_back({{"host", u.host}, {"port", u.port}, {"tls", u.tls}, {"alias", u.alias}});
            if (!ipc_call(ipc_id, {{"op", "connect"}, {"urls", arr}}, resp, err)) { std::cerr << "[ERRO] " << err << "\n"; return false; }
            if (resp["connected"].size() == 1) {
                active_conn_id = resp["connected"][0].value("id", uint32_t{0});
            }
            if (as_json) std::cout << resp["connected"].dump(2) << "\n";
            else {
                for (const auto& c : resp["connected"]) {
                    std::string al = c.value("alias", std::string{});
                    std::cout << "[OK] Conectado #" << c.value("id", 0)
                              << (al.empty() ? "" : (" (" + al + ")"))
                              << " -> " << c.value("url", "") << ":" << c.value("port", 0)
                              << (c.value("tls", false) ? " [TLS]" : "") << "\n";
                }
            }
            return true;
        }
        if (head == "disconnect") {
            if (arg.empty()) { std::cerr << "[ERRO] Uso: disconnect <#id|alias|all>\n"; return false; }
            if (!ipc_call(ipc_id, {{"op", "disconnect"}, {"ref", arg}}, resp, err)) { std::cerr << "[ERRO] " << err << "\n"; return false; }
            if (as_json) std::cout << resp.dump(2) << "\n";
            else std::cout << "[OK] Desconectado: " << arg << "\n";
            return true;
        }
        if (head == "use") {
            if (arg.empty()) { std::cerr << "[ERRO] Uso: use <#id|alias>\n"; return false; }
            if (!ipc_call(ipc_id, {{"op", "connections"}}, resp, err)) { std::cerr << "[ERRO] " << err << "\n"; return false; }
            std::string clean = (!arg.empty() && arg[0] == '#') ? arg.substr(1) : arg;
            for (const auto& c : resp["connections"]) {
                uint32_t    cid = c.value("id", uint32_t{0});
                std::string al  = c.value("alias", std::string{});
                if (std::to_string(cid) == clean || (!al.empty() && al == clean)) {
                    active_conn_id = cid;
                    std::cout << "[OK] Conexao padrao: #" << cid << (al.empty() ? "" : (" (" + al + ")")) << "\n";
                    return true;
                }
            }
            std::cerr << "[ERRO] Conexao '" << arg << "' nao encontrada.\n";
            return false;
        }
        if (head == "identify" || head == "id") {
            if (!ipc_call(ipc_id, {{"op", "identify"}, {"ref", arg}, {"default_id", active_conn_id}}, resp, err)) {
                std::cerr << "[ERRO] " << err << "\n";
                return false;
            }
            if (as_json) {
                std::cout << json{
                    {"id", resp["id"]}, {"alias", resp["alias"]},
                    {"vendor", resp["vendor"]}, {"model", resp["model"]}, {"revision", resp["revision"]}
                }.dump(2) << "\n";
            }
            else {
                std::cout << "[#" << resp.value("id", 0) << "] Vendor: " << resp.value("vendor", "")
                          << " | Model: " << resp.value("model", "")
                          << " | Rev: " << resp.value("revision", "") << "\n";
            }
            return true;
        }
        if (head == "list" || head == "ls") {
            std::string ref;
            std::string prefix = arg;
            if (!arg.empty() && arg[0] == '#') {
                auto [r, p] = split_cmd_head(arg);
                ref         = r;
                prefix      = p;
            }
            if (!ipc_call(ipc_id, {{"op", "list"}, {"ref", ref}, {"prefix", prefix}, {"default_id", active_conn_id}}, resp, err)) {
                std::cerr << "[ERRO] " << err << "\n";
                return false;
            }
            if (as_json) std::cout << resp["names"].dump(2) << "\n";
            else {
                if (resp["names"].empty()) std::cout << "  (nenhuma variavel)\n";
                for (const auto& n : resp["names"]) std::cout << "  " << n.get<std::string>() << "\n";
            }
            return true;
        }
        if (head == "info") {
            if (arg.empty()) { std::cerr << "[ERRO] Uso: info [#id|#alias.]<path>\n"; return false; }
            if (!ipc_call(ipc_id, {{"op", "info"}, {"path", arg}, {"default_id", active_conn_id}}, resp, err)) {
                std::cerr << "[ERRO] " << err << "\n";
                return false;
            }
            std::cout << resp["info"].dump(2) << "\n";
            return true;
        }
        if (head == "get" || head == "read") {
            std::vector<std::string> paths;
            if (!erim::cli::parse_csv_paths(arg, paths, err)) { std::cerr << "[ERRO] " << err << "\n"; return false; }
            if (!ipc_call(ipc_id, {{"op", "get"}, {"paths", paths}, {"default_id", active_conn_id}}, resp, err)) {
                std::cerr << "[ERRO] " << err << "\n";
                return false;
            }
            if (as_json) std::cout << resp["values"].dump(2) << "\n";
            else {
                for (const auto& p : paths) {
                    const auto& v = resp["values"][p];
                    std::cout << p << " = " << (v.is_string() ? v.get<std::string>() : v.dump()) << "\n";
                }
            }
            return true;
        }
        if (head == "set" || head == "write") {
            std::vector<std::pair<std::string, std::string>> pairs;
            if (!erim::cli::parse_set_list(arg, pairs, err)) { std::cerr << "[ERRO] " << err << "\n"; return false; }
            json items = json::array();
            for (const auto& [p, v] : pairs) items.push_back({{"path", p}, {"value", v}});
            if (!ipc_call(ipc_id, {{"op", "set"}, {"items", items}, {"default_id", active_conn_id}}, resp, err)) {
                std::cerr << "[ERRO] " << err << "\n";
                return false;
            }
            if (as_json) std::cout << resp["updated"].dump(2) << "\n";
            else {
                for (const auto& [p, v] : pairs) std::cout << "[OK] WRITE " << p << " = " << v << "\n";
            }
            return true;
        }
        if (head == "report") {
            std::vector<erim::cli::ReportRequestSpec> reps;
            if (!erim::cli::parse_report_list(arg, reps, err)) { std::cerr << "[ERRO] " << err << "\n"; return false; }
            json items = json::array();
            for (const auto& r : reps) items.push_back({{"path", r.path}, {"stop", r.stop}, {"buf_tm_ms", r.buf_tm_ms}});
            if (!ipc_call(ipc_id, {{"op", "report"}, {"items", items}, {"default_id", active_conn_id}}, resp, err)) {
                std::cerr << "[ERRO] " << err << "\n";
                return false;
            }
            if (as_json) std::cout << resp.dump(2) << "\n";
            else {
                for (const auto& r : resp["reports"]) {
                    std::string al = r.value("alias", std::string{});
                    std::string tg = "#" + std::to_string(r.value("id", 0)) + (al.empty() ? "" : (":" + al));
                    if (r.value("stop", false)) {
                        std::cout << "[OK] REPORT STOP [" << tg << "] " << r.value("path", "") << "\n";
                    }
                    else {
                        uint32_t ms = r.value("buf_tm_ms", uint32_t{0});
                        std::cout << "[OK] REPORT SUB [" << tg << "] " << r.value("path", "")
                                  << (ms > 0 ? (" (BufTm=" + std::to_string(ms) + "ms)") : " (BufTm padrao)")
                                  << " -> " << resp.value("log_file", "") << "\n";
                    }
                }
            }
            return true;
        }
        if (head == "logs") {
            if (!ipc_call(ipc_id, {{"op", "logs"}, {"limit", 80}}, resp, err)) { std::cerr << "[ERRO] " << err << "\n"; return false; }
            if (as_json) std::cout << resp.dump(2) << "\n";
            else {
                if (resp["lines"].empty()) std::cout << "  (nenhum report gravado ainda em " << resp.value("file", "") << ")\n";
                for (const auto& l : resp["lines"]) std::cout << l.get<std::string>() << "\n";
            }
            return true;
        }
        auto split_file_ref = [](std::string_view spec) -> std::pair<std::string, std::string> {
            std::string s = trim(spec);
            if (!s.empty() && s[0] == '#') {
                auto colon = s.find(':');
                if (colon != std::string::npos) {
                    return {s.substr(0, colon), trim(s.substr(colon + 1))};
                }
            }
            return {{}, s};
        };
        if (head == "files") {
            if (!ipc_call(ipc_id, {{"op", "files"}, {"ref", arg}, {"default_id", active_conn_id}}, resp, err)) {
                std::cerr << "[ERRO] " << err << "\n";
                return false;
            }
            if (as_json) std::cout << resp.dump(2) << "\n";
            else {
                if (resp["files"].empty()) std::cout << "  (nenhum ficheiro no servidor)\n";
                for (const auto& f : resp["files"]) {
                    std::cout << "  " << f.value("name", "") << " (" << f.value("size", uint64_t{0}) << " bytes)\n";
                }
            }
            return true;
        }
        if (head == "upload") {
            auto [ref, rest] = split_file_ref(arg);
            std::string local = rest;
            std::string remote;
            auto eq = rest.find('=');
            if (eq != std::string::npos) {
                local  = trim(rest.substr(0, eq));
                remote = trim(rest.substr(eq + 1));
            }
            if (local.empty()) { std::cerr << "[ERRO] Uso: upload [#ref:]<local>[=<remoto>]\n"; return false; }
            if (!ipc_call(ipc_id, {{"op", "upload"}, {"ref", ref}, {"local", local}, {"remote", remote}, {"default_id", active_conn_id}}, resp, err)) {
                std::cerr << "[ERRO] " << err << "\n";
                return false;
            }
            if (as_json) std::cout << resp.dump(2) << "\n";
            else {
                std::cout << "[OK] UPLOAD #" << resp.value("id", 0) << " -> " << resp.value("remote", "")
                          << " (" << resp.value("bytes", uint64_t{0}) << " bytes)\n";
            }
            return true;
        }
        if (head == "download") {
            auto [ref, rest] = split_file_ref(arg);
            std::string remote = rest;
            std::string local;
            auto eq = rest.find('=');
            if (eq != std::string::npos) {
                remote = trim(rest.substr(0, eq));
                local  = trim(rest.substr(eq + 1));
            }
            if (remote.empty()) { std::cerr << "[ERRO] Uso: download [#ref:]<remoto>[=<local>]\n"; return false; }
            if (!ipc_call(ipc_id, {{"op", "download"}, {"ref", ref}, {"remote", remote}, {"local", local}, {"default_id", active_conn_id}}, resp, err)) {
                std::cerr << "[ERRO] " << err << "\n";
                return false;
            }
            if (as_json) std::cout << resp.dump(2) << "\n";
            else {
                std::cout << "[OK] DOWNLOAD #" << resp.value("id", 0) << " " << resp.value("remote", "")
                          << " -> " << resp.value("local", "") << " (" << resp.value("bytes", uint64_t{0}) << " bytes)\n";
            }
            return true;
        }
        if (head == "delete-file") {
            auto [ref, remote] = split_file_ref(arg);
            if (remote.empty()) { std::cerr << "[ERRO] Uso: delete-file [#ref:]<remoto>\n"; return false; }
            if (!ipc_call(ipc_id, {{"op", "delete_file"}, {"ref", ref}, {"remote", remote}, {"default_id", active_conn_id}}, resp, err)) {
                std::cerr << "[ERRO] " << err << "\n";
                return false;
            }
            if (as_json) std::cout << resp.dump(2) << "\n";
            else std::cout << "[OK] DELETE-FILE #" << resp.value("id", 0) << " " << resp.value("deleted", "") << "\n";
            return true;
        }
        if (head == "save-var") {
            auto eq = arg.find('=');
            if (eq == std::string::npos) { std::cerr << "[ERRO] Uso: save-var [#ref.]<var>=<local>\n"; return false; }
            std::string vpath = trim(arg.substr(0, eq));
            std::string local = trim(arg.substr(eq + 1));
            if (!ipc_call(ipc_id, {{"op", "get_file"}, {"path", vpath}, {"local", local}, {"default_id", active_conn_id}}, resp, err)) {
                std::cerr << "[ERRO] " << err << "\n";
                return false;
            }
            if (as_json) std::cout << resp.dump(2) << "\n";
            else {
                std::cout << "[OK] SAVE-VAR " << vpath << " -> " << resp.value("local", "")
                          << " (" << resp.value("bytes", uint64_t{0}) << " bytes)\n";
            }
            return true;
        }

        std::cerr << "[ERRO] Comando desconhecido: '" << head << "' (digite 'help')\n";
        return false;
    }

    bool resolve_or_launch_client(const erim::cli::CliOptions& opts, std::string& ipc_id_out, std::string& dir_out, bool& newly_launched) {
        newly_launched = false;
        if (!opts.dir.empty()) {
            if (auto rec = erim::reg::find_by_dir(opts.dir, "client"); rec && erim::ipc::is_ipc_alive(rec->ipc_id)) {
                ipc_id_out = rec->ipc_id;
                dir_out    = rec->dir;
                return true;
            }
        }
        else {
            if (auto rec = erim::reg::find_default_client(); rec && erim::ipc::is_ipc_alive(rec->ipc_id)) {
                ipc_id_out = rec->ipc_id;
                dir_out    = rec->dir;
                return true;
            }
        }

        erim::mms::ClientDaemonConfig cfg;
        cfg.is_temp_dir = opts.dir.empty();
        cfg.dir         = opts.dir.empty()
                        ? erim::reg::normalize_dir(erim::reg::make_temp_dir("client-default"))
                        : erim::reg::normalize_dir(std::filesystem::path(opts.dir));
        cfg.ipc_id      = erim::reg::make_ipc_id("client", cfg.dir);

        uint64_t    pid = 0;
        std::string err;
        if (!launch_client_daemon(cfg, pid, err)) {
            std::cerr << "[ERRO] Falha ao iniciar client daemon: " << err << "\n";
            return false;
        }
        newly_launched = true;
        if (!opts.json_output) {
            std::cout << "[OK] Client daemon iniciado (PID " << pid << ", dir=" << cfg.dir << ").\n";
        }
        ipc_id_out = cfg.ipc_id;
        dir_out    = cfg.dir;
        return true;
    }

    int run_client_mode(const erim::cli::CliOptions& opts) {
        std::string ipc_id;
        std::string dir;
        bool        newly_launched = false;
        if (!resolve_or_launch_client(opts, ipc_id, dir, newly_launched)) return 1;

        uint32_t active_conn_id = 0;
        bool     ok             = true;
        bool     exit_repl      = false;

        // Connect any -u / --url= targets inside the client daemon pool
        if (!opts.urls.empty()) {
            json arr = json::array();
            for (const auto& u : opts.urls) {
                arr.push_back({{"host", u.host}, {"port", u.port}, {"tls", u.tls}, {"alias", u.alias}});
            }
            json        resp;
            std::string err;
            if (!ipc_call(ipc_id, {{"op", "connect"}, {"urls", arr}}, resp, err)) {
                std::cerr << "[ERRO] " << err << "\n";
                return 1;
            }
            if (resp["connected"].size() == 1) {
                active_conn_id = resp["connected"][0].value("id", uint32_t{0});
            }
            if (!opts.json_output) {
                for (const auto& c : resp["connected"]) {
                    std::string al = c.value("alias", std::string{});
                    std::cout << "[OK] Associado #" << c.value("id", 0)
                              << (al.empty() ? "" : (" (" + al + ")"))
                              << " -> " << c.value("url", "") << ":" << c.value("port", 0)
                              << (c.value("tls", false) ? " [TLS]" : "") << "\n";
                }
            }
        }

        bool has_action = opts.show_connections || !opts.gets.empty() || !opts.sets.empty()
                       || !opts.reports.empty() || !opts.cmd_line.empty() || opts.show_logs
                       || opts.list_files || !opts.uploads.empty() || !opts.downloads.empty()
                       || !opts.delete_files.empty() || !opts.save_vars.empty();

        if (has_action) {
            if (opts.show_connections) {
                ok &= exec_client_ipc_cmd(ipc_id, "connections", opts.json_output, opts.tls, active_conn_id, exit_repl);
            }
            if (!opts.sets.empty()) {
                std::string spec;
                for (size_t i = 0; i < opts.sets.size(); ++i) {
                    if (i > 0) spec += ",";
                    spec += opts.sets[i].first + ":" + opts.sets[i].second;
                }
                ok &= exec_client_ipc_cmd(ipc_id, "set " + spec, opts.json_output, opts.tls, active_conn_id, exit_repl);
            }
            if (!opts.gets.empty()) {
                std::string spec;
                for (size_t i = 0; i < opts.gets.size(); ++i) {
                    if (i > 0) spec += ",";
                    spec += opts.gets[i];
                }
                ok &= exec_client_ipc_cmd(ipc_id, "get " + spec, opts.json_output, opts.tls, active_conn_id, exit_repl);
            }
            for (const auto& sv : opts.save_vars) {
                ok &= exec_client_ipc_cmd(ipc_id, "save-var " + sv, opts.json_output, opts.tls, active_conn_id, exit_repl);
            }
            for (const auto& up : opts.uploads) {
                ok &= exec_client_ipc_cmd(ipc_id, "upload " + up, opts.json_output, opts.tls, active_conn_id, exit_repl);
            }
            for (const auto& dn : opts.downloads) {
                ok &= exec_client_ipc_cmd(ipc_id, "download " + dn, opts.json_output, opts.tls, active_conn_id, exit_repl);
            }
            for (const auto& df : opts.delete_files) {
                ok &= exec_client_ipc_cmd(ipc_id, "delete-file " + df, opts.json_output, opts.tls, active_conn_id, exit_repl);
            }
            if (opts.list_files) {
                ok &= exec_client_ipc_cmd(ipc_id, opts.list_files_ref.empty() ? "files" : ("files " + opts.list_files_ref),
                                          opts.json_output, opts.tls, active_conn_id, exit_repl);
            }
            if (!opts.reports.empty()) {
                std::string spec;
                for (size_t i = 0; i < opts.reports.size(); ++i) {
                    if (i > 0) spec += ",";
                    spec += opts.reports[i].path;
                    if (opts.reports[i].stop) spec += ":stop";
                    else if (opts.reports[i].buf_tm_ms > 0) spec += ":" + std::to_string(opts.reports[i].buf_tm_ms) + "ms";
                }
                ok &= exec_client_ipc_cmd(ipc_id, "report " + spec, opts.json_output, opts.tls, active_conn_id, exit_repl);
            }
            if (opts.show_logs) {
                ok &= exec_client_ipc_cmd(ipc_id, "logs", opts.json_output, opts.tls, active_conn_id, exit_repl);
            }
            if (!opts.cmd_line.empty()) {
                for (const auto& cmd : split_commands(opts.cmd_line)) {
                    ok &= exec_client_ipc_cmd(ipc_id, cmd, opts.json_output, opts.tls, active_conn_id, exit_repl);
                    if (exit_repl) break;
                }
            }
            return ok ? 0 : 1;
        }

        // Interactive foreground client REPL talking to persistent Client Daemon via IPC
        std::cout << "Conectado ao client daemon erim-mms (dir=" << dir << ") via IPC.\n"
                  << "Digite 'help' para comandos ('connections', 'get', 'set', 'report', 'logs', 'quit', 'stop').\n";
        std::string line;
        while (true) {
            std::cout << "mms-cli" << (active_conn_id ? ("#" + std::to_string(active_conn_id)) : "") << "> " << std::flush;
            if (!std::getline(std::cin, line)) break;
            bool exit_loop = false;
            for (const auto& cmd : split_commands(line)) {
                exec_client_ipc_cmd(ipc_id, cmd, opts.json_output, opts.tls, active_conn_id, exit_loop);
                if (exit_loop) break;
            }
            if (exit_loop) break;
        }
        return 0;
    }
} // namespace

int main(int argc, char** argv) {
    erim::tickets::RuntimeGuard tickets_guard(1u);
    erim::cli::CliOptions opts;
    std::string           err;
    if (!erim::cli::parse_args(argc, argv, opts, err)) {
        std::cerr << "[ERRO] " << err << "\n";
        return 1;
    }

    if (opts.show_help) { erim::cli::print_help(); return 0; }
    if (opts.list_daemons) return handle_list_daemons(opts.json_output);
    if (opts.has_stop) return handle_stop_daemons(opts.stop_target);

    // Global --logs when no mode/dir/port target was specified
    if (opts.show_logs && !opts.mode_explicit && opts.dir.empty() && !opts.port_explicit && opts.urls.empty()) {
        auto lines = erim::log::read_recent_lines(80);
        if (opts.json_output) std::cout << json(lines).dump(2) << "\n";
        else {
            if (lines.empty()) std::cout << "Nenhum log de atividade registrado ainda.\n";
            for (const auto& l : lines) std::cout << l << "\n";
        }
        return 0;
    }

    if (opts.mode == erim::cli::Mode::Daemon) {
        bool only_mode_flag = (opts.raw_argc == 2 || (opts.raw_argc == 3 && std::string_view(argv[1]) == "-m"));
        if (only_mode_flag && is_stdin_piped()) {
            return run_daemon_worker_from_stdin();
        }

        // Launch client daemon if -u was passed, otherwise server daemon!
        if (!opts.urls.empty()) {
            erim::mms::ClientDaemonConfig cfg;
            cfg.is_temp_dir     = opts.dir.empty();
            cfg.dir             = opts.dir.empty()
                                ? erim::reg::normalize_dir(erim::reg::make_temp_dir("client-default"))
                                : erim::reg::normalize_dir(std::filesystem::path(opts.dir));
            cfg.ipc_id          = erim::reg::make_ipc_id("client", cfg.dir);
            cfg.initial_targets = opts.urls;

            uint64_t pid = 0;
            if (!launch_client_daemon(cfg, pid, err)) {
                std::cerr << "[ERRO] " << err << "\n";
                return 1;
            }
            if (!opts.reports.empty()) {
                json items = json::array();
                for (const auto& r : opts.reports) items.push_back({{"path", r.path}, {"stop", r.stop}, {"buf_tm_ms", r.buf_tm_ms}});
                json resp;
                if (!ipc_call(cfg.ipc_id, {{"op", "report"}, {"items", items}}, resp, err)) {
                    std::cerr << "[ERRO] " << err << "\n";
                    return 1;
                }
            }
            if (opts.json_output) {
                std::cout << json{{"ok", true}, {"role", "client"}, {"pid", pid}, {"dir", cfg.dir}}.dump(2) << "\n";
            }
            else {
                std::cout << "[OK] Client daemon iniciado em background (PID " << pid << ", dir=" << cfg.dir << ").\n";
            }
            return 0;
        }

        erim::mms::DaemonConfig cfg;
        cfg.port         = opts.port;
        cfg.tls          = opts.tls;
        cfg.is_temp_dir  = opts.dir.empty();
        cfg.dir          = opts.dir.empty()
                         ? erim::reg::normalize_dir(erim::reg::make_temp_dir("server-" + std::to_string(opts.port)))
                         : erim::reg::normalize_dir(std::filesystem::path(opts.dir));
        cfg.ipc_id       = erim::reg::make_ipc_id("server", cfg.dir);
        cfg.load_files   = opts.loads;
        cfg.initial_adds = opts.adds;
        cfg.initial_sets = opts.sets;

        uint64_t pid = 0;
        if (!launch_server_daemon(cfg, pid, err)) {
            std::cerr << "[ERRO] " << err << "\n";
            return 1;
        }
        if (opts.json_output) {
            std::cout << json{{"ok", true}, {"role", "server"}, {"port", cfg.port}, {"pid", pid}, {"tls", cfg.tls}, {"dir", cfg.dir}}.dump(2) << "\n";
        }
        else {
            std::cout << "[OK] Server daemon iniciado em background na porta " << cfg.port
                      << " (PID " << pid << ", dir=" << cfg.dir << ")" << (cfg.tls ? " [TLS]" : "") << ".\n";
        }
        return 0;
    }

    if (opts.mode == erim::cli::Mode::Client) {
        return run_client_mode(opts);
    }

    return run_server_mode(opts);
}
