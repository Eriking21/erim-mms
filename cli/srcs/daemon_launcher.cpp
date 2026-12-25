#include "daemon_launcher.hpp"
#include "ipc_channel.hpp"
#include "process_mgr.hpp"

#include <filesystem>

namespace erim::mms
{
    std::string resolve_cli_executable_path() {
        std::filesystem::path self_p = erim::proc::get_self_executable_path();
        if (self_p.empty()) return {};

        std::filesystem::path dir = self_p.parent_path();

#if defined(_WIN32)
        const char* cli_name = "erim-mms-cli.exe";
#else
        const char* cli_name = "erim-mms-cli";
#endif
        std::filesystem::path sibling = dir / cli_name;
        if (std::filesystem::exists(sibling)) {
            return sibling.string();
        }
        return self_p.string();
    }

    bool ipc_call(
        std::string_view      ipc_id,
        const nlohmann::json& req,
        nlohmann::json&       resp_out,
        std::string&          err_out
    ) {
        std::string raw;
        if (!erim::ipc::send_ipc_request(ipc_id, req.dump(), raw, err_out)) return false;
        try {
            resp_out = nlohmann::json::parse(raw);
        }
        catch (const std::exception& ex) {
            err_out = std::string("Resposta IPC invalida: ") + ex.what();
            return false;
        }
        if (!resp_out.value("ok", false)) {
            err_out = resp_out.value("error", std::string{"Erro desconhecido no daemon"});
            return false;
        }
        return true;
    }

    namespace
    {
        bool spawn_daemon_with_json(const nlohmann::json& payload, uint64_t& pid_out, std::string& err_out) {
            std::string exe = resolve_cli_executable_path();
            if (exe.empty()) {
                err_out = "Nao foi possivel localizar executavel erim-mms-cli";
                return false;
            }
            auto res = erim::proc::spawn_detached_daemon(exe, {"--mode=daemon"}, payload.dump(), 6000);
            if (!res.spawn_error.empty()) {
                err_out = res.spawn_error;
                return false;
            }
            if (res.ready_response != "OK") {
                err_out = res.ready_response.rfind("ERR:", 0) == 0
                              ? res.ready_response.substr(4)
                              : (!res.ready_response.empty() ? res.ready_response : "Daemon falhou sem resposta");
                return false;
            }
            pid_out = res.pid;
            return true;
        }
    } // namespace

    bool launch_server_daemon(const DaemonConfig& cfg, uint64_t& pid_out, std::string& err_out) {
        nlohmann::json j;
        j["role"]        = "server";
        j["port"]        = cfg.port;
        j["tls"]         = cfg.tls;
        j["dir"]         = cfg.dir;
        j["is_temp_dir"] = cfg.is_temp_dir;
        j["ipc_id"]      = cfg.ipc_id;
        j["load"]        = cfg.load_files;
        j["add"]         = nlohmann::json::array();
        for (const auto& a : cfg.initial_adds) {
            j["add"].push_back({{"path", a.path}, {"type", a.type}, {"report_ms", a.report_ms}});
        }
        j["set"] = nlohmann::json::array();
        for (const auto& [p, v] : cfg.initial_sets) {
            j["set"].push_back({{"path", p}, {"value", v}});
        }
        return spawn_daemon_with_json(j, pid_out, err_out);
    }

    bool launch_client_daemon(const ClientDaemonConfig& cfg, uint64_t& pid_out, std::string& err_out) {
        nlohmann::json j;
        j["role"]        = "client";
        j["dir"]         = cfg.dir;
        j["is_temp_dir"] = cfg.is_temp_dir;
        j["ipc_id"]      = cfg.ipc_id;
        j["urls"]        = nlohmann::json::array();
        for (const auto& u : cfg.initial_targets) {
            j["urls"].push_back({{"host", u.host}, {"port", u.port}, {"tls", u.tls}, {"alias", u.alias}});
        }
        return spawn_daemon_with_json(j, pid_out, err_out);
    }
} // namespace erim::mms
