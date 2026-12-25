#pragma once

#include "client_daemon.hpp"
#include "mms_daemon.hpp"

#include <cstdint>
#include <nlohmann/json.hpp>
#include <string>
#include <string_view>

namespace erim::mms
{
    // Resolves the CLI executable (erim-mms-cli.exe / erim-mms-cli) sibling to the current binary
    std::string resolve_cli_executable_path();

    // Sends a JSON IPC request to an active server or client daemon
    bool ipc_call(
        std::string_view      ipc_id,
        const nlohmann::json& req,
        nlohmann::json&       resp_out,
        std::string&          err_out
    );

    // Launches a detached server or client daemon via ephemeral stdin/stdout pipe
    bool launch_server_daemon(const DaemonConfig& cfg, uint64_t& pid_out, std::string& err_out);
    bool launch_client_daemon(const ClientDaemonConfig& cfg, uint64_t& pid_out, std::string& err_out);
} // namespace erim::mms
