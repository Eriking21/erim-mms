#pragma once

#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace erim::mms
{
    struct ClientTargetSpec {
        std::string host;
        uint16_t    port{102};
        bool        tls{false};
        std::string alias;
    };

    struct ClientDaemonConfig {
        std::string                   dir;
        bool                          is_temp_dir{false};
        std::string                   ipc_id;
        std::vector<ClientTargetSpec> initial_targets;
    };

    // Runs a persistent multi-server MMS Client Daemon rooted at cfg.dir.
    // Exposes local IPC on cfg.ipc_id and records all received InformationReports
    // into <dir>/reports.log and <dir>/reports.jsonl.
    bool run_client_daemon(
        const ClientDaemonConfig&    cfg,
        const std::function<void()>& on_ready,
        std::string&                 err_out
    );
} // namespace erim::mms
