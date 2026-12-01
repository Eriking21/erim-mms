#pragma once

#include "vmd_ast.hpp"

#include <cstdint>
#include <functional>
#include <string>
#include <utility>
#include <vector>

namespace erim::mms
{
    struct DaemonAddSpec {
        std::string path;
        std::string type;
        uint32_t    report_ms{0};
    };

    struct DaemonConfig {
        uint16_t                                         port{102};
        bool                                             tls{false};
        std::string                                      dir;
        bool                                             is_temp_dir{false};
        std::string                                      ipc_id;
        std::vector<std::string>                         load_files;
        std::vector<DaemonAddSpec>                       initial_adds;
        std::vector<std::pair<std::string, std::string>> initial_sets;
    };

    bool run_mms_daemon(
        const DaemonConfig&          cfg,
        const std::function<void()>& on_ready,
        std::string&                 err_out
    );
} // namespace erim::mms
