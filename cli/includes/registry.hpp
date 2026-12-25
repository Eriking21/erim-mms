#pragma once

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace erim::reg
{
    struct DaemonRecord {
        uint64_t    pid         = 0;
        uint16_t    port        = 0; // Server TCP port (0 for client daemons)
        bool        tls         = false;
        std::string role        = "server"; // "server" or "client"
        std::string ipc_id;                 // Deterministic IPC pipe/socket identifier
        std::string dir;                    // Canonical workspace directory
        bool        is_temp_dir = false;
        std::string started_at;
    };

    std::string                 current_timestamp();
    std::string                 normalize_dir(const std::filesystem::path& p);
    std::string                 make_ipc_id(std::string_view role, std::string_view normalized_dir);
    std::filesystem::path       make_temp_dir(std::string_view tag);

    std::vector<DaemonRecord>   load_active_records();
    void                        register_daemon(const DaemonRecord& rec);
    void                        unregister_pid(uint64_t pid);

    std::optional<DaemonRecord> find_server_by_port(uint16_t port);
    std::optional<DaemonRecord> find_by_dir(std::string_view dir, std::string_view role_filter = {});
    std::optional<DaemonRecord> find_by_pid(uint64_t pid);
    std::optional<DaemonRecord> find_default_client();
} // namespace erim::reg
