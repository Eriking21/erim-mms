#pragma once

#if defined(_WIN32)
#include "process_mgr.win.hpp"
#else
#include "process_mgr.unix.hpp"
#endif

#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace erim::proc
{
    struct SpawnDaemonResult {
        uint64_t    pid = 0;
        std::string ready_response;
        std::string spawn_error;
    };

    std::filesystem::path get_self_executable_path();
    std::filesystem::path get_state_directory();
    uint64_t              get_current_pid() noexcept;
    bool                  is_process_alive(uint64_t pid) noexcept;
    bool                  is_erim_daemon_alive(uint64_t pid) noexcept;

    void init_stop_signal();
    bool is_stop_requested() noexcept;
    void request_local_stop() noexcept;

    bool stop_process(uint64_t pid, int graceful_timeout_ms = 2000);

    SpawnDaemonResult spawn_detached_daemon(
        const std::filesystem::path&    exe_path,
        const std::vector<std::string>& args,
        std::string_view                stdin_payload,
        int                             ready_timeout_ms = 5000
    );

    std::string read_all_stdin_and_close();
    void        write_ready_stdout_and_close(std::string_view line);
} // namespace erim::proc
