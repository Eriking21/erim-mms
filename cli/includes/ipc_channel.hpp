#pragma once

#if defined(_WIN32)
#include "ipc_channel.win.hpp"
#else
#include "ipc_channel.unix.hpp"
#endif

#include <atomic>
#include <functional>
#include <string>
#include <string_view>

namespace erim::ipc
{
    using RequestHandler = std::function<std::string(std::string_view request_json)>;

    // Starts a local IPC server identified by ipc_id (Named Pipe on Windows, UDS on Unix).
    // Blocks until stop_flag becomes true.
    bool run_ipc_server(
        std::string_view         ipc_id,
        const std::atomic<bool>& stop_flag,
        RequestHandler           handler,
        std::string&             err_out
    );

    bool is_ipc_alive(std::string_view ipc_id);

    bool send_ipc_request(
        std::string_view ipc_id,
        std::string_view request_json,
        std::string&     response_out,
        std::string&     err_out,
        int              timeout_ms = 60000
    );
} // namespace erim::ipc
