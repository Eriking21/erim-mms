#include "ipc_channel.hpp"
#include "process_mgr.hpp"

#include <cerrno>
#include <cstring>
#include <filesystem>
#include <poll.h>
#include <thread>

namespace erim::ipc
{
    namespace
    {
        std::string socket_path_for_id(std::string_view ipc_id) {
            return (erim::proc::get_state_directory() / ("ipc-" + std::string(ipc_id) + ".sock")).string();
        }

        bool read_exact(int fd, void* out, size_t len) {
            auto*  p   = static_cast<uint8_t*>(out);
            size_t off = 0;
            while (off < len) {
                ssize_t n = ::read(fd, p + off, len - off);
                if (n < 0 && errno == EINTR) continue;
                if (n <= 0) return false;
                off += static_cast<size_t>(n);
            }
            return true;
        }

        bool write_exact(int fd, const void* data, size_t len) {
            const auto* p   = static_cast<const uint8_t*>(data);
            size_t      off = 0;
            while (off < len) {
                ssize_t n = ::write(fd, p + off, len - off);
                if (n < 0 && errno == EINTR) continue;
                if (n <= 0) return false;
                off += static_cast<size_t>(n);
            }
            return true;
        }
    } // namespace

    bool run_ipc_server(
        std::string_view         ipc_id,
        const std::atomic<bool>& stop_flag,
        RequestHandler           handler,
        std::string&             err_out
    ) {
        std::string spath = socket_path_for_id(ipc_id);
        ::unlink(spath.c_str());

        int srv = ::socket(AF_UNIX, SOCK_STREAM, 0);
        if (srv < 0) {
            err_out = std::string("socket(AF_UNIX) failed: ") + std::strerror(errno);
            return false;
        }

        sockaddr_un addr{};
        addr.sun_family = AF_UNIX;
        if (spath.size() >= sizeof(addr.sun_path)) {
            ::close(srv);
            err_out = "Caminho IPC muito longo: " + spath;
            return false;
        }
        std::strncpy(addr.sun_path, spath.c_str(), sizeof(addr.sun_path) - 1);

        if (::bind(srv, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 || ::listen(srv, 16) != 0) {
            err_out = std::string("bind/listen IPC failed: ") + std::strerror(errno);
            ::close(srv);
            return false;
        }

        while (!stop_flag.load(std::memory_order_acquire)) {
            pollfd pfd{srv, POLLIN, 0};
            if (::poll(&pfd, 1, 100) <= 0) continue;
            int c = ::accept(srv, nullptr, nullptr);
            if (c < 0) continue;

            std::thread([c, handler]() {
                uint32_t req_len = 0;
                if (read_exact(c, &req_len, sizeof(req_len)) && req_len <= 16u * 1024u * 1024u) {
                    std::string req(req_len, '\0');
                    if (req_len == 0 || read_exact(c, req.data(), req_len)) {
                        std::string resp    = handler(req);
                        uint32_t    res_len = static_cast<uint32_t>(resp.size());
                        write_exact(c, &res_len, sizeof(res_len));
                        if (res_len > 0) write_exact(c, resp.data(), res_len);
                    }
                }
                ::close(c);
            }).detach();
        }

        ::close(srv);
        ::unlink(spath.c_str());
        return true;
    }

    bool is_ipc_alive(std::string_view ipc_id) {
        if (ipc_id.empty()) return false;
        std::string spath = socket_path_for_id(ipc_id);
        int         fd    = ::socket(AF_UNIX, SOCK_STREAM, 0);
        if (fd < 0) return false;
        sockaddr_un addr{};
        addr.sun_family = AF_UNIX;
        std::strncpy(addr.sun_path, spath.c_str(), sizeof(addr.sun_path) - 1);
        bool ok = (::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
        ::close(fd);
        return ok;
    }

    bool send_ipc_request(
        std::string_view ipc_id,
        std::string_view request_json,
        std::string&     response_out,
        std::string&     err_out,
        int              timeout_ms
    ) {
        std::string spath = socket_path_for_id(ipc_id);
        int         fd    = ::socket(AF_UNIX, SOCK_STREAM, 0);
        if (fd < 0) {
            err_out = "socket(AF_UNIX) failed";
            return false;
        }

        timeval tv{};
        tv.tv_sec  = timeout_ms / 1000;
        tv.tv_usec = (timeout_ms % 1000) * 1000;
        ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

        sockaddr_un addr{};
        addr.sun_family = AF_UNIX;
        std::strncpy(addr.sun_path, spath.c_str(), sizeof(addr.sun_path) - 1);
        if (::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
            err_out = "Nenhum daemon erim-mms escutando IPC '" + std::string(ipc_id) + "'";
            ::close(fd);
            return false;
        }

        uint32_t req_len = static_cast<uint32_t>(request_json.size());
        bool     ok      = write_exact(fd, &req_len, sizeof(req_len))
                        && (req_len == 0 || write_exact(fd, request_json.data(), req_len));
        if (ok) {
            uint32_t res_len = 0;
            ok               = read_exact(fd, &res_len, sizeof(res_len)) && res_len <= 16u * 1024u * 1024u;
            if (ok) {
                response_out.resize(res_len);
                if (res_len > 0) ok = read_exact(fd, response_out.data(), res_len);
            }
        }
        ::close(fd);
        if (!ok) err_out = "Falha de leitura/escrita no canal IPC";
        return ok;
    }
} // namespace erim::ipc
