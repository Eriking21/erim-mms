#include "process_mgr.hpp"

#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <fcntl.h>
#include <poll.h>
#include <thread>

#if defined(__APPLE__)
#include <libproc.h>
#include <mach-o/dyld.h>
#endif

namespace erim::proc
{
    namespace
    {
        std::atomic<bool> g_stop_flag{false};

        void posix_sig_handler(int) {
            g_stop_flag.store(true, std::memory_order_release);
        }
    } // namespace

    std::filesystem::path get_self_executable_path() {
#if defined(__APPLE__)
        uint32_t sz = 0;
        _NSGetExecutablePath(nullptr, &sz);
        std::string buf(sz, '\0');
        if (_NSGetExecutablePath(buf.data(), &sz) == 0) {
            return std::filesystem::canonical(buf.c_str());
        }
        return {};
#else
        std::error_code ec;
        return std::filesystem::read_symlink("/proc/self/exe", ec);
#endif
    }

    std::filesystem::path get_state_directory() {
        const char* home = std::getenv("HOME");
        std::filesystem::path base =
            (home && *home) ? (std::filesystem::path(home) / ".local" / "share" / "erim-mms")
                            : (std::filesystem::temp_directory_path() / "erim-mms");
        std::error_code ec;
        std::filesystem::create_directories(base, ec);
        return base;
    }

    uint64_t get_current_pid() noexcept {
        return static_cast<uint64_t>(::getpid());
    }

    bool is_process_alive(uint64_t pid) noexcept {
        if (pid == 0) return false;
        return (::kill(static_cast<pid_t>(pid), 0) == 0);
    }

    bool is_erim_daemon_alive(uint64_t pid) noexcept {
        if (!is_process_alive(pid)) return false;
#if defined(__APPLE__)
        char pathbuf[PROC_PIDPATHINFO_MAXSIZE]{};
        if (proc_pidpath(static_cast<int>(pid), pathbuf, sizeof(pathbuf)) <= 0) return false;
        std::string fn = std::filesystem::path(pathbuf).filename().string();
        return fn == "erim-mms" || fn == "erim-mms-cli";
#else
        std::error_code ec;
        auto exe = std::filesystem::read_symlink("/proc/" + std::to_string(pid) + "/exe", ec);
        if (ec) return true;
        std::string fn = exe.filename().string();
        return fn == "erim-mms" || fn == "erim-mms-cli";
#endif
    }

    void init_stop_signal() {
        std::signal(SIGTERM, posix_sig_handler);
        std::signal(SIGINT, posix_sig_handler);
    }

    bool is_stop_requested() noexcept {
        return g_stop_flag.load(std::memory_order_acquire);
    }

    void request_local_stop() noexcept {
        g_stop_flag.store(true, std::memory_order_release);
    }

    bool stop_process(uint64_t pid, int graceful_timeout_ms) {
        if (!is_process_alive(pid)) return true;
        ::kill(static_cast<pid_t>(pid), SIGTERM);
        auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(graceful_timeout_ms);
        while (std::chrono::steady_clock::now() < deadline) {
            if (!is_process_alive(pid)) return true;
            std::this_thread::sleep_for(std::chrono::milliseconds(40));
        }
        ::kill(static_cast<pid_t>(pid), SIGKILL);
        std::this_thread::sleep_for(std::chrono::milliseconds(80));
        return !is_process_alive(pid);
    }

    SpawnDaemonResult spawn_detached_daemon(
        const std::filesystem::path&    exe_path,
        const std::vector<std::string>& args,
        std::string_view                stdin_payload,
        int                             ready_timeout_ms
    ) {
        SpawnDaemonResult res;
        int               in_pipe[2]{-1, -1};
        int               out_pipe[2]{-1, -1};
        if (::pipe(in_pipe) != 0 || ::pipe(out_pipe) != 0) {
            if (in_pipe[0] >= 0) ::close(in_pipe[0]);
            if (in_pipe[1] >= 0) ::close(in_pipe[1]);
            res.spawn_error = "pipe() failed";
            return res;
        }

        pid_t pid = ::fork();
        if (pid < 0) {
            ::close(in_pipe[0]);
            ::close(in_pipe[1]);
            ::close(out_pipe[0]);
            ::close(out_pipe[1]);
            res.spawn_error = "fork() failed";
            return res;
        }

        if (pid == 0) {
            ::setsid();
            ::dup2(in_pipe[0], STDIN_FILENO);
            ::dup2(out_pipe[1], STDOUT_FILENO);
            int devnull = ::open("/dev/null", O_WRONLY);
            if (devnull >= 0) {
                ::dup2(devnull, STDERR_FILENO);
                ::close(devnull);
            }
            ::close(in_pipe[0]);
            ::close(in_pipe[1]);
            ::close(out_pipe[0]);
            ::close(out_pipe[1]);

            std::string              exe_str = exe_path.string();
            std::vector<std::string> owned   = args;
            std::vector<char*>       argv;
            argv.push_back(exe_str.data());
            for (auto& a : owned) argv.push_back(a.data());
            argv.push_back(nullptr);
            ::execv(exe_str.c_str(), argv.data());
            ::_exit(127);
        }

        res.pid = static_cast<uint64_t>(pid);
        ::close(in_pipe[0]);
        ::close(out_pipe[1]);

        size_t off = 0;
        while (off < stdin_payload.size()) {
            ssize_t n = ::write(in_pipe[1], stdin_payload.data() + off, stdin_payload.size() - off);
            if (n <= 0) break;
            off += static_cast<size_t>(n);
        }
        ::close(in_pipe[1]);

        auto        deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(ready_timeout_ms);
        std::string buf;
        while (std::chrono::steady_clock::now() < deadline) {
            auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(
                deadline - std::chrono::steady_clock::now()
            ).count();
            pollfd pfd{out_pipe[0], POLLIN, 0};
            if (::poll(&pfd, 1, static_cast<int>(rem > 0 ? rem : 0)) <= 0) break;
            char    tmp[512];
            ssize_t n = ::read(out_pipe[0], tmp, sizeof(tmp));
            if (n <= 0) break;
            buf.append(tmp, static_cast<size_t>(n));
            if (buf.find('\n') != std::string::npos) break;
        }
        ::close(out_pipe[0]);

        auto nl = buf.find('\n');
        if (nl != std::string::npos) buf.resize(nl);
        while (!buf.empty() && buf.back() == '\r') buf.pop_back();
        res.ready_response = std::move(buf);
        return res;
    }

    std::string read_all_stdin_and_close() {
        std::string out;
        char        tmp[4096];
        ssize_t     n = 0;
        while ((n = ::read(STDIN_FILENO, tmp, sizeof(tmp))) > 0) {
            out.append(tmp, static_cast<size_t>(n));
            if (out.size() > 4u * 1024u * 1024u) break;
        }
        ::close(STDIN_FILENO);
        return out;
    }

    void write_ready_stdout_and_close(std::string_view line) {
        std::string msg(line);
        msg.push_back('\n');
        ssize_t ignored = ::write(STDOUT_FILENO, msg.data(), msg.size());
        (void)ignored;
        ::close(STDOUT_FILENO);
    }
} // namespace erim::proc
