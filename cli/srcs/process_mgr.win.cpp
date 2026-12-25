#include "process_mgr.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdlib>
#include <cwctype>
#include <thread>

namespace erim::proc
{
    namespace
    {
        std::atomic<bool> g_stop_flag{false};

        BOOL WINAPI console_ctrl_handler(DWORD ctrl_type) {
            if (ctrl_type == CTRL_C_EVENT || ctrl_type == CTRL_BREAK_EVENT
                || ctrl_type == CTRL_CLOSE_EVENT || ctrl_type == CTRL_SHUTDOWN_EVENT)
            {
                g_stop_flag.store(true, std::memory_order_release);
                return TRUE;
            }
            return FALSE;
        }

        std::wstring utf8_to_wide(std::string_view s) {
            if (s.empty()) return {};
            int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
            if (n <= 0) return {};
            std::wstring out(static_cast<size_t>(n), L'\0');
            MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), n);
            return out;
        }

        std::wstring quote_arg(const std::wstring& a) {
            if (a.find_first_of(L" \t\"") == std::wstring::npos && !a.empty()) return a;
            std::wstring out = L"\"";
            for (wchar_t c : a) {
                if (c == L'"') out += L"\\\"";
                else out.push_back(c);
            }
            out += L"\"";
            return out;
        }
    } // namespace

    std::filesystem::path get_self_executable_path() {
        wchar_t buf[MAX_PATH]{};
        DWORD   n = GetModuleFileNameW(nullptr, buf, MAX_PATH);
        if (n == 0 || n >= MAX_PATH) return {};
        return std::filesystem::path(buf);
    }

    std::filesystem::path get_state_directory() {
        wchar_t buf[MAX_PATH]{};
        DWORD   n = GetEnvironmentVariableW(L"LOCALAPPDATA", buf, MAX_PATH);
        std::filesystem::path base;
        if (n > 0 && n < MAX_PATH) {
            base = std::filesystem::path(buf) / L"erim-mms";
        }
        else {
            base = std::filesystem::temp_directory_path() / L"erim-mms";
        }
        std::error_code ec;
        std::filesystem::create_directories(base, ec);
        return base;
    }

    uint64_t get_current_pid() noexcept {
        return static_cast<uint64_t>(GetCurrentProcessId());
    }

    bool is_process_alive(uint64_t pid) noexcept {
        if (pid == 0) return false;
        HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, static_cast<DWORD>(pid));
        if (!h) return false;
        DWORD code = 0;
        bool  ok   = (GetExitCodeProcess(h, &code) != 0) && (code == STILL_ACTIVE);
        CloseHandle(h);
        return ok;
    }

    bool is_erim_daemon_alive(uint64_t pid) noexcept {
        if (pid == 0) return false;
        HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, static_cast<DWORD>(pid));
        if (!h) return false;
        DWORD code = 0;
        bool  alive = (GetExitCodeProcess(h, &code) != 0) && (code == STILL_ACTIVE);
        if (!alive) {
            CloseHandle(h);
            return false;
        }
        wchar_t path_buf[MAX_PATH * 2]{};
        DWORD   sz = static_cast<DWORD>(sizeof(path_buf) / sizeof(wchar_t));
        bool    ok = false;
        if (QueryFullProcessImageNameW(h, 0, path_buf, &sz)) {
            std::filesystem::path p(path_buf);
            std::wstring          fn = p.filename().wstring();
            std::transform(fn.begin(), fn.end(), fn.begin(), [](wchar_t c) {
                return static_cast<wchar_t>(std::towlower(c));
            });
            ok = (fn == L"erim-mms.exe" || fn == L"erim-mms-cli.exe");
        }
        CloseHandle(h);
        return ok;
    }

    void init_stop_signal() {
        SetConsoleCtrlHandler(console_ctrl_handler, TRUE);
    }

    bool is_stop_requested() noexcept {
        return g_stop_flag.load(std::memory_order_acquire);
    }

    void request_local_stop() noexcept {
        g_stop_flag.store(true, std::memory_order_release);
    }

    bool stop_process(uint64_t pid, int graceful_timeout_ms) {
        if (!is_process_alive(pid)) return true;
        HANDLE h = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, FALSE, static_cast<DWORD>(pid));
        if (!h) return !is_process_alive(pid);
        TerminateProcess(h, 0);
        WaitForSingleObject(h, static_cast<DWORD>(graceful_timeout_ms > 0 ? graceful_timeout_ms : 1000));
        CloseHandle(h);
        return !is_process_alive(pid);
    }

    SpawnDaemonResult spawn_detached_daemon(
        const std::filesystem::path&    exe_path,
        const std::vector<std::string>& args,
        std::string_view                stdin_payload,
        int                             ready_timeout_ms
    ) {
        SpawnDaemonResult res;
        SECURITY_ATTRIBUTES sa{};
        sa.nLength        = sizeof(sa);
        sa.bInheritHandle = TRUE;

        HANDLE in_r = nullptr, in_w = nullptr;
        HANDLE out_r = nullptr, out_w = nullptr;
        if (!CreatePipe(&in_r, &in_w, &sa, 0) || !CreatePipe(&out_r, &out_w, &sa, 0)) {
            if (in_r) CloseHandle(in_r);
            if (in_w) CloseHandle(in_w);
            if (out_r) CloseHandle(out_r);
            if (out_w) CloseHandle(out_w);
            res.spawn_error = "CreatePipe failed";
            return res;
        }
        SetHandleInformation(in_w, HANDLE_FLAG_INHERIT, 0);
        SetHandleInformation(out_r, HANDLE_FLAG_INHERIT, 0);

        std::wstring cmdline = quote_arg(exe_path.wstring());
        for (const auto& a : args) {
            cmdline.push_back(L' ');
            cmdline += quote_arg(utf8_to_wide(a));
        }

        STARTUPINFOW si{};
        si.cb         = sizeof(si);
        si.dwFlags    = STARTF_USESTDHANDLES;
        si.hStdInput  = in_r;
        si.hStdOutput = out_w;
        si.hStdError  = out_w;

        PROCESS_INFORMATION pi{};
        DWORD flags = CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP | DETACHED_PROCESS;
        BOOL  ok    = CreateProcessW(
            exe_path.c_str(),
            cmdline.data(),
            nullptr,
            nullptr,
            TRUE,
            flags,
            nullptr,
            nullptr,
            &si,
            &pi
        );

        CloseHandle(in_r);
        CloseHandle(out_w);

        if (!ok) {
            CloseHandle(in_w);
            CloseHandle(out_r);
            res.spawn_error = "CreateProcessW failed (err " + std::to_string(GetLastError()) + ")";
            return res;
        }

        res.pid = static_cast<uint64_t>(pi.dwProcessId);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);

        size_t off = 0;
        while (off < stdin_payload.size()) {
            DWORD written = 0;
            DWORD chunk   = static_cast<DWORD>(std::min<size_t>(stdin_payload.size() - off, 65536u));
            if (!WriteFile(in_w, stdin_payload.data() + off, chunk, &written, nullptr) || written == 0) {
                break;
            }
            off += written;
        }
        CloseHandle(in_w);

        auto        deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(ready_timeout_ms);
        std::string buf;
        while (std::chrono::steady_clock::now() < deadline) {
            DWORD avail = 0;
            if (!PeekNamedPipe(out_r, nullptr, 0, nullptr, &avail, nullptr)) {
                break;
            }
            if (avail > 0) {
                char  tmp[512];
                DWORD got = 0;
                if (!ReadFile(out_r, tmp, static_cast<DWORD>(sizeof(tmp)), &got, nullptr) || got == 0) {
                    break;
                }
                buf.append(tmp, got);
                if (buf.find('\n') != std::string::npos) break;
            }
            else {
                std::this_thread::sleep_for(std::chrono::milliseconds(15));
            }
        }
        CloseHandle(out_r);

        auto nl = buf.find('\n');
        if (nl != std::string::npos) buf.resize(nl);
        while (!buf.empty() && buf.back() == '\r') buf.pop_back();
        res.ready_response = std::move(buf);
        return res;
    }

    std::string read_all_stdin_and_close() {
        HANDLE      h = GetStdHandle(STD_INPUT_HANDLE);
        std::string out;
        if (!h || h == INVALID_HANDLE_VALUE) return out;
        char  tmp[4096];
        DWORD got = 0;
        while (ReadFile(h, tmp, sizeof(tmp), &got, nullptr) && got > 0) {
            out.append(tmp, got);
            if (out.size() > 4u * 1024u * 1024u) break;
        }
        CloseHandle(h);
        SetStdHandle(STD_INPUT_HANDLE, nullptr);
        return out;
    }

    void write_ready_stdout_and_close(std::string_view line) {
        HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
        if (h && h != INVALID_HANDLE_VALUE) {
            std::string msg(line);
            msg.push_back('\n');
            DWORD written = 0;
            WriteFile(h, msg.data(), static_cast<DWORD>(msg.size()), &written, nullptr);
            FlushFileBuffers(h);
            CloseHandle(h);
            SetStdHandle(STD_OUTPUT_HANDLE, nullptr);
        }
        HANDLE herr = GetStdHandle(STD_ERROR_HANDLE);
        if (herr && herr != INVALID_HANDLE_VALUE && herr != h) {
            CloseHandle(herr);
            SetStdHandle(STD_ERROR_HANDLE, nullptr);
        }
    }
} // namespace erim::proc
