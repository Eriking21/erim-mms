#include "ipc_channel.hpp"

#include <chrono>
#include <cstring>
#include <thread>

namespace erim::ipc
{
    namespace
    {
        std::wstring pipe_name_for_id(std::string_view ipc_id) {
            std::wstring out = L"\\\\.\\pipe\\erim-mms-";
            for (char c : ipc_id) out.push_back(static_cast<wchar_t>(static_cast<unsigned char>(c)));
            return out;
        }

        bool read_exact(HANDLE h, void* out, size_t len) {
            auto*  p   = static_cast<uint8_t*>(out);
            size_t off = 0;
            while (off < len) {
                DWORD chunk = static_cast<DWORD>((len - off) > 65536u ? 65536u : (len - off));
                DWORD got   = 0;
                if (!ReadFile(h, p + off, chunk, &got, nullptr) || got == 0) return false;
                off += got;
            }
            return true;
        }

        bool write_exact(HANDLE h, const void* data, size_t len) {
            const auto* p   = static_cast<const uint8_t*>(data);
            size_t      off = 0;
            while (off < len) {
                DWORD chunk   = static_cast<DWORD>((len - off) > 65536u ? 65536u : (len - off));
                DWORD written = 0;
                if (!WriteFile(h, p + off, chunk, &written, nullptr) || written == 0) return false;
                off += written;
            }
            return true;
        }

        bool send_frame(HANDLE h, std::string_view msg) {
            uint32_t len = static_cast<uint32_t>(msg.size());
            if (!write_exact(h, &len, sizeof(len))) return false;
            if (len > 0 && !write_exact(h, msg.data(), len)) return false;
            FlushFileBuffers(h);
            return true;
        }

        bool recv_frame(HANDLE h, std::string& out) {
            uint32_t len = 0;
            if (!read_exact(h, &len, sizeof(len))) return false;
            if (len > 16u * 1024u * 1024u) return false;
            out.resize(len);
            if (len > 0 && !read_exact(h, out.data(), len)) return false;
            return true;
        }
    } // namespace

    bool run_ipc_server(
        std::string_view         ipc_id,
        const std::atomic<bool>& stop_flag,
        RequestHandler           handler,
        std::string&             err_out
    ) {
        std::wstring pname = pipe_name_for_id(ipc_id);

        HANDLE first_check = CreateNamedPipeW(
            pname.c_str(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
            PIPE_UNLIMITED_INSTANCES,
            65536,
            65536,
            0,
            nullptr
        );
        if (first_check == INVALID_HANDLE_VALUE) {
            err_out = "Falha ao criar Named Pipe IPC '" + std::string(ipc_id)
                    + "' (err " + std::to_string(GetLastError()) + ")";
            return false;
        }

        HANDLE evt = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        HANDLE cur = first_check;

        while (!stop_flag.load(std::memory_order_acquire)) {
            if (cur == INVALID_HANDLE_VALUE) {
                cur = CreateNamedPipeW(
                    pname.c_str(),
                    PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                    PIPE_UNLIMITED_INSTANCES,
                    65536,
                    65536,
                    0,
                    nullptr
                );
                if (cur == INVALID_HANDLE_VALUE) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(50));
                    continue;
                }
            }

            ResetEvent(evt);
            OVERLAPPED ov{};
            ov.hEvent      = evt;
            BOOL connected = ConnectNamedPipe(cur, &ov);
            if (!connected) {
                DWORD err = GetLastError();
                if (err == ERROR_IO_PENDING) {
                    while (!stop_flag.load(std::memory_order_acquire)) {
                        if (WaitForSingleObject(evt, 100) == WAIT_OBJECT_0) {
                            DWORD dummy = 0;
                            connected   = GetOverlappedResult(cur, &ov, &dummy, FALSE);
                            break;
                        }
                    }
                    if (!connected) {
                        CancelIo(cur);
                        CloseHandle(cur);
                        cur = INVALID_HANDLE_VALUE;
                        continue;
                    }
                }
                else if (err == ERROR_PIPE_CONNECTED) {
                    connected = TRUE;
                }
                else {
                    CloseHandle(cur);
                    cur = INVALID_HANDLE_VALUE;
                    continue;
                }
            }

            HANDLE client = cur;
            cur           = INVALID_HANDLE_VALUE;

            std::thread([client, handler]() {
                auto sync_read = [client](void* dst, size_t len) -> bool {
                    auto*  p   = static_cast<uint8_t*>(dst);
                    size_t off = 0;
                    HANDLE ev  = CreateEventW(nullptr, TRUE, FALSE, nullptr);
                    bool   ok  = true;
                    while (off < len) {
                        ResetEvent(ev);
                        OVERLAPPED o{};
                        o.hEvent    = ev;
                        DWORD chunk = static_cast<DWORD>((len - off) > 65536u ? 65536u : (len - off));
                        DWORD got   = 0;
                        BOOL  r     = ReadFile(client, p + off, chunk, &got, &o);
                        if (!r) {
                            if (GetLastError() == ERROR_IO_PENDING) {
                                if (!GetOverlappedResult(client, &o, &got, TRUE)) { ok = false; break; }
                            }
                            else { ok = false; break; }
                        }
                        if (got == 0) { ok = false; break; }
                        off += got;
                    }
                    CloseHandle(ev);
                    return ok;
                };

                auto sync_write = [client](const void* src, size_t len) -> bool {
                    const auto* p   = static_cast<const uint8_t*>(src);
                    size_t      off = 0;
                    HANDLE      ev  = CreateEventW(nullptr, TRUE, FALSE, nullptr);
                    bool        ok  = true;
                    while (off < len) {
                        ResetEvent(ev);
                        OVERLAPPED o{};
                        o.hEvent      = ev;
                        DWORD chunk   = static_cast<DWORD>((len - off) > 65536u ? 65536u : (len - off));
                        DWORD written = 0;
                        BOOL  r       = WriteFile(client, p + off, chunk, &written, &o);
                        if (!r) {
                            if (GetLastError() == ERROR_IO_PENDING) {
                                if (!GetOverlappedResult(client, &o, &written, TRUE)) { ok = false; break; }
                            }
                            else { ok = false; break; }
                        }
                        if (written == 0) { ok = false; break; }
                        off += written;
                    }
                    CloseHandle(ev);
                    return ok;
                };

                uint32_t req_len = 0;
                if (sync_read(&req_len, sizeof(req_len)) && req_len <= 16u * 1024u * 1024u) {
                    std::string req(req_len, '\0');
                    if (req_len == 0 || sync_read(req.data(), req_len)) {
                        std::string resp    = handler(req);
                        uint32_t    res_len = static_cast<uint32_t>(resp.size());
                        if (sync_write(&res_len, sizeof(res_len)) && (res_len == 0 || sync_write(resp.data(), res_len))) {
                            FlushFileBuffers(client);
                        }
                    }
                }
                DisconnectNamedPipe(client);
                CloseHandle(client);
            }).detach();
        }

        if (cur != INVALID_HANDLE_VALUE) CloseHandle(cur);
        if (evt) CloseHandle(evt);
        return true;
    }

    bool is_ipc_alive(std::string_view ipc_id) {
        if (ipc_id.empty()) return false;
        std::wstring pname = pipe_name_for_id(ipc_id);
        if (WaitNamedPipeW(pname.c_str(), 150)) return true;
        return GetLastError() == ERROR_PIPE_BUSY;
    }

    bool send_ipc_request(
        std::string_view ipc_id,
        std::string_view request_json,
        std::string&     response_out,
        std::string&     err_out,
        int              timeout_ms
    ) {
        std::wstring pname    = pipe_name_for_id(ipc_id);
        auto         deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
        HANDLE       h        = INVALID_HANDLE_VALUE;

        while (std::chrono::steady_clock::now() < deadline) {
            h = CreateFileW(pname.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
            if (h != INVALID_HANDLE_VALUE) break;
            DWORD err = GetLastError();
            if (err == ERROR_PIPE_BUSY) {
                WaitNamedPipeW(pname.c_str(), 150);
                continue;
            }
            if (err == ERROR_FILE_NOT_FOUND) {
                err_out = "Nenhum daemon erim-mms escutando IPC '" + std::string(ipc_id) + "'";
                return false;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }

        if (h == INVALID_HANDLE_VALUE) {
            err_out = "Timeout conectando ao IPC '" + std::string(ipc_id) + "'";
            return false;
        }

        bool ok = send_frame(h, request_json) && recv_frame(h, response_out);
        CloseHandle(h);
        if (!ok) err_out = "Falha de leitura/escrita no canal IPC '" + std::string(ipc_id) + "'";
        return ok;
    }
} // namespace erim::ipc
