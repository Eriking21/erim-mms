#include "registry.hpp"
#include "process_mgr.hpp"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <nlohmann/json.hpp>

namespace erim::reg
{
    namespace
    {
        using json = nlohmann::json;

        std::filesystem::path registry_path() {
            return erim::proc::get_state_directory() / "instances.json";
        }

        std::string key_for_compare(std::string_view dir) {
            std::string out(dir);
            while (out.size() > 1 && (out.back() == '\\' || out.back() == '/')) {
#if defined(_WIN32)
                if (out.size() == 3 && out[1] == ':') break;
#endif
                out.pop_back();
            }
#if defined(_WIN32)
            for (char& c : out) {
                if (c == '/') c = '\\';
                c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            }
#endif
            return out;
        }

        void save_records(const std::vector<DaemonRecord>& records) {
            json arr = json::array();
            for (const auto& r : records) {
                arr.push_back({
                    {"pid", r.pid},
                    {"port", r.port},
                    {"tls", r.tls},
                    {"role", r.role},
                    {"ipc_id", r.ipc_id},
                    {"dir", r.dir},
                    {"is_temp_dir", r.is_temp_dir},
                    {"started_at", r.started_at}
                });
            }
            auto tmp = registry_path();
            tmp += ".tmp";
            {
                std::ofstream fout(tmp, std::ios::out | std::ios::trunc);
                if (fout) fout << arr.dump(2) << "\n";
            }
            std::error_code ec;
            std::filesystem::rename(tmp, registry_path(), ec);
            if (ec) {
                std::filesystem::copy_file(
                    tmp, registry_path(), std::filesystem::copy_options::overwrite_existing, ec
                );
                std::filesystem::remove(tmp, ec);
            }
        }
    } // namespace

    std::string current_timestamp() {
        auto        now = std::chrono::system_clock::now();
        std::time_t tt  = std::chrono::system_clock::to_time_t(now);
        std::tm     tm{};
#if defined(_WIN32)
        localtime_s(&tm, &tt);
#else
        localtime_r(&tt, &tm);
#endif
        char buf[32];
        std::snprintf(
            buf, sizeof(buf), "%04d-%02d-%02d %02d:%02d:%02d",
            tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
            tm.tm_hour, tm.tm_min, tm.tm_sec
        );
        return buf;
    }

    std::string normalize_dir(const std::filesystem::path& p) {
        std::error_code       ec;
        std::filesystem::path abs = std::filesystem::weakly_canonical(p, ec);
        if (ec || abs.empty()) abs = std::filesystem::absolute(p, ec);
        if (ec || abs.empty()) return p.string();
        return abs.make_preferred().string();
    }

    std::string make_ipc_id(std::string_view role, std::string_view normalized_dir) {
        std::string key = std::string(role) + "|" + key_for_compare(normalized_dir);
        uint64_t    h   = 14695981039346656037ULL;
        for (unsigned char c : key) {
            h ^= c;
            h *= 1099511628211ULL;
        }
        char buf[32];
        std::snprintf(
            buf, sizeof(buf), "%s-%016llx",
            role == "client" ? "cli" : "srv",
            static_cast<unsigned long long>(h)
        );
        return buf;
    }

    std::filesystem::path make_temp_dir(std::string_view tag) {
        std::error_code       ec;
        std::filesystem::path base = std::filesystem::temp_directory_path(ec) / "erim-mms" / std::string(tag);
        std::filesystem::create_directories(base, ec);
        return base;
    }

    std::vector<DaemonRecord> load_active_records() {
        std::vector<DaemonRecord> alive;
        auto                      path = registry_path();
        std::error_code           ec;
        if (!std::filesystem::exists(path, ec)) return alive;

        bool dirty = false;
        try {
            std::ifstream fin(path);
            if (!fin) return alive;
            json j;
            fin >> j;
            if (!j.is_array()) return alive;

            for (const auto& item : j) {
                if (!item.is_object()) continue;
                DaemonRecord r;
                r.pid         = item.value("pid", uint64_t{0});
                r.port        = item.value("port", uint16_t{0});
                r.tls         = item.value("tls", false);
                r.role        = item.value("role", std::string{"server"});
                r.ipc_id      = item.value("ipc_id", std::string{});
                r.dir         = item.value("dir", std::string{});
                r.is_temp_dir = item.value("is_temp_dir", false);
                r.started_at  = item.value("started_at", std::string{});

                if (r.pid != 0 && erim::proc::is_erim_daemon_alive(r.pid)) {
                    alive.push_back(std::move(r));
                }
                else {
                    dirty = true;
                }
            }
        }
        catch (...) {
            dirty = true;
        }

        if (dirty) save_records(alive);
        return alive;
    }

    void register_daemon(const DaemonRecord& rec) {
        auto        records = load_active_records();
        std::string rec_k   = key_for_compare(rec.dir);
        records.erase(
            std::remove_if(records.begin(), records.end(), [&](const DaemonRecord& r) {
                if (r.pid == rec.pid) return true;
                if (r.ipc_id == rec.ipc_id) return true;
                if (rec.role == "server" && r.role == "server" && r.port == rec.port) return true;
                return r.role == rec.role && !rec_k.empty() && key_for_compare(r.dir) == rec_k;
            }),
            records.end()
        );
        records.push_back(rec);
        save_records(records);
    }

    void unregister_pid(uint64_t pid) {
        auto records = load_active_records();
        records.erase(
            std::remove_if(records.begin(), records.end(), [&](const DaemonRecord& r) {
                return r.pid == pid;
            }),
            records.end()
        );
        save_records(records);
    }

    std::optional<DaemonRecord> find_server_by_port(uint16_t port) {
        for (const auto& r : load_active_records()) {
            if (r.role == "server" && r.port == port) return r;
        }
        return std::nullopt;
    }

    std::optional<DaemonRecord> find_by_dir(std::string_view dir, std::string_view role_filter) {
        std::string target = key_for_compare(normalize_dir(std::filesystem::path(std::string(dir))));
        for (const auto& r : load_active_records()) {
            if (!role_filter.empty() && r.role != role_filter) continue;
            if (key_for_compare(r.dir) == target) return r;
        }
        return std::nullopt;
    }

    std::optional<DaemonRecord> find_by_pid(uint64_t pid) {
        for (const auto& r : load_active_records()) {
            if (r.pid == pid) return r;
        }
        return std::nullopt;
    }

    std::optional<DaemonRecord> find_default_client() {
        auto records = load_active_records();
        // Prefer an existing temporary default client daemon, or sole active client daemon
        std::optional<DaemonRecord> first_client;
        size_t                      client_count = 0;
        for (const auto& r : records) {
            if (r.role != "client") continue;
            ++client_count;
            if (!first_client) first_client = r;
            if (r.is_temp_dir) return r;
        }
        if (client_count == 1) return first_client;
        return std::nullopt;
    }
} // namespace erim::reg
