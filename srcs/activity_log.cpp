#include "activity_log.hpp"
#include "lockfree_primitives.hpp"
#include "process_mgr.hpp"
#include "registry.hpp"

#include <filesystem>
#include <fstream>

namespace erim::log
{
    namespace
    {
        erim::lf::MpscActor g_log_actor;

        std::filesystem::path log_path() {
            return erim::proc::get_state_directory() / "activity.log";
        }
    } // namespace

    void append_event(uint16_t port, std::string_view tag, std::string_view detail) {
        g_log_actor.exec([&]() {
            std::ofstream fout(log_path(), std::ios::out | std::ios::app);
            if (!fout) return;
            fout << "[" << erim::reg::current_timestamp() << "] [:" << port << "] [" << tag << "] " << detail << "\n";
        });
    }

    std::vector<std::string> read_recent_lines(size_t max_lines) {
        return g_log_actor.exec([&]() -> std::vector<std::string> {
            std::vector<std::string> lines;
            std::ifstream            fin(log_path());
            if (!fin) return lines;
            std::string line;
            while (std::getline(fin, line)) {
                if (!line.empty() && line.back() == '\r') line.pop_back();
                lines.push_back(std::move(line));
            }
            if (lines.size() > max_lines) {
                lines.erase(lines.begin(), lines.begin() + static_cast<ptrdiff_t>(lines.size() - max_lines));
            }
            return lines;
        });
    }

    void clear_log() {
        g_log_actor.exec([&]() {
            std::ofstream fout(log_path(), std::ios::out | std::ios::trunc);
        });
    }
} // namespace erim::log
