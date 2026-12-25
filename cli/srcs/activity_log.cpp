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
        // Bucket dedicado na FILE_MANAGERS: append/clear são 100% assíncronos via Ticket!
        erim::lf::TicketBucket<erim::tickets::PoolNumber::FILE_MANAGERS> g_log_bucket;

        std::filesystem::path log_path() {
            return erim::proc::get_state_directory() / "activity.log";
        }
    } // namespace

    void append_event(uint16_t port, std::string_view tag, std::string_view detail) {
        std::string line;
        line.reserve(64u + tag.size() + detail.size());
        line += "[";
        line += erim::reg::current_timestamp();
        line += "] [:";
        line += std::to_string(port);
        line += "] [";
        line += tag;
        line += "] ";
        line += detail;
        line += "\n";

        g_log_bucket.post([line = std::move(line)]() {
            std::ofstream fout(log_path(), std::ios::out | std::ios::app);
            if (!fout) return;
            fout << line;
        });
    }

    std::vector<std::string> read_recent_lines(size_t max_lines) {
        return g_log_bucket.exec([max_lines]() -> std::vector<std::string> {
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
        g_log_bucket.post([]() {
            std::ofstream fout(log_path(), std::ios::out | std::ios::trunc);
        });
    }
} // namespace erim::log
