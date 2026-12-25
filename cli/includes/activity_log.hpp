#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace erim::log
{
    void                     append_event(uint16_t port, std::string_view tag, std::string_view detail);
    std::vector<std::string> read_recent_lines(size_t max_lines = 100);
    void                     clear_log();
} // namespace erim::log
