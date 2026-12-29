#pragma once

#include <atomic>
#include <cstdint>

#include "primitives.hxx"

namespace erim::mms
{
    struct MmsPeerCloseReq {
        uint8_t close_peer_app{0u};
        std::atomic<uint32_t>* out_ok{nullptr};
    };

    struct MmsPendingReq {
        uint32_t* out_count{nullptr};
        std::atomic<uint32_t>* out_done{nullptr};
    };

    static constexpr erim::unified::SnapDesc kMmsDeviceSnaps[] = {
        {"conn", erim::unified::TypeCode::VAR_U64()},
    };

    struct MmsSnaps {
        erim::unified::Snap* const conn;
    };

    struct MmsLib {
        static constexpr erim::FixedString kDriver{"mms"};

        erim::LibSlot<"start", void> start{};
        erim::LibSlot<"stop", void> stop{};
        erim::LibSlot<"peer_close", MmsPeerCloseReq> peer_close{};
        erim::LibSlot<"pending_count", MmsPendingReq> pending_count{};
        erim::LibSlot<"accept_loop", void> accept_loop{};
        erim::LibSlot<"reader_loop", void> reader_loop{};
    };
}  // namespace erim::mms
