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

    static constexpr erim::snapshot::SnapDesc kMmsDeviceSnaps[] = {
        {"dev", erim::snapshot::TypeCode::VAR_U64()},
        {"conn", erim::snapshot::TypeCode::VAR_U64()},
    };

    struct MmsSnaps {
        erim::snapshot::Snap* const dev;
        erim::snapshot::Snap* const conn;
    };

    struct MmsLib {
        static constexpr erim::FixedString kDriver{"mms"};

        erim::LibSlot<"start", void, MmsSnaps> start{};
        erim::LibSlot<"stop", void, MmsSnaps> stop{};
        erim::LibSlot<"peer_close", MmsPeerCloseReq, MmsSnaps> peer_close{};
        erim::LibSlot<"pending_count", MmsPendingReq, MmsSnaps>
            pending_count{};
        erim::LibSlot<"accept_loop", void, MmsSnaps> accept_loop{};
        erim::LibSlot<"reader_loop", void, MmsSnaps> reader_loop{};
    };
}  // namespace erim::mms
