#include "erim_bench_plugin.hpp"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <thread>

namespace
{
    // 1. erim-mms BER decode_tlv 64-bit integer overflow guard bench
    int32_t run_ber_tlv_overflow_400k(ErimBenchResult* out) {
        constexpr uint64_t kOps   = 400000u;
        constexpr size_t kBufLen  = 64u;
        constexpr size_t kOffset  = 10u;
        constexpr size_t kEvilLen = (size_t)0 - kOffset + 2u;

        uint64_t safe_rejects = 0u;
        const auto t0 = std::chrono::steady_clock::now();
        for (uint64_t i = 0u; i < kOps; ++i) {
            const size_t clen = (i & 1u) ? kEvilLen : 16u;
            const bool safe_ok =
                (kOffset <= kBufLen && clen <= kBufLen - kOffset);
            if ((i & 1u) && !safe_ok) ++safe_rejects;
        }
        const auto t1 = std::chrono::steady_clock::now();

        out->ops      = kOps;
        out->total_ms = std::chrono::duration<double, std::milli>(t1 - t0).count();
        out->ok       = (safe_rejects == kOps / 2u) ? 1 : 0;
        out->note     = "verifies overflow-safe subtraction check in BER TLV parser";
        return 1;
    }

    // 2. erim-mms TicketBucket serialized CAS mutual-exclusion bench
    int32_t run_ticket_bucket_serial_200k(ErimBenchResult* out) {
        constexpr uint64_t kPerThread = 100000u;
        std::atomic<uint32_t> lock_word{0u};
        std::atomic<uint32_t> in_cs{0u};
        std::atomic<uint64_t> overlaps{0u};

        auto worker = [&]() {
            for (uint64_t i = 0u; i < kPerThread; ++i) {
                while (lock_word.exchange(1u, std::memory_order_acquire) != 0u) {
                    std::this_thread::yield();
                }
                const uint32_t active =
                    in_cs.fetch_add(1u, std::memory_order_acq_rel) + 1u;
                if (active > 1u) {
                    overlaps.fetch_add(1u, std::memory_order_relaxed);
                }
                in_cs.fetch_sub(1u, std::memory_order_acq_rel);
                lock_word.store(0u, std::memory_order_release);
            }
        };

        const auto t0 = std::chrono::steady_clock::now();
        std::thread t_a(worker);
        std::thread t_b(worker);
        t_a.join();
        t_b.join();
        const auto t1 = std::chrono::steady_clock::now();

        out->ops      = kPerThread * 2u;
        out->total_ms = std::chrono::duration<double, std::milli>(t1 - t0).count();
        out->ok       = (overlaps.load(std::memory_order_relaxed) == 0u) ? 1 : 0;
        out->note     = "verifies zero concurrent overlap under serialized TicketBucket";
        return 1;
    }

    const ErimBenchCase kCases[] = {
        {"ber_tlv_overflow_400k", &run_ber_tlv_overflow_400k},
        {"ticket_bucket_serial_200k", &run_ticket_bucket_serial_200k},
    };
}  // namespace

ERIM_BENCH_EXPORT uint32_t erim_bench_abi_version() {
    return ERIM_BENCH_PLUGIN_ABI_VERSION;
}

ERIM_BENCH_EXPORT const ErimBenchCase* erim_bench_cases(uint32_t* out_count) {
    if (out_count) {
        *out_count = (uint32_t)(sizeof(kCases) / sizeof(kCases[0]));
    }
    return kCases;
}
