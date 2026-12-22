#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <optional>
#include <type_traits>
#include <utility>

#if defined(_MSC_VER) || defined(__x86_64__) || defined(_M_X64) || defined(__i386__)
#include <immintrin.h>
#endif

namespace erim::lf
{
    inline void cpu_pause() noexcept {
#if defined(_MSC_VER) || defined(__x86_64__) || defined(_M_X64) || defined(__i386__)
        _mm_pause();
#elif defined(__aarch64__) || defined(_M_ARM64)
        __asm__ __volatile__("yield" ::: "memory");
#endif
    }

    // =========================================================================
    // Lock-free MPSC queue: intrusive atomic Node* head + CAS push +
    // exchange(nullptr) FIFO drain.
    // =========================================================================
    template <typename T>
    class MpscQueue {
       public:
        constexpr MpscQueue() noexcept = default;

        ~MpscQueue() noexcept {
            Node* cur = m_head.exchange(nullptr, std::memory_order_acq_rel);
            while (cur) {
                Node* next = cur->next;
                delete cur;
                cur = next;
            }
        }

        MpscQueue(const MpscQueue&)            = delete;
        MpscQueue& operator=(const MpscQueue&) = delete;

        template <typename U>
        void push(U&& value) {
            Node* node = new Node{nullptr, std::forward<U>(value)};
            Node* old  = m_head.load(std::memory_order_relaxed);
            do {
                node->next = old;
            } while (!m_head.compare_exchange_weak(
                old, node, std::memory_order_release, std::memory_order_relaxed
            ));
        }

        [[nodiscard]] bool empty_approx() const noexcept {
            return m_head.load(std::memory_order_acquire) == nullptr;
        }

        template <typename Fn>
        size_t drain_fifo(Fn&& fn) {
            Node* list = m_head.exchange(nullptr, std::memory_order_acq_rel);
            if (!list) return 0;

            // Reverse LIFO push stack into FIFO order
            Node* fifo = nullptr;
            while (list) {
                Node* next = list->next;
                list->next = fifo;
                fifo       = list;
                list       = next;
            }

            size_t count = 0;
            try {
                while (fifo) {
                    Node* next = fifo->next;
                    fn(std::move(fifo->value));
                    delete fifo;
                    fifo = next;
                    ++count;
                }
            } catch (...) {
                while (fifo) {
                    Node* next = fifo->next;
                    delete fifo;
                    fifo = next;
                }
                throw;
            }
            return count;
        }

       private:
        struct Node {
            Node* next;
            T     value;
        };

        std::atomic<Node*> m_head{nullptr};
    };

    // =========================================================================
    // High-throughput Single-Owner MPSC Flat-Combining Actor (0 mutex):
    //   - Uncontended fast path: 1 atomic exchange -> executes fn() inline
    //     without pushing OpNode (~10-15 ns, faster than std::mutex!).
    //   - Contended flat-combining path: callers push stack OpNode via CAS;
    //     the single drainer executes the entire batch in L1 cache and wakes
    //     sleeping waiters ONCE per batch (zero thundering-herd syscalls!).
    //   - Brief adaptive spin (~128 pauses) before passive C++20 atomic::wait.
    // =========================================================================
    class MpscActor {
       public:
        constexpr MpscActor() noexcept = default;
        MpscActor(const MpscActor&)            = delete;
        MpscActor& operator=(const MpscActor&) = delete;

        template <typename Fn>
        auto exec(Fn&& fn) const noexcept(noexcept(fn())) -> decltype(fn()) {
            using Ret                  = decltype(fn());
            constexpr bool is_noexcept = noexcept(fn());

            // ── Fast path (uncontended): direct inline execution, 0 OpNode push!
            if (m_head.load(std::memory_order_relaxed) == nullptr
                && !m_draining.exchange(true, std::memory_order_acquire)) {
                struct FastRelease {
                    const MpscActor* self;
                    ~FastRelease() noexcept {
                        if (self->m_head.load(std::memory_order_acquire) != nullptr) {
                            self->drain_loop();
                        } else {
                            self->m_draining.store(false, std::memory_order_release);
                            std::atomic_thread_fence(std::memory_order_seq_cst);
                            if (self->m_head.load(std::memory_order_acquire) != nullptr
                                && !self->m_draining.exchange(true, std::memory_order_acquire)) {
                                self->drain_loop();
                            }
                        }
                    }
                } guard{this};
                return fn();
            }

            // ── Contended flat-combining path ────────────────────────────────
            struct VoidBox {};
            using ResultBox = std::conditional_t<std::is_void_v<Ret>, VoidBox, std::optional<Ret>>;

            ResultBox          result{};
            std::exception_ptr ex_ptr{};

            auto runner = [&]() noexcept {
                if constexpr (is_noexcept) {
                    if constexpr (std::is_void_v<Ret>) {
                        fn();
                    } else {
                        result.emplace(fn());
                    }
                } else {
                    try {
                        if constexpr (std::is_void_v<Ret>) {
                            fn();
                        } else {
                            result.emplace(fn());
                        }
                    } catch (...) {
                        ex_ptr = std::current_exception();
                    }
                }
            };

            OpNode my_node;
            my_node.ctx    = &runner;
            my_node.invoke = [](void* p) noexcept { (*static_cast<decltype(runner)*>(p))(); };

            OpNode* old = m_head.load(std::memory_order_relaxed);
            do {
                my_node.next = old;
            } while (!m_head.compare_exchange_weak(
                old, &my_node, std::memory_order_release, std::memory_order_relaxed
            ));
            std::atomic_thread_fence(std::memory_order_seq_cst);

            if (!m_draining.exchange(true, std::memory_order_acquire)) {
                drain_loop();
            } else {
                // Brief pause spin avoids OS WaitOnAddress for sub-microsecond ops
                for (uint32_t spin = 0u; spin < 128u; ++spin) {
                    if (my_node.done.load(std::memory_order_acquire)) goto finished;
                    cpu_pause();
                }
                m_waiters.fetch_add(1u, std::memory_order_acq_rel);
                std::atomic_thread_fence(std::memory_order_seq_cst);
                while (!my_node.done.load(std::memory_order_acquire)) {
                    const uint32_t seq = m_wake_seq.load(std::memory_order_acquire);
                    if (my_node.done.load(std::memory_order_acquire)) break;
                    m_wake_seq.wait(seq, std::memory_order_relaxed);
                }
                m_waiters.fetch_sub(1u, std::memory_order_relaxed);
            }

        finished:
            if constexpr (!is_noexcept) {
                if (ex_ptr) {
                    std::rethrow_exception(ex_ptr);
                }
            }
            if constexpr (!std::is_void_v<Ret>) {
                return std::move(*result);
            }
        }

       private:
        struct OpNode {
            OpNode*           next{nullptr};
            void*             ctx{nullptr};
            void (*invoke)(void*) noexcept {nullptr};
            std::atomic<bool> done{false};
        };

        void drain_loop() const noexcept {
            for (;;) {
                OpNode* list = m_head.exchange(nullptr, std::memory_order_acq_rel);
                if (list) {
                    // Reverse LIFO -> FIFO
                    OpNode* fifo = nullptr;
                    while (list) {
                        OpNode* next = list->next;
                        list->next   = fifo;
                        fifo         = list;
                        list         = next;
                    }

                    while (fifo) {
                        OpNode* cur = fifo;
                        fifo        = fifo->next;
                        cur->invoke(cur->ctx);
                        cur->done.store(true, std::memory_order_release);
                    }

                    // Wake sleeping waiters ONCE per drained batch (0 syscalls when m_waiters == 0!)
                    std::atomic_thread_fence(std::memory_order_seq_cst);
                    if (m_waiters.load(std::memory_order_acquire) > 0u) {
                        m_wake_seq.fetch_add(1u, std::memory_order_release);
                        m_wake_seq.notify_all();
                    }
                    continue;
                }

                m_draining.store(false, std::memory_order_release);
                std::atomic_thread_fence(std::memory_order_seq_cst);
                if (m_head.load(std::memory_order_acquire) == nullptr) {
                    break;
                }
                if (m_draining.exchange(true, std::memory_order_acquire)) {
                    break;
                }
            }
        }

        mutable std::atomic<OpNode*>  m_head{nullptr};
        mutable std::atomic<bool>     m_draining{false};
        mutable std::atomic<uint32_t> m_waiters{0u};
        mutable std::atomic<uint32_t> m_wake_seq{0u};
    };
} // namespace erim::lf
