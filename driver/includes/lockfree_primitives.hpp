#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <new>
#include <optional>
#include <type_traits>
#include <utility>

#include "unified.hxx"

namespace erim::lf
{
    // Lock-free MPSC queue (0 CAS, 0 spin, FIFO order)
    template <typename T>
    class MpscQueue {
       public:
        MpscQueue() noexcept = default;

        ~MpscQueue() noexcept {
            Node* cur = m_first;
            while (cur) {
                Node* next = cur->next.load(std::memory_order_relaxed);
                if (cur != &m_stub) delete cur;
                cur = next;
            }
        }

        MpscQueue(const MpscQueue&)            = delete;
        MpscQueue& operator=(const MpscQueue&) = delete;

        template <typename U>
        void push(U&& value) {
            Node* node = new Node{};
            node->value.emplace(std::forward<U>(value));
            Node* prev =
                m_placeholder.exchange(node, std::memory_order_acq_rel);
            prev->next.store(node, std::memory_order_release);
        }

        [[nodiscard]] bool empty_approx() const noexcept {
            return m_first->next.load(std::memory_order_acquire) == nullptr;
        }

        template <typename Fn>
        size_t drain_fifo(Fn&& fn) {
            size_t count = 0u;
            while (Node* next = m_first->next.load(std::memory_order_acquire)) {
                Node* old = m_first;
                m_first   = next;
                if (old != &m_stub) delete old;
                T val = std::move(*next->value);
                next->value.reset();
                fn(std::move(val));
                ++count;
            }
            return count;
        }

       private:
        struct Node {
            std::atomic<Node*> next{nullptr};
            std::optional<T> value{};
        };

        Node m_stub{};
        alignas(64) std::atomic<Node*> m_placeholder{&m_stub};
        alignas(64) Node* m_first{&m_stub};
    };

    // Wait-free flat-combining MPSC serialized actor (0 mutex, 0 spin-loop,
    // 0 notify_all(), 0 WaitOnAddress, 0 .text pointers in Tickets)
    template <
        erim::unified::PoolId TargetPool = erim::unified::IO_POOL>
    class TicketBucket {
       public:
        TicketBucket() noexcept = default;

        ~TicketBucket() noexcept {
            drain_if_owner();
            OpNode* cur = m_first;
            while (cur) {
                OpNode* nxt = cur->next.load(std::memory_order_relaxed);
                if (cur->destroy_self) cur->destroy_self(cur);
                cur = nxt;
            }
        }

        TicketBucket(const TicketBucket&)            = delete;
        TicketBucket& operator=(const TicketBucket&) = delete;

        template <typename Fn>
        void post(Fn&& fn) const noexcept {
            using F = std::decay_t<Fn>;
            struct HeapOp final : OpNode {
                F func;
                explicit HeapOp(Fn&& f) : func(std::forward<Fn>(f)) {
                    this->ctx    = this;
                    this->invoke = +[](void* p) noexcept {
                        try {
                            ((HeapOp*)p)->func();
                        } catch (...) {
                        }
                    };
                    this->destroy_self =
                        +[](OpNode* p) noexcept { delete (HeapOp*)p; };
                }
            };
            auto* node = new (std::nothrow) HeapOp(std::forward<Fn>(fn));
            if (!node) return;
            push_node(node);
            drain_if_owner();
        }

        template <typename Fn>
        auto exec(Fn&& fn) const noexcept(noexcept(fn())) -> decltype(fn()) {
            if (current_draining_bucket() == this) return fn();

            // Acquire exclusive draining ownership (flat-combining FIFO, never unlocked!)
            for (;;) {
                uint32_t expected = 0u;
                if (m_draining.compare_exchange_weak(
                        expected, 1u, std::memory_order_acq_rel,
                        std::memory_order_relaxed
                    )) {
                    break;
                }
            }
            const void* prev          = current_draining_bucket();
            current_draining_bucket() = this;
            struct Guard {
                const TicketBucket* self;
                const void* prev_b;
                ~Guard() noexcept {
                    self->drain_queued_locked();
                    current_draining_bucket() = prev_b;
                    self->m_draining.store(0u, std::memory_order_release);
                    if (self->m_first->next.load(std::memory_order_acquire)
                        != nullptr) {
                        self->drain_if_owner();
                    }
                }
            } guard{this, prev};

            drain_queued_locked();
            return fn();
        }

       private:
        struct OpNode {
            std::atomic<OpNode*> next{nullptr};
            void* ctx{nullptr};
            void (*invoke)(void*) noexcept {nullptr};
            void (*destroy_self)(OpNode*) noexcept {nullptr};
        };

        static const void*& current_draining_bucket() noexcept {
            static thread_local const void* tl_bucket{nullptr};
            return tl_bucket;
        }

        void push_node(OpNode* node) const noexcept {
            node->next.store(nullptr, std::memory_order_relaxed);
            OpNode* prev =
                m_placeholder.exchange(node, std::memory_order_acq_rel);
            prev->next.store(node, std::memory_order_release);
        }

        void drain_queued_locked() const noexcept {
            while (OpNode* next =
                       m_first->next.load(std::memory_order_acquire)) {
                OpNode* old = m_first;
                m_first     = next;
                if (old->destroy_self) old->destroy_self(old);
                if (next->invoke) next->invoke(next->ctx);
            }
        }

        void drain_if_owner() const noexcept {
            for (;;) {
                uint32_t expected = 0u;
                if (!m_draining.compare_exchange_strong(
                        expected, 1u, std::memory_order_acq_rel
                    )) {
                    return;
                }
                const void* prev          = current_draining_bucket();
                current_draining_bucket() = this;
                drain_queued_locked();
                current_draining_bucket() = prev;
                m_draining.store(0u, std::memory_order_release);
                if (m_first->next.load(std::memory_order_acquire) == nullptr)
                    return;
            }
        }

        mutable OpNode m_stub{};
        alignas(64) mutable std::atomic<OpNode*> m_placeholder{&m_stub};
        alignas(64) mutable std::atomic<uint32_t> m_draining{0u};
        alignas(64) mutable OpNode* m_first{&m_stub};
    };

    // Bounded IO_POOL growth guard to prevent unbounded OS thread leaks on
    // repeated reconnects or accepted MMS client sessions.
    inline bool try_grow_io_pool(uint32_t max_extra = 16u) noexcept {
        static std::atomic<uint32_t> s_added{0u};
        uint32_t cur = s_added.load(std::memory_order_relaxed);
        while (cur < max_extra) {
            if (s_added.compare_exchange_weak(
                    cur, cur + 1u, std::memory_order_relaxed
                )) {
                erim::unified::pool(erim::unified::IO_POOL).add_threads(1u);
                return true;
            }
        }
        return false;
    }
}  // namespace erim::lf
