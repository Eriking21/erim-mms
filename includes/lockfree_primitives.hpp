#pragma once

#include "tickets.hxx"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <new>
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
    // Lock-free MPSC queue (0 CAS, 0 reversão, FIFO puro):
    //   - Escrita: rouba placeholder anterior (1 XCHG) e liga prev->next = node.
    //   - Leitura (single-thread): consome prefixo não-fragmentado a partir de
    //     m_first enquanto m_first->next != nullptr; o último node vira o novo
    //     node vazio (m_first).
    // =========================================================================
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
            // 1. Rouba placeholder anterior (1 único XCHG, 0 CAS)
            Node* prev = m_placeholder.exchange(node, std::memory_order_acq_rel);
            // 2. Regista-se no next do anterior (monta a sequência linear)
            prev->next.store(node, std::memory_order_release);
        }

        [[nodiscard]] bool empty_approx() const noexcept {
            return m_first->next.load(std::memory_order_acquire) == nullptr;
        }

        template <typename Fn>
        size_t drain_fifo(Fn&& fn) {
            size_t count = 0;
            while (Node* next = m_first->next.load(std::memory_order_acquire)) {
                Node* old = m_first;
                m_first   = next;
                if (old != &m_stub) delete old;
                T val = std::move(*next->value);
                next->value.reset(); // next passa a ser o novo node vazio
                fn(std::move(val));
                ++count;
            }
            return count;
        }

       private:
        struct Node {
            std::atomic<Node*> next{nullptr};
            std::optional<T>   value{};
        };

        Node                        m_stub{};
        alignas(64) std::atomic<Node*> m_placeholder{&m_stub};
        alignas(64) Node*              m_first{&m_stub};
    };

    // =========================================================================
    // Bucket Nativo de Tickets por Dispositivo/Recurso (0 mutex, 0 CAS, FIFO puro):
    //   - Escrita (qualquer thread): rouba m_placeholder anterior (1 XCHG),
    //     regista-se em prev->next = node e sinaliza m_linked_seq / m_scheduled.
    //     Se o bucket estava parado, atira 1 único Ticket (16 B) na TargetPool.
    //   - Leitura (single-thread por device): avança m_first enquanto existir
    //     m_first->next (apenas a parte não-fragmentada, 0 spin, 0 reversão);
    //     o último node executado vira o novo node vazio em m_first.
    //   - post(fn): fire-and-forget 100% assíncrono (wait-free, 0 CAS).
    //   - exec(fn): fast-path inline sem contenção (0 alloc); sob contenção
    //     enfileira no bucket via Ticket e aguarda conclusão (reentrante).
    //   - Fallback inline seguro se a Pool não estiver arrancada.
    // =========================================================================
    template <erim::tickets::PoolNumber TargetPool = erim::tickets::PoolNumber::COMMUNICATION_MANAGERS>
    class TicketBucket {
       public:
        TicketBucket() noexcept = default;

        ~TicketBucket() noexcept {
            // Aguarda qualquer ticket de drenagem em voo antes de destruir o bucket (0 UAF!)
            while (m_inflight.load(std::memory_order_acquire) != 0u) {
                const uint32_t cur = m_inflight.load(std::memory_order_acquire);
                if (cur == 0u) break;
                m_inflight.wait(cur, std::memory_order_relaxed);
            }
            OpNode* cur = m_first;
            while (cur) {
                OpNode* nxt = cur->next.load(std::memory_order_relaxed);
                if (cur->destroy_self) cur->destroy_self(cur);
                cur = nxt;
            }
        }

        TicketBucket(const TicketBucket&)            = delete;
        TicketBucket& operator=(const TicketBucket&) = delete;

        // Fire-and-forget 100% assíncrono: escreve direto na linked list (1 XCHG) + 1 Ticket se parado
        template <typename Fn>
        void post(Fn&& fn) const noexcept {
            using F = std::decay_t<Fn>;
            struct HeapOp final : OpNode {
                F func;
                explicit HeapOp(Fn&& f) : func(std::forward<Fn>(f)) {
                    this->ctx          = this;
                    this->invoke       = +[](void* p) noexcept {
                        try { static_cast<HeapOp*>(p)->func(); } catch (...) {}
                    };
                    this->destroy_self = +[](OpNode* p) noexcept { delete static_cast<HeapOp*>(p); };
                }
            };
            auto* node = new (std::nothrow) HeapOp(std::forward<Fn>(fn));
            if (!node) return;

            push_node(node);
            schedule_or_drain_inline();
        }

        // Execução ordenada no bucket via Ticket na TargetPool (com reentrância segura)
        template <typename Fn>
        auto exec(Fn&& fn) const noexcept(noexcept(fn())) -> decltype(fn()) {
            using Ret                  = decltype(fn());
            constexpr bool is_noexcept = noexcept(fn());

            // Reentrante: já estamos na thread da Pool que está a drenar ESTE bucket!
            if (current_draining_bucket() == this) {
                return fn();
            }

            // Se a Pool não tem workers (CLI/teste sem RuntimeGuard), drena inline sem bloquear
            auto& pool = erim::tickets::pool(TargetPool);
            if (pool.get_readers() == 0u) {
                return exec_inline_fallback(std::forward<Fn>(fn));
            }

            // Fast path síncrono sem contenção: bucket livre e vazio -> corre inline (0 alloc, 0 ping-pong!)
            if (m_scheduled.load(std::memory_order_relaxed) == 0u
                && m_scheduled.exchange(1u, std::memory_order_acquire) == 0u) {
                if (m_first->next.load(std::memory_order_acquire) == nullptr) {
                    const void* prev          = current_draining_bucket();
                    current_draining_bucket() = this;
                    struct InlineGuard {
                        const TicketBucket*          self;
                        erim::tickets::Ticket::Pool* target_pool;
                        const void*                  prev_b;
                        ~InlineGuard() noexcept {
                            current_draining_bucket() = prev_b;
                            const uint64_t seq_now = self->m_linked_seq.load(std::memory_order_acquire);
                            if (self->m_first->next.load(std::memory_order_acquire) != nullptr) {
                                // Já temos m_scheduled==1 -> entrega continuação via 1 Ticket na TargetPool!
                                self->dispatch_ticket_locked(*target_pool);
                            } else {
                                self->m_scheduled.store(0u, std::memory_order_seq_cst);
                                if (self->m_linked_seq.load(std::memory_order_seq_cst) != seq_now) {
                                    self->schedule_ticket(*target_pool);
                                }
                            }
                        }
                    } guard{this, &pool, prev};
                    return fn();
                }
                // Havia nós pendentes já ligados: entrega continuação à TargetPool
                dispatch_ticket_locked(pool);
            }

            struct VoidBox {};
            using ResultBox = std::conditional_t<std::is_void_v<Ret>, VoidBox, std::optional<Ret>>;

            ResultBox          result{};
            std::exception_ptr ex_ptr{};

            auto runner = [&]() noexcept {
                if constexpr (is_noexcept) {
                    if constexpr (std::is_void_v<Ret>) fn();
                    else                               result.emplace(fn());
                } else {
                    try {
                        if constexpr (std::is_void_v<Ret>) fn();
                        else                               result.emplace(fn());
                    } catch (...) {
                        ex_ptr = std::current_exception();
                    }
                }
            };

            std::atomic<bool> done{false};
            auto* my_node         = alloc_sync_node();
            my_node->ctx          = &runner;
            my_node->invoke       = +[](void* p) noexcept { (*static_cast<decltype(runner)*>(p))(); };
            my_node->destroy_self = &free_sync_node;
            my_node->done_ptr     = &done;

            push_node(my_node);
            schedule_ticket(pool);

            // Spin curto (~128 pauses) evita syscall WaitOnAddress em ops sub-microsegundo
            for (uint32_t spin = 0u; spin < 128u; ++spin) {
                if (done.load(std::memory_order_acquire)) goto finished;
                cpu_pause();
            }
            m_waiters.fetch_add(1u, std::memory_order_acq_rel);
            std::atomic_thread_fence(std::memory_order_seq_cst);
            while (!done.load(std::memory_order_acquire)) {
                const uint32_t seq = m_wake_seq.load(std::memory_order_acquire);
                if (done.load(std::memory_order_acquire)) break;
                m_wake_seq.wait(seq, std::memory_order_relaxed);
            }
            m_waiters.fetch_sub(1u, std::memory_order_relaxed);

        finished:
            if constexpr (!is_noexcept) {
                if (ex_ptr) std::rethrow_exception(ex_ptr);
            }
            if constexpr (!std::is_void_v<Ret>) {
                return std::move(*result);
            }
        }

       private:
        struct OpNode {
            std::atomic<OpNode*> next{nullptr};
            void*                ctx{nullptr};
            void (*invoke)(void*) noexcept {nullptr};
            void (*destroy_self)(OpNode*) noexcept {nullptr}; // non-null p/ heap nodes (0 para m_stub)
            std::atomic<bool>*   done_ptr{nullptr};           // non-null apenas p/ exec() síncrono
        };

        // Layout compatível com GalleryJob em erim_snapshot.dll (primeiros 2 campos: fn, ctx)
        struct BucketJob {
            void (*fn)(void*) noexcept {nullptr};
            void* ctx{nullptr};
        };

        // Cache lock-free 2-níveis para OpNode síncrono (0 new/delete no caminho quente, 0 ABA!)
        struct GlobalSyncNodeCache {
            static constexpr uint32_t kCap  = 128u;
            static constexpr uint32_t kMask = kCap - 1u;
            std::atomic<bool>                 alive{true};
            alignas(64) std::atomic<uint32_t> push_pos{0u};
            alignas(64) std::atomic<uint32_t> pop_pos{0u};
            alignas(64) std::atomic<OpNode*>  slots[kCap]{};

            static inline constexpr uint32_t spread(uint32_t raw) noexcept {
                return (((raw & 15u) << 3u) | ((raw >> 4u) & 7u)) & kMask;
            }

            ~GlobalSyncNodeCache() noexcept {
                alive.store(false, std::memory_order_release);
                for (uint32_t i = 0u; i < kCap; ++i) {
                    if (OpNode* p = slots[i].exchange(nullptr, std::memory_order_acq_rel)) delete p;
                }
            }

            inline OpNode* pop() noexcept {
                if (!alive.load(std::memory_order_acquire)) return nullptr;
                const uint32_t base = pop_pos.fetch_add(1u, std::memory_order_relaxed);
                for (uint32_t k = 0u; k < 4u; ++k) {
                    auto& s = slots[spread(base + k)];
                    if (s.load(std::memory_order_relaxed) != nullptr) {
                        if (OpNode* p = s.exchange(nullptr, std::memory_order_acq_rel)) return p;
                    }
                }
                return nullptr;
            }

            inline bool push(OpNode* p) noexcept {
                if (!p || !alive.load(std::memory_order_acquire)) return false;
                const uint32_t base = push_pos.fetch_add(1u, std::memory_order_relaxed);
                for (uint32_t k = 0u; k < 4u; ++k) {
                    auto&   s        = slots[spread(base + k)];
                    OpNode* expected = nullptr;
                    if (s.load(std::memory_order_relaxed) == nullptr
                        && s.compare_exchange_strong(expected, p,
                                                     std::memory_order_acq_rel,
                                                     std::memory_order_relaxed)) {
                        return true;
                    }
                }
                return false;
            }
        };

        static GlobalSyncNodeCache& global_sync_cache() noexcept {
            static GlobalSyncNodeCache cache{};
            return cache;
        }

        struct LocalSyncNodeCache {
            static constexpr uint32_t kLocalCap = 16u;
            OpNode*  nodes[kLocalCap]{};
            uint32_t count{0u};
            ~LocalSyncNodeCache() noexcept {
                auto& gc = global_sync_cache();
                for (uint32_t i = 0u; i < count; ++i) {
                    if (!gc.push(nodes[i])) delete nodes[i];
                }
                count = 0u;
            }
        };

        static LocalSyncNodeCache& local_sync_cache() noexcept {
            static thread_local LocalSyncNodeCache tl{};
            return tl;
        }

        static OpNode* alloc_sync_node() noexcept {
            auto& tl = local_sync_cache();
            if (tl.count > 0u) return tl.nodes[--tl.count];
            if (OpNode* p = global_sync_cache().pop()) return p;
            return new OpNode{};
        }

        static void free_sync_node(OpNode* p) noexcept {
            if (!p) return;
            auto& gc = global_sync_cache();
            if (gc.alive.load(std::memory_order_acquire)) {
                auto& tl = local_sync_cache();
                if (tl.count < LocalSyncNodeCache::kLocalCap) {
                    tl.nodes[tl.count++] = p;
                    return;
                }
                if (gc.push(p)) return;
            }
            delete p;
        }

        static const void*& current_draining_bucket() noexcept {
            static thread_local const void* tl_bucket{nullptr};
            return tl_bucket;
        }

        // Escrita (qualquer thread): 1 XCHG em m_placeholder + regista-se em prev->next (0 CAS)
        void push_node(OpNode* node) const noexcept {
            node->next.store(nullptr, std::memory_order_relaxed);
            OpNode* prev = m_placeholder.exchange(node, std::memory_order_acq_rel);
            prev->next.store(node, std::memory_order_release);
            m_linked_seq.fetch_add(1u, std::memory_order_seq_cst);
        }

        void dispatch_ticket_locked(erim::tickets::Ticket::Pool& pool) const noexcept {
            m_inflight.fetch_add(1u, std::memory_order_acq_rel);
            erim::tickets::Ticket tk{};
            tk.head = erim::tickets::Ticket::Head::make(
                erim::tickets::ServiceId::Device,
                (uint8_t)erim::tickets::DeviceTask::GalleryOp,
                TargetPool
            );
            tk.idx       = 0xFFFFFFFDu; // bucket drain (não toca em done do job!)
            tk.value.ptr = (void*)&m_job;
            pool.store(tk);
        }

        void schedule_ticket(erim::tickets::Ticket::Pool& pool) const noexcept {
            if (m_scheduled.load(std::memory_order_seq_cst) != 0u) return;
            if (m_scheduled.exchange(1u, std::memory_order_acq_rel) != 0u) return;
            dispatch_ticket_locked(pool);
        }

        void schedule_or_drain_inline() const noexcept {
            auto& pool = erim::tickets::pool(TargetPool);
            if (pool.get_readers() > 0u) {
                schedule_ticket(pool);
            } else if (m_scheduled.load(std::memory_order_seq_cst) == 0u
                       && m_scheduled.exchange(1u, std::memory_order_acq_rel) == 0u) {
                drain_loop();
            }
        }

        template <typename Fn>
        auto exec_inline_fallback(Fn&& fn) const noexcept(noexcept(fn())) -> decltype(fn()) {
            using Ret                  = decltype(fn());
            constexpr bool is_noexcept = noexcept(fn());

            if (m_scheduled.load(std::memory_order_relaxed) == 0u
                && m_scheduled.exchange(1u, std::memory_order_acquire) == 0u) {
                if (m_first->next.load(std::memory_order_acquire) == nullptr) {
                    const void* prev          = current_draining_bucket();
                    current_draining_bucket() = this;
                    struct Guard {
                        const TicketBucket* self;
                        const void*         prev_b;
                        ~Guard() noexcept {
                            self->drain_loop_after_inline();
                            current_draining_bucket() = prev_b;
                        }
                    } g{this, prev};
                    return fn();
                }
                drain_loop();
            }

            struct VoidBox {};
            using ResultBox = std::conditional_t<std::is_void_v<Ret>, VoidBox, std::optional<Ret>>;
            ResultBox          result{};
            std::exception_ptr ex_ptr{};
            auto runner = [&]() noexcept {
                if constexpr (is_noexcept) {
                    if constexpr (std::is_void_v<Ret>) fn();
                    else                               result.emplace(fn());
                } else {
                    try {
                        if constexpr (std::is_void_v<Ret>) fn();
                        else                               result.emplace(fn());
                    } catch (...) {
                        ex_ptr = std::current_exception();
                    }
                }
            };
            std::atomic<bool> done{false};
            auto* my_node         = alloc_sync_node();
            my_node->ctx          = &runner;
            my_node->invoke       = +[](void* p) noexcept { (*static_cast<decltype(runner)*>(p))(); };
            my_node->destroy_self = &free_sync_node;
            my_node->done_ptr     = &done;
            push_node(my_node);
            if (m_scheduled.load(std::memory_order_seq_cst) == 0u
                && m_scheduled.exchange(1u, std::memory_order_acquire) == 0u) {
                drain_loop();
            } else {
                for (uint32_t spin = 0u; spin < 128u; ++spin) {
                    if (done.load(std::memory_order_acquire)) goto done_fb;
                    cpu_pause();
                }
                m_waiters.fetch_add(1u, std::memory_order_acq_rel);
                std::atomic_thread_fence(std::memory_order_seq_cst);
                while (!done.load(std::memory_order_acquire)) {
                    const uint32_t seq = m_wake_seq.load(std::memory_order_acquire);
                    if (done.load(std::memory_order_acquire)) break;
                    m_wake_seq.wait(seq, std::memory_order_relaxed);
                }
                m_waiters.fetch_sub(1u, std::memory_order_relaxed);
            }
        done_fb:
            if constexpr (!is_noexcept) {
                if (ex_ptr) std::rethrow_exception(ex_ptr);
            }
            if constexpr (!std::is_void_v<Ret>) {
                return std::move(*result);
            }
        }

        static void drain_trampoline(void* p) noexcept {
            const auto* self = static_cast<const TicketBucket*>(p);
            self->drain_loop();
            if (self->m_inflight.fetch_sub(1u, std::memory_order_acq_rel) == 1u) {
                self->m_inflight.notify_all();
            }
        }

        void drain_loop_after_inline() const noexcept {
            const uint64_t seq = m_linked_seq.load(std::memory_order_acquire);
            if (m_first->next.load(std::memory_order_acquire) != nullptr) {
                drain_loop();
            } else {
                m_scheduled.store(0u, std::memory_order_seq_cst);
                if (m_linked_seq.load(std::memory_order_seq_cst) != seq
                    && m_scheduled.exchange(1u, std::memory_order_acquire) == 0u) {
                    drain_loop();
                }
            }
        }

        // Leitura (single-thread por device): executa apenas o prefixo não-fragmentado (enquanto existir next)
        void drain_loop() const noexcept {
            const void* prev          = current_draining_bucket();
            current_draining_bucket() = this;
            for (;;) {
                bool     any_sync = false;
                uint64_t seq      = m_linked_seq.load(std::memory_order_acquire);
                for (;;) {
                    OpNode* next = m_first->next.load(std::memory_order_acquire);
                    if (!next) break;
                    OpNode* old = m_first;
                    m_first     = next; // next vira o novo node vazio em m_first!
                    if (old->destroy_self) old->destroy_self(old);

                    next->invoke(next->ctx);
                    if (next->done_ptr) {
                        any_sync = true;
                        next->done_ptr->store(true, std::memory_order_release);
                        next->done_ptr = nullptr;
                    }
                    seq = m_linked_seq.load(std::memory_order_acquire);
                }
                if (any_sync) {
                    std::atomic_thread_fence(std::memory_order_seq_cst);
                    if (m_waiters.load(std::memory_order_acquire) > 0u) {
                        m_wake_seq.fetch_add(1u, std::memory_order_release);
                        m_wake_seq.notify_all();
                    }
                }

                // Parou em m_first->next == nullptr. NÃO toca mais em m_first após soltar m_scheduled!
                m_scheduled.store(0u, std::memory_order_seq_cst);
                if (m_linked_seq.load(std::memory_order_seq_cst) == seq) break;
                if (m_scheduled.exchange(1u, std::memory_order_acquire) != 0u) break;
            }
            current_draining_bucket() = prev;
        }

        mutable OpNode                         m_stub{};
        mutable BucketJob                      m_job{ &TicketBucket::drain_trampoline, (void*)this };
        alignas(64) mutable std::atomic<OpNode*>  m_placeholder{&m_stub};
        mutable std::atomic<uint64_t>          m_linked_seq{0u};
        mutable std::atomic<uint32_t>          m_scheduled{0u};
        mutable std::atomic<uint32_t>          m_inflight{0u};
        mutable std::atomic<uint32_t>          m_waiters{0u};
        mutable std::atomic<uint32_t>          m_wake_seq{0u};
        alignas(64) mutable OpNode*            m_first{&m_stub};
    };
} // namespace erim::lf
