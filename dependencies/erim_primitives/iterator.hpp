#pragma once
#include "integers.hpp"
#include "allocator.hpp"
#include <cstdlib>
#include <new>

namespace erim
{
    template <typename T>
    struct Iterator;

    template <typename T, size_t N>
    struct Array;

    template <size_t align_T, typename... Extras>
    struct Varlen32Unit;

    template <typename T, auto allocator = Allocator<void>{}, typename... Extras>
    struct Varlen32;

    template <typename T>
    struct Container;

    /// **** @brief CRTP redundant methods ***
    /// @b ((CRTP&)*this).begin()   @c always_required
    /// @b ((CRTP&)*this)[<size_t>] @c always_optional
    /// @b ((CRTP&)*this).end()     @c optional_when_"count()"_method_is_defined
    /// @b ((CRTP&)*this).count()   @c optional_when_"end()"_method_is_defined
    template <typename CRTP = void>
    struct Iterative;

    template <typename CRTP>
    concept AnyIterable = requires(const CRTP& v) {
        static_cast<const erim::Iterative<CRTP>&>(v);
        v.begin();
        v.end();
        v.count();
    };
}

template <>
struct erim::Iterative<void> {
   private:
    static constexpr void
    real_sort(const auto iterator, const size_t size, auto aux) noexcept {
        for (size_t width = 1; width < size; width *= 2) {
            for (size_t i = 0; i < size; i += 2 * width) {
                size_t left  = i;
                size_t mid   = i + width < size ? i + width : size;
                size_t right = i + 2 * width < size ? i + 2 * width : size;
                size_t l = left, r = mid, t = 0;
                while (l < mid && r < right) {
                    if (iterator[l] < iterator[r])
                        aux[t++] = iterator[l++];
                    else
                        aux[t++] = iterator[r++];
                }
                while (l < mid) aux[t++] = iterator[l++];
                while (r < right) aux[t++] = iterator[r++];
                for (size_t k = 0; k < t; ++k) iterator[left + k] = aux[k];
            }
        }
    }
   protected:
    template < AnyIterable T, typename U>
    static inline constexpr void sort(T& it, U aux) noexcept {
        auto& indirection = real_sort<decltype(it.begin()), U>;
        return indirection(it.begin(), it.count(), aux);
    }

    template <AnyIterable T, AnyIterable U>
    friend inline constexpr bool operator==(T lhs, U rhs) noexcept {
        if (lhs.count() != rhs.count()) return false;
        size_t i = 0;
        while (i != lhs.count() && lhs[i] == rhs[i]) ++i;
        return i == lhs.count();
    }
    template <AnyIterable T, AnyIterable U>
    friend inline constexpr bool operator!=(T lhs, U rhs) noexcept {
        return !(lhs == rhs);
    }
    template <AnyIterable T, AnyIterable U>
    friend inline constexpr bool operator<(T lhs, U rhs) noexcept {
        size_t min = (lhs.count() < rhs.count()) ? lhs.count() : rhs.count();
        size_t i   = 0;
        while (i != min && lhs[i] == rhs[i]) ++i;
        if (i != min) return lhs[i] < rhs[i];
        return lhs.count() < rhs.count();
    }
    template <AnyIterable T, AnyIterable U>
    friend inline constexpr bool operator>(T lhs, U rhs) noexcept {
        return rhs < lhs;
    }
    template <AnyIterable T, AnyIterable U>
    friend inline constexpr bool operator<=(T lhs, U rhs) noexcept {
        return !(rhs < lhs);
    }
    template <AnyIterable T, AnyIterable U>
    friend inline constexpr bool operator>=(T lhs, U rhs) noexcept {
        return !(lhs < rhs);
    }
};
template <typename CRTP>
struct erim::Iterative : erim::Iterative<void> {

   private:
    inline constexpr decltype(auto) items() const noexcept {
        return ((const CRTP&)*this);
    }
    inline constexpr decltype(auto) items() noexcept { return ((CRTP&)*this); }

   public:
    inline constexpr decltype(auto) end() const noexcept {
        return items().begin() + items().count();
    }

    inline constexpr decltype(auto) end() noexcept {
        return items().begin() + items().count();
    }

    inline constexpr size_t count() const noexcept {
        return items().end() - items().begin();
    }

    inline constexpr size_t capacity() const noexcept {
        return items().count();
    }

    inline constexpr decltype(auto) operator[](const size_t i) const noexcept {
        return items().begin()[i];
    }

    inline constexpr decltype(auto) operator[](const size_t i) noexcept {
        return items().begin()[i];
    }

    //sort
    template <typename T>
    inline constexpr void sort_with_aux(T aux) noexcept {
        erim::Iterative<void>::sort(items(), aux);
    }

    template <typename Trivial>
    inline constexpr void sort_with_aux() noexcept {
        Trivial aux;
        erim::Iterative<void>::sort(items(), aux);
    }

    // Get Max
    constexpr inline auto get_max() noexcept {
        auto result = ((CRTP&)*this).begin()[0];
        for (auto& val : (CRTP&)*this)
            if (val > result) result = val;
        return result;
    }

    constexpr inline auto get_max() const noexcept {
        auto result = ((CRTP&)*this).begin()[0];
        for (auto& val : (CRTP&)*this)
            if (val > result) result = val;
        return result;
    }

    // Get Min
    constexpr inline auto get_min() noexcept {
        auto result = ((CRTP&)*this).begin()[0];
        for (auto& val : (CRTP&)*this)
            if (val < result) result = val;
        return result;
    }

    constexpr inline auto get_min() const noexcept {
        auto result = ((CRTP&)*this).begin()[0];
        for (auto& val : (CRTP&)*this)
            if (val < result) result = val;
        return result;
    }

    constexpr inline bool contains(const auto& value) const noexcept {
        for (auto& val : (CRTP&)*this)
            if (val == value) return true;
        return false;
    }
};

template <typename T>
struct erim::Iterator : Iterative<Iterator<T>> {
    T* begin_v;
    T* end_v;

    inline constexpr Iterator(T* const begin_ = 0, const size_t N = 0) noexcept
        : begin_v{begin_}, end_v{begin_ + N} {}

    inline constexpr Iterator(T* const begin_, T* const end_) noexcept
        : begin_v{begin_}, end_v{end_} {}

    template <unsigned N>
    inline constexpr Iterator(const T (&array)[N])
        : begin_v{(T*)array}, end_v{(T*)array + N} {};

    inline constexpr T* begin() const noexcept { return begin_v; }
    inline constexpr T* end() const noexcept { return end_v; }
};

template <typename T, size_t N>
struct erim::Array : Iterative<erim::Array<T, N>> {
    erim::array_t<T, N> data;

    inline constexpr Array(Array&&) noexcept                 = default;
    inline constexpr Array(const Array&) noexcept            = default;
    inline constexpr Array& operator=(Array&&) noexcept      = default;
    inline constexpr Array& operator=(const Array&) noexcept = default;

    inline constexpr Array(const erim::array_t<T, N>& data = {}) noexcept {
        for (size_t i = 0; i < N; ++i) this->data[i] = data[i];
    }

    template <typename... Args>
    requires (sizeof...(Args) == N)
    inline constexpr Array(Args... args) noexcept : data{static_cast<T>(args)...} {}

    template <typename U>
    void inline constexpr copyfrom(const Iterative<U>& it) noexcept {
        const size_t count = it.count() < N ? it.count() : N;
        for (size_t i = 0; i < count; ++i) data[i] = it[i];
    }
    template <typename U>
    static inline constexpr Array from(const Iterative<U>& it) noexcept {
        Array result;
        return result.copyfrom(it), result;
    }
    inline constexpr const T* begin() const noexcept { return data; }
    inline constexpr T* begin() noexcept { return data; }
    inline constexpr size_t count() const noexcept { return N; }
};

namespace erim {
    template <typename First, typename... Rest>
    Array(First, Rest...) -> Array<First, sizeof...(Rest) + 1>;
}

template <size_t align_T, typename... Extras>
struct alignas((erim::Array{alignof(Extras)..., align_T, size_t(8)}.get_max())) erim::Varlen32Unit : Extras... {
    uint32_t refs{1};
    uint32_t count_v{0};
};

template <typename T, auto allocator, typename... Extras>
struct erim::Varlen32 : Iterative<erim::Varlen32<T, allocator, Extras...>> {
    using unit_t = Varlen32Unit<alignof(T), Extras...>;
    static constexpr size_t offset = sizeof(unit_t);

    static inline constexpr void* ptr_to_rawptr(const void* ptr) noexcept {
        return (void*)((char*)ptr - offset);
    }

    static inline constexpr void* rawptr_to_ptr(const void* rawptr) noexcept {
        return (void*)((char*)rawptr + offset);
    }

    static inline constexpr void* varlen32_to_ptr(const Varlen32& v) noexcept {
        return (void*)v.ptr;
    }

    T* ptr{nullptr};

    inline void subscribe() noexcept {
        if (ptr) erim::atomic(head().refs).fetch_add(1, erim::relaxed);
    }

    inline void unsubscribe() noexcept {
        if (ptr && erim::atomic(head().refs).fetch_sub(1, erim::acq_rel) == 1) {
            const uint32_t n = head().count_v;
            for (uint32_t i = n; i > 0; --i) ptr[i - 1].~T();
            head().~unit_t();
            allocator.deallocate(ptr_to_rawptr(ptr));
            ptr = nullptr;
        }
    }

    inline constexpr Varlen32() noexcept = default;

    inline constexpr explicit Varlen32(size_t n) noexcept {
        void* temp = allocator.allocate(n * sizeof(T) + offset);
        if (temp) {
            new (temp) unit_t{};
            temp = rawptr_to_ptr(temp);
            ((unit_t*)temp)[-1].count_v = static_cast<uint32_t>(n);
            ((unit_t*)temp)[-1].refs = 1;
            for (uint32_t i = 0; i < n; ++i)
                new (&((T*)temp)[i]) T();
        }
        ptr = (T*)temp;
    }

    template <unsigned N>
    inline constexpr Varlen32(const T (&data)[N]) noexcept : Varlen32(data, N) {}

    inline constexpr Varlen32(const T* data, size_t n) noexcept {
        void* temp = allocator.allocate(n * sizeof(T) + offset);
        if (temp) {
            new (temp) unit_t{};
            temp = rawptr_to_ptr(temp);
            ((unit_t*)temp)[-1].count_v = static_cast<uint32_t>(n);
            ((unit_t*)temp)[-1].refs = 1;
            for (uint32_t i = 0; i < n; ++i)
                new (&((T*)temp)[i]) T(data[i]);
        }
        ptr = (T*)temp;
    }

    inline constexpr unit_t& head() noexcept { return ((unit_t*)ptr)[-1]; }
    inline constexpr const unit_t& head() const noexcept { return ((const unit_t*)ptr)[-1]; }

    inline constexpr explicit operator bool() const noexcept { return ptr != nullptr; }

    inline constexpr Varlen32(const Varlen32& other) noexcept : ptr(other.ptr) {
        subscribe();
    }

    inline constexpr Varlen32(Varlen32&& other) noexcept : ptr(other.ptr) {
        other.ptr = nullptr;
    }

    inline constexpr Varlen32& operator=(const Varlen32& other) noexcept {
        if (this != &other) {
            unsubscribe();
            ptr = other.ptr;
            subscribe();
        }
        return *this;
    }

    inline constexpr Varlen32& operator=(Varlen32&& other) noexcept {
        if (this != &other) {
            unsubscribe();
            ptr = other.ptr;
            other.ptr = nullptr;
        }
        return *this;
    }

    inline constexpr void reallocate(size_t n) noexcept {
        if (ptr) {
            uint32_t old_n = head().count_v;
            if (erim::atomic(head().refs).load(erim::acquire) > 1) {
                Varlen32 next(n);
                if (!next.ptr) return;
                next.head() = head();
                next.head().count_v = static_cast<uint32_t>(n);
                next.head().refs = 1;
                uint32_t keep = n < old_n ? static_cast<uint32_t>(n) : old_n;
                for (uint32_t i = 0; i < keep; ++i) next.ptr[i] = ptr[i];
                *this = (Varlen32&&)next;
                return;
            }
            for (uint32_t i = static_cast<uint32_t>(n); i < old_n; ++i)
                ptr[i].~T();
            void* raw = allocator.reallocate(ptr_to_rawptr(ptr), n * sizeof(T) + offset);
            if (raw) {
                ptr = (T*)rawptr_to_ptr(raw);
                head().count_v = static_cast<uint32_t>(n);
                for (uint32_t i = old_n; i < n; ++i)
                    new (&ptr[i]) T();
            }
        } else {
            void* raw = allocator.allocate(n * sizeof(T) + offset);
            if (raw) {
                new (raw) unit_t{};
                ptr = (T*)rawptr_to_ptr(raw);
                head().count_v = static_cast<uint32_t>(n);
                head().refs = 1;
                for (uint32_t i = 0; i < n; ++i)
                    new (&ptr[i]) T();
            }
        }
    }

    inline constexpr ~Varlen32() noexcept {
        unsubscribe();
    }

    inline constexpr const T* begin() const noexcept { return ptr; }
    inline constexpr T* begin() noexcept { return ptr; }
    inline constexpr size_t count() const noexcept { return ptr ? head().count_v : 0; }
};

template <typename T>
struct alignas(alignof(T)) erim::Container {
    uint8_t bytes[sizeof(T)];

    inline Container& operator=(const T& val) noexcept {
        get() = val;
        return *this;
    }
    inline T& get() noexcept { return *reinterpret_cast<T*>(bytes); }
    inline const T& get() const noexcept { return *reinterpret_cast<const T*>(bytes); }
    inline T* operator->() noexcept { return reinterpret_cast<T*>(bytes); }
    inline const T* operator->() const noexcept { return reinterpret_cast<const T*>(bytes); }
    inline operator T&() noexcept { return get(); }
    inline operator const T&() const noexcept { return get(); }
    inline decltype(auto) operator[](size_t idx) noexcept { return get()[idx]; }
    inline decltype(auto) operator[](size_t idx) const noexcept { return get()[idx]; }
};
