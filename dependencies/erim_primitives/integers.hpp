#pragma once
#include <atomic>
#include <cstdint>
#include <condition_variable>

#define MAX(A, B) ((A) > (B) ? (A) : (B))

// clang-format off

namespace erim
{
    template <typename T> struct Half  { static constexpr bool exists = 0; };
    template <typename T> struct Signed  { static constexpr bool exists = 0; };
    template <typename T> struct Unsigned { static constexpr bool exists = 0; };
    using atomic_order = std::memory_order;
    using std::atomic_signal_fence;
    using std::atomic_thread_fence;

    using atomic_order = std::memory_order;
    using enum atomic_order;
    
    /// @b erim::atomic 
    /// to erim the operations are atomic
    /// that's the only true way of using atomics,
    /// an object is not atomic, atomic are the operations on memory.
    template <typename T>
    requires(std::atomic_ref<T>::is_always_lock_free)
    constexpr inline std::atomic_ref<T> atomic(T& obj) noexcept { return std::atomic_ref<T>(obj); }

    template <typename T>
    struct atomic_ref_ptr;

    template <typename T> using pointer_t = T*;
    template <typename T> using reference_t = T&;
    template <typename T> using sequence_t = T (&)[];
    template <typename T, unsigned long N> using array_t = T[N];

    template <unsigned ALIGNMENT = alignof(size_t), class T = char[ALIGNMENT]>
    struct alignas(ALIGNMENT) aligned_t;

    template <typename DATA_TYPE, typename CHAIN_TYPE, typename mask_type = void>
    struct ComposedListView;


    template <typename T> using half_t = typename Half<T>::type;
    template <typename T> using signed_t = typename Signed<T>::type;
    template <typename T> using unsigned_t = typename Unsigned<T>::type;

    template <class T>constexpr bool is_signed_v = Unsigned<T>::exists;
    template <class T>constexpr bool is_unsigned_v = Signed<T>::exists;

    template <> struct Half<std::uint16_t> { static constexpr bool exists = 1; using type = uint8_t;    };
    template <> struct Half<std::uint32_t> { static constexpr bool exists = 1; using type = uint16_t;   };
    template <> struct Half<std::uint64_t> { static constexpr bool exists = 1; using type = uint32_t;   };
    template <> struct Half<std::int16_t>  { static constexpr bool exists = 1; using type = int8_t;     };
    template <> struct Half<std::int32_t>  { static constexpr bool exists = 1; using type = int16_t;    };
    template <> struct Half<std::int64_t>  { static constexpr bool exists = 1; using type = int32_t;    };
    
    template <> struct Signed<std::uint8_t>  { static constexpr bool exists = 1; using type = int8_t;     };
    template <> struct Signed<std::uint16_t> { static constexpr bool exists = 1; using type = int16_t;    };
    template <> struct Signed<std::uint32_t> { static constexpr bool exists = 1; using type = int32_t;    };
    template <> struct Signed<std::uint64_t> { static constexpr bool exists = 1; using type = int64_t;    };
    
    template <> struct Unsigned<std::int8_t> { static constexpr bool exists = 1; using type = uint8_t;    };
    template <> struct Unsigned<std::int16_t> { static constexpr bool exists = 1; using type = uint16_t; };
    template <> struct Unsigned<std::int32_t> { static constexpr bool exists = 1; using type = uint32_t; };
    template <> struct Unsigned<std::int64_t> { static constexpr bool exists = 1; using type = uint64_t; };
    
    using size_t    = decltype(sizeof(void*));
    using ssize_t = signed_t<size_t>;

#if defined(__SIZEOF_INT128__)
    using int128_t    = __int128_t;
    using uint128_t = __uint128_t;
    template <> struct Half<int128_t> { static constexpr bool exists = 1; using type = int64_t;    };
    template <> struct Half<uint128_t>  { static constexpr bool exists = 1; using type = uint64_t; };
    template <> struct Signed<uint128_t> { static constexpr bool exists = 1; using type = int128_t; };
    template <> struct Unsigned<int128_t>{ static constexpr bool exists = 1; using type = uint128_t; };     
#endif
}

template <unsigned ALIGNAMENT, typename T>
    requires(ALIGNAMENT >= 16)
struct alignas(ALIGNAMENT) erim::aligned_t<ALIGNAMENT, T> {
    static constexpr unsigned BITS = 8 * MAX(sizeof(T), ALIGNAMENT);
    union {
#if defined(__SIZEOF_INT128__)
    int128_t i128[BITS / 128];
    uint128_t u128[BITS / 128];
#endif
    int64_t i64[BITS / 64];
    int32_t i32[BITS / 32];
    int16_t i16[BITS / 16];
    int8_t i8[BITS / 8];
    uint64_t u64[BITS / 64];
    uint32_t u32[BITS / 32];
    uint16_t u16[BITS / 16];
    uint8_t u8[BITS / 8];
    char str_arr[BITS / 8];
    void *data_ptr;
    char *str_ptr;
    T value;
    };
};

template <unsigned ALIGNAMENT, typename T>
    requires(ALIGNAMENT == 8)
struct alignas(ALIGNAMENT) erim::aligned_t<ALIGNAMENT, T> {
    static constexpr unsigned BITS = 8 * MAX(sizeof(T), ALIGNAMENT);
    union {
    int64_t i64[BITS / 64];
    int32_t i32[BITS / 32];
    int16_t i16[BITS / 16];
    int8_t i8[BITS / 8];
    uint64_t u64[BITS / 64];
    uint32_t u32[BITS / 32];
    uint16_t u16[BITS / 16];
    uint8_t u8[BITS / 8];
    char str_arr[BITS / 8];
    void *data_ptr;
    char *str_ptr;
    T value;
    };
};

template <unsigned ALIGNAMENT, typename T>
    requires(ALIGNAMENT == 4)
struct alignas(ALIGNAMENT) erim::aligned_t<ALIGNAMENT, T> {
    static constexpr unsigned BITS = 8 * MAX(sizeof(T), ALIGNAMENT);
    union {
    int32_t i32[BITS / 32];
    int16_t i16[BITS / 16];
    int8_t i8[BITS / 8];
    uint32_t u32[BITS / 32];
    uint16_t u16[BITS / 16];
    uint8_t u8[BITS / 8];
    char str_arr[BITS / 8];
    T value;
    };
};

template <unsigned ALIGNAMENT, typename T>
    requires(ALIGNAMENT == 2)
struct alignas(ALIGNAMENT) erim::aligned_t<ALIGNAMENT, T> {
    static constexpr unsigned BITS = 8 * MAX(sizeof(T), ALIGNAMENT);
    union {
    int16_t i16[BITS / 16];
    int8_t i8[BITS / 8];
    uint16_t u16[BITS / 16];
    uint8_t u8[BITS / 8];
    char str_arr[BITS / 8];

    T value;
    };
};

template <unsigned ALIGNAMENT, typename T>
    requires(ALIGNAMENT == 1)
struct alignas(ALIGNAMENT) erim::aligned_t<ALIGNAMENT, T> {
    static constexpr unsigned BITS = 8 * MAX(sizeof(T), ALIGNAMENT);
    union {
    int16_t i16[BITS / 16];
    int8_t i8[BITS / 8];
    uint16_t u16[BITS / 16];
    uint8_t u8[BITS / 8];
    char str_arr[BITS / 8];
    T value;
    };
};

template <typename DATA_TYPE, typename CHAIN_TYPE>
struct erim::ComposedListView<DATA_TYPE, CHAIN_TYPE> {
protected:
    struct Blk {
    DATA_TYPE &data;
    CHAIN_TYPE &next;
    };

public:
    using data_vec_t = sequence_t<DATA_TYPE>;
    using next_vec_t = sequence_t<CHAIN_TYPE>;

private:
    data_vec_t data_vec;
    next_vec_t next_vec;

public:
    constexpr ComposedListView(const ComposedListView &) noexcept = default;
    constexpr ComposedListView(ComposedListView &&) noexcept = default;
    inline ComposedListView &
    operator=(const ComposedListView &) noexcept = default;
    inline ComposedListView &operator=(ComposedListView &&) noexcept = default;
    constexpr ~ComposedListView() noexcept = default;

    constexpr inline ComposedListView(data_vec_t ptr, size_t items) noexcept
        : data_vec(ptr), next_vec(*(CHAIN_TYPE (*)[])(&ptr[items])) {}
    constexpr inline Blk operator[](const auto i) const noexcept {
    return {.data = data_vec[i], .next = next_vec[i]};
    }
};

template <typename DATA_T, typename CHAIN_T, typename MASK_T>
struct erim::ComposedListView : ComposedListView<DATA_T, CHAIN_T> {
    MASK_T mask;

private:
    using parent_t = ComposedListView<DATA_T, CHAIN_T>;
    using typename parent_t ::Blk;

public:
    using typename parent_t ::data_vec_t;
    using typename parent_t ::next_vec_t;
    constexpr ComposedListView(const ComposedListView &) noexcept = default;
    constexpr ComposedListView(ComposedListView &&) noexcept = default;
    inline ComposedListView &
    operator=(const ComposedListView &) noexcept = default;
    inline ComposedListView &operator=(ComposedListView &&) noexcept = default;
    constexpr ~ComposedListView() noexcept = default;
    constexpr inline ComposedListView(data_vec_t ptr, size_t items) noexcept
        : parent_t(ptr, items), mask(items - 1) {}
    constexpr inline Blk operator[](const MASK_T i) const noexcept {
    return (((parent_t &)(*this))[i & mask]);
    }
};

namespace erim::CPU{


#ifdef BIG_ENDIAN
#  undef BIG_ENDIAN
#endif
#ifdef LITTLE_ENDIAN
#  undef LITTLE_ENDIAN
#endif

enum Endianess : uint8_t {
    BIG_ENDIAN ,
    LITTLE_ENDIAN,
};

}

template <typename T>
struct erim::atomic_ref_ptr {
   private:
    using cls  = atomic_ref_ptr<T>;
    using atom = std::atomic_ref<T>;
    T* ptr;
   public:
    inline constexpr atomic_ref_ptr(T* ptr) : ptr(ptr) {}
    inline constexpr atom operator*() const noexcept { return *ptr; }
    inline constexpr atomic_ref_ptr& operator++() noexcept { return ++ptr, *this; }
    inline constexpr atomic_ref_ptr& operator--() noexcept { return --ptr, *this; }
    inline constexpr atomic_ref_ptr operator+(auto x) noexcept { return {ptr + x}; }
    inline constexpr atomic_ref_ptr operator-(auto x) noexcept { return {ptr - x}; }
    inline constexpr cls& operator+=(auto x) noexcept { return ptr += x, *this; }
    inline constexpr cls& operator-=(auto x) noexcept { return ptr -= x, *this; }
    inline constexpr atom operator[](auto i) const noexcept { return atom(ptr[i]); }

    inline constexpr T* as_raw_ptr() const noexcept { return ptr; }
    operator bool() const noexcept { return ptr; }
    bool operator==(const cls& other) const noexcept { return ptr == other.ptr; }
    bool operator!=(const cls& other) const noexcept { return ptr != other.ptr; }
    bool operator<(const cls& other) const noexcept { return ptr < other.ptr; }
    bool operator>(const cls& other) const noexcept { return ptr > other.ptr; }
    bool operator<=(const cls& other) const noexcept { return ptr <= other.ptr; }
    bool operator>=(const cls& other) const noexcept { return ptr >= other.ptr; }
};


namespace erim{

template<typename T, uint32_t k = sizeof(T) * 8 / 2>
constexpr inline uint32_t log2_utils(const T val, const uint32_t msb = 0) noexcept {
    if constexpr (k == 0)
        return msb;
    const uint32_t inc_msb = msb + k;
    return log2_utils<T, (k / 2)>(val, ((val >> (inc_msb)) ? inc_msb: msb));
}

template<typename T>
requires(is_unsigned_v<T>)
constexpr inline uint32_t log2(const T val) noexcept{
    return log2_utils(val);
}

template<unsigned bits>
struct UnsignedType;
template<> struct UnsignedType<8> { using type = uint8_t; };
template<> struct UnsignedType<16> { using type = uint16_t; };
template<> struct UnsignedType<32> { using type = uint32_t; };
template<> struct UnsignedType<64> { using type = uint64_t; };
#if defined(__SIZEOF_INT128__)
template<> struct UnsignedType<128> { using type = uint128_t; };
#endif
template<unsigned size>
using unsigned_sized_t = typename UnsignedType<size * 8>::type;
template<unsigned bitsize>
using unsigned_bitsized_t = typename UnsignedType<bitsize>::type;
}

// clang-format on
namespace erim
{

    template <size_t value, size_t alignment>
    requires(!!alignment && !((alignment & (alignment - 1))))
    constexpr size_t align() {
        const size_t remainder = value % alignment;
        return value + (alignment * !!remainder - remainder);
    }

    //total sum when idx  == sizeof...(SIZES)
    template <size_t idx, size_t... SIZES>
    requires(idx <= sizeof...(SIZES))
    consteval ssize_t get_offset() {
        const size_t values[]{SIZES..., 0};
        size_t temp = 0;
        for (size_t i = 0; i < idx; ++i) temp += values[i];
        return temp;
    }

    //total sum when idx  == 0
    template <size_t idx, size_t... SIZES>
    requires(idx <= sizeof...(SIZES))
    consteval ssize_t get_offset_rev() {
        const size_t total = (0 + ... + SIZES);
        return get_offset<idx, SIZES...>() - total;
    }
}

namespace erim
{
    template < size_t shifts, class T>
    requires(is_unsigned_v<T>)
    constexpr inline T rotate_left(const T val) noexcept {
        return ((val << shifts) | (val >> (sizeof(T) * 8 - shifts)));
    }

    template < size_t shifts, class T>
    requires(is_unsigned_v<T>)
    constexpr inline T rotate_right(const T val) noexcept {
        return (rotate_left<sizeof(T) * 8 - shifts>(val));
    }
}
