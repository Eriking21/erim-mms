#pragma once
#include <cstdlib>
#include <cstdint>

namespace erim
{
    template <typename ptr_t = void>
    struct Allocator {
        using type = ptr_t;

        static void* default_allocate(size_t count) noexcept { return malloc(count); }
        static void  default_deallocate(void* ptr) noexcept { free(ptr); }
        static void* default_reallocate(void* ptr, size_t size) noexcept { return realloc(ptr, size); }

        void* (*allocate)(size_t count) noexcept             = default_allocate;
        void (*deallocate)(void* ptr) noexcept               = default_deallocate;
        void* (*reallocate)(void* ptr, size_t size) noexcept = default_reallocate;
    };
};
