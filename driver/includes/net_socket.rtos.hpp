#pragma once

#include <lwip/inet.h>
#include <lwip/sockets.h>

namespace erim::net
{
    using socket_t                           = int;
    inline constexpr socket_t kInvalidSocket = -1;
}  // namespace erim::net
