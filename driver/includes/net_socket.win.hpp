#pragma once

#include <winsock2.h>
#include <ws2tcpip.h>

namespace erim::net
{
    using socket_t                           = SOCKET;
    inline constexpr socket_t kInvalidSocket = INVALID_SOCKET;
}  // namespace erim::net
