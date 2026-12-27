#pragma once

#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

namespace erim::net
{
    using socket_t                           = int;
    inline constexpr socket_t kInvalidSocket = -1;
}  // namespace erim::net
