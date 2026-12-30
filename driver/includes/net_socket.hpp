#pragma once

#if defined(ESP_PLATFORM) || defined(ERIM_RTOS)  // erim:allow-check
#    include "net_socket.rtos.hpp"
#elif defined(_WIN32)  // erim:allow-check
#    include "net_socket.win.hpp"
#else
#    include "net_socket.unix.hpp"
#endif

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace erim::net
{
    bool init_network();
    void shutdown_network();

    // Dual-stack IPv6 (with IPV6_V6ONLY=0) falling back to IPv4
    socket_t create_listen_socket(uint16_t port, std::string& err_out);
    socket_t create_listen_socket_on_ip(
        std::string_view host, uint16_t port, std::string& err_out
    );
    socket_t accept_client(
        socket_t listen_fd, std::string& peer_ip, uint16_t& peer_port
    );

    // Returns true if host is a numeric IPv4 or IPv6 literal (zero DNS, zero alloc)
    bool is_ip_literal(std::string_view host) noexcept;

    // Optional hostname resolver hook for non-literal hostnames.
    // Driver builds resolve hostnames asynchronously via erim-dns (DnsLib + HostResolver);
    // CLI builds may install a local resolver fallback.
    using HostnameResolverFn = bool (*)(
        std::string_view host,
        uint16_t port,
        int timeout_ms,
        uint8_t out_addr[16],
        bool& out_is_ipv6,
        char* err_buf,
        size_t err_cap
    ) noexcept;
    void set_hostname_resolver(HostnameResolverFn fn) noexcept;

    // Supports IPv4/IPv6 literals inline via inet_pton, and hostnames via optional resolver hook
    socket_t connect_tcp(
        std::string_view host,
        uint16_t port,
        int timeout_ms,
        std::string& err_out
    );
    socket_t connect_tcp_from_source(
        std::string_view dst_host,
        uint16_t dst_port,
        std::string_view src_host,
        uint16_t src_port,
        int timeout_ms,
        std::string& err_out
    );

    void close_socket(socket_t& fd) noexcept;
    bool set_recv_timeout(socket_t fd, int timeout_ms) noexcept;
    bool set_nodelay(socket_t fd) noexcept;
    bool set_keepalive(socket_t fd) noexcept;
    bool set_linger_reset(socket_t fd) noexcept;

    // Returns 1 if readable, 0 on timeout, -1 on error
    int poll_readable(socket_t fd, int timeout_ms) noexcept;

    bool send_all(socket_t fd, const uint8_t* data, size_t len) noexcept;
    bool recv_exact(socket_t fd, uint8_t* out, size_t len) noexcept;
    int64_t recv_some(socket_t fd, uint8_t* out, size_t max_len) noexcept;
}  // namespace erim::net
