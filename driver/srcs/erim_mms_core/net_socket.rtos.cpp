#include "net_socket.hpp"

#include <sys/time.h>

#include <atomic>
#include <cerrno>
#include <cstring>

namespace erim::net
{
    namespace
    {
        std::atomic<HostnameResolverFn> g_hostname_resolver{nullptr};
    }  // namespace

    bool is_ip_literal(std::string_view host) noexcept {
        if (host.empty() || host.size() >= INET6_ADDRSTRLEN) return false;
        char buf[INET6_ADDRSTRLEN]{};
        std::memcpy(buf, host.data(), host.size());
        buf[host.size()] = '\0';
        in_addr a4{};
        if (::inet_pton(AF_INET, buf, &a4) == 1) return true;
#if defined(LWIP_IPV6) && LWIP_IPV6  // erim:allow-check
        in6_addr a6{};
        if (::inet_pton(AF_INET6, buf, &a6) == 1) return true;
#endif
        return false;
    }

    void set_hostname_resolver(HostnameResolverFn fn) noexcept {
        g_hostname_resolver.store(fn, std::memory_order_release);
    }

    bool init_network() { return true; }
    void shutdown_network() {}

    socket_t create_listen_socket(uint16_t port, std::string& err_out) {
        return create_listen_socket_on_ip("0.0.0.0", port, err_out);
    }

    socket_t create_listen_socket_on_ip(
        std::string_view host, uint16_t port, std::string& err_out
    ) {
        socket_t fd = ::lwip_socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (fd < 0) {
            err_out = "Falha ao criar socket TCP IPv4 (LwIP).";
            return -1;
        }
        int opt = 1;
        (void)::lwip_setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port   = htons(port);
        if (host.empty() || host == "0.0.0.0" || host == "*") {
            addr.sin_addr.s_addr = INADDR_ANY;
        }
        else {
            const std::string h(host);
            if (::inet_pton(AF_INET, h.c_str(), &addr.sin_addr) != 1) {
                close_socket(fd);
                err_out = "IP invalido para listen: " + h;
                return -1;
            }
        }
        if (::lwip_bind(fd, (sockaddr*)&addr, (socklen_t)sizeof(addr)) != 0
            || ::lwip_listen(fd, 8) != 0) {
            close_socket(fd);
            err_out = "Falha em bind/listen na porta " + std::to_string(port);
            return -1;
        }
        return fd;
    }

    socket_t accept_client(
        socket_t listen_fd, std::string& peer_ip, uint16_t& peer_port
    ) {
        sockaddr_in ss{};
        socklen_t len = (socklen_t)sizeof(ss);
        socket_t c    = ::lwip_accept(listen_fd, (sockaddr*)&ss, &len);
        if (c < 0) return -1;

        char buf[INET_ADDRSTRLEN]{};
        ::inet_ntop(AF_INET, &ss.sin_addr, buf, sizeof(buf));
        peer_ip   = buf;
        peer_port = ntohs(ss.sin_port);
        set_nodelay(c);
        set_keepalive(c);
        return c;
    }

    namespace
    {
        socket_t try_connect_lwip(
            int family,
            const sockaddr* addr,
            socklen_t addrlen,
            int timeout_ms,
            int& last_err
        ) noexcept {
            socket_t s = ::lwip_socket(family, SOCK_STREAM, IPPROTO_TCP);
            if (s < 0) {
                last_err = errno;
                return -1;
            }
            const int flags = ::lwip_fcntl(s, F_GETFL, 0);
            if (flags >= 0) {
                (void)::lwip_fcntl(s, F_SETFL, flags | O_NONBLOCK);
            }
            int cr = ::lwip_connect(s, addr, addrlen);
            if (cr != 0 && errno == EINPROGRESS && s < FD_SETSIZE) {
                fd_set wfds;
                FD_ZERO(&wfds);
                FD_SET(s, &wfds);
                timeval tv{};
                tv.tv_sec  = timeout_ms / 1000;
                tv.tv_usec = (timeout_ms % 1000) * 1000;
                const int pr =
                    ::lwip_select(s + 1, nullptr, &wfds, nullptr, &tv);
                if (pr > 0 && FD_ISSET(s, &wfds)) {
                    int so_err     = 0;
                    socklen_t slen = (socklen_t)sizeof(so_err);
                    (void)::lwip_getsockopt(
                        s, SOL_SOCKET, SO_ERROR, &so_err, &slen
                    );
                    if (so_err == 0) cr = 0;
                    else last_err = so_err;
                }
                else {
                    last_err = ETIMEDOUT;
                }
            }
            else if (cr != 0) {
                last_err = errno;
            }
            if (cr == 0) {
                if (flags >= 0) (void)::lwip_fcntl(s, F_SETFL, flags);
                set_nodelay(s);
                set_keepalive(s);
                return s;
            }
            (void)::lwip_close(s);
            return -1;
        }
    }  // namespace

    socket_t connect_tcp(
        std::string_view host,
        uint16_t port,
        int timeout_ms,
        std::string& err_out
    ) {
        const std::string host_s(host);
        int last_err = 0;

        sockaddr_in addr4{};
        if (::inet_pton(AF_INET, host_s.c_str(), &addr4.sin_addr) == 1) {
            addr4.sin_family = AF_INET;
            addr4.sin_port   = htons(port);
            socket_t s       = try_connect_lwip(
                AF_INET,
                (const sockaddr*)&addr4,
                (socklen_t)sizeof(addr4),
                timeout_ms,
                last_err
            );
            if (s < 0) err_out = "Falha ao conectar em " + host_s;
            return s;
        }
#if defined(LWIP_IPV6) && LWIP_IPV6  // erim:allow-check
        sockaddr_in6 addr6{};
        if (::inet_pton(AF_INET6, host_s.c_str(), &addr6.sin6_addr) == 1) {
            addr6.sin6_family = AF_INET6;
            addr6.sin6_port   = htons(port);
            socket_t s        = try_connect_lwip(
                AF_INET6,
                (const sockaddr*)&addr6,
                (socklen_t)sizeof(addr6),
                timeout_ms,
                last_err
            );
            if (s < 0) err_out = "Falha ao conectar em " + host_s;
            return s;
        }
#endif
        HostnameResolverFn resolver =
            g_hostname_resolver.load(std::memory_order_acquire);
        if (!resolver) {
            err_out = "Hostname resolver indisponivel em RTOS para '" + host_s
                      + "'";
            return -1;
        }
        uint8_t resolved_addr[16]{};
        bool is_ipv6 = false;
        char rerr[160]{};
        if (!resolver(
                host, port, timeout_ms, resolved_addr, is_ipv6, rerr,
                sizeof(rerr)
            )) {
            err_out = (rerr[0] != '\0') ? std::string(rerr)
                                        : ("Falha DNS para '" + host_s + "'");
            return -1;
        }
        if (is_ipv6) {
#if defined(LWIP_IPV6) && LWIP_IPV6  // erim:allow-check
            std::memcpy(&addr6.sin6_addr, resolved_addr, 16u);
            addr6.sin6_family = AF_INET6;
            addr6.sin6_port   = htons(port);
            socket_t s        = try_connect_lwip(
                AF_INET6,
                (const sockaddr*)&addr6,
                (socklen_t)sizeof(addr6),
                timeout_ms,
                last_err
            );
            if (s < 0) err_out = "Falha ao conectar em " + host_s;
            return s;
#else
            err_out = "IPv6 desativado no LwIP";
            return -1;
#endif
        }
        std::memcpy(&addr4.sin_addr, resolved_addr, 4u);
        addr4.sin_family = AF_INET;
        addr4.sin_port   = htons(port);
        socket_t s       = try_connect_lwip(
            AF_INET,
            (const sockaddr*)&addr4,
            (socklen_t)sizeof(addr4),
            timeout_ms,
            last_err
        );
        if (s < 0) err_out = "Falha ao conectar em " + host_s;
        return s;
    }

    socket_t connect_tcp_from_source(
        std::string_view dst_host,
        uint16_t dst_port,
        std::string_view src_host,
        uint16_t src_port,
        int timeout_ms,
        std::string& err_out
    ) {
        if (src_port == 0u) {
            return connect_tcp(dst_host, dst_port, timeout_ms, err_out);
        }
        socket_t fd = ::lwip_socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (fd < 0) {
            err_out = "Falha ao criar socket TCP cliente (LwIP).";
            return -1;
        }
        int opt = 1;
        (void)::lwip_setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
        sockaddr_in src_addr{};
        src_addr.sin_family = AF_INET;
        src_addr.sin_port   = htons(src_port);
        const std::string src_ip(src_host);
        if (src_ip.empty() || src_ip == "0.0.0.0" || src_ip == "*") {
            src_addr.sin_addr.s_addr = INADDR_ANY;
        }
        else if (::inet_pton(AF_INET, src_ip.c_str(), &src_addr.sin_addr)
                 != 1) {
            close_socket(fd);
            err_out = "IP origem invalido: " + src_ip;
            return -1;
        }
        if (::lwip_bind(fd, (sockaddr*)&src_addr, (socklen_t)sizeof(src_addr))
            != 0) {
            close_socket(fd);
            err_out = "Falha em bind origem.";
            return -1;
        }
        sockaddr_in dst_addr{};
        dst_addr.sin_family = AF_INET;
        dst_addr.sin_port   = htons(dst_port);
        std::string dst_ip(dst_host);
        if (dst_ip == "0.0.0.0" || dst_ip == "*") dst_ip = "127.0.0.1";
        if (::inet_pton(AF_INET, dst_ip.c_str(), &dst_addr.sin_addr) != 1) {
            close_socket(fd);
            err_out = "IP destino invalido: " + dst_ip;
            return -1;
        }
        if (::lwip_connect(
                fd, (sockaddr*)&dst_addr, (socklen_t)sizeof(dst_addr)
            )
            != 0) {
            close_socket(fd);
            err_out = "Falha ao conectar em " + dst_ip;
            return -1;
        }
        set_nodelay(fd);
        (void)timeout_ms;
        return fd;
    }

    void close_socket(socket_t& fd) noexcept {
        if (fd >= 0) {
            (void)::lwip_close(fd);
            fd = -1;
        }
    }

    bool set_recv_timeout(socket_t fd, int timeout_ms) noexcept {
        timeval tv{};
        if (timeout_ms > 0) {
            tv.tv_sec  = timeout_ms / 1000;
            tv.tv_usec = (timeout_ms % 1000) * 1000;
        }
        return ::lwip_setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv))
               == 0;
    }

    bool set_nodelay(socket_t fd) noexcept {
        int opt = 1;
        return ::lwip_setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &opt, sizeof(opt))
               == 0;
    }

    bool set_keepalive(socket_t fd) noexcept {
        int opt = 1;
        return ::lwip_setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &opt, sizeof(opt))
               == 0;
    }

    bool set_linger_reset(socket_t fd) noexcept {
        if (fd < 0) return false;
        linger lg{};
        lg.l_onoff  = 1;
        lg.l_linger = 0;
        return ::lwip_setsockopt(fd, SOL_SOCKET, SO_LINGER, &lg, sizeof(lg))
               == 0;
    }

    int poll_readable(socket_t fd, int timeout_ms) noexcept {
        if (fd < 0 || fd >= FD_SETSIZE) return -1;
        fd_set rfds;
        fd_set efds;
        FD_ZERO(&rfds);
        FD_ZERO(&efds);
        FD_SET(fd, &rfds);
        FD_SET(fd, &efds);
        timeval tv{};
        if (timeout_ms > 0) {
            tv.tv_sec  = timeout_ms / 1000;
            tv.tv_usec = (timeout_ms % 1000) * 1000;
        }
        const int rc = ::lwip_select(fd + 1, &rfds, nullptr, &efds, &tv);
        if (rc < 0) return (errno == EINTR) ? 0 : -1;
        if (rc == 0) return 0;
        if (FD_ISSET(fd, &efds)) return -1;
        return FD_ISSET(fd, &rfds) ? 1 : 0;
    }

    bool send_all(socket_t fd, const uint8_t* data, size_t len) noexcept {
        size_t off = 0u;
        while (off < len) {
            const ssize_t n = ::lwip_send(fd, data + off, len - off, 0);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) return false;
            off += (size_t)n;
        }
        return true;
    }

    bool recv_exact(socket_t fd, uint8_t* out, size_t len) noexcept {
        size_t off = 0u;
        while (off < len) {
            const ssize_t n = ::lwip_recv(fd, out + off, len - off, 0);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) return false;
            off += (size_t)n;
        }
        return true;
    }

    int64_t recv_some(socket_t fd, uint8_t* out, size_t max_len) noexcept {
        ssize_t n = 0;
        do {
            n = ::lwip_recv(fd, out, max_len, 0);
        } while (n < 0 && errno == EINTR);
        return (int64_t)n;
    }
}  // namespace erim::net
