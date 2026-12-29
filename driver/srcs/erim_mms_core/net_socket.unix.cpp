#include "net_socket.hpp"

#include <atomic>
#include <cerrno>
#include <csignal>
#include <cstring>
#include <fcntl.h>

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
        in6_addr a6{};
        return ::inet_pton(AF_INET6, buf, &a6) == 1;
    }

    void set_hostname_resolver(HostnameResolverFn fn) noexcept {
        g_hostname_resolver.store(fn, std::memory_order_release);
    }
    bool init_network() {
        std::signal(SIGPIPE, SIG_IGN);
        return true;
    }

    void shutdown_network() {}

    socket_t create_listen_socket(uint16_t port, std::string& err_out) {
        socket_t s = ::socket(AF_INET6, SOCK_STREAM, 0);
        if (s >= 0) {
            int opt = 1;
            ::setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
            int v6only = 0;
            ::setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof(v6only));

            sockaddr_in6 addr6{};
            addr6.sin6_family = AF_INET6;
            addr6.sin6_addr   = in6addr_any;
            addr6.sin6_port   = htons(port);
            if (::bind(s, (sockaddr*)(&addr6), sizeof(addr6)) == 0
                && ::listen(s, SOMAXCONN) == 0) {
                return s;
            }
            int err = errno;
            ::close(s);
            if (err == EADDRINUSE || err == EACCES) {
                err_out = "Porta " + std::to_string(port) + " indisponivel ("
                          + std::strerror(err) + ")";
                return -1;
            }
        }

        s = ::socket(AF_INET, SOCK_STREAM, 0);
        if (s < 0) {
            err_out = std::string("Falha ao criar socket TCP: ")
                      + std::strerror(errno);
            return -1;
        }
        int opt = 1;
        ::setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

        sockaddr_in addr4{};
        addr4.sin_family      = AF_INET;
        addr4.sin_addr.s_addr = htonl(INADDR_ANY);
        addr4.sin_port        = htons(port);
        if (::bind(s, (sockaddr*)(&addr4), sizeof(addr4)) != 0
            || ::listen(s, SOMAXCONN) != 0) {
            err_out = "Falha na porta " + std::to_string(port) + ": "
                      + std::strerror(errno);
            ::close(s);
            return -1;
        }
        return s;
    }

    socket_t accept_client(
        socket_t listen_fd, std::string& peer_ip, uint16_t& peer_port
    ) {
        sockaddr_storage ss{};
        socklen_t len = sizeof(ss);
        socket_t c    = ::accept(listen_fd, (sockaddr*)(&ss), &len);
        if (c < 0) return -1;

        char buf[INET6_ADDRSTRLEN]{};
        if (ss.ss_family == AF_INET) {
            auto* a = (sockaddr_in*)(&ss);
            ::inet_ntop(AF_INET, &a->sin_addr, buf, sizeof(buf));
            peer_ip   = buf;
            peer_port = ntohs(a->sin_port);
        }
        else if (ss.ss_family == AF_INET6) {
            auto* a = (sockaddr_in6*)(&ss);
            ::inet_ntop(AF_INET6, &a->sin6_addr, buf, sizeof(buf));
            peer_ip = buf;
            if (peer_ip.rfind("::ffff:", 0) == 0) peer_ip.erase(0, 7);
            peer_port = ntohs(a->sin6_port);
        }
        set_nodelay(c);
        set_keepalive(c);
        return c;
    }

    socket_t connect_tcp(
        std::string_view host,
        uint16_t port,
        int timeout_ms,
        std::string& err_out
    ) {
        std::string host_s(host);
        std::string port_s = std::to_string(port);
        int last_err       = 0;

        auto try_connect = [&](int family,
                               int socktype,
                               int protocol,
                               const sockaddr* addr,
                               socklen_t addrlen) -> socket_t {
            socket_t s = ::socket(family, socktype, protocol);
            if (s < 0) return -1;

            int flags = ::fcntl(s, F_GETFL, 0);
            ::fcntl(s, F_SETFL, flags | O_NONBLOCK);
            int cr = ::connect(s, addr, addrlen);
            if (cr != 0 && errno == EINPROGRESS) {
                pollfd pfd{s, POLLOUT, 0};
                int pr = ::poll(&pfd, 1, timeout_ms);
                if (pr > 0 && (pfd.revents & POLLOUT)) {
                    int so_err     = 0;
                    socklen_t slen = sizeof(so_err);
                    ::getsockopt(s, SOL_SOCKET, SO_ERROR, &so_err, &slen);
                    if (so_err == 0)
                        cr = 0;
                    else
                        last_err = so_err;
                }
                else {
                    last_err = ETIMEDOUT;
                }
            }
            else if (cr != 0) {
                last_err = errno;
            }
            if (cr == 0) {
                ::fcntl(s, F_SETFL, flags);
                set_nodelay(s);
                set_keepalive(s);
                return s;
            }
            ::close(s);
            return -1;
        };

        // Fast-path for numeric IPv4 / IPv6 literals: avoid blocking DNS
        sockaddr_in addr4{};
        if (::inet_pton(AF_INET, host_s.c_str(), &addr4.sin_addr) == 1) {
            addr4.sin_family = AF_INET;
            addr4.sin_port   = htons(port);
            socket_t s       = try_connect(
                AF_INET, SOCK_STREAM, IPPROTO_TCP, (const sockaddr*)(&addr4),
                (socklen_t)sizeof(addr4)
            );
            if (s < 0) {
                err_out = "Falha ao conectar em " + host_s + ":" + port_s + ": "
                          + std::strerror(last_err);
            }
            return s;
        }
        sockaddr_in6 addr6{};
        if (::inet_pton(AF_INET6, host_s.c_str(), &addr6.sin6_addr) == 1) {
            addr6.sin6_family = AF_INET6;
            addr6.sin6_port   = htons(port);
            socket_t s        = try_connect(
                AF_INET6, SOCK_STREAM, IPPROTO_TCP, (const sockaddr*)(&addr6),
                (socklen_t)sizeof(addr6)
            );
            if (s < 0) {
                err_out = "Falha ao conectar em " + host_s + ":" + port_s + ": "
                          + std::strerror(last_err);
            }
            return s;
        }

        HostnameResolverFn resolver =
            g_hostname_resolver.load(std::memory_order_acquire);
        if (!resolver) {
            err_out = "Falha ao resolver endereco '" + host_s
                      + "' (use IP literal ou carregue o driver dns.dll)";
            return -1;
        }

        uint8_t resolved_addr[16]{};
        bool is_ipv6 = false;
        char rerr[160]{};
        if (!resolver(
                host, port, timeout_ms, resolved_addr, is_ipv6, rerr,
                sizeof(rerr)
            )) {
            err_out = (rerr[0] != '\0')
                          ? std::string(rerr)
                          : ("Falha ao resolver endereco '" + host_s + "'");
            return -1;
        }

        socket_t s = -1;
        if (is_ipv6) {
            std::memcpy(&addr6.sin6_addr, resolved_addr, 16u);
            addr6.sin6_family = AF_INET6;
            addr6.sin6_port   = htons(port);
            s                 = try_connect(
                AF_INET6, SOCK_STREAM, IPPROTO_TCP, (const sockaddr*)(&addr6),
                (socklen_t)sizeof(addr6)
            );
        }
        else {
            std::memcpy(&addr4.sin_addr, resolved_addr, 4u);
            addr4.sin_family = AF_INET;
            addr4.sin_port   = htons(port);
            s                = try_connect(
                AF_INET, SOCK_STREAM, IPPROTO_TCP, (const sockaddr*)(&addr4),
                (socklen_t)sizeof(addr4)
            );
        }

        if (s < 0) {
            err_out = "Falha ao conectar em " + host_s + ":" + port_s + ": "
                      + std::strerror(last_err);
        }
        return s;
    }

    void close_socket(socket_t& fd) noexcept {
        if (fd >= 0) {
            ::close(fd);
            fd = -1;
        }
    }

    bool set_recv_timeout(socket_t fd, int timeout_ms) noexcept {
        timeval tv{};
        if (timeout_ms > 0) {
            tv.tv_sec  = timeout_ms / 1000;
            tv.tv_usec = (timeout_ms % 1000) * 1000;
        }
        return ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) == 0;
    }

    bool set_nodelay(socket_t fd) noexcept {
        int opt = 1;
        return ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &opt, sizeof(opt))
               == 0;
    }

    bool set_keepalive(socket_t fd) noexcept {
        int opt = 1;
        return ::setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &opt, sizeof(opt))
               == 0;
    }

    bool set_linger_reset(socket_t fd) noexcept {
        if (fd < 0) return false;
        linger lg{};
        lg.l_onoff  = 1;
        lg.l_linger = 0;
        return ::setsockopt(fd, SOL_SOCKET, SO_LINGER, &lg, sizeof(lg)) == 0;
    }

    socket_t create_listen_socket_on_ip(
        std::string_view host, uint16_t port, std::string& err_out
    ) {
        if (host.empty() || host == "0.0.0.0" || host == "*")
            return create_listen_socket(port, err_out);
        const std::string h(host);
        socket_t fd = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (fd < 0) {
            err_out = "Falha ao criar socket TCP IPv4.";
            return -1;
        }
        int opt = 1;
        ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port   = htons(port);
        if (::inet_pton(AF_INET, h.c_str(), &addr.sin_addr) != 1) {
            close_socket(fd);
            err_out = "IP invalido para listen: " + h;
            return -1;
        }
        if (::bind(fd, (sockaddr*)&addr, (socklen_t)sizeof(addr)) != 0
            || ::listen(fd, 8) != 0) {
            close_socket(fd);
            err_out =
                "Falha em bind/listen(" + h + ":" + std::to_string(port) + ").";
            return -1;
        }
        return fd;
    }

    socket_t connect_tcp_from_source(
        std::string_view dst_host,
        uint16_t dst_port,
        std::string_view src_host,
        uint16_t src_port,
        int timeout_ms,
        std::string& err_out
    ) {
        if (src_port == 0u)
            return connect_tcp(dst_host, dst_port, timeout_ms, err_out);

        socket_t fd = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (fd < 0) {
            err_out = "Falha ao criar socket TCP cliente.";
            return -1;
        }
        int opt = 1;
        ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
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
        if (::bind(fd, (sockaddr*)&src_addr, (socklen_t)sizeof(src_addr))
            != 0) {
            close_socket(fd);
            err_out = "Falha em bind origem " + src_ip + ":"
                      + std::to_string(src_port);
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
        if (::connect(fd, (sockaddr*)&dst_addr, (socklen_t)sizeof(dst_addr))
            != 0) {
            close_socket(fd);
            err_out = "Falha ao conectar em " + dst_ip + ":"
                      + std::to_string(dst_port);
            return -1;
        }
        set_nodelay(fd);
        (void)timeout_ms;
        return fd;
    }

    int poll_readable(socket_t fd, int timeout_ms) noexcept {
        pollfd pfd{fd, POLLIN, 0};
        int rc = ::poll(&pfd, 1, timeout_ms);
        if (rc < 0) return (errno == EINTR) ? 0 : -1;
        if (rc == 0) return 0;
        if (pfd.revents & (POLLERR | POLLNVAL)) return -1;
        return (pfd.revents & (POLLIN | POLLHUP)) ? 1 : 0;
    }

    bool send_all(socket_t fd, const uint8_t* data, size_t len) noexcept {
        size_t off = 0;
        while (off < len) {
            ssize_t n = ::send(fd, data + off, len - off, 0);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) return false;
            off += (size_t)(n);
        }
        return true;
    }

    bool recv_exact(socket_t fd, uint8_t* out, size_t len) noexcept {
        size_t off = 0;
        while (off < len) {
            ssize_t n = ::recv(fd, out + off, len - off, 0);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) return false;
            off += (size_t)(n);
        }
        return true;
    }

    int64_t recv_some(socket_t fd, uint8_t* out, size_t max_len) noexcept {
        ssize_t n = 0;
        do {
            n = ::recv(fd, out, max_len, 0);
        } while (n < 0 && errno == EINTR);
        return (int64_t)(n);
    }
}  // namespace erim::net
