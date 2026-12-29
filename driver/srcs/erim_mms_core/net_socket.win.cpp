#include "net_socket.hpp"

#include <atomic>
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
        in6_addr a6{};
        return ::inet_pton(AF_INET6, buf, &a6) == 1;
    }

    void set_hostname_resolver(HostnameResolverFn fn) noexcept {
        g_hostname_resolver.store(fn, std::memory_order_release);
    }
    bool init_network() {
        WSADATA wsa{};
        return WSAStartup(MAKEWORD(2, 2), &wsa) == 0;
    }

    void shutdown_network() { WSACleanup(); }

    socket_t create_listen_socket(uint16_t port, std::string& err_out) {
        // Try dual-stack IPv6 first so both [::1] and 127.0.0.1 / IPv4 clients work seamlessly
        socket_t s = ::socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP);
        if (s != INVALID_SOCKET) {
            int opt = 1;
            ::setsockopt(
                s, SOL_SOCKET, SO_REUSEADDR, (const char*)(&opt), sizeof(opt)
            );
            DWORD v6only = 0;
            ::setsockopt(
                s, IPPROTO_IPV6, IPV6_V6ONLY, (const char*)(&v6only),
                sizeof(v6only)
            );

            sockaddr_in6 addr6{};
            addr6.sin6_family = AF_INET6;
            addr6.sin6_addr   = in6addr_any;
            addr6.sin6_port   = htons(port);
            if (::bind(s, (sockaddr*)(&addr6), sizeof(addr6)) == 0
                && ::listen(s, SOMAXCONN) == 0) {
                return s;
            }
            int err = WSAGetLastError();
            ::closesocket(s);
            if (err == WSAEADDRINUSE || err == WSAEACCES) {
                err_out = "Porta " + std::to_string(port)
                          + " indisponivel (WSA " + std::to_string(err) + ")";
                return INVALID_SOCKET;
            }
        }

        // Fallback to IPv4-only
        s = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (s == INVALID_SOCKET) {
            err_out = "Falha ao criar socket TCP (WSA "
                      + std::to_string(WSAGetLastError()) + ")";
            return INVALID_SOCKET;
        }
        int opt = 1;
        ::setsockopt(
            s, SOL_SOCKET, SO_REUSEADDR, (const char*)(&opt), sizeof(opt)
        );

        sockaddr_in addr4{};
        addr4.sin_family      = AF_INET;
        addr4.sin_addr.s_addr = htonl(INADDR_ANY);
        addr4.sin_port        = htons(port);
        if (::bind(s, (sockaddr*)(&addr4), sizeof(addr4)) != 0) {
            err_out = "Falha ao vincular porta " + std::to_string(port)
                      + " (WSA " + std::to_string(WSAGetLastError()) + ")";
            ::closesocket(s);
            return INVALID_SOCKET;
        }
        if (::listen(s, SOMAXCONN) != 0) {
            err_out = "Falha em listen() (WSA "
                      + std::to_string(WSAGetLastError()) + ")";
            ::closesocket(s);
            return INVALID_SOCKET;
        }
        return s;
    }

    socket_t accept_client(
        socket_t listen_fd, std::string& peer_ip, uint16_t& peer_port
    ) {
        sockaddr_storage ss{};
        int len    = sizeof(ss);
        socket_t c = ::accept(listen_fd, (sockaddr*)(&ss), &len);
        if (c == INVALID_SOCKET) return INVALID_SOCKET;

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
                               int addrlen) -> socket_t {
            socket_t s = ::socket(family, socktype, protocol);
            if (s == INVALID_SOCKET) return INVALID_SOCKET;

            u_long nonblock = 1;
            ::ioctlsocket(s, FIONBIO, &nonblock);
            int cr = ::connect(s, addr, addrlen);
            if (cr != 0) {
                int we = WSAGetLastError();
                if (we == WSAEWOULDBLOCK || we == WSAEINPROGRESS) {
                    WSAPOLLFD pfd{};
                    pfd.fd     = s;
                    pfd.events = POLLOUT;
                    int pr     = ::WSAPoll(&pfd, 1, timeout_ms);
                    if (pr > 0 && (pfd.revents & POLLOUT)) {
                        int so_err = 0;
                        int slen   = sizeof(so_err);
                        ::getsockopt(
                            s, SOL_SOCKET, SO_ERROR, (char*)(&so_err), &slen
                        );
                        if (so_err == 0)
                            cr = 0;
                        else
                            last_err = so_err;
                    }
                    else {
                        last_err = WSAETIMEDOUT;
                    }
                }
                else {
                    last_err = we;
                }
            }
            if (cr == 0) {
                nonblock = 0;
                ::ioctlsocket(s, FIONBIO, &nonblock);
                set_nodelay(s);
                set_keepalive(s);
                return s;
            }
            ::closesocket(s);
            return INVALID_SOCKET;
        };

        // Fast-path for numeric IPv4 / IPv6 literals: avoid blocking DNS
        sockaddr_in addr4{};
        if (::inet_pton(AF_INET, host_s.c_str(), &addr4.sin_addr) == 1) {
            addr4.sin_family = AF_INET;
            addr4.sin_port   = htons(port);
            socket_t s       = try_connect(
                AF_INET, SOCK_STREAM, IPPROTO_TCP, (const sockaddr*)(&addr4),
                (int)sizeof(addr4)
            );
            if (s == INVALID_SOCKET) {
                err_out = "Falha ao conectar em " + host_s + ":" + port_s
                          + " (WSA " + std::to_string(last_err) + ")";
            }
            return s;
        }
        sockaddr_in6 addr6{};
        if (::inet_pton(AF_INET6, host_s.c_str(), &addr6.sin6_addr) == 1) {
            addr6.sin6_family = AF_INET6;
            addr6.sin6_port   = htons(port);
            socket_t s        = try_connect(
                AF_INET6, SOCK_STREAM, IPPROTO_TCP, (const sockaddr*)(&addr6),
                (int)sizeof(addr6)
            );
            if (s == INVALID_SOCKET) {
                err_out = "Falha ao conectar em " + host_s + ":" + port_s
                          + " (WSA " + std::to_string(last_err) + ")";
            }
            return s;
        }

        HostnameResolverFn resolver =
            g_hostname_resolver.load(std::memory_order_acquire);
        if (!resolver) {
            err_out = "Falha ao resolver endereco '" + host_s
                      + "' (use IP literal ou carregue o driver dns.dll)";
            return INVALID_SOCKET;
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
            return INVALID_SOCKET;
        }

        socket_t s = INVALID_SOCKET;
        if (is_ipv6) {
            std::memcpy(&addr6.sin6_addr, resolved_addr, 16u);
            addr6.sin6_family = AF_INET6;
            addr6.sin6_port   = htons(port);
            s                 = try_connect(
                AF_INET6, SOCK_STREAM, IPPROTO_TCP, (const sockaddr*)(&addr6),
                (int)sizeof(addr6)
            );
        }
        else {
            std::memcpy(&addr4.sin_addr, resolved_addr, 4u);
            addr4.sin_family = AF_INET;
            addr4.sin_port   = htons(port);
            s                = try_connect(
                AF_INET, SOCK_STREAM, IPPROTO_TCP, (const sockaddr*)(&addr4),
                (int)sizeof(addr4)
            );
        }

        if (s == INVALID_SOCKET) {
            err_out = "Falha ao conectar em " + host_s + ":" + port_s + " (WSA "
                      + std::to_string(last_err) + ")";
        }
        return s;
    }

    void close_socket(socket_t& fd) noexcept {
        if (fd != INVALID_SOCKET) {
            ::closesocket(fd);
            fd = INVALID_SOCKET;
        }
    }

    bool set_recv_timeout(socket_t fd, int timeout_ms) noexcept {
        DWORD tv = (DWORD)(timeout_ms < 0 ? 0 : timeout_ms);
        return ::setsockopt(
                   fd, SOL_SOCKET, SO_RCVTIMEO, (const char*)(&tv), sizeof(tv)
               )
               == 0;
    }

    bool set_nodelay(socket_t fd) noexcept {
        int opt = 1;
        return ::setsockopt(
                   fd, IPPROTO_TCP, TCP_NODELAY, (const char*)(&opt),
                   sizeof(opt)
               )
               == 0;
    }

    bool set_keepalive(socket_t fd) noexcept {
        int opt = 1;
        return ::setsockopt(
                   fd, SOL_SOCKET, SO_KEEPALIVE, (const char*)&opt, sizeof(opt)
               )
               == 0;
    }

    bool set_linger_reset(socket_t fd) noexcept {
        if (fd == INVALID_SOCKET) return false;
        linger lg{};
        lg.l_onoff  = 1;
        lg.l_linger = 0;
        return ::setsockopt(
                   fd, SOL_SOCKET, SO_LINGER, (const char*)&lg, sizeof(lg)
               )
               == 0;
    }

    socket_t create_listen_socket_on_ip(
        std::string_view host, uint16_t port, std::string& err_out
    ) {
        if (host.empty() || host == "0.0.0.0" || host == "*")
            return create_listen_socket(port, err_out);
        const std::string h(host);
        socket_t fd = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (fd == INVALID_SOCKET) {
            err_out = "Falha ao criar socket TCP IPv4.";
            return INVALID_SOCKET;
        }
        int opt = 1;
        ::setsockopt(
            fd, SOL_SOCKET, SO_REUSEADDR, (const char*)&opt, sizeof(opt)
        );
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port   = htons(port);
        if (::inet_pton(AF_INET, h.c_str(), &addr.sin_addr) != 1) {
            close_socket(fd);
            err_out = "IP invalido para listen: " + h;
            return INVALID_SOCKET;
        }
        if (::bind(fd, (sockaddr*)&addr, (int)sizeof(addr)) != 0
            || ::listen(fd, 8) != 0) {
            close_socket(fd);
            err_out =
                "Falha em bind/listen(" + h + ":" + std::to_string(port) + ").";
            return INVALID_SOCKET;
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
        if (fd == INVALID_SOCKET) {
            err_out = "Falha ao criar socket TCP cliente.";
            return INVALID_SOCKET;
        }
        int opt = 1;
        ::setsockopt(
            fd, SOL_SOCKET, SO_REUSEADDR, (const char*)&opt, sizeof(opt)
        );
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
            return INVALID_SOCKET;
        }
        if (::bind(fd, (sockaddr*)&src_addr, (int)sizeof(src_addr)) != 0) {
            close_socket(fd);
            err_out = "Falha em bind origem " + src_ip + ":"
                      + std::to_string(src_port);
            return INVALID_SOCKET;
        }
        sockaddr_in dst_addr{};
        dst_addr.sin_family = AF_INET;
        dst_addr.sin_port   = htons(dst_port);
        std::string dst_ip(dst_host);
        if (dst_ip == "0.0.0.0" || dst_ip == "*") dst_ip = "127.0.0.1";
        if (::inet_pton(AF_INET, dst_ip.c_str(), &dst_addr.sin_addr) != 1) {
            close_socket(fd);
            err_out = "IP destino invalido: " + dst_ip;
            return INVALID_SOCKET;
        }
        if (::connect(fd, (sockaddr*)&dst_addr, (int)sizeof(dst_addr)) != 0) {
            close_socket(fd);
            err_out = "Falha ao conectar em " + dst_ip + ":"
                      + std::to_string(dst_port);
            return INVALID_SOCKET;
        }
        set_nodelay(fd);
        (void)timeout_ms;
        return fd;
    }

    int poll_readable(socket_t fd, int timeout_ms) noexcept {
        WSAPOLLFD pfd{};
        pfd.fd     = fd;
        pfd.events = POLLIN;
        int rc     = ::WSAPoll(&pfd, 1, timeout_ms);
        if (rc < 0) return -1;
        if (rc == 0) return 0;
        if (pfd.revents & (POLLERR | POLLNVAL)) return -1;
        return (pfd.revents & (POLLIN | POLLHUP)) ? 1 : 0;
    }

    bool send_all(socket_t fd, const uint8_t* data, size_t len) noexcept {
        size_t off = 0;
        while (off < len) {
            int chunk = (int)((len - off) > 65536u ? 65536u : (len - off));
            int n     = ::send(fd, (const char*)(data + off), chunk, 0);
            if (n <= 0) return false;
            off += (size_t)(n);
        }
        return true;
    }

    bool recv_exact(socket_t fd, uint8_t* out, size_t len) noexcept {
        size_t off = 0;
        while (off < len) {
            int chunk = (int)((len - off) > 65536u ? 65536u : (len - off));
            int n     = ::recv(fd, (char*)(out + off), chunk, 0);
            if (n <= 0) return false;
            off += (size_t)(n);
        }
        return true;
    }

    int64_t recv_some(socket_t fd, uint8_t* out, size_t max_len) noexcept {
        int chunk = (int)(max_len > 65536u ? 65536u : max_len);
        return (int64_t)(::recv(fd, (char*)(out), chunk, 0));
    }
}  // namespace erim::net
