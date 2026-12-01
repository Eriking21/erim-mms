#include "net_socket.hpp"

#include <cstring>

namespace erim::net
{
    bool init_network() {
        WSADATA wsa{};
        return WSAStartup(MAKEWORD(2, 2), &wsa) == 0;
    }

    void shutdown_network() {
        WSACleanup();
    }

    socket_t create_listen_socket(uint16_t port, std::string& err_out) {
        // Try dual-stack IPv6 first so both [::1] and 127.0.0.1 / IPv4 clients work seamlessly
        socket_t s = ::socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP);
        if (s != INVALID_SOCKET) {
            int opt = 1;
            ::setsockopt(s, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&opt), sizeof(opt));
            DWORD v6only = 0;
            ::setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, reinterpret_cast<const char*>(&v6only), sizeof(v6only));

            sockaddr_in6 addr6{};
            addr6.sin6_family = AF_INET6;
            addr6.sin6_addr   = in6addr_any;
            addr6.sin6_port   = htons(port);
            if (::bind(s, reinterpret_cast<sockaddr*>(&addr6), sizeof(addr6)) == 0
                && ::listen(s, SOMAXCONN) == 0)
            {
                return s;
            }
            int err = WSAGetLastError();
            ::closesocket(s);
            if (err == WSAEADDRINUSE || err == WSAEACCES) {
                err_out = "Porta " + std::to_string(port) + " indisponivel (WSA " + std::to_string(err) + ")";
                return INVALID_SOCKET;
            }
        }

        // Fallback to IPv4-only
        s = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (s == INVALID_SOCKET) {
            err_out = "Falha ao criar socket TCP (WSA " + std::to_string(WSAGetLastError()) + ")";
            return INVALID_SOCKET;
        }
        int opt = 1;
        ::setsockopt(s, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&opt), sizeof(opt));

        sockaddr_in addr4{};
        addr4.sin_family      = AF_INET;
        addr4.sin_addr.s_addr = htonl(INADDR_ANY);
        addr4.sin_port        = htons(port);
        if (::bind(s, reinterpret_cast<sockaddr*>(&addr4), sizeof(addr4)) != 0) {
            err_out = "Falha ao vincular porta " + std::to_string(port)
                    + " (WSA " + std::to_string(WSAGetLastError()) + ")";
            ::closesocket(s);
            return INVALID_SOCKET;
        }
        if (::listen(s, SOMAXCONN) != 0) {
            err_out = "Falha em listen() (WSA " + std::to_string(WSAGetLastError()) + ")";
            ::closesocket(s);
            return INVALID_SOCKET;
        }
        return s;
    }

    socket_t accept_client(socket_t listen_fd, std::string& peer_ip, uint16_t& peer_port) {
        sockaddr_storage ss{};
        int              len = sizeof(ss);
        socket_t         c   = ::accept(listen_fd, reinterpret_cast<sockaddr*>(&ss), &len);
        if (c == INVALID_SOCKET) return INVALID_SOCKET;

        char buf[INET6_ADDRSTRLEN]{};
        if (ss.ss_family == AF_INET) {
            auto* a = reinterpret_cast<sockaddr_in*>(&ss);
            ::inet_ntop(AF_INET, &a->sin_addr, buf, sizeof(buf));
            peer_ip   = buf;
            peer_port = ntohs(a->sin_port);
        }
        else if (ss.ss_family == AF_INET6) {
            auto* a = reinterpret_cast<sockaddr_in6*>(&ss);
            ::inet_ntop(AF_INET6, &a->sin6_addr, buf, sizeof(buf));
            peer_ip = buf;
            if (peer_ip.rfind("::ffff:", 0) == 0) peer_ip.erase(0, 7);
            peer_port = ntohs(a->sin6_port);
        }
        set_nodelay(c);
        set_keepalive(c);
        return c;
    }

    socket_t connect_tcp(std::string_view host, uint16_t port, int timeout_ms, std::string& err_out) {
        addrinfo hints{};
        hints.ai_family   = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        hints.ai_protocol = IPPROTO_TCP;

        std::string host_s(host);
        std::string port_s = std::to_string(port);
        addrinfo*   res    = nullptr;
        int         rc     = ::getaddrinfo(host_s.c_str(), port_s.c_str(), &hints, &res);
        if (rc != 0 || !res) {
            err_out = "Falha ao resolver endereco '" + host_s + "' (code " + std::to_string(rc) + ")";
            return INVALID_SOCKET;
        }

        socket_t s        = INVALID_SOCKET;
        int      last_err = 0;
        for (addrinfo* p = res; p != nullptr; p = p->ai_next) {
            s = ::socket(p->ai_family, p->ai_socktype, p->ai_protocol);
            if (s == INVALID_SOCKET) continue;

            u_long nonblock = 1;
            ::ioctlsocket(s, FIONBIO, &nonblock);
            int cr = ::connect(s, p->ai_addr, static_cast<int>(p->ai_addrlen));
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
                        ::getsockopt(s, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&so_err), &slen);
                        if (so_err == 0) cr = 0;
                        else last_err = so_err;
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
                break;
            }
            ::closesocket(s);
            s = INVALID_SOCKET;
        }
        ::freeaddrinfo(res);

        if (s == INVALID_SOCKET) {
            err_out = "Falha ao conectar em " + host_s + ":" + port_s
                    + " (WSA " + std::to_string(last_err) + ")";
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
        DWORD tv = static_cast<DWORD>(timeout_ms < 0 ? 0 : timeout_ms);
        return ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv)) == 0;
    }

    bool set_nodelay(socket_t fd) noexcept {
        int opt = 1;
        return ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&opt), sizeof(opt)) == 0;
    }

    bool set_keepalive(socket_t fd) noexcept {
        int opt = 1;
        return ::setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, reinterpret_cast<const char*>(&opt), sizeof(opt)) == 0;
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
            int chunk = static_cast<int>((len - off) > 65536u ? 65536u : (len - off));
            int n     = ::send(fd, reinterpret_cast<const char*>(data + off), chunk, 0);
            if (n <= 0) return false;
            off += static_cast<size_t>(n);
        }
        return true;
    }

    bool recv_exact(socket_t fd, uint8_t* out, size_t len) noexcept {
        size_t off = 0;
        while (off < len) {
            int chunk = static_cast<int>((len - off) > 65536u ? 65536u : (len - off));
            int n     = ::recv(fd, reinterpret_cast<char*>(out + off), chunk, 0);
            if (n <= 0) return false;
            off += static_cast<size_t>(n);
        }
        return true;
    }

    int64_t recv_some(socket_t fd, uint8_t* out, size_t max_len) noexcept {
        int chunk = static_cast<int>(max_len > 65536u ? 65536u : max_len);
        return static_cast<int64_t>(::recv(fd, reinterpret_cast<char*>(out), chunk, 0));
    }
} // namespace erim::net
