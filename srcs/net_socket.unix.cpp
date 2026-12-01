#include "net_socket.hpp"

#include <cerrno>
#include <csignal>
#include <cstring>
#include <fcntl.h>

namespace erim::net
{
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
            if (::bind(s, reinterpret_cast<sockaddr*>(&addr6), sizeof(addr6)) == 0
                && ::listen(s, SOMAXCONN) == 0)
            {
                return s;
            }
            int err = errno;
            ::close(s);
            if (err == EADDRINUSE || err == EACCES) {
                err_out = "Porta " + std::to_string(port) + " indisponivel (" + std::strerror(err) + ")";
                return -1;
            }
        }

        s = ::socket(AF_INET, SOCK_STREAM, 0);
        if (s < 0) {
            err_out = std::string("Falha ao criar socket TCP: ") + std::strerror(errno);
            return -1;
        }
        int opt = 1;
        ::setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

        sockaddr_in addr4{};
        addr4.sin_family      = AF_INET;
        addr4.sin_addr.s_addr = htonl(INADDR_ANY);
        addr4.sin_port        = htons(port);
        if (::bind(s, reinterpret_cast<sockaddr*>(&addr4), sizeof(addr4)) != 0
            || ::listen(s, SOMAXCONN) != 0)
        {
            err_out = "Falha na porta " + std::to_string(port) + ": " + std::strerror(errno);
            ::close(s);
            return -1;
        }
        return s;
    }

    socket_t accept_client(socket_t listen_fd, std::string& peer_ip, uint16_t& peer_port) {
        sockaddr_storage ss{};
        socklen_t        len = sizeof(ss);
        socket_t         c   = ::accept(listen_fd, reinterpret_cast<sockaddr*>(&ss), &len);
        if (c < 0) return -1;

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

        std::string host_s(host);
        std::string port_s = std::to_string(port);
        addrinfo*   res    = nullptr;
        int         rc     = ::getaddrinfo(host_s.c_str(), port_s.c_str(), &hints, &res);
        if (rc != 0 || !res) {
            err_out = "Falha ao resolver endereco '" + host_s + "': " + ::gai_strerror(rc);
            return -1;
        }

        socket_t s        = -1;
        int      last_err = 0;
        for (addrinfo* p = res; p != nullptr; p = p->ai_next) {
            s = ::socket(p->ai_family, p->ai_socktype, p->ai_protocol);
            if (s < 0) continue;

            int flags = ::fcntl(s, F_GETFL, 0);
            ::fcntl(s, F_SETFL, flags | O_NONBLOCK);
            int cr = ::connect(s, p->ai_addr, p->ai_addrlen);
            if (cr != 0 && errno == EINPROGRESS) {
                pollfd pfd{s, POLLOUT, 0};
                int    pr = ::poll(&pfd, 1, timeout_ms);
                if (pr > 0 && (pfd.revents & POLLOUT)) {
                    int       so_err = 0;
                    socklen_t slen   = sizeof(so_err);
                    ::getsockopt(s, SOL_SOCKET, SO_ERROR, &so_err, &slen);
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
                ::fcntl(s, F_SETFL, flags);
                set_nodelay(s);
                set_keepalive(s);
                break;
            }
            ::close(s);
            s = -1;
        }
        ::freeaddrinfo(res);

        if (s < 0) {
            err_out = "Falha ao conectar em " + host_s + ":" + port_s + ": " + std::strerror(last_err);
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
        return ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &opt, sizeof(opt)) == 0;
    }

    bool set_keepalive(socket_t fd) noexcept {
        int opt = 1;
        return ::setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &opt, sizeof(opt)) == 0;
    }

    int poll_readable(socket_t fd, int timeout_ms) noexcept {
        pollfd pfd{fd, POLLIN, 0};
        int    rc = ::poll(&pfd, 1, timeout_ms);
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
            off += static_cast<size_t>(n);
        }
        return true;
    }

    bool recv_exact(socket_t fd, uint8_t* out, size_t len) noexcept {
        size_t off = 0;
        while (off < len) {
            ssize_t n = ::recv(fd, out + off, len - off, 0);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) return false;
            off += static_cast<size_t>(n);
        }
        return true;
    }

    int64_t recv_some(socket_t fd, uint8_t* out, size_t max_len) noexcept {
        ssize_t n = 0;
        do {
            n = ::recv(fd, out, max_len, 0);
        } while (n < 0 && errno == EINTR);
        return static_cast<int64_t>(n);
    }
} // namespace erim::net
