#pragma once

#if defined(_WIN32)
#include "tls_transport.win.hpp"
#else
#include "tls_transport.unix.hpp"
#endif

#include "net_socket.hpp"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>

namespace erim::tls
{
    struct TlsNativeContext;
    struct TlsNativeConn;

    class TlsServerContext {
       public:
        TlsServerContext();
        ~TlsServerContext();
        TlsServerContext(const TlsServerContext&)            = delete;
        TlsServerContext& operator=(const TlsServerContext&) = delete;

        bool              initialize(std::string& error_out);
        bool              is_ready() const noexcept;
        TlsNativeContext* native_handle() noexcept;

       private:
        std::unique_ptr<TlsNativeContext> m_ctx;
    };

    class TlsConnection {
       public:
        // Server-side TLS connection
        TlsConnection(TlsServerContext& ctx, erim::net::socket_t sock);
        // Client-side TLS connection
        explicit TlsConnection(erim::net::socket_t sock);
        ~TlsConnection();
        TlsConnection(const TlsConnection&)            = delete;
        TlsConnection& operator=(const TlsConnection&) = delete;

        bool    handshake_server(std::string& error_out);
        bool    handshake_client(std::string_view server_host, std::string& error_out);
        bool    send_all(const uint8_t* data, size_t len);
        bool    recv_exact(uint8_t* out, size_t len);
        int64_t recv_some(uint8_t* out, size_t max_len);
        bool    has_buffered_data() const noexcept;
        void    shutdown();

       private:
        std::unique_ptr<TlsNativeConn> m_conn;
    };
} // namespace erim::tls
