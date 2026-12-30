#include "tls_transport.hpp"

// Fail-closed RTOS stub: use erim-tls (mms_tls_bridge.hpp / TlsEngine) for IEC 62351-3.
namespace erim::tls
{
    struct TlsNativeContext {
        int unused{0};
    };

    struct TlsNativeConn {
        erim::net::socket_t sock{erim::net::kInvalidSocket};
        bool verify_peer{true};
    };

    TlsServerContext::TlsServerContext()
        : m_ctx(std::make_unique<TlsNativeContext>()) {}

    TlsServerContext::~TlsServerContext() = default;

    bool TlsServerContext::initialize(std::string& error_out) {
        error_out = "Legacy MMS TLS backend disabled on RTOS; use erim-tls";
        return false;
    }

    bool TlsServerContext::is_ready() const noexcept { return false; }

    TlsNativeContext* TlsServerContext::native_handle() noexcept {
        return m_ctx.get();
    }

    TlsConnection::TlsConnection(TlsServerContext&, erim::net::socket_t sock)
        : m_conn(std::make_unique<TlsNativeConn>()) {
        m_conn->sock = sock;
    }

    TlsConnection::TlsConnection(erim::net::socket_t sock, bool verify_peer)
        : m_conn(std::make_unique<TlsNativeConn>()) {
        m_conn->sock        = sock;
        m_conn->verify_peer = verify_peer;
    }

    TlsConnection::~TlsConnection() = default;

    bool TlsConnection::handshake_server(std::string& error_out) {
        error_out = "Legacy MMS TLS backend disabled on RTOS; use erim-tls";
        return false;
    }

    bool TlsConnection::handshake_client(
        std::string_view, std::string& error_out
    ) {
        error_out = "Legacy MMS TLS backend disabled on RTOS; use erim-tls";
        return false;
    }

    bool TlsConnection::send_all(const uint8_t*, size_t) { return false; }

    bool TlsConnection::recv_exact(uint8_t*, size_t) { return false; }

    int64_t TlsConnection::recv_some(uint8_t*, size_t) { return -1; }

    bool TlsConnection::has_buffered_data() const noexcept { return false; }

    void TlsConnection::shutdown() {}
}  // namespace erim::tls
