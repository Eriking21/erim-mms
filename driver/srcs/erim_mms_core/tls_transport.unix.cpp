#include "tls_transport.hpp"

#if defined(ERIM_HAS_OPENSSL)
#    include <openssl/err.h>
#    include <openssl/evp.h>
#    include <openssl/rsa.h>
#    include <openssl/ssl.h>
#    include <openssl/x509.h>
#    include <openssl/x509v3.h>
#endif

namespace erim::tls
{
    struct TlsNativeContext {
#if defined(ERIM_HAS_OPENSSL)
        SSL_CTX* ctx{nullptr};
#else
        void* dummy{nullptr};
#endif
    };

    struct TlsNativeConn {
#if defined(ERIM_HAS_OPENSSL)
        SSL_CTX* owned_ctx{nullptr};
        SSL* ssl{nullptr};
#else
        void* dummy{nullptr};
#endif
        erim::net::socket_t sock{erim::net::kInvalidSocket};
        bool verify_peer{true};
    };

    TlsServerContext::TlsServerContext()
        : m_ctx(std::make_unique<TlsNativeContext>()) {}

    TlsServerContext::~TlsServerContext() {
#if defined(ERIM_HAS_OPENSSL)
        if (m_ctx && m_ctx->ctx) {
            SSL_CTX_free(m_ctx->ctx);
            m_ctx->ctx = nullptr;
        }
#endif
    }

    bool TlsServerContext::initialize(std::string& error_out) {
#if defined(ERIM_HAS_OPENSSL)
        if (m_ctx->ctx) return true;
        m_ctx->ctx = SSL_CTX_new(TLS_server_method());
        if (!m_ctx->ctx) {
            error_out = "SSL_CTX_new failed";
            return false;
        }
        EVP_PKEY* pkey = EVP_RSA_gen(2048);
        X509* x509     = X509_new();
        if (!pkey || !x509) {
            if (pkey) EVP_PKEY_free(pkey);
            if (x509) X509_free(x509);
            error_out = "Failed to generate RSA key/X509";
            return false;
        }
        ASN1_INTEGER_set(X509_get_serialNumber(x509), 1);
        X509_gmtime_adj(X509_get_notBefore(x509), 0);
        X509_gmtime_adj(X509_get_notAfter(x509), 315360000L);
        X509_set_pubkey(x509, pkey);
        X509_NAME* name = X509_get_subject_name(x509);
        X509_NAME_add_entry_by_txt(
            name, "CN", MBSTRING_ASC, (const unsigned char*)("erim-mms"), -1,
            -1, 0
        );
        X509_set_issuer_name(x509, name);
        X509_sign(x509, pkey, EVP_sha256());

        bool ok = (SSL_CTX_use_certificate(m_ctx->ctx, x509) == 1)
                  && (SSL_CTX_use_PrivateKey(m_ctx->ctx, pkey) == 1);
        X509_free(x509);
        EVP_PKEY_free(pkey);
        if (!ok) {
            SSL_CTX_free(m_ctx->ctx);
            m_ctx->ctx = nullptr;
            error_out  = "Failed to configure OpenSSL self-signed cert";
            return false;
        }
        return true;
#else
        error_out = "OpenSSL nao encontrado na compilacao Unix";
        return false;
#endif
    }

    bool TlsServerContext::is_ready() const noexcept {
#if defined(ERIM_HAS_OPENSSL)
        return m_ctx && m_ctx->ctx != nullptr;
#else
        return false;
#endif
    }

    TlsNativeContext* TlsServerContext::native_handle() noexcept {
        return m_ctx.get();
    }

    TlsConnection::TlsConnection(
        TlsServerContext& ctx, erim::net::socket_t sock
    )
        : m_conn(std::make_unique<TlsNativeConn>()) {
        m_conn->sock = sock;
#if defined(ERIM_HAS_OPENSSL)
        if (ctx.native_handle() && ctx.native_handle()->ctx) {
            m_conn->ssl = SSL_new(ctx.native_handle()->ctx);
            if (m_conn->ssl) SSL_set_fd(m_conn->ssl, sock);
        }
#else
        (void)ctx;
#endif
    }

    TlsConnection::TlsConnection(erim::net::socket_t sock, bool verify_peer)
        : m_conn(std::make_unique<TlsNativeConn>()) {
        m_conn->sock        = sock;
        m_conn->verify_peer = verify_peer;
#if defined(ERIM_HAS_OPENSSL)
        m_conn->owned_ctx = SSL_CTX_new(TLS_client_method());
        if (m_conn->owned_ctx) {
            if (verify_peer) {
                SSL_CTX_set_default_verify_paths(m_conn->owned_ctx);
                SSL_CTX_set_verify(m_conn->owned_ctx, SSL_VERIFY_PEER, nullptr);
            }
            else {
                SSL_CTX_set_verify(m_conn->owned_ctx, SSL_VERIFY_NONE, nullptr);  // erim:allow-check (explicit verify_peer=false opt-out)
            }
            m_conn->ssl = SSL_new(m_conn->owned_ctx);
            if (m_conn->ssl) SSL_set_fd(m_conn->ssl, sock);
        }
#endif
    }

    TlsConnection::~TlsConnection() {
#if defined(ERIM_HAS_OPENSSL)
        if (m_conn) {
            if (m_conn->ssl) SSL_free(m_conn->ssl);
            if (m_conn->owned_ctx) SSL_CTX_free(m_conn->owned_ctx);
        }
#endif
    }

    bool TlsConnection::handshake_server(std::string& error_out) {
#if defined(ERIM_HAS_OPENSSL)
        if (!m_conn || !m_conn->ssl) {
            error_out = "SSL object not initialized";
            return false;
        }
        if (SSL_accept(m_conn->ssl) != 1) {
            error_out = "SSL_accept failed";
            return false;
        }
        return true;
#else
        error_out = "OpenSSL indisponivel";
        return false;
#endif
    }

    bool TlsConnection::handshake_client(
        std::string_view server_host, std::string& error_out
    ) {
#if defined(ERIM_HAS_OPENSSL)
        if (!m_conn || !m_conn->ssl) {
            error_out = "SSL client object not initialized";
            return false;
        }
        if (!server_host.empty()) {
            std::string h(server_host);
            SSL_set_tlsext_host_name(m_conn->ssl, h.c_str());
            if (m_conn->verify_peer) {
                X509_VERIFY_PARAM* param = SSL_get0_param(m_conn->ssl);
                if (!param) {
                    error_out = "SSL_get0_param failed";
                    return false;
                }
                if (X509_VERIFY_PARAM_set1_ip_asc(param, h.c_str()) != 1
                    && X509_VERIFY_PARAM_set1_host(
                           param, h.c_str(), h.size()
                       )
                           != 1) {
                    error_out = "Failed to set TLS verification hostname";
                    return false;
                }
            }
        }
        if (SSL_connect(m_conn->ssl) != 1) {
            error_out = "SSL_connect failed";
            return false;
        }
        return true;
#else
        (void)server_host;
        error_out = "OpenSSL indisponivel";
        return false;
#endif
    }

    bool TlsConnection::send_all(const uint8_t* data, size_t len) {
#if defined(ERIM_HAS_OPENSSL)
        if (!m_conn || !m_conn->ssl) return false;
        size_t off = 0;
        while (off < len) {
            int n = SSL_write(m_conn->ssl, data + off, (int)(len - off));
            if (n <= 0) return false;
            off += (size_t)(n);
        }
        return true;
#else
        (void)data;
        (void)len;
        return false;
#endif
    }

    int64_t TlsConnection::recv_some(uint8_t* out, size_t max_len) {
#if defined(ERIM_HAS_OPENSSL)
        if (!m_conn || !m_conn->ssl) return -1;
        return (int64_t)(SSL_read(m_conn->ssl, out, (int)(max_len)));
#else
        (void)out;
        (void)max_len;
        return -1;
#endif
    }

    bool TlsConnection::recv_exact(uint8_t* out, size_t len) {
        size_t off = 0;
        while (off < len) {
            int64_t n = recv_some(out + off, len - off);
            if (n <= 0) return false;
            off += (size_t)(n);
        }
        return true;
    }

    bool TlsConnection::has_buffered_data() const noexcept {
#if defined(ERIM_HAS_OPENSSL)
        return m_conn && m_conn->ssl && SSL_pending(m_conn->ssl) > 0;
#else
        return false;
#endif
    }

    void TlsConnection::shutdown() {
#if defined(ERIM_HAS_OPENSSL)
        if (m_conn && m_conn->ssl) SSL_shutdown(m_conn->ssl);
#endif
    }
}  // namespace erim::tls
