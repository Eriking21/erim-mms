#include "tls_transport.hpp"

#include <windows.h>
#include <wincrypt.h>
#include <ncrypt.h>
#include <schannel.h>
#include <security.h>

#include <algorithm>
#include <cstring>
#include <sstream>
#include <vector>

namespace erim::tls
{
    struct TlsNativeContext {
        NCRYPT_PROV_HANDLE h_prov{0};
        NCRYPT_KEY_HANDLE h_key{0};
        PCCERT_CONTEXT cert{nullptr};
        CredHandle cred{};
        bool cred_valid{false};
    };

    struct TlsNativeConn {
        TlsNativeContext* server_ctx{nullptr};
        CredHandle client_cred{};
        bool client_cred_valid{false};
        bool is_client{false};
        bool verify_peer{true};
        erim::net::socket_t sock{erim::net::kInvalidSocket};
        CtxtHandle h_ctxt{};
        bool ctxt_valid{false};
        SecPkgContext_StreamSizes sizes{};
        std::vector<uint8_t> enc_buf;
        std::vector<uint8_t> dec_buf;
    };

    namespace
    {
        std::string hex_status(SECURITY_STATUS st) {
            std::ostringstream oss;
            oss << "0x" << std::hex << (unsigned long)(st);
            return oss.str();
        }

        std::wstring utf8_to_wide(std::string_view s) {
            if (s.empty()) return {};
            int n = MultiByteToWideChar(
                CP_UTF8, 0, s.data(), (int)(s.size()), nullptr, 0
            );
            if (n <= 0) return {};
            std::wstring out((size_t)(n), L'\0');
            MultiByteToWideChar(
                CP_UTF8, 0, s.data(), (int)(s.size()), out.data(), n
            );
            return out;
        }
    }  // namespace

    TlsServerContext::TlsServerContext()
        : m_ctx(std::make_unique<TlsNativeContext>()) {}

    TlsServerContext::~TlsServerContext() {
        if (m_ctx->cred_valid) {
            FreeCredentialsHandle(&m_ctx->cred);
            m_ctx->cred_valid = false;
        }
        if (m_ctx->cert) {
            CertFreeCertificateContext(m_ctx->cert);
            m_ctx->cert = nullptr;
        }
        if (m_ctx->h_key) {
            NCryptFreeObject(m_ctx->h_key);
            m_ctx->h_key = 0;
        }
        if (m_ctx->h_prov) {
            NCryptFreeObject(m_ctx->h_prov);
            m_ctx->h_prov = 0;
        }
    }

    bool TlsServerContext::initialize(std::string& error_out) {
        if (m_ctx->cred_valid) return true;

        SECURITY_STATUS st = NCryptOpenStorageProvider(
            &m_ctx->h_prov, MS_KEY_STORAGE_PROVIDER, 0
        );
        if (st != ERROR_SUCCESS) {
            error_out = "NCryptOpenStorageProvider failed: " + hex_status(st);
            return false;
        }

        const wchar_t* kKeyName = L"erim_mms_tls_rsa2048";
        st = NCryptOpenKey(m_ctx->h_prov, &m_ctx->h_key, kKeyName, 0, 0);
        if (st != ERROR_SUCCESS) {
            st = NCryptCreatePersistedKey(
                m_ctx->h_prov,
                &m_ctx->h_key,
                BCRYPT_RSA_ALGORITHM,
                kKeyName,
                0,
                NCRYPT_OVERWRITE_KEY_FLAG
            );
            if (st != ERROR_SUCCESS) {
                error_out =
                    "NCryptCreatePersistedKey failed: " + hex_status(st);
                return false;
            }
            DWORD bits = 2048;
            NCryptSetProperty(
                m_ctx->h_key, NCRYPT_LENGTH_PROPERTY, (PBYTE)(&bits),
                sizeof(bits), 0
            );
            DWORD usage = NCRYPT_ALLOW_ALL_USAGES;
            NCryptSetProperty(
                m_ctx->h_key, NCRYPT_KEY_USAGE_PROPERTY, (PBYTE)(&usage),
                sizeof(usage), 0
            );
            st = NCryptFinalizeKey(m_ctx->h_key, 0);
            if (st != ERROR_SUCCESS) {
                error_out = "NCryptFinalizeKey failed: " + hex_status(st);
                return false;
            }
        }

        DWORD subj_size = 0;
        if (!CertStrToNameW(
                X509_ASN_ENCODING, L"CN=erim-mms", CERT_X500_NAME_STR, nullptr,
                nullptr, &subj_size, nullptr
            )) {
            error_out = "CertStrToNameW sizing failed";
            return false;
        }
        std::vector<BYTE> subj_bytes(subj_size);
        if (!CertStrToNameW(
                X509_ASN_ENCODING, L"CN=erim-mms", CERT_X500_NAME_STR, nullptr,
                subj_bytes.data(), &subj_size, nullptr
            )) {
            error_out = "CertStrToNameW encoding failed";
            return false;
        }

        CERT_NAME_BLOB subject_blob{subj_size, subj_bytes.data()};
        CRYPT_KEY_PROV_INFO kpi{};
        kpi.pwszContainerName = (LPWSTR)(kKeyName);
        kpi.pwszProvName      = (LPWSTR)(MS_KEY_STORAGE_PROVIDER);

        CRYPT_ALGORITHM_IDENTIFIER sig_alg{};
        sig_alg.pszObjId = (LPSTR)(szOID_RSA_SHA256RSA);

        SYSTEMTIME start_time{};
        GetSystemTime(&start_time);
        SYSTEMTIME end_time = start_time;
        end_time.wYear      = (WORD)(end_time.wYear + 10);

        m_ctx->cert = CertCreateSelfSignCertificate(
            (HCRYPTPROV_OR_NCRYPT_KEY_HANDLE)(m_ctx->h_key),
            &subject_blob,
            0,
            &kpi,
            &sig_alg,
            &start_time,
            &end_time,
            nullptr
        );
        if (!m_ctx->cert) {
            error_out = "CertCreateSelfSignCertificate failed: "
                        + std::to_string(GetLastError());
            return false;
        }

        SCHANNEL_CRED sc{};
        sc.dwVersion = SCHANNEL_CRED_VERSION;
        sc.cCreds    = 1;
        sc.paCred    = &m_ctx->cert;
        sc.dwFlags   = SCH_CRED_NO_DEFAULT_CREDS | SCH_USE_STRONG_CRYPTO;

        TimeStamp expiry{};
        st = AcquireCredentialsHandleW(
            nullptr,
            (LPWSTR)(UNISP_NAME_W),
            SECPKG_CRED_INBOUND,
            nullptr,
            &sc,
            nullptr,
            nullptr,
            &m_ctx->cred,
            &expiry
        );
        if (st != SEC_E_OK) {
            error_out =
                "AcquireCredentialsHandleW(server) failed: " + hex_status(st);
            return false;
        }
        m_ctx->cred_valid = true;
        return true;
    }

    bool TlsServerContext::is_ready() const noexcept {
        return m_ctx->cred_valid;
    }

    TlsNativeContext* TlsServerContext::native_handle() noexcept {
        return m_ctx.get();
    }

    TlsConnection::TlsConnection(
        TlsServerContext& ctx, erim::net::socket_t sock
    )
        : m_conn(std::make_unique<TlsNativeConn>()) {
        m_conn->server_ctx = ctx.native_handle();
        m_conn->is_client  = false;
        m_conn->sock       = sock;
    }

    TlsConnection::TlsConnection(erim::net::socket_t sock, bool verify_peer)
        : m_conn(std::make_unique<TlsNativeConn>()) {
        m_conn->is_client   = true;
        m_conn->verify_peer = verify_peer;
        m_conn->sock        = sock;
    }

    TlsConnection::~TlsConnection() {
        if (m_conn->ctxt_valid) {
            DeleteSecurityContext(&m_conn->h_ctxt);
            m_conn->ctxt_valid = false;
        }
        if (m_conn->client_cred_valid) {
            FreeCredentialsHandle(&m_conn->client_cred);
            m_conn->client_cred_valid = false;
        }
    }

    bool TlsConnection::handshake_server(std::string& error_out) {
        if (!m_conn->server_ctx || !m_conn->server_ctx->cred_valid) {
            error_out = "TLS server context not initialized";
            return false;
        }

        DWORD req_flags = ASC_REQ_SEQUENCE_DETECT | ASC_REQ_REPLAY_DETECT
                          | ASC_REQ_CONFIDENTIALITY | ASC_REQ_EXTENDED_ERROR
                          | ASC_REQ_ALLOCATE_MEMORY | ASC_REQ_STREAM;

        bool first = true;
        while (true) {
            if (m_conn->enc_buf.empty()) {
                uint8_t tmp[16384];
                int64_t n =
                    erim::net::recv_some(m_conn->sock, tmp, sizeof(tmp));
                if (n <= 0) {
                    error_out =
                        "Conexao encerrada durante handshake TLS (server)";
                    return false;
                }
                m_conn->enc_buf.insert(m_conn->enc_buf.end(), tmp, tmp + n);
            }

            SecBuffer in_bufs[2]{};
            in_bufs[0].BufferType = SECBUFFER_TOKEN;
            in_bufs[0].pvBuffer   = m_conn->enc_buf.data();
            in_bufs[0].cbBuffer   = (unsigned long)(m_conn->enc_buf.size());
            in_bufs[1].BufferType = SECBUFFER_EMPTY;
            SecBufferDesc in_desc{SECBUFFER_VERSION, 2, in_bufs};

            SecBuffer out_bufs[1]{};
            out_bufs[0].BufferType = SECBUFFER_TOKEN;
            SecBufferDesc out_desc{SECBUFFER_VERSION, 1, out_bufs};

            DWORD out_flags = 0;
            TimeStamp expiry{};
            SECURITY_STATUS st = AcceptSecurityContext(
                &m_conn->server_ctx->cred,
                first ? nullptr : &m_conn->h_ctxt,
                &in_desc,
                req_flags,
                0,
                &m_conn->h_ctxt,
                &out_desc,
                &out_flags,
                &expiry
            );

            if (st == SEC_E_INCOMPLETE_MESSAGE) {
                uint8_t tmp[16384];
                int64_t n =
                    erim::net::recv_some(m_conn->sock, tmp, sizeof(tmp));
                if (n <= 0) {
                    error_out =
                        "Conexao encerrada lendo registro TLS incompleto";
                    return false;
                }
                m_conn->enc_buf.insert(m_conn->enc_buf.end(), tmp, tmp + n);
                continue;
            }

            if (st == SEC_E_OK || st == SEC_I_CONTINUE_NEEDED) {
                first              = false;
                m_conn->ctxt_valid = true;

                if (out_bufs[0].cbBuffer > 0 && out_bufs[0].pvBuffer) {
                    bool ok = erim::net::send_all(
                        m_conn->sock, (const uint8_t*)(out_bufs[0].pvBuffer),
                        out_bufs[0].cbBuffer
                    );
                    FreeContextBuffer(out_bufs[0].pvBuffer);
                    if (!ok) {
                        error_out = "Falha enviando resposta de handshake TLS";
                        return false;
                    }
                }

                if (in_bufs[1].BufferType == SECBUFFER_EXTRA
                    && in_bufs[1].cbBuffer > 0) {
                    size_t extra = in_bufs[1].cbBuffer;
                    std::memmove(
                        m_conn->enc_buf.data(),
                        m_conn->enc_buf.data()
                            + (m_conn->enc_buf.size() - extra),
                        extra
                    );
                    m_conn->enc_buf.resize(extra);
                }
                else {
                    m_conn->enc_buf.clear();
                }

                if (st == SEC_E_OK) {
                    SECURITY_STATUS qs = QueryContextAttributesW(
                        &m_conn->h_ctxt, SECPKG_ATTR_STREAM_SIZES,
                        &m_conn->sizes
                    );
                    if (qs != SEC_E_OK) {
                        error_out =
                            "QueryContextAttributes(STREAM_SIZES) failed: "
                            + hex_status(qs);
                        return false;
                    }
                    return true;
                }
                continue;
            }

            if (out_bufs[0].pvBuffer) FreeContextBuffer(out_bufs[0].pvBuffer);
            error_out = "AcceptSecurityContext failed: " + hex_status(st);
            return false;
        }
    }

    bool TlsConnection::handshake_client(
        std::string_view server_host, std::string& error_out
    ) {
        SCHANNEL_CRED sc{};
        sc.dwVersion = SCHANNEL_CRED_VERSION;
        sc.dwFlags = SCH_CRED_NO_DEFAULT_CREDS | SCH_USE_STRONG_CRYPTO;
        if (!m_conn->verify_peer) {
            sc.dwFlags |= SCH_CRED_MANUAL_CRED_VALIDATION;  // erim:allow-check (explicit verify_peer=false opt-out)
        }

        TimeStamp expiry{};
        SECURITY_STATUS st = AcquireCredentialsHandleW(
            nullptr,
            (LPWSTR)(UNISP_NAME_W),
            SECPKG_CRED_OUTBOUND,
            nullptr,
            &sc,
            nullptr,
            nullptr,
            &m_conn->client_cred,
            &expiry
        );
        if (st != SEC_E_OK) {
            error_out =
                "AcquireCredentialsHandleW(client) failed: " + hex_status(st);
            return false;
        }
        m_conn->client_cred_valid = true;

        std::wstring target = utf8_to_wide(server_host);
        DWORD req_flags     = ISC_REQ_SEQUENCE_DETECT | ISC_REQ_REPLAY_DETECT
                          | ISC_REQ_CONFIDENTIALITY | ISC_REQ_EXTENDED_ERROR
                          | ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_STREAM;
        if (!m_conn->verify_peer) {
            req_flags |= ISC_REQ_MANUAL_CRED_VALIDATION;  // erim:allow-check (explicit verify_peer=false opt-out)
        }

        bool first = true;
        while (true) {
            SecBuffer in_bufs[2]{};
            SecBufferDesc in_desc{SECBUFFER_VERSION, 2, in_bufs};
            if (!first) {
                if (m_conn->enc_buf.empty()) {
                    uint8_t tmp[16384];
                    int64_t n =
                        erim::net::recv_some(m_conn->sock, tmp, sizeof(tmp));
                    if (n <= 0) {
                        error_out =
                            "Conexao encerrada durante handshake TLS (client)";
                        return false;
                    }
                    m_conn->enc_buf.insert(m_conn->enc_buf.end(), tmp, tmp + n);
                }
                in_bufs[0].BufferType = SECBUFFER_TOKEN;
                in_bufs[0].pvBuffer   = m_conn->enc_buf.data();
                in_bufs[0].cbBuffer   = (unsigned long)(m_conn->enc_buf.size());
                in_bufs[1].BufferType = SECBUFFER_EMPTY;
            }

            SecBuffer out_bufs[1]{};
            out_bufs[0].BufferType = SECBUFFER_TOKEN;
            SecBufferDesc out_desc{SECBUFFER_VERSION, 1, out_bufs};

            DWORD out_flags = 0;
            st              = InitializeSecurityContextW(
                &m_conn->client_cred,
                first ? nullptr : &m_conn->h_ctxt,
                target.empty() ? nullptr : (LPWSTR)(target.c_str()),
                req_flags,
                0,
                0,
                first ? nullptr : &in_desc,
                0,
                &m_conn->h_ctxt,
                &out_desc,
                &out_flags,
                &expiry
            );

            if (st == SEC_E_INCOMPLETE_MESSAGE) {
                uint8_t tmp[16384];
                int64_t n =
                    erim::net::recv_some(m_conn->sock, tmp, sizeof(tmp));
                if (n <= 0) {
                    error_out =
                        "Conexao encerrada lendo registro TLS incompleto "
                        "(client)";
                    return false;
                }
                m_conn->enc_buf.insert(m_conn->enc_buf.end(), tmp, tmp + n);
                continue;
            }

            if (st == SEC_E_OK || st == SEC_I_CONTINUE_NEEDED) {
                first              = false;
                m_conn->ctxt_valid = true;

                if (out_bufs[0].cbBuffer > 0 && out_bufs[0].pvBuffer) {
                    bool ok = erim::net::send_all(
                        m_conn->sock, (const uint8_t*)(out_bufs[0].pvBuffer),
                        out_bufs[0].cbBuffer
                    );
                    FreeContextBuffer(out_bufs[0].pvBuffer);
                    if (!ok) {
                        error_out = "Falha enviando token TLS (client)";
                        return false;
                    }
                }

                if (in_bufs[1].BufferType == SECBUFFER_EXTRA
                    && in_bufs[1].cbBuffer > 0) {
                    size_t extra = in_bufs[1].cbBuffer;
                    std::memmove(
                        m_conn->enc_buf.data(),
                        m_conn->enc_buf.data()
                            + (m_conn->enc_buf.size() - extra),
                        extra
                    );
                    m_conn->enc_buf.resize(extra);
                }
                else if (!m_conn->enc_buf.empty()) {
                    m_conn->enc_buf.clear();
                }

                if (st == SEC_E_OK) {
                    SECURITY_STATUS qs = QueryContextAttributesW(
                        &m_conn->h_ctxt, SECPKG_ATTR_STREAM_SIZES,
                        &m_conn->sizes
                    );
                    if (qs != SEC_E_OK) {
                        error_out =
                            "QueryContextAttributes(STREAM_SIZES) failed: "
                            + hex_status(qs);
                        return false;
                    }
                    return true;
                }
                continue;
            }

            if (out_bufs[0].pvBuffer) FreeContextBuffer(out_bufs[0].pvBuffer);
            error_out = "InitializeSecurityContextW failed: " + hex_status(st);
            return false;
        }
    }

    bool TlsConnection::send_all(const uint8_t* data, size_t len) {
        if (!m_conn->ctxt_valid) return false;
        size_t off     = 0;
        size_t max_msg = m_conn->sizes.cbMaximumMessage;
        std::vector<uint8_t> frame(
            m_conn->sizes.cbHeader + max_msg + m_conn->sizes.cbTrailer
        );

        while (off < len) {
            size_t chunk = std::min(max_msg, len - off);
            std::memcpy(
                frame.data() + m_conn->sizes.cbHeader, data + off, chunk
            );

            SecBuffer bufs[4]{};
            bufs[0] = {
                m_conn->sizes.cbHeader, SECBUFFER_STREAM_HEADER, frame.data()
            };
            bufs[1] = {
                (unsigned long)(chunk), SECBUFFER_DATA,
                frame.data() + m_conn->sizes.cbHeader
            };
            bufs[2] = {
                m_conn->sizes.cbTrailer, SECBUFFER_STREAM_TRAILER,
                frame.data() + m_conn->sizes.cbHeader + chunk
            };
            bufs[3] = {0, SECBUFFER_EMPTY, nullptr};
            SecBufferDesc desc{SECBUFFER_VERSION, 4, bufs};

            if (EncryptMessage(&m_conn->h_ctxt, 0, &desc, 0) != SEC_E_OK)
                return false;
            size_t total =
                bufs[0].cbBuffer + bufs[1].cbBuffer + bufs[2].cbBuffer;
            if (!erim::net::send_all(m_conn->sock, frame.data(), total))
                return false;
            off += chunk;
        }
        return true;
    }

    int64_t TlsConnection::recv_some(uint8_t* out, size_t max_len) {
        if (!m_conn->ctxt_valid) return -1;

        while (m_conn->dec_buf.empty()) {
            if (m_conn->enc_buf.empty()) {
                uint8_t tmp[16384];
                int64_t n =
                    erim::net::recv_some(m_conn->sock, tmp, sizeof(tmp));
                if (n <= 0) return n;
                m_conn->enc_buf.insert(m_conn->enc_buf.end(), tmp, tmp + n);
            }

            SecBuffer bufs[4]{};
            bufs[0] = {
                (unsigned long)(m_conn->enc_buf.size()), SECBUFFER_DATA,
                m_conn->enc_buf.data()
            };
            bufs[1] = {0, SECBUFFER_EMPTY, nullptr};
            bufs[2] = {0, SECBUFFER_EMPTY, nullptr};
            bufs[3] = {0, SECBUFFER_EMPTY, nullptr};
            SecBufferDesc desc{SECBUFFER_VERSION, 4, bufs};

            SECURITY_STATUS st =
                DecryptMessage(&m_conn->h_ctxt, &desc, 0, nullptr);
            if (st == SEC_E_INCOMPLETE_MESSAGE) {
                uint8_t tmp[16384];
                int64_t n =
                    erim::net::recv_some(m_conn->sock, tmp, sizeof(tmp));
                if (n <= 0) return n;
                m_conn->enc_buf.insert(m_conn->enc_buf.end(), tmp, tmp + n);
                continue;
            }
            if (st == SEC_I_CONTEXT_EXPIRED) {
                m_conn->enc_buf.clear();
                return 0;
            }
            if (st != SEC_E_OK && st != SEC_I_RENEGOTIATE) return -1;

            const uint8_t* extra_ptr = nullptr;
            size_t extra_len         = 0;
            for (int i = 0; i < 4; ++i) {
                if (bufs[i].BufferType == SECBUFFER_DATA
                    && bufs[i].cbBuffer > 0) {
                    const auto* p = (const uint8_t*)(bufs[i].pvBuffer);
                    m_conn->dec_buf.insert(
                        m_conn->dec_buf.end(), p, p + bufs[i].cbBuffer
                    );
                }
                else if (bufs[i].BufferType == SECBUFFER_EXTRA
                         && bufs[i].cbBuffer > 0) {
                    extra_ptr = (const uint8_t*)(bufs[i].pvBuffer);
                    extra_len = bufs[i].cbBuffer;
                }
            }
            if (extra_ptr && extra_len > 0) {
                std::memmove(m_conn->enc_buf.data(), extra_ptr, extra_len);
                m_conn->enc_buf.resize(extra_len);
            }
            else {
                m_conn->enc_buf.clear();
            }
        }

        size_t take = std::min(max_len, m_conn->dec_buf.size());
        std::memcpy(out, m_conn->dec_buf.data(), take);
        m_conn->dec_buf.erase(
            m_conn->dec_buf.begin(), m_conn->dec_buf.begin() + (ptrdiff_t)(take)
        );
        return (int64_t)(take);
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
        return !m_conn->dec_buf.empty() || !m_conn->enc_buf.empty();
    }

    void TlsConnection::shutdown() {
        if (!m_conn->ctxt_valid) return;
        DWORD val = SCHANNEL_SHUTDOWN;
        SecBuffer tok{sizeof(val), SECBUFFER_TOKEN, &val};
        SecBufferDesc desc{SECBUFFER_VERSION, 1, &tok};
        ApplyControlToken(&m_conn->h_ctxt, &desc);
    }
}  // namespace erim::tls
