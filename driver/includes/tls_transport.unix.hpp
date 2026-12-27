#pragma once

#if defined(ERIM_HAS_OPENSSL)
#    include <openssl/err.h>
#    include <openssl/evp.h>
#    include <openssl/rsa.h>
#    include <openssl/ssl.h>
#    include <openssl/x509.h>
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
}  // namespace erim::tls
