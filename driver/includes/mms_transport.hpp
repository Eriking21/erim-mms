#pragma once

#include "lockfree_primitives.hpp"
#include "net_socket.hpp"
#include "tls_transport.hpp"

#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace erim::mms
{
    // Full MMS Class A transport stack:
    // TCP -> [optional TLS (IEC 62351)] -> RFC 1006 TPKT -> RFC 905 COTP Class 0
    // -> ISO 8327 Session + ISO 8823 Presentation + ACSE (with auto-detect fallback to direct MMS-over-COTP)
    class MmsConnection {
       public:
        explicit MmsConnection(
            erim::net::socket_t sock,
            std::unique_ptr<erim::tls::TlsConnection> tls = nullptr
        );
        ~MmsConnection();
        MmsConnection(const MmsConnection&)            = delete;
        MmsConnection& operator=(const MmsConnection&) = delete;

        // Client side: performs COTP CR/CC + OSI Session/Presentation/ACSE + MMS Initiate
        bool client_associate(
            const std::vector<uint8_t>& mms_init_req,
            std::vector<uint8_t>& mms_init_resp_out,
            std::string& err_out
        );

        // Server side: accepts COTP CR/CC + auto-detects full OSI (0x0D) vs direct MMS (0xA8)
        using InitResponder = std::function<bool(
            const std::vector<uint8_t>& req,
            std::vector<uint8_t>& resp,
            std::string& err
        )>;
        bool server_accept_association(
            InitResponder responder, std::string& err_out
        );

        // Thread-safe MMS PDU send/receive (automatically wraps/unwraps OSI Session+Presentation + COTP DT + TPKT)
        bool send_mms_pdu(const std::vector<uint8_t>& mms_pdu);
        bool recv_mms_pdu(std::vector<uint8_t>& mms_pdu_out);

        // Poll for incoming data (checks TLS internal buffer first, then OS socket)
        int poll_readable(int timeout_ms) const noexcept;

        bool is_osi_mode() const noexcept { return m_osi_mode; }
        bool is_tls() const noexcept { return m_tls != nullptr; }
        void close() noexcept;

       private:
        erim::net::socket_t m_sock{erim::net::kInvalidSocket};
        std::unique_ptr<erim::tls::TlsConnection> m_tls;
        erim::lf::TicketBucket<erim::pool::PoolNumber::COMMUNICATION_MANAGERS>
            m_send_actor;
        bool m_osi_mode{true};
        uint32_t m_max_tpdu{1024};

        bool raw_send(const uint8_t* data, size_t len);
        bool raw_recv_exact(uint8_t* out, size_t len);

        bool send_tpkt(const std::vector<uint8_t>& payload);
        bool recv_tpkt(std::vector<uint8_t>& payload_out);

        bool send_cotp_dt(const std::vector<uint8_t>& tsdu);
        bool
        recv_cotp_dt(std::vector<uint8_t>& tsdu_out, bool& disconnected_out);

        static std::vector<uint8_t>
        wrap_osi_connect_req(const std::vector<uint8_t>& mms_init_req);
        static std::vector<uint8_t>
        wrap_osi_connect_resp(const std::vector<uint8_t>& mms_init_resp);
        static bool unwrap_osi_connect(
            const std::vector<uint8_t>& spdu,
            bool expect_req,
            std::vector<uint8_t>& mms_pdu_out
        );

        static std::vector<uint8_t>
        wrap_osi_data(const std::vector<uint8_t>& mms_pdu);
        static bool unwrap_osi_data(
            const std::vector<uint8_t>& spdu, std::vector<uint8_t>& mms_pdu_out
        );
    };
}  // namespace erim::mms
