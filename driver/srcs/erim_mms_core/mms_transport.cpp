#include "mms_transport.hpp"
#include "ber.hpp"

#include <algorithm>
#include <cstring>

namespace erim::mms
{
    namespace
    {
        constexpr uint8_t kTpktVersion = 0x03;
        constexpr uint8_t kCotpCR      = 0xE0;
        constexpr uint8_t kCotpCC      = 0xD0;
        constexpr uint8_t kCotpDR      = 0x80;
        constexpr uint8_t kCotpDT      = 0xF0;

        // Standard ISO 8823 / ACSE / MMS OIDs
        constexpr std::string_view kOidAcse = "2.2.1.0.1";  // acse-as-id
        constexpr std::string_view kOidMms =
            "1.0.9506.2.1";  // mms-abstract-syntax-version1
        constexpr std::string_view kOidBer = "2.1.1";  // basic-encoding
        constexpr std::string_view kOidAppCtx =
            "1.0.9506.2.3";  // mms-application-context

        // Helper: recursively search BER tree for an MMS Initiate-Request (0xA8) or Response (0xA9)
        bool find_mms_pdu_in_ber(
            const erim::ber::BerNode& node,
            uint32_t expected_ctx_tag,
            std::vector<uint8_t>& out
        ) {
            if (node.cls == erim::ber::TagClass::Context
                && node.tag == expected_ctx_tag && node.constructed) {
                out.clear();
                erim::ber::append_tlv(
                    out, node.cls, true, node.tag, node.value
                );
                return true;
            }
            for (const auto& c : node.children) {
                if (find_mms_pdu_in_ber(c, expected_ctx_tag, out)) return true;
            }
            // Also try parsing raw octet/single-asn1 payloads if not decoded as children
            if (node.children.empty() && !node.value.empty()) {
                size_t off = 0;
                erim::ber::BerNode inner;
                if (erim::ber::decode_tlv(
                        node.value.data(), node.value.size(), off, inner
                    )) {
                    if (find_mms_pdu_in_ber(inner, expected_ctx_tag, out))
                        return true;
                }
            }
            return false;
        }
    }  // namespace

    MmsConnection::MmsConnection(
        erim::net::socket_t sock, std::unique_ptr<erim::tls::TlsConnection> tls
    )
        : m_sock(sock), m_tls(std::move(tls)) {
        if (m_sock != erim::net::kInvalidSocket) {
            erim::net::set_nodelay(m_sock);
        }
    }

    MmsConnection::~MmsConnection() { close(); }

    void MmsConnection::close() noexcept {
        if (m_tls) {
            m_tls->shutdown();
            m_tls.reset();
        }
        erim::net::close_socket(m_sock);
    }

    int MmsConnection::poll_readable(int timeout_ms) const noexcept {
        if (m_tls && m_tls->has_buffered_data()) return 1;
        if (m_sock == erim::net::kInvalidSocket) return -1;
        return erim::net::poll_readable(m_sock, timeout_ms);
    }

    bool MmsConnection::raw_send(const uint8_t* data, size_t len) {
        if (m_tls) return m_tls->send_all(data, len);
        return erim::net::send_all(m_sock, data, len);
    }

    bool MmsConnection::raw_recv_exact(uint8_t* out, size_t len) {
        if (m_tls) return m_tls->recv_exact(out, len);
        return erim::net::recv_exact(m_sock, out, len);
    }

    bool MmsConnection::send_tpkt(const std::vector<uint8_t>& payload) {
        size_t total = 4 + payload.size();
        if (total > 65535u) return false;
        std::vector<uint8_t> pkt(total);
        pkt[0] = kTpktVersion;
        pkt[1] = 0x00;
        pkt[2] = (uint8_t)((total >> 8) & 0xFFu);
        pkt[3] = (uint8_t)(total & 0xFFu);
        if (!payload.empty())
            std::memcpy(pkt.data() + 4, payload.data(), payload.size());
        return raw_send(pkt.data(), pkt.size());
    }

    bool MmsConnection::recv_tpkt(std::vector<uint8_t>& payload_out) {
        uint8_t hdr[4]{};
        if (!raw_recv_exact(hdr, 4)) return false;
        if (hdr[0] != kTpktVersion) return false;
        uint16_t total = (uint16_t)(((uint16_t)(hdr[2]) << 8) | hdr[3]);
        if (total < 4) return false;
        payload_out.resize(total - 4u);
        if (!payload_out.empty()
            && !raw_recv_exact(payload_out.data(), payload_out.size())) {
            return false;
        }
        return true;
    }

    bool MmsConnection::send_cotp_dt(const std::vector<uint8_t>& tsdu) {
        // Segment TSDU into COTP DT TPDUs respecting m_max_tpdu (RFC 905: EOT=0x80 on final fragment)
        // Builds TPKT (4B) + COTP DT (3B) + payload directly in 1 buffer (zero intermediate copy!)
        size_t max_user = (m_max_tpdu > 16u) ? (m_max_tpdu - 3u) : 1021u;
        size_t off      = 0;
        std::vector<uint8_t> frame;
        do {
            const size_t chunk = std::min(max_user, tsdu.size() - off);
            const bool last    = (off + chunk >= tsdu.size());
            const size_t total = 4 + 3 + chunk;
            if (total > 65535u) return false;
            frame.resize(total);
            frame[0] = kTpktVersion;
            frame[1] = 0x00;
            frame[2] = (uint8_t)((total >> 8) & 0xFFu);
            frame[3] = (uint8_t)(total & 0xFFu);
            frame[4] = 0x02;                  // COTP LI = 2
            frame[5] = kCotpDT;               // DT TPDU (0xF0)
            frame[6] = last ? 0x80u : 0x00u;  // EOT = 1 on last TPDU (RFC 905)
            if (chunk > 0) {
                std::memcpy(frame.data() + 7, tsdu.data() + off, chunk);
            }
            if (!raw_send(frame.data(), total)) return false;
            off += chunk;
        } while (off < tsdu.size());
        return true;
    }

    bool MmsConnection::recv_cotp_dt(
        std::vector<uint8_t>& tsdu_out, bool& disconnected_out
    ) {
        tsdu_out.clear();
        disconnected_out = false;
        while (true) {
            std::vector<uint8_t> tpdu;
            if (!recv_tpkt(tpdu)) return false;
            if (tpdu.size() < 2) return false;
            uint8_t li   = tpdu[0];
            uint8_t code = (uint8_t)(tpdu[1] & 0xF0u);
            if (code == kCotpDR) {
                disconnected_out = true;
                return false;
            }
            if (code != kCotpDT) return false;
            if (li < 2 || (size_t)(li) + 1 > tpdu.size()) return false;
            uint8_t eot = tpdu[2];
            tsdu_out.insert(
                tsdu_out.end(), tpdu.begin() + (ptrdiff_t)(li + 1), tpdu.end()
            );
            if (tsdu_out.size() > 64u * 1024u * 1024u) return false;
            if ((eot & 0x80u) != 0) return true;
        }
    }

    // Build ISO 8327 Session CN + ISO 8823 Presentation CP + ACSE AARQ wrapping MMS Initiate-RequestPDU
    std::vector<uint8_t> MmsConnection::wrap_osi_connect_req(
        const std::vector<uint8_t>& mms_init_req
    ) {
        using namespace erim::ber;

        // 1. Association-information EXTERNAL (0x28) wrapping MMS Initiate-RequestPDU
        std::vector<uint8_t> ext_body;
        append_int(
            ext_body, 3
        );  // direct-reference / indirect-reference = 3 (MMS context)
        append_tlv(
            ext_body, TagClass::Context, true, 0, mms_init_req
        );  // single-ASN1-type [0]
        std::vector<uint8_t> assoc_info;
        append_tlv(
            assoc_info, TagClass::Universal, true, UniversalTag::External,
            ext_body
        );

        // 2. ACSE AARQ-apdu [APPLICATION 0] (0x60)
        std::vector<uint8_t> aarq_body;
        // application-context-name [1] EXPLICIT OID
        std::vector<uint8_t> app_ctx_oid;
        append_oid(app_ctx_oid, kOidAppCtx);
        append_tlv(aarq_body, TagClass::Context, true, 1, app_ctx_oid);
        // user-information [30] IMPLICIT Association-information
        append_tlv(aarq_body, TagClass::Context, true, 30, assoc_info);
        std::vector<uint8_t> aarq;
        append_tlv(aarq, TagClass::Application, true, 0, aarq_body);

        // 3. Presentation User-data: fully-encoded-data [APPLICATION 1] (0x61)
        std::vector<uint8_t> pdv_body;
        append_int(pdv_body, 1);  // presentation-context-identifier = 1 (ACSE)
        append_tlv(
            pdv_body, TagClass::Context, true, 0, aarq
        );  // single-ASN1-type [0]
        std::vector<uint8_t> pdv_seq;
        append_tlv(
            pdv_seq, TagClass::Universal, true, UniversalTag::Sequence, pdv_body
        );
        std::vector<uint8_t> pres_user_data;
        append_tlv(pres_user_data, TagClass::Application, true, 1, pdv_seq);

        // 4. Presentation Context-definition-list [4] (ctx 1 = ACSE, ctx 3 = MMS)
        auto make_ctx_item = [](int id, std::string_view abs_oid) {
            std::vector<uint8_t> item;
            append_int(item, id);
            append_oid(item, abs_oid);
            std::vector<uint8_t> tsn;
            append_oid(tsn, kOidBer);
            append_tlv(
                item, TagClass::Universal, true, UniversalTag::Sequence, tsn
            );
            std::vector<uint8_t> seq;
            append_tlv(
                seq, TagClass::Universal, true, UniversalTag::Sequence, item
            );
            return seq;
        };
        std::vector<uint8_t> ctx_list = make_ctx_item(1, kOidAcse);
        auto mms_ctx                  = make_ctx_item(3, kOidMms);
        ctx_list.insert(ctx_list.end(), mms_ctx.begin(), mms_ctx.end());

        // 5. Normal-mode-parameters [2]
        std::vector<uint8_t> nmp;
        uint8_t psel[4]{0x00, 0x00, 0x00, 0x01};
        append_tlv(
            nmp, TagClass::Context, false, 1, psel, 4
        );  // calling-presentation-selector
        append_tlv(
            nmp, TagClass::Context, false, 2, psel, 4
        );  // called-presentation-selector
        append_tlv(nmp, TagClass::Context, true, 4, ctx_list);
        nmp.insert(nmp.end(), pres_user_data.begin(), pres_user_data.end());

        // 6. CP-type SET (0x31)
        std::vector<uint8_t> cp_body;
        std::vector<uint8_t> mode_sel;
        append_int(mode_sel, 1, TagClass::Context, 0);  // normal-mode
        append_tlv(cp_body, TagClass::Context, true, 0, mode_sel);
        append_tlv(cp_body, TagClass::Context, true, 2, nmp);
        std::vector<uint8_t> cp_type;
        append_tlv(
            cp_type, TagClass::Universal, true, UniversalTag::Set, cp_body
        );

        // 7. ISO 8327 Session CONNECT SPDU (0x0D)
        std::vector<uint8_t> spdu_params;
        // Connect/Accept Item (PI=5, LI=6): protocol options + version 2
        uint8_t cai[] = {0x05, 0x06, 0x13, 0x01, 0x00, 0x16, 0x01, 0x02};
        spdu_params.insert(spdu_params.end(), std::begin(cai), std::end(cai));
        // Session Requirement (PI=20, LI=2): duplex (0x0002)
        uint8_t sreq[] = {0x14, 0x02, 0x00, 0x02};
        spdu_params.insert(spdu_params.end(), std::begin(sreq), std::end(sreq));
        // Calling/Called SSEL (PI=51, 52)
        uint8_t ssels[] = {0x33, 0x02, 0x00, 0x01, 0x34, 0x02, 0x00, 0x01};
        spdu_params.insert(
            spdu_params.end(), std::begin(ssels), std::end(ssels)
        );
        // User Data (PI=193 = 0xC1)
        spdu_params.push_back(0xC1);
        if (cp_type.size() < 255u) {
            spdu_params.push_back((uint8_t)(cp_type.size()));
        }
        else {
            spdu_params.push_back(0xFF);
            spdu_params.push_back((uint8_t)((cp_type.size() >> 8) & 0xFFu));
            spdu_params.push_back((uint8_t)(cp_type.size() & 0xFFu));
        }
        spdu_params.insert(spdu_params.end(), cp_type.begin(), cp_type.end());

        std::vector<uint8_t> spdu;
        spdu.push_back(0x0D);  // Session CN
        if (spdu_params.size() < 255u) {
            spdu.push_back((uint8_t)(spdu_params.size()));
        }
        else {
            spdu.push_back(0xFF);
            spdu.push_back((uint8_t)((spdu_params.size() >> 8) & 0xFFu));
            spdu.push_back((uint8_t)(spdu_params.size() & 0xFFu));
        }
        spdu.insert(spdu.end(), spdu_params.begin(), spdu_params.end());
        return spdu;
    }

    // Build ISO 8327 Session AC + ISO 8823 Presentation CPA + ACSE AARE wrapping MMS Initiate-ResponsePDU
    std::vector<uint8_t> MmsConnection::wrap_osi_connect_resp(
        const std::vector<uint8_t>& mms_init_resp
    ) {
        using namespace erim::ber;

        std::vector<uint8_t> ext_body;
        append_int(ext_body, 3);
        append_tlv(ext_body, TagClass::Context, true, 0, mms_init_resp);
        std::vector<uint8_t> assoc_info;
        append_tlv(
            assoc_info, TagClass::Universal, true, UniversalTag::External,
            ext_body
        );

        // ACSE AARE-apdu [APPLICATION 1] (0x61)
        std::vector<uint8_t> aare_body;
        std::vector<uint8_t> app_ctx_oid;
        append_oid(app_ctx_oid, kOidAppCtx);
        append_tlv(aare_body, TagClass::Context, true, 1, app_ctx_oid);
        std::vector<uint8_t> result_val;
        append_int(result_val, 0);  // accepted
        append_tlv(aare_body, TagClass::Context, true, 2, result_val);
        std::vector<uint8_t> diag_inner;
        append_int(diag_inner, 0);
        std::vector<uint8_t> diag_choice;
        append_tlv(diag_choice, TagClass::Context, true, 1, diag_inner);
        append_tlv(aare_body, TagClass::Context, true, 3, diag_choice);
        append_tlv(aare_body, TagClass::Context, true, 30, assoc_info);

        std::vector<uint8_t> aare;
        append_tlv(aare, TagClass::Application, true, 1, aare_body);

        std::vector<uint8_t> pdv_body;
        append_int(pdv_body, 1);
        append_tlv(pdv_body, TagClass::Context, true, 0, aare);
        std::vector<uint8_t> pdv_seq;
        append_tlv(
            pdv_seq, TagClass::Universal, true, UniversalTag::Sequence, pdv_body
        );
        std::vector<uint8_t> pres_user_data;
        append_tlv(pres_user_data, TagClass::Application, true, 1, pdv_seq);

        auto make_res = []() {
            std::vector<uint8_t> item;
            append_int(item, 0, TagClass::Context, 0);  // acceptance
            append_oid(item, kOidBer, TagClass::Context, 1);
            std::vector<uint8_t> seq;
            append_tlv(
                seq, TagClass::Universal, true, UniversalTag::Sequence, item
            );
            return seq;
        };
        std::vector<uint8_t> res_list = make_res();
        auto r2                       = make_res();
        res_list.insert(res_list.end(), r2.begin(), r2.end());

        std::vector<uint8_t> nmp;
        uint8_t psel[4]{0x00, 0x00, 0x00, 0x01};
        append_tlv(nmp, TagClass::Context, false, 3, psel, 4);
        append_tlv(nmp, TagClass::Context, true, 5, res_list);
        nmp.insert(nmp.end(), pres_user_data.begin(), pres_user_data.end());

        std::vector<uint8_t> cpa_body;
        std::vector<uint8_t> mode_sel;
        append_int(mode_sel, 1, TagClass::Context, 0);
        append_tlv(cpa_body, TagClass::Context, true, 0, mode_sel);
        append_tlv(cpa_body, TagClass::Context, true, 2, nmp);
        std::vector<uint8_t> cpa_type;
        append_tlv(
            cpa_type, TagClass::Universal, true, UniversalTag::Set, cpa_body
        );

        // ISO 8327 Session ACCEPT SPDU (0x0E)
        std::vector<uint8_t> spdu_params;
        uint8_t cai[] = {0x05, 0x06, 0x13, 0x01, 0x00, 0x16, 0x01, 0x02};
        spdu_params.insert(spdu_params.end(), std::begin(cai), std::end(cai));
        uint8_t sreq[] = {0x14, 0x02, 0x00, 0x02};
        spdu_params.insert(spdu_params.end(), std::begin(sreq), std::end(sreq));
        spdu_params.push_back(0xC1);
        if (cpa_type.size() < 255u) {
            spdu_params.push_back((uint8_t)(cpa_type.size()));
        }
        else {
            spdu_params.push_back(0xFF);
            spdu_params.push_back((uint8_t)((cpa_type.size() >> 8) & 0xFFu));
            spdu_params.push_back((uint8_t)(cpa_type.size() & 0xFFu));
        }
        spdu_params.insert(spdu_params.end(), cpa_type.begin(), cpa_type.end());

        std::vector<uint8_t> spdu;
        spdu.push_back(0x0E);  // Session AC
        if (spdu_params.size() < 255u) {
            spdu.push_back((uint8_t)(spdu_params.size()));
        }
        else {
            spdu.push_back(0xFF);
            spdu.push_back((uint8_t)((spdu_params.size() >> 8) & 0xFFu));
            spdu.push_back((uint8_t)(spdu_params.size() & 0xFFu));
        }
        spdu.insert(spdu.end(), spdu_params.begin(), spdu_params.end());
        return spdu;
    }

    bool MmsConnection::unwrap_osi_connect(
        const std::vector<uint8_t>& spdu,
        bool expect_req,
        std::vector<uint8_t>& mms_pdu_out
    ) {
        if (spdu.size() < 4) return false;
        uint8_t expected_si = expect_req ? 0x0Du : 0x0Eu;
        if (spdu[0] != expected_si) return false;

        size_t pos = 1;
        size_t li  = spdu[pos++];
        if (li == 0xFF) {
            if (pos + 2 > spdu.size()) return false;
            li = ((size_t)(spdu[pos]) << 8) | spdu[pos + 1];
            pos += 2;
        }
        size_t end = std::min(spdu.size(), pos + li);
        while (pos + 2 <= end) {
            uint8_t pi = spdu[pos++];
            size_t pli = spdu[pos++];
            if (pli == 0xFF) {
                if (pos + 2 > end) return false;
                pli = ((size_t)(spdu[pos]) << 8) | spdu[pos + 1];
                pos += 2;
            }
            if (pos + pli > end) return false;
            if (pi == 0xC1) {
                size_t off = 0;
                erim::ber::BerNode cp;
                if (!erim::ber::decode_tlv(spdu.data() + pos, pli, off, cp))
                    return false;
                return find_mms_pdu_in_ber(
                    cp, expect_req ? 8u : 9u, mms_pdu_out
                );
            }
            pos += pli;
        }
        return false;
    }

    namespace
    {
        inline bool read_ber_hdr(
            const uint8_t* data,
            size_t len,
            size_t& off,
            uint8_t& tag_byte,
            size_t& content_off,
            size_t& content_len
        ) noexcept {
            if (off >= len) return false;
            tag_byte = data[off++];
            if ((tag_byte & 0x1Fu) == 0x1Fu) {
                // High-tag-number form not expected on OSI Presentation outer tags; fall back
                return false;
            }
            if (off >= len) return false;
            uint8_t lb = data[off++];
            if ((lb & 0x80u) == 0) {
                content_len = lb;
            }
            else {
                uint8_t n = lb & 0x7Fu;
                if (n == 0 || n > 4 || off + n > len) return false;
                content_len = 0;
                for (uint8_t i = 0; i < n; ++i) {
                    content_len = (content_len << 8) | data[off++];
                }
            }
            if (off + content_len > len) return false;
            content_off = off;
            return true;
        }

        inline size_t ber_len_size(size_t l) noexcept {
            if (l < 0x80u) return 1;
            if (l <= 0xFFu) return 2;
            if (l <= 0xFFFFu) return 3;
            if (l <= 0xFFFFFFu) return 4;
            return 5;
        }

        inline void write_ber_len(std::vector<uint8_t>& out, size_t l) {
            if (l < 0x80u) {
                out.push_back((uint8_t)(l));
            }
            else if (l <= 0xFFu) {
                out.push_back(0x81u);
                out.push_back((uint8_t)(l));
            }
            else if (l <= 0xFFFFu) {
                out.push_back(0x82u);
                out.push_back((uint8_t)((l >> 8) & 0xFFu));
                out.push_back((uint8_t)(l & 0xFFu));
            }
            else if (l <= 0xFFFFFFu) {
                out.push_back(0x83u);
                out.push_back((uint8_t)((l >> 16) & 0xFFu));
                out.push_back((uint8_t)((l >> 8) & 0xFFu));
                out.push_back((uint8_t)(l & 0xFFu));
            }
            else {
                out.push_back(0x84u);
                out.push_back((uint8_t)((l >> 24) & 0xFFu));
                out.push_back((uint8_t)((l >> 16) & 0xFFu));
                out.push_back((uint8_t)((l >> 8) & 0xFFu));
                out.push_back((uint8_t)(l & 0xFFu));
            }
        }
    }  // namespace

    std::vector<uint8_t>
    MmsConnection::wrap_osi_data(const std::vector<uint8_t>& mms_pdu) {
        // Single-allocation OSI Session + Presentation CPC-type framing:
        //   Session: 01 00 01 00
        //   0x61 <pres_len> [ 0x30 <seq_len> [ 02 01 03 | 0xA0 <pdu_len> <mms_pdu> ] ]
        const size_t pdu_len = mms_pdu.size();
        const size_t single_len =
            1 + ber_len_size(pdu_len) + pdu_len;  // 0xA0 <len> <pdu>
        const size_t seq_body = 3 + single_len;   // 02 01 03 + single
        const size_t seq_len  = 1 + ber_len_size(seq_body) + seq_body;
        const size_t total    = 4 + 1 + ber_len_size(seq_len) + seq_len;

        std::vector<uint8_t> spdu;
        spdu.reserve(total);
        // ISO 8327 Session GIVE-TOKENS + DATA-TRANSFER
        spdu.push_back(0x01);
        spdu.push_back(0x00);
        spdu.push_back(0x01);
        spdu.push_back(0x00);
        // Presentation 0x61
        spdu.push_back(0x61);
        write_ber_len(spdu, seq_len);
        // PDV-list SEQUENCE 0x30
        spdu.push_back(0x30);
        write_ber_len(spdu, seq_body);
        // presentation-context-identifier = 3
        spdu.push_back(0x02);
        spdu.push_back(0x01);
        spdu.push_back(0x03);
        // single-ASN1-type [0] CONSTRUCTED (0xA0)
        spdu.push_back(0xA0);
        write_ber_len(spdu, pdu_len);
        if (pdu_len > 0) {
            spdu.insert(spdu.end(), mms_pdu.data(), mms_pdu.data() + pdu_len);
        }
        return spdu;
    }

    bool MmsConnection::unwrap_osi_data(
        const std::vector<uint8_t>& spdu, std::vector<uint8_t>& mms_pdu_out
    ) {
        size_t pos = 0;
        while (pos + 2 <= spdu.size() && spdu[pos] == 0x01
               && spdu[pos + 1] == 0x00) {
            pos += 2;
        }
        if (pos >= spdu.size()) return false;

        // Fast zero-alloc outer TLV peeling: avoids recursively parsing inner MMS PDU twice!
        {
            size_t off   = pos;
            uint8_t t    = 0;
            size_t c_off = 0, c_len = 0;
            if (read_ber_hdr(spdu.data(), spdu.size(), off, t, c_off, c_len)
                && t == 0x61) {
                size_t pres_end = c_off + c_len;
                size_t seq_off  = c_off;
                uint8_t st      = 0;
                size_t s_off = 0, s_len = 0;
                if (read_ber_hdr(
                        spdu.data(), pres_end, seq_off, st, s_off, s_len
                    )
                    && st == 0x30) {
                    size_t pdv_end = s_off + s_len;
                    size_t cur     = s_off;
                    while (cur < pdv_end) {
                        uint8_t ft   = 0;
                        size_t f_off = 0, f_len = 0;
                        if (!read_ber_hdr(
                                spdu.data(), pdv_end, cur, ft, f_off, f_len
                            ))
                            break;
                        // [0] single-ASN1-type (0xA0) or [1] octet-aligned (0x81)
                        if (ft == 0xA0 || ft == 0x81) {
                            if (f_len == 0) return false;
                            mms_pdu_out.assign(
                                spdu.data() + f_off, spdu.data() + f_off + f_len
                            );
                            return true;
                        }
                        cur = f_off + f_len;
                    }
                }
            }
        }

        // Fallback to full BER decoder for non-standard/indefinite-length Presentation framing
        size_t off = pos;
        erim::ber::BerNode pres;
        if (!erim::ber::decode_tlv(spdu.data(), spdu.size(), off, pres))
            return false;
        if (pres.cls == erim::ber::TagClass::Application && pres.tag == 1
            && !pres.children.empty()) {
            const auto& pdv = pres.children[0];
            if (const auto* single = pdv.find_context(0)) {
                mms_pdu_out = single->value;
                return !mms_pdu_out.empty();
            }
            if (const auto* oct = pdv.find_context(1)) {
                mms_pdu_out = oct->value;
                return !mms_pdu_out.empty();
            }
        }
        return false;
    }

    bool MmsConnection::client_associate(
        const std::vector<uint8_t>& mms_init_req,
        std::vector<uint8_t>& mms_init_resp_out,
        std::string& err_out
    ) {
        // 1. Send COTP CR (Class 0, TPDU size 1024, Calling/Called TSAP 00 01)
        std::vector<uint8_t> cr = {
            0x11,                       // LI = 17
            kCotpCR,                    // CR (0xE0)
            0x00,    0x00,              // Dst ref
            0x00,    0x01,              // Src ref
            0x00,                       // Class 0
            0xC0,    0x01, 0x0D,        // TPDU size = 2^13 = 8192 (RFC 905 max)
            0xC1,    0x02, 0x00, 0x01,  // Calling TSAP
            0xC2,    0x02, 0x00, 0x01   // Called TSAP
        };
        if (!send_tpkt(cr)) {
            err_out = "Falha ao enviar COTP CR";
            return false;
        }

        std::vector<uint8_t> cc;
        if (!recv_tpkt(cc) || cc.size() < 7 || (cc[1] & 0xF0u) != kCotpCC) {
            err_out = "Resposta COTP CC invalida do servidor";
            return false;
        }

        // Parse optional TPDU size from CC
        size_t pos = 7;
        while (pos + 2 <= cc.size()) {
            uint8_t pcode = cc[pos++];
            uint8_t plen  = cc[pos++];
            if (pos + plen > cc.size()) break;
            if (pcode == 0xC0 && plen == 1 && cc[pos] >= 7 && cc[pos] <= 14) {
                m_max_tpdu = 1u << cc[pos];
            }
            pos += plen;
        }

        // 2. Send full OSI Session CN + Presentation CP + ACSE AARQ + MMS Initiate-RequestPDU
        m_osi_mode = true;
        auto spdu  = wrap_osi_connect_req(mms_init_req);
        if (!send_cotp_dt(spdu)) {
            err_out = "Falha ao enviar OSI/MMS Initiate-Request";
            return false;
        }

        // 3. Receive OSI Session AC + Presentation CPA + ACSE AARE + MMS Initiate-ResponsePDU
        std::vector<uint8_t> resp_tsdu;
        bool disc = false;
        if (!recv_cotp_dt(resp_tsdu, disc)) {
            err_out = disc ? "Servidor desconectou (COTP DR)"
                           : "Falha ao receber MMS Initiate-Response";
            return false;
        }
        if (!unwrap_osi_connect(resp_tsdu, false, mms_init_resp_out)) {
            err_out = "Falha ao decodificar OSI/ACSE/MMS Initiate-Response";
            return false;
        }
        return true;
    }

    bool MmsConnection::server_accept_association(
        InitResponder responder, std::string& err_out
    ) {
        // 1. Receive COTP CR
        std::vector<uint8_t> cr;
        if (!recv_tpkt(cr) || cr.size() < 7 || (cr[1] & 0xF0u) != kCotpCR) {
            err_out = "Pacote COTP CR invalido";
            return false;
        }

        uint8_t src_hi   = cr[4];
        uint8_t src_lo   = cr[5];
        uint8_t tpdu_exp = 0x0A;  // default 1024
        std::vector<uint8_t> calling_tsap{0x00, 0x01};
        std::vector<uint8_t> called_tsap{0x00, 0x01};

        size_t pos = 7;
        while (pos + 2 <= cr.size()) {
            uint8_t pcode = cr[pos++];
            uint8_t plen  = cr[pos++];
            if (pos + plen > cr.size()) break;
            if (pcode == 0xC0 && plen == 1 && cr[pos] >= 7 && cr[pos] <= 14) {
                tpdu_exp   = std::min<uint8_t>(cr[pos], 0x0D);
                m_max_tpdu = 1u << tpdu_exp;
            }
            else if (pcode == 0xC1) {
                calling_tsap.assign(
                    cr.begin() + (ptrdiff_t)(pos),
                    cr.begin() + (ptrdiff_t)(pos + plen)
                );
            }
            else if (pcode == 0xC2) {
                called_tsap.assign(
                    cr.begin() + (ptrdiff_t)(pos),
                    cr.begin() + (ptrdiff_t)(pos + plen)
                );
            }
            pos += plen;
        }

        // Send COTP CC
        std::vector<uint8_t> cc = {0x00,  // LI filled below
                                   kCotpCC, src_hi,
                                   src_lo,         // Dst ref = client's Src ref
                                   0x00,    0x01,  // Server Src ref
                                   0x00,           // Class 0
                                   0xC0,    0x01,
                                   tpdu_exp};
        if (!calling_tsap.empty()) {
            cc.push_back(0xC1);
            cc.push_back((uint8_t)(calling_tsap.size()));
            cc.insert(cc.end(), calling_tsap.begin(), calling_tsap.end());
        }
        if (!called_tsap.empty()) {
            cc.push_back(0xC2);
            cc.push_back((uint8_t)(called_tsap.size()));
            cc.insert(cc.end(), called_tsap.begin(), called_tsap.end());
        }
        cc[0] = (uint8_t)(cc.size() - 1u);
        if (!send_tpkt(cc)) {
            err_out = "Falha ao enviar COTP CC";
            return false;
        }

        // 2. Receive first COTP DT: auto-detect OSI Session CN (0x0D) vs Direct MMS Initiate (0xA8)
        std::vector<uint8_t> first_tsdu;
        bool disc = false;
        if (!recv_cotp_dt(first_tsdu, disc) || first_tsdu.empty()) {
            err_out = "Falha ao receber Initiate-Request";
            return false;
        }

        std::vector<uint8_t> mms_init_req;
        if (first_tsdu[0] == 0x0D) {
            m_osi_mode = true;
            if (!unwrap_osi_connect(first_tsdu, true, mms_init_req)) {
                err_out =
                    "Falha ao decodificar Session/Presentation/ACSE/MMS "
                    "Initiate-Request";
                return false;
            }
        }
        else if (first_tsdu[0] == 0xA8) {
            m_osi_mode   = false;
            mms_init_req = first_tsdu;
        }
        else {
            err_out = "Primeiro PDU apos COTP CC desconhecido";
            return false;
        }

        std::vector<uint8_t> mms_init_resp;
        if (!responder(mms_init_req, mms_init_resp, err_out)) return false;

        if (m_osi_mode) {
            return send_cotp_dt(wrap_osi_connect_resp(mms_init_resp));
        }
        return send_cotp_dt(mms_init_resp);
    }

    bool MmsConnection::send_mms_pdu(const std::vector<uint8_t>& mms_pdu) {
        if (m_osi_mode) {
            auto wrapped = wrap_osi_data(mms_pdu);
            return m_send_actor.exec([&]() { return send_cotp_dt(wrapped); });
        }
        return m_send_actor.exec([&]() { return send_cotp_dt(mms_pdu); });
    }

    bool MmsConnection::recv_mms_pdu(std::vector<uint8_t>& mms_pdu_out) {
        std::vector<uint8_t> tsdu;
        bool disc = false;
        if (!recv_cotp_dt(tsdu, disc)) return false;
        if (!m_osi_mode) {
            mms_pdu_out = std::move(tsdu);
            return true;
        }
        return unwrap_osi_data(tsdu, mms_pdu_out);
    }
}  // namespace erim::mms
