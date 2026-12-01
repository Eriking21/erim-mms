#include "ber.hpp"

#include <cstring>
#include <sstream>

namespace erim::ber
{
    const BerNode* BerNode::find_context(uint32_t ctx_tag) const noexcept {
        for (const auto& c : children) {
            if (c.cls == TagClass::Context && c.tag == ctx_tag) return &c;
        }
        return nullptr;
    }

    const BerNode* BerNode::find_universal(uint32_t univ_tag) const noexcept {
        for (const auto& c : children) {
            if (c.cls == TagClass::Universal && c.tag == univ_tag) return &c;
        }
        return nullptr;
    }

    void append_tag(std::vector<uint8_t>& out, TagClass cls, bool constructed, uint32_t tag) {
        uint8_t first = static_cast<uint8_t>(cls) | (constructed ? 0x20u : 0x00u);
        if (tag < 31u) {
            out.push_back(static_cast<uint8_t>(first | tag));
            return;
        }
        out.push_back(static_cast<uint8_t>(first | 0x1Fu));
        uint8_t buf[8];
        int     n = 0;
        uint32_t v = tag;
        do {
            buf[n++] = static_cast<uint8_t>(v & 0x7Fu);
            v >>= 7;
        } while (v > 0 && n < 8);
        for (int i = n - 1; i >= 0; --i) {
            uint8_t b = buf[i];
            if (i > 0) b |= 0x80u;
            out.push_back(b);
        }
    }

    void append_length(std::vector<uint8_t>& out, size_t len) {
        if (len < 0x80u) {
            out.push_back(static_cast<uint8_t>(len));
            return;
        }
        uint8_t buf[8];
        int     n = 0;
        size_t  v = len;
        while (v > 0 && n < 8) {
            buf[n++] = static_cast<uint8_t>(v & 0xFFu);
            v >>= 8;
        }
        out.push_back(static_cast<uint8_t>(0x80u | static_cast<uint8_t>(n)));
        for (int i = n - 1; i >= 0; --i) {
            out.push_back(buf[i]);
        }
    }

    void append_tlv(
        std::vector<uint8_t>& out,
        TagClass              cls,
        bool                  constructed,
        uint32_t              tag,
        const uint8_t*        content,
        size_t                content_len
    ) {
        append_tag(out, cls, constructed, tag);
        append_length(out, content_len);
        if (content && content_len > 0) {
            out.insert(out.end(), content, content + content_len);
        }
    }

    void append_tlv(
        std::vector<uint8_t>&       out,
        TagClass                    cls,
        bool                        constructed,
        uint32_t                    tag,
        const std::vector<uint8_t>& content
    ) {
        append_tlv(out, cls, constructed, tag, content.data(), content.size());
    }

    std::vector<uint8_t> encode_int_bytes(int64_t v) {
        uint64_t u = static_cast<uint64_t>(v);
        uint8_t  raw[8];
        for (int i = 7; i >= 0; --i) {
            raw[i] = static_cast<uint8_t>(u & 0xFFu);
            u >>= 8;
        }
        int start = 0;
        while (start < 7) {
            if (raw[start] == 0x00 && (raw[start + 1] & 0x80u) == 0) {
                ++start;
            }
            else if (raw[start] == 0xFF && (raw[start + 1] & 0x80u) != 0) {
                ++start;
            }
            else {
                break;
            }
        }
        return std::vector<uint8_t>(raw + start, raw + 8);
    }

    std::vector<uint8_t> encode_uint_bytes(uint64_t v) {
        uint8_t raw[9]{};
        int     start = 8;
        do {
            raw[start--] = static_cast<uint8_t>(v & 0xFFu);
            v >>= 8;
        } while (v > 0 && start >= 1);
        ++start;
        if (raw[start] & 0x80u) {
            raw[--start] = 0x00;
        }
        return std::vector<uint8_t>(raw + start, raw + 9);
    }

    std::vector<uint8_t> encode_float32_mms_bytes(float v) {
        uint32_t bits = 0;
        std::memcpy(&bits, &v, sizeof(bits));
        return {
            0x08, // 8-bit exponent width (IEEE 754 binary32)
            static_cast<uint8_t>((bits >> 24) & 0xFFu),
            static_cast<uint8_t>((bits >> 16) & 0xFFu),
            static_cast<uint8_t>((bits >> 8) & 0xFFu),
            static_cast<uint8_t>(bits & 0xFFu)
        };
    }

    std::vector<uint8_t> encode_float64_mms_bytes(double v) {
        uint64_t bits = 0;
        std::memcpy(&bits, &v, sizeof(bits));
        return {
            0x0B, // 11-bit exponent width (IEEE 754 binary64)
            static_cast<uint8_t>((bits >> 56) & 0xFFu),
            static_cast<uint8_t>((bits >> 48) & 0xFFu),
            static_cast<uint8_t>((bits >> 40) & 0xFFu),
            static_cast<uint8_t>((bits >> 32) & 0xFFu),
            static_cast<uint8_t>((bits >> 24) & 0xFFu),
            static_cast<uint8_t>((bits >> 16) & 0xFFu),
            static_cast<uint8_t>((bits >> 8) & 0xFFu),
            static_cast<uint8_t>(bits & 0xFFu)
        };
    }

    std::vector<uint8_t> encode_oid_bytes(std::string_view dotted_oid) {
        std::vector<uint32_t> arcs;
        size_t                pos = 0;
        while (pos < dotted_oid.size()) {
            size_t dot = dotted_oid.find('.', pos);
            if (dot == std::string_view::npos) dot = dotted_oid.size();
            std::string_view part = dotted_oid.substr(pos, dot - pos);
            if (!part.empty()) {
                uint32_t val = 0;
                for (char c : part) {
                    if (c < '0' || c > '9') return {};
                    val = val * 10u + static_cast<uint32_t>(c - '0');
                }
                arcs.push_back(val);
            }
            pos = dot + 1;
        }
        if (arcs.size() < 2) return {};
        std::vector<uint8_t> out;
        out.push_back(static_cast<uint8_t>(arcs[0] * 40u + arcs[1]));
        for (size_t i = 2; i < arcs.size(); ++i) {
            uint32_t v = arcs[i];
            uint8_t  buf[8];
            int      n = 0;
            do {
                buf[n++] = static_cast<uint8_t>(v & 0x7Fu);
                v >>= 7;
            } while (v > 0 && n < 8);
            for (int j = n - 1; j >= 0; --j) {
                uint8_t b = buf[j];
                if (j > 0) b |= 0x80u;
                out.push_back(b);
            }
        }
        return out;
    }

    std::vector<uint8_t> encode_bitstring_bytes(const std::vector<bool>& bits) {
        uint8_t unused = static_cast<uint8_t>((8u - (bits.size() % 8u)) % 8u);
        size_t  nbytes = (bits.size() + 7u) / 8u;
        std::vector<uint8_t> out(1 + nbytes, 0);
        out[0] = unused;
        for (size_t i = 0; i < bits.size(); ++i) {
            if (bits[i]) {
                out[1 + (i / 8u)] |= static_cast<uint8_t>(0x80u >> (i % 8u));
            }
        }
        return out;
    }

    void append_bool(std::vector<uint8_t>& out, bool v, TagClass cls, uint32_t tag) {
        uint8_t b = v ? 0xFFu : 0x00u;
        append_tlv(out, cls, false, tag, &b, 1);
    }

    void append_int(std::vector<uint8_t>& out, int64_t v, TagClass cls, uint32_t tag) {
        auto bytes = encode_int_bytes(v);
        append_tlv(out, cls, false, tag, bytes);
    }

    void append_uint(std::vector<uint8_t>& out, uint64_t v, TagClass cls, uint32_t tag) {
        auto bytes = encode_uint_bytes(v);
        append_tlv(out, cls, false, tag, bytes);
    }

    void append_string(std::vector<uint8_t>& out, std::string_view s, TagClass cls, uint32_t tag) {
        append_tlv(out, cls, false, tag, reinterpret_cast<const uint8_t*>(s.data()), s.size());
    }

    void append_oid(std::vector<uint8_t>& out, std::string_view dotted_oid, TagClass cls, uint32_t tag) {
        auto bytes = encode_oid_bytes(dotted_oid);
        append_tlv(out, cls, false, tag, bytes);
    }

    void append_bitstring(std::vector<uint8_t>& out, const std::vector<bool>& bits, TagClass cls, uint32_t tag) {
        auto bytes = encode_bitstring_bytes(bits);
        append_tlv(out, cls, false, tag, bytes);
    }

    void append_null(std::vector<uint8_t>& out, TagClass cls, uint32_t tag) {
        append_tlv(out, cls, false, tag, nullptr, 0);
    }

    bool decode_tlv(const uint8_t* data, size_t len, size_t& offset, BerNode& out, int depth) {
        if (depth > 32 || offset >= len) return false;
        out = BerNode{};

        uint8_t b0      = data[offset++];
        out.cls         = static_cast<TagClass>(b0 & 0xC0u);
        out.constructed = (b0 & 0x20u) != 0;
        uint32_t t      = b0 & 0x1Fu;
        if (t == 31u) {
            t         = 0;
            int count = 0;
            while (true) {
                if (offset >= len || count >= 5) return false;
                uint8_t tb = data[offset++];
                t          = (t << 7) | (tb & 0x7Fu);
                ++count;
                if ((tb & 0x80u) == 0) break;
            }
        }
        out.tag = t;

        if (offset >= len) return false;
        uint8_t lb = data[offset++];
        if (lb == 0x80u) {
            // Indefinite length (must be constructed; ends with EOC 0x00 0x00)
            if (!out.constructed) return false;
            size_t content_start = offset;
            while (true) {
                if (offset + 1 >= len) return false;
                if (data[offset] == 0x00 && data[offset + 1] == 0x00) {
                    out.value.assign(data + content_start, data + offset);
                    offset += 2;
                    return true;
                }
                BerNode child;
                if (!decode_tlv(data, len, offset, child, depth + 1)) return false;
                out.children.push_back(std::move(child));
            }
        }

        size_t content_len = 0;
        if ((lb & 0x80u) == 0) {
            content_len = lb;
        }
        else {
            size_t nlen = lb & 0x7Fu;
            if (nlen == 0 || nlen > 8 || offset + nlen > len) return false;
            for (size_t i = 0; i < nlen; ++i) {
                content_len = (content_len << 8) | data[offset++];
            }
        }

        if (offset + content_len > len) return false;
        const uint8_t* content_ptr = data + offset;
        out.value.assign(content_ptr, content_ptr + content_len);
        offset += content_len;

        if (out.constructed && content_len > 0) {
            // Best-effort recursive decode of children
            size_t child_off = 0;
            while (child_off < content_len) {
                BerNode child;
                if (!decode_tlv(content_ptr, content_len, child_off, child, depth + 1)) {
                    out.children.clear();
                    break;
                }
                out.children.push_back(std::move(child));
            }
        }
        return true;
    }

    bool decode_children(const uint8_t* data, size_t len, std::vector<BerNode>& out, int depth) {
        out.clear();
        size_t off = 0;
        while (off < len) {
            BerNode n;
            if (!decode_tlv(data, len, off, n, depth)) return false;
            out.push_back(std::move(n));
        }
        return true;
    }

    bool decode_bool(const std::vector<uint8_t>& bytes, bool& out) {
        if (bytes.empty()) return false;
        out = (bytes[0] != 0);
        return true;
    }

    bool decode_int64(const std::vector<uint8_t>& bytes, int64_t& out) {
        if (bytes.empty() || bytes.size() > 8) return false;
        uint64_t acc = (bytes[0] & 0x80u) ? ~uint64_t{0} : uint64_t{0};
        for (uint8_t b : bytes) acc = (acc << 8) | b;
        out = static_cast<int64_t>(acc);
        return true;
    }

    bool decode_uint64(const std::vector<uint8_t>& bytes, uint64_t& out) {
        if (bytes.empty() || bytes.size() > 9) return false;
        size_t start = 0;
        if (bytes.size() == 9) {
            if (bytes[0] != 0x00) return false;
            start = 1;
        }
        uint64_t acc = 0;
        for (size_t i = start; i < bytes.size(); ++i) acc = (acc << 8) | bytes[i];
        out = acc;
        return true;
    }

    bool decode_float_mms(const std::vector<uint8_t>& bytes, double& out) {
        if (bytes.size() == 5 && bytes[0] == 0x08) {
            uint32_t bits = (static_cast<uint32_t>(bytes[1]) << 24)
                          | (static_cast<uint32_t>(bytes[2]) << 16)
                          | (static_cast<uint32_t>(bytes[3]) << 8)
                          | static_cast<uint32_t>(bytes[4]);
            float f = 0.0f;
            std::memcpy(&f, &bits, sizeof(f));
            out = static_cast<double>(f);
            return true;
        }
        if (bytes.size() == 9 && bytes[0] == 0x0B) {
            uint64_t bits = 0;
            for (int i = 1; i <= 8; ++i) bits = (bits << 8) | bytes[static_cast<size_t>(i)];
            double d = 0.0;
            std::memcpy(&d, &bits, sizeof(d));
            out = d;
            return true;
        }
        return false;
    }

    bool decode_oid(const std::vector<uint8_t>& bytes, std::string& out) {
        if (bytes.empty()) return false;
        std::ostringstream oss;
        uint32_t           first = bytes[0];
        uint32_t           a0    = first < 40u ? 0u : (first < 80u ? 1u : 2u);
        uint32_t           a1    = first - a0 * 40u;
        oss << a0 << '.' << a1;
        size_t i = 1;
        while (i < bytes.size()) {
            uint32_t val = 0;
            while (i < bytes.size()) {
                uint8_t b = bytes[i++];
                val       = (val << 7) | (b & 0x7Fu);
                if ((b & 0x80u) == 0) break;
            }
            oss << '.' << val;
        }
        out = oss.str();
        return true;
    }

    bool decode_bitstring(const std::vector<uint8_t>& bytes, std::vector<bool>& out) {
        if (bytes.empty()) return false;
        uint8_t unused = bytes[0];
        if (unused > 7) return false;
        size_t total_bits = (bytes.size() - 1) * 8u;
        if (unused > total_bits) return false;
        total_bits -= unused;
        out.clear();
        out.reserve(total_bits);
        for (size_t i = 0; i < total_bits; ++i) {
            uint8_t byte = bytes[1 + (i / 8u)];
            out.push_back((byte & (0x80u >> (i % 8u))) != 0);
        }
        return true;
    }

    std::string decode_string(const std::vector<uint8_t>& bytes) {
        return std::string(reinterpret_cast<const char*>(bytes.data()), bytes.size());
    }
} // namespace erim::ber
