#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace erim::ber
{
    enum class TagClass : uint8_t {
        Universal   = 0x00,
        Application = 0x40,
        Context     = 0x80,
        Private     = 0xC0
    };

    namespace UniversalTag
    {
        inline constexpr uint32_t Boolean         = 0x01;
        inline constexpr uint32_t Integer         = 0x02;
        inline constexpr uint32_t BitString       = 0x03;
        inline constexpr uint32_t OctetString     = 0x04;
        inline constexpr uint32_t Null            = 0x05;
        inline constexpr uint32_t ObjectId        = 0x06;
        inline constexpr uint32_t External        = 0x08;
        inline constexpr uint32_t Utf8String      = 0x0C;
        inline constexpr uint32_t Sequence        = 0x10;
        inline constexpr uint32_t Set             = 0x11;
        inline constexpr uint32_t Ia5String       = 0x16;
        inline constexpr uint32_t UtcTime         = 0x17;
        inline constexpr uint32_t GeneralizedTime = 0x18;
        inline constexpr uint32_t VisibleString   = 0x1A;
    }  // namespace UniversalTag

    struct BerNode {
        TagClass cls{TagClass::Universal};
        bool constructed{false};
        uint32_t tag{0};
        std::vector<uint8_t> value;
        std::vector<BerNode> children;

        const BerNode* find_context(uint32_t ctx_tag) const noexcept;
        const BerNode* find_universal(uint32_t univ_tag) const noexcept;
    };

    // Low-level TLV encoding
    void append_tag(
        std::vector<uint8_t>& out, TagClass cls, bool constructed, uint32_t tag
    );
    void append_length(std::vector<uint8_t>& out, size_t len);
    void append_tlv(
        std::vector<uint8_t>& out,
        TagClass cls,
        bool constructed,
        uint32_t tag,
        const uint8_t* content,
        size_t content_len
    );
    void append_tlv(
        std::vector<uint8_t>& out,
        TagClass cls,
        bool constructed,
        uint32_t tag,
        const std::vector<uint8_t>& content
    );

    // Typed value encoders (returns raw value bytes without outer tag/length, or full TLV helpers)
    std::vector<uint8_t> encode_int_bytes(int64_t v);
    std::vector<uint8_t> encode_uint_bytes(uint64_t v);
    std::vector<uint8_t> encode_float32_mms_bytes(float v);
    std::vector<uint8_t> encode_float64_mms_bytes(double v);
    std::vector<uint8_t> encode_oid_bytes(std::string_view dotted_oid);
    std::vector<uint8_t> encode_bitstring_bytes(const std::vector<bool>& bits);

    void append_bool(
        std::vector<uint8_t>& out,
        bool v,
        TagClass cls = TagClass::Universal,
        uint32_t tag = UniversalTag::Boolean
    );
    void append_int(
        std::vector<uint8_t>& out,
        int64_t v,
        TagClass cls = TagClass::Universal,
        uint32_t tag = UniversalTag::Integer
    );
    void append_uint(
        std::vector<uint8_t>& out,
        uint64_t v,
        TagClass cls = TagClass::Universal,
        uint32_t tag = UniversalTag::Integer
    );
    void append_string(
        std::vector<uint8_t>& out,
        std::string_view s,
        TagClass cls = TagClass::Universal,
        uint32_t tag = UniversalTag::VisibleString
    );
    void append_oid(
        std::vector<uint8_t>& out,
        std::string_view dotted_oid,
        TagClass cls = TagClass::Universal,
        uint32_t tag = UniversalTag::ObjectId
    );
    void append_bitstring(
        std::vector<uint8_t>& out,
        const std::vector<bool>& bits,
        TagClass cls = TagClass::Universal,
        uint32_t tag = UniversalTag::BitString
    );
    void append_null(
        std::vector<uint8_t>& out,
        TagClass cls = TagClass::Universal,
        uint32_t tag = UniversalTag::Null
    );

    // Decoding (supports short, long, Base-128 tags, and indefinite length 0x80..0x00 0x00)
    bool decode_tlv(
        const uint8_t* data,
        size_t len,
        size_t& offset,
        BerNode& out,
        int depth = 0
    );
    bool decode_children(
        const uint8_t* data,
        size_t len,
        std::vector<BerNode>& out,
        int depth = 0
    );

    bool decode_bool(const std::vector<uint8_t>& bytes, bool& out);
    bool decode_int64(const std::vector<uint8_t>& bytes, int64_t& out);
    bool decode_uint64(const std::vector<uint8_t>& bytes, uint64_t& out);
    bool decode_float_mms(const std::vector<uint8_t>& bytes, double& out);
    bool decode_oid(const std::vector<uint8_t>& bytes, std::string& out);
    bool
    decode_bitstring(const std::vector<uint8_t>& bytes, std::vector<bool>& out);
    std::string decode_string(const std::vector<uint8_t>& bytes);
}  // namespace erim::ber
