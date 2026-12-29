#include "mms_gallery.hpp"
#include "tls_transport.hpp"

#include <algorithm>
#include <chrono>
#include <cstring>
#include <thread>

namespace erim::mms
{
    using namespace erim::ber;
    using namespace erim::unified;

    namespace
    {
        uint64_t steady_now_ms() noexcept {
            return erim::unified::clock_hardware_now_us() / 1000ULL;
        }

        constexpr size_t kMaxOpenFiles   = 64u;
        constexpr size_t kMaxOpenUploads = 64u;
        constexpr int kMaxServerSessions = 64;

        bool is_path_within(
            const std::filesystem::path& root,
            const std::filesystem::path& candidate
        ) {
            auto rit = root.begin();
            auto cit = candidate.begin();
            for (; rit != root.end(); ++rit, ++cit) {
                if (cit == candidate.end() || *rit != *cit) return false;
            }
            return true;
        }

        bool resolve_safe_rel_path(
            const std::filesystem::path& root,
            std::string_view rel,
            std::filesystem::path& out
        ) {
            if (rel.empty() || rel.size() > 512) return false;
            if (rel.find('\0') != std::string_view::npos) return false;
            std::string s(rel);
            std::replace(s.begin(), s.end(), '\\', '/');
            while (!s.empty() && s.front() == '/') s.erase(s.begin());
            if (s.empty() || s.find(':') != std::string::npos) return false;
            std::filesystem::path p(s);
            for (const auto& part : p) {
                if (part == ".." || part == ".") return false;
            }

            std::error_code ec;
            const std::filesystem::path canon_root =
                std::filesystem::weakly_canonical(root, ec);
            if (ec) return false;

            std::filesystem::path cur = root;
            for (const auto& part : p) {
                cur /= part;
                const auto st = std::filesystem::symlink_status(cur, ec);
                if (!ec && std::filesystem::is_symlink(st)) return false;
                ec.clear();
            }

            const std::filesystem::path canon_target =
                std::filesystem::weakly_canonical(root / p, ec);
            if (ec || !is_path_within(canon_root, canon_target)) return false;
            if (canon_target == canon_root) return false;
            out = canon_target;
            return true;
        }

        std::string extract_fn(const BerNode& fn_node) {
            std::string out;
            if (!fn_node.children.empty()) {
                for (const auto& c : fn_node.children)
                    out += decode_string(c.value);
            }
            else if (!fn_node.value.empty()) {
                out = decode_string(fn_node.value);
            }
            return out;
        }

        // ── Zero-alloc BER helpers para hot path ReadRequest / ReadResponse ───
        inline bool read_tlv_fast(
            const uint8_t* data,
            size_t len,
            size_t& off,
            uint8_t& tag_byte,
            size_t& val_off,
            size_t& val_len
        ) noexcept {
            if (off >= len) return false;
            tag_byte = data[off++];
            if ((tag_byte & 0x1Fu) == 0x1Fu)
                return false;  // high-tag -> fallback
            if (off >= len) return false;
            uint8_t lb = data[off++];
            if ((lb & 0x80u) == 0) {
                val_len = lb;
            }
            else {
                uint8_t n = lb & 0x7Fu;
                if (n == 0 || n > 4 || n > len - off) return false;
                val_len = 0;
                for (uint8_t i = 0; i < n; ++i)
                    val_len = (val_len << 8) | data[off++];
            }
            if (val_len > len - off) return false;
            val_off = off;
            off += val_len;
            return true;
        }

        inline bool
        decode_u64_raw(const uint8_t* p, size_t n, uint64_t& out) noexcept {
            if (n == 0 || n > 9) return false;
            uint64_t v = 0;
            for (size_t i = 0; i < n; ++i) v = (v << 8) | p[i];
            out = v;
            return true;
        }

        inline bool
        decode_i64_raw(const uint8_t* p, size_t n, int64_t& out) noexcept {
            if (n == 0 || n > 8) return false;
            int64_t v = (p[0] & 0x80u) ? -1 : 0;
            for (size_t i = 0; i < n; ++i) v = (v << 8) | p[i];
            out = v;
            return true;
        }

        inline bool
        decode_float_mms_raw(const uint8_t* p, size_t n, double& out) noexcept {
            if (n == 5 && p[0] == 8) {
                uint32_t bits = ((uint32_t)(p[1]) << 24)
                                | ((uint32_t)(p[2]) << 16)
                                | ((uint32_t)(p[3]) << 8) | (uint32_t)(p[4]);
                float f = 0.0f;
                std::memcpy(&f, &bits, sizeof(f));
                out = (double)f;
                return true;
            }
            if (n == 9 && p[0] == 11) {
                uint64_t bits = 0;
                for (int i = 1; i <= 8; ++i) bits = (bits << 8) | p[i];
                double d = 0.0;
                std::memcpy(&d, &bits, sizeof(d));
                out = d;
                return true;
            }
            return false;
        }

        inline void append_uint_tlv_fast(
            std::vector<uint8_t>& out, uint8_t tag_byte, uint64_t v
        ) {
            uint8_t raw[9]{};
            int start = 8;
            do {
                raw[start--] = (uint8_t)(v & 0xFFu);
                v >>= 8;
            } while (v > 0 && start >= 1);
            ++start;
            if (raw[start] & 0x80u) raw[--start] = 0x00;
            const size_t n = (size_t)(9 - start);
            out.push_back(tag_byte);
            out.push_back((uint8_t)n);
            out.insert(out.end(), raw + start, raw + 9);
        }

        inline void append_int_tlv_fast(
            std::vector<uint8_t>& out, uint8_t tag_byte, int64_t v
        ) {
            uint64_t u = (uint64_t)v;
            uint8_t raw[8];
            for (int i = 7; i >= 0; --i) {
                raw[i] = (uint8_t)(u & 0xFFu);
                u >>= 8;
            }
            int start = 0;
            while (start < 7) {
                if (raw[start] == 0x00 && (raw[start + 1] & 0x80u) == 0)
                    ++start;
                else if (raw[start] == 0xFF && (raw[start + 1] & 0x80u) != 0)
                    ++start;
                else
                    break;
            }
            const size_t n = (size_t)(8 - start);
            out.push_back(tag_byte);
            out.push_back((uint8_t)n);
            out.insert(out.end(), raw + start, raw + 8);
        }

        template <typename T>
        inline bool mms_submit_write(
            uint8_t* token_ptr, const Snap* snap, const T& v
        ) noexcept {
            if (!snap) return false;
            erim::unified::SnapWriteReq req{};
            req.ro_snap    = snap;
            if constexpr (
                std::is_same_v<
                    std::decay_t<T>,
                    erim::TrivialVarlen<const char, erim::unified::TicketHead>>
                || std::is_same_v<
                    std::decay_t<T>,
                    erim::TrivialVarlen<const uint8_t, erim::unified::TicketHead>>) {
                req.val.ptr = (void*)v.ptr;
            } else {
                req.val = Unit{v};
            }
            req.token_ptr  = token_ptr;
            req.out_status = nullptr;
            req.out_done   = nullptr;
            return erim::Routine<erim::unified::SNAPSHOT_POOL>()
                .service<
                    erim::unified::ServiceId::Snapshot,
                    erim::unified::SnapTask::SnapWrite>(req)
                .deliver();
        }

        inline bool mms_write_snap_u(const Snap* snap, Unit u) noexcept {
            return mms_submit_write(nullptr, snap, u);
        }

        // Zero-alloc scalar BER encoder directly onto a reused flat buffer!
        inline void
        append_snap_ber_fast(const Snap* snap, std::vector<uint8_t>& out) {
            if (!snap) {
                // AccessError(10 = object-non-existent): [0] 0x80 0x01 0x0A
                const uint8_t err_tlv[3] = {0x80, 0x01, 0x0A};
                out.insert(out.end(), err_tlv, err_tlv + 3);
                return;
            }
            const Unit val = snap->pull();
            switch (snap->type.raw()) {
                case TypeCode::VAR_F64().raw(): {
                    uint64_t bits = 0u;
                    std::memcpy(&bits, &val.f64, sizeof(bits));
                    uint8_t tlv[11];
                    tlv[0] = 0x87;  // Context primitive [7]
                    tlv[1] = 0x09;  // len = 9
                    tlv[2] = 0x0B;  // exponent width = 11 (IEEE binary64)
                    for (int i = 0; i < 8; ++i)
                        tlv[3 + i] = (uint8_t)((bits >> (56 - i * 8)) & 0xFFu);
                    out.insert(out.end(), tlv, tlv + 11);
                    return;
                }
                case TypeCode::VAR_F32().raw(): {
                    uint32_t bits = 0u;
                    std::memcpy(&bits, &val.f32, sizeof(bits));
                    uint8_t tlv[7];
                    tlv[0] = 0x87;
                    tlv[1] = 0x05;
                    tlv[2] = 0x08;  // exponent width = 8 (IEEE binary32)
                    tlv[3] = (uint8_t)((bits >> 24) & 0xFFu);
                    tlv[4] = (uint8_t)((bits >> 16) & 0xFFu);
                    tlv[5] = (uint8_t)((bits >> 8) & 0xFFu);
                    tlv[6] = (uint8_t)(bits & 0xFFu);
                    out.insert(out.end(), tlv, tlv + 7);
                    return;
                }
                case TypeCode::VAR_BOOL().raw(): {
                    const uint8_t tlv[3] = {
                        0x83, 0x01, (uint8_t)(val.u8 ? 0xFFu : 0x00u)
                    };
                    out.insert(out.end(), tlv, tlv + 3);
                    return;
                }
                case TypeCode::VAR_I8().raw():
                    append_int_tlv_fast(out, 0x85, (int64_t)val.i8);
                    return;
                case TypeCode::VAR_I16().raw():
                    append_int_tlv_fast(out, 0x85, (int64_t)val.i16);
                    return;
                case TypeCode::VAR_I32().raw():
                    append_int_tlv_fast(out, 0x85, (int64_t)val.i32);
                    return;
                case TypeCode::VAR_I64().raw():
                    append_int_tlv_fast(out, 0x85, val.i64);
                    return;
                case TypeCode::VAR_U8().raw():
                    append_uint_tlv_fast(out, 0x86, (uint64_t)val.u8);
                    return;
                case TypeCode::VAR_U16().raw():
                    append_uint_tlv_fast(out, 0x86, (uint64_t)val.u16);
                    return;
                case TypeCode::VAR_U32().raw():
                    append_uint_tlv_fast(out, 0x86, (uint64_t)val.u32);
                    return;
                case TypeCode::VAR_U64().raw():
                    append_uint_tlv_fast(out, 0x86, val.u64);
                    return;
                default:
                    encode_unified_to_ber(
                        type_code_to_var_type(snap->type), val, out
                    );
                    return;
            }
        }

        inline bool decode_raw_to_snap_fast(
            uint8_t tag_byte, const uint8_t* p, size_t n, Snap* snap
        ) noexcept {
            if (!snap || (tag_byte & 0xC0u) != 0x80u) return false;
            const uint8_t tag = tag_byte & 0x1Fu;
            if (tag == 0) return true;  // AccessError -> skip silently
            switch (snap->type.raw()) {
                case TypeCode::VAR_F64().raw(): {
                    double dv = 0.0;
                    if (tag != 7 || !decode_float_mms_raw(p, n, dv))
                        return false;
                    return mms_write_snap_u(snap, Unit::from_f64(dv));
                }
                case TypeCode::VAR_F32().raw(): {
                    double dv = 0.0;
                    if (tag != 7 || !decode_float_mms_raw(p, n, dv))
                        return false;
                    return mms_write_snap_u(
                        snap, Unit::from_f32((float)dv)
                    );
                }
                case TypeCode::VAR_BOOL().raw(): {
                    if (tag != 3 || n == 0) return false;
                    return mms_write_snap_u(
                        snap, Unit::from_u8(p[0] != 0 ? 1u : 0u)
                    );
                }
                case TypeCode::VAR_I8().raw():
                case TypeCode::VAR_I16().raw():
                case TypeCode::VAR_I32().raw():
                case TypeCode::VAR_I64().raw(): {
                    int64_t iv = 0;
                    if ((tag != 5 && tag != 6) || !decode_i64_raw(p, n, iv))
                        return false;
                    Unit u = Unit::zero();
                    if (snap->type == TypeCode::VAR_I8())
                        u = Unit::from_i8((int8_t)iv);
                    else if (snap->type == TypeCode::VAR_I16())
                        u = Unit::from_i16((int16_t)iv);
                    else if (snap->type == TypeCode::VAR_I32())
                        u = Unit::from_i32((int32_t)iv);
                    else
                        u = Unit::from_i64(iv);
                    return mms_write_snap_u(snap, u);
                }
                case TypeCode::VAR_U8().raw():
                case TypeCode::VAR_U16().raw():
                case TypeCode::VAR_U32().raw():
                case TypeCode::VAR_U64().raw(): {
                    uint64_t uv = 0;
                    if ((tag != 6 && tag != 5) || !decode_u64_raw(p, n, uv))
                        return false;
                    Unit u = Unit::zero();
                    if (snap->type == TypeCode::VAR_U8())
                        u = Unit::from_u8((uint8_t)uv);
                    else if (snap->type == TypeCode::VAR_U16())
                        u = Unit::from_u16((uint16_t)uv);
                    else if (snap->type == TypeCode::VAR_U32())
                        u = Unit::from_u32((uint32_t)uv);
                    else
                        u = Unit::from_u64(uv);
                    return mms_write_snap_u(snap, u);
                }
                case TypeCode::VEC_OCTET().raw():
                case TypeCode::VEC_U8().raw():
                    if (tag != 9) return false;
                    publish_bytes_snap(snap, Snap::Output, p, n);
                    return true;
                case TypeCode::VEC_UTF8().raw():
                case TypeCode::VEC_VISIBLE().raw():
                case TypeCode::VEC_IA5().raw():
                case TypeCode::VEC_ASCII().raw():
                case TypeCode::VEC_UTC().raw():
                case TypeCode::VEC_GENTIME().raw():
                case TypeCode::VEC_OID().raw():
                    if (tag != 10 && tag != 11 && tag != 16 && tag != 17)
                        return false;
                    publish_string_snap(
                        snap, Snap::Output, std::string_view((const char*)p, n)
                    );
                    return true;
                default:
                    return false;
            }
        }

        // Wrap Confirmed-Request/Response PDU into a reused flat buffer:
        //   [0xA0/0xA1] <len> ( [0x02 <inv_len> <inv>] + service_tlv )
        inline void wrap_confirmed_fast(
            std::vector<uint8_t>& out,
            uint8_t outer_tag_byte,
            uint32_t invoke_id,
            const uint8_t* service_tlv,
            size_t service_len
        ) {
            uint8_t inv_buf[8];
            size_t inv_n = 0;
            {
                uint8_t raw[5]{};
                int start  = 4;
                uint64_t v = invoke_id;
                do {
                    raw[start--] = (uint8_t)(v & 0xFFu);
                    v >>= 8;
                } while (v > 0 && start >= 1);
                ++start;
                if (raw[start] & 0x80u) raw[--start] = 0x00;
                const size_t len = (size_t)(5 - start);
                inv_buf[0]       = 0x02;  // Universal INTEGER
                inv_buf[1]       = (uint8_t)len;
                std::memcpy(inv_buf + 2, raw + start, len);
                inv_n = 2 + len;
            }
            const size_t body_len = inv_n + service_len;
            out.clear();
            out.reserve(6 + body_len);
            out.push_back(outer_tag_byte);
            append_length(out, body_len);
            out.insert(out.end(), inv_buf, inv_buf + inv_n);
            out.insert(out.end(), service_tlv, service_tlv + service_len);
        }

        void
        append_type_spec_for_vartype(VarType vt, std::vector<uint8_t>& out) {
            switch (vt) {
                case VarType::Bool:
                    append_null(out, TagClass::Context, 3);
                    break;
                case VarType::BitString:
                    append_int(out, 32, TagClass::Context, 4);
                    break;
                case VarType::Int8:
                    append_int(out, 8, TagClass::Context, 5);
                    break;
                case VarType::Int16:
                    append_int(out, 16, TagClass::Context, 5);
                    break;
                case VarType::Int32:
                    append_int(out, 32, TagClass::Context, 5);
                    break;
                case VarType::Int64:
                    append_int(out, 64, TagClass::Context, 5);
                    break;
                case VarType::UInt8:
                    append_int(out, 8, TagClass::Context, 6);
                    break;
                case VarType::UInt16:
                    append_int(out, 16, TagClass::Context, 6);
                    break;
                case VarType::UInt32:
                    append_int(out, 32, TagClass::Context, 6);
                    break;
                case VarType::UInt64:
                    append_int(out, 64, TagClass::Context, 6);
                    break;
                case VarType::Float32: {
                    std::vector<uint8_t> fp;
                    append_uint(
                        fp, 32, TagClass::Universal, UniversalTag::Integer
                    );
                    append_uint(
                        fp, 8, TagClass::Universal, UniversalTag::Integer
                    );
                    append_tlv(out, TagClass::Context, true, 7, fp);
                    break;
                }
                case VarType::Float64: {
                    std::vector<uint8_t> fp;
                    append_uint(
                        fp, 64, TagClass::Universal, UniversalTag::Integer
                    );
                    append_uint(
                        fp, 11, TagClass::Universal, UniversalTag::Integer
                    );
                    append_tlv(out, TagClass::Context, true, 7, fp);
                    break;
                }
                case VarType::OctetString:
                    append_int(out, 0, TagClass::Context, 9);
                    break;
                case VarType::VisibleString:
                case VarType::Ia5String:
                case VarType::ObjectId:
                    append_int(out, 0, TagClass::Context, 10);
                    break;
                case VarType::GeneralizedTime:
                    append_null(out, TagClass::Context, 11);
                    break;
                case VarType::Utf8String:
                    append_int(out, 0, TagClass::Context, 16);
                    break;
                case VarType::UtcTime:
                    append_null(out, TagClass::Context, 17);
                    break;
                default:
                    append_null(out, TagClass::Context, 0);
                    break;
            }
        }
    }  // namespace

    // ── Conversão bijectiva 1-para-1 VarType <-> TypeCode ─────────────────────
    TypeCode var_type_to_type_code(VarType t) noexcept {
        switch (t) {
            case VarType::Node:
                return TypeCode::VEC_STR();
            case VarType::Array:
                return TypeCode::VEC_ARR();
            case VarType::Bool:
                return TypeCode::VAR_BOOL();
            case VarType::Int8:
                return TypeCode::VAR_I8();
            case VarType::Int16:
                return TypeCode::VAR_I16();
            case VarType::Int32:
                return TypeCode::VAR_I32();
            case VarType::Int64:
                return TypeCode::VAR_I64();
            case VarType::UInt8:
                return TypeCode::VAR_U8();
            case VarType::UInt16:
                return TypeCode::VAR_U16();
            case VarType::UInt32:
                return TypeCode::VAR_U32();
            case VarType::UInt64:
                return TypeCode::VAR_U64();
            case VarType::Float32:
                return TypeCode::VAR_F32();
            case VarType::Float64:
                return TypeCode::VAR_F64();
            case VarType::BitString:
                return TypeCode::VEC_BITSTR();
            case VarType::OctetString:
                return TypeCode::VEC_OCTET();
            case VarType::Utf8String:
                return TypeCode::VEC_UTF8();
            case VarType::VisibleString:
                return TypeCode::VEC_VISIBLE();
            case VarType::Ia5String:
                return TypeCode::VEC_IA5();
            case VarType::UtcTime:
                return TypeCode::VEC_UTC();
            case VarType::GeneralizedTime:
                return TypeCode::VEC_GENTIME();
            case VarType::ObjectId:
                return TypeCode::VEC_OID();
            case VarType::Null:
            default:
                return TypeCode::VAR_NULL();
        }
    }

    VarType type_code_to_var_type(TypeCode tc) noexcept {
        switch (tc.raw()) {
            case TypeCode::VEC_STR().raw():
            case TypeCode::VEC_ANY().raw():
                return VarType::Node;
            case TypeCode::VEC_ARR().raw():
                return VarType::Array;
            case TypeCode::VAR_BOOL().raw():
                return VarType::Bool;
            case TypeCode::VAR_I8().raw():
                return VarType::Int8;
            case TypeCode::VAR_I16().raw():
                return VarType::Int16;
            case TypeCode::VAR_I32().raw():
                return VarType::Int32;
            case TypeCode::VAR_I64().raw():
                return VarType::Int64;
            case TypeCode::VAR_U8().raw():
            case TypeCode::VAR_OCTET().raw():
                return VarType::UInt8;
            case TypeCode::VAR_U16().raw():
                return VarType::UInt16;
            case TypeCode::VAR_U32().raw():
                return VarType::UInt32;
            case TypeCode::VAR_U64().raw():
            case TypeCode::VAR_UTC64().raw():
            case TypeCode::VAR_RAW().raw():
                return VarType::UInt64;
            case TypeCode::VAR_F32().raw():
                return VarType::Float32;
            case TypeCode::VAR_F64().raw():
                return VarType::Float64;
            case TypeCode::VEC_BITSTR().raw():
                return VarType::BitString;
            case TypeCode::VEC_OCTET().raw():
            case TypeCode::VEC_U8().raw():
                return VarType::OctetString;
            case TypeCode::VEC_UTF8().raw():
                return VarType::Utf8String;
            case TypeCode::VEC_VISIBLE().raw():
            case TypeCode::VEC_ASCII().raw():
                return VarType::VisibleString;
            case TypeCode::VEC_IA5().raw():
                return VarType::Ia5String;
            case TypeCode::VEC_UTC().raw():
                return VarType::UtcTime;
            case TypeCode::VEC_GENTIME().raw():
                return VarType::GeneralizedTime;
            case TypeCode::VEC_OID().raw():
                return VarType::ObjectId;
            case TypeCode::VAR_NULL().raw():
            default:
                return VarType::Null;
        }
    }

    // ── Codec directo Unit / Snap <-> BER ────────────────────────────────
    void encode_unified_to_ber(
        VarType vt, Unit val, std::vector<uint8_t>& out
    ) {
        switch (vt) {
            case VarType::Bool:
                append_bool(out, val.u8 != 0, TagClass::Context, 3);
                break;
            case VarType::BitString: {
                auto v = as_varlen<const char>(val);
                std::vector<bool> bits;
                bits.reserve(v.count());
                for (size_t i = 0; i < v.count(); ++i)
                    bits.push_back(v[i] == '1');
                append_bitstring(out, bits, TagClass::Context, 4);
                break;
            }
            case VarType::Int8:
                append_int(out, (int64_t)val.i8, TagClass::Context, 5);
                break;
            case VarType::Int16:
                append_int(out, (int64_t)val.i16, TagClass::Context, 5);
                break;
            case VarType::Int32:
                append_int(out, (int64_t)val.i32, TagClass::Context, 5);
                break;
            case VarType::Int64:
                append_int(out, val.i64, TagClass::Context, 5);
                break;
            case VarType::UInt8:
                append_uint(out, (uint64_t)val.u8, TagClass::Context, 6);
                break;
            case VarType::UInt16:
                append_uint(out, (uint64_t)val.u16, TagClass::Context, 6);
                break;
            case VarType::UInt32:
                append_uint(out, (uint64_t)val.u32, TagClass::Context, 6);
                break;
            case VarType::UInt64:
                append_uint(out, val.u64, TagClass::Context, 6);
                break;
            case VarType::Float32: {
                auto bytes = encode_float32_mms_bytes(val.f32);
                append_tlv(out, TagClass::Context, false, 7, bytes);
                break;
            }
            case VarType::Float64: {
                auto bytes = encode_float64_mms_bytes(val.f64);
                append_tlv(out, TagClass::Context, false, 7, bytes);
                break;
            }
            case VarType::OctetString: {
                auto v = as_varlen<const uint8_t>(val);
                append_tlv(
                    out, TagClass::Context, false, 9, v.begin(), v.count()
                );
                break;
            }
            case VarType::VisibleString:
            case VarType::Ia5String:
            case VarType::ObjectId: {
                auto v = as_varlen<const char>(val);
                append_string(
                    out,
                    v.begin() ? std::string_view(v.begin(), v.count())
                              : std::string_view{},
                    TagClass::Context, 10
                );
                break;
            }
            case VarType::GeneralizedTime: {
                auto v = as_varlen<const char>(val);
                append_string(
                    out,
                    v.begin() ? std::string_view(v.begin(), v.count())
                              : std::string_view{},
                    TagClass::Context, 11
                );
                break;
            }
            case VarType::Utf8String: {
                auto v = as_varlen<const char>(val);
                append_string(
                    out,
                    v.begin() ? std::string_view(v.begin(), v.count())
                              : std::string_view{},
                    TagClass::Context, 16
                );
                break;
            }
            case VarType::UtcTime: {
                auto v = as_varlen<const char>(val);
                append_string(
                    out,
                    v.begin() ? std::string_view(v.begin(), v.count())
                              : std::string_view{},
                    TagClass::Context, 17
                );
                break;
            }
            default:
                append_null(out, TagClass::Context, 0);
                break;
        }
    }

    void encode_snap_to_ber(
        const Snap* snap, std::vector<uint8_t>& ber_out, Snap::Pipe pipe
    ) {
        if (!snap) {
            append_null(ber_out, TagClass::Context, 0);
            return;
        }
        const Unit val = snap->pull(pipe);
        encode_unified_to_ber(type_code_to_var_type(snap->type), val, ber_out);
    }

    bool
    decode_ber_to_snap(const BerNode& dn, Snap* snap, Snap::Pipe target_pipe) {
        if (!snap || dn.cls != TagClass::Context) return false;
        const VarType vt = type_code_to_var_type(snap->type);

        switch (vt) {
            case VarType::Bool: {
                bool b = false;
                if (dn.tag != 3 || !decode_bool(dn.value, b)) return false;
                return mms_write_snap_u(snap, Unit::from_u8(b ? 1u : 0u));
            }
            case VarType::Int8:
            case VarType::Int16:
            case VarType::Int32:
            case VarType::Int64: {
                int64_t iv = 0;
                if ((dn.tag != 5 && dn.tag != 6) || !decode_int64(dn.value, iv))
                    return false;
                Unit u = Unit::zero();
                if (vt == VarType::Int8)
                    u = Unit::from_i8((int8_t)iv);
                else if (vt == VarType::Int16)
                    u = Unit::from_i16((int16_t)iv);
                else if (vt == VarType::Int32)
                    u = Unit::from_i32((int32_t)iv);
                else
                    u = Unit::from_i64(iv);
                return mms_write_snap_u(snap, u);
            }
            case VarType::UInt8:
            case VarType::UInt16:
            case VarType::UInt32:
            case VarType::UInt64: {
                uint64_t uv = 0;
                if ((dn.tag != 6 && dn.tag != 5)
                    || !decode_uint64(dn.value, uv))
                    return false;
                Unit u = Unit::zero();
                if (vt == VarType::UInt8)
                    u = Unit::from_u8((uint8_t)uv);
                else if (vt == VarType::UInt16)
                    u = Unit::from_u16((uint16_t)uv);
                else if (vt == VarType::UInt32)
                    u = Unit::from_u32((uint32_t)uv);
                else
                    u = Unit::from_u64(uv);
                return mms_write_snap_u(snap, u);
            }
            case VarType::Float32: {
                double dv = 0.0;
                if (dn.tag != 7 || !decode_float_mms(dn.value, dv))
                    return false;
                return mms_write_snap_u(snap, Unit::from_f32((float)dv));
            }
            case VarType::Float64: {
                double dv = 0.0;
                if (dn.tag != 7 || !decode_float_mms(dn.value, dv))
                    return false;
                return mms_write_snap_u(snap, Unit::from_f64(dv));
            }
            case VarType::BitString: {
                std::vector<bool> bits;
                if (dn.tag != 4 || !decode_bitstring(dn.value, bits))
                    return false;
                std::string s;
                s.reserve(bits.size());
                for (bool b : bits) s.push_back(b ? '1' : '0');
                publish_string_snap(snap, target_pipe, s);
                return true;
            }
            case VarType::OctetString: {
                if (dn.tag != 9) return false;
                publish_bytes_snap(
                    snap, target_pipe, dn.value.data(), dn.value.size()
                );
                return true;
            }
            case VarType::Utf8String:
            case VarType::VisibleString:
            case VarType::Ia5String:
            case VarType::UtcTime:
            case VarType::GeneralizedTime:
            case VarType::ObjectId: {
                if (dn.tag != 10 && dn.tag != 11 && dn.tag != 16
                    && dn.tag != 17)
                    return false;
                std::string s = decode_string(dn.value);
                publish_string_snap(snap, target_pipe, s);
                return true;
            }
            default:
                return false;
        }
    }

    void publish_string_snap(
        Snap* snap, Snap::Pipe /*pipe*/, std::string_view text
    ) noexcept {
        if (!snap) return;
        if (text.empty()) {
            mms_submit_write(
                nullptr, snap, erim::unified::TrivialVarlen<const char>{}
            );
            return;
        }
        erim::unified::TrivialVarlen<const char> vec(text.data(), text.size());
        mms_submit_write(nullptr, snap, vec);
    }

    void publish_bytes_snap(
        Snap* snap, Snap::Pipe /*pipe*/, const uint8_t* data, size_t len
    ) noexcept {
        if (!snap) return;
        if (!data || len == 0) {
            mms_submit_write(
                nullptr, snap, erim::unified::TrivialVarlen<const uint8_t>{}
            );
            return;
        }
        erim::unified::TrivialVarlen<const uint8_t> vec(data, len);
        mms_submit_write(nullptr, snap, vec);
    }

    std::string read_string_snap(const Snap* snap, Snap::Pipe pipe) {
        if (!snap) return {};
        auto v = snap->pull<erim::unified::TrivialVarlen<const char>>(pipe);
        return v.begin() ? std::string(v.begin(), v.count()) : std::string{};
    }

    // =========================================================================
    // MmsClientDevice
    // =========================================================================
    MmsClientDevice::MmsClientDevice(MmsClientConfig cfg)
        : m_cfg(std::move(cfg)) {
        bind_device<MmsClientDevice>();
    }

    MmsClientDevice::~MmsClientDevice() noexcept { disconnect(); }

    bool MmsClientDevice::bind_var(
        Snap* snap, std::string_view local_name
    ) noexcept {
        if (!snap || local_name.empty()) return false;
        if (!add_self_var(snap, local_name)) return false;
        m_read_cache_dirty = true;
        try {
            m_bind_queue.push(std::make_pair(std::string(local_name), snap));
        } catch (...) {
            return false;
        }
        return true;
    }

    MmsClientDevice::PendingSlot*
    MmsClientDevice::claim_pending_slot(uint32_t inv) noexcept {
        const size_t start = inv & (kPendingCap - 1u);
        for (size_t i = 0; i < kPendingCap; ++i) {
            auto& slot = m_pending_slots[(start + i) & (kPendingCap - 1u)];
            uint32_t expected = kSlotFree;
            if (slot.state.compare_exchange_strong(
                    expected, kSlotClaiming, std::memory_order_acq_rel
                )) {
                return &slot;
            }
        }
        return nullptr;
    }

    MmsClientDevice::PendingSlot*
    MmsClientDevice::acquire_active_slot(uint32_t inv) noexcept {
        const size_t start = inv & (kPendingCap - 1u);
        for (size_t i = 0; i < kPendingCap; ++i) {
            auto& slot = m_pending_slots[(start + i) & (kPendingCap - 1u)];
            if (slot.state.load(std::memory_order_acquire) != kSlotActive)
                continue;
            if (slot.invoke_id.load(std::memory_order_acquire) != inv) continue;
            uint32_t expected = kSlotActive;
            if (!slot.state.compare_exchange_strong(
                    expected, kSlotDelivering, std::memory_order_acq_rel
                )) {
                continue;
            }
            if (slot.invoke_id.load(std::memory_order_acquire) != inv) {
                slot.state.store(kSlotActive, std::memory_order_release);
                slot.state.notify_one();
                continue;
            }
            return &slot;
        }
        return nullptr;
    }

    void MmsClientDevice::cancel_pending_slot(
        PendingSlot* slot, bool dec_in_flight
    ) noexcept {
        if (!slot) return;
        uint32_t expected = kSlotActive;
        if (slot->state.compare_exchange_strong(
                expected, kSlotDelivering, std::memory_order_acq_rel
            )) {
            slot->req          = PendingReq{};
            slot->service_resp = BerNode{};
            slot->deadline_ms.store(0u, std::memory_order_relaxed);
            slot->state.store(kSlotFree, std::memory_order_release);
            if (dec_in_flight) {
                m_in_flight.fetch_sub(1, std::memory_order_release);
            }
            return;
        }
        // If this was a ServiceCall already touched by reader_loop, wait for delivery completion then release
        if (slot->deadline_ms.load(std::memory_order_acquire) != 0u) {
            uint32_t st = slot->state.load(std::memory_order_acquire);
            while (st == kSlotDelivering) {
                /* non-blocking spin */
                st = slot->state.load(std::memory_order_acquire);
            }
            slot->req          = PendingReq{};
            slot->service_resp = BerNode{};
            slot->deadline_ms.store(0u, std::memory_order_relaxed);
            slot->state.store(kSlotFree, std::memory_order_release);
        }
    }

    void MmsClientDevice::sweep_service_timeouts(uint64_t now_ms) noexcept {
        for (auto& slot : m_pending_slots) {
            if (slot.state.load(std::memory_order_acquire) != kSlotActive)
                continue;
            const uint64_t dl =
                slot.deadline_ms.load(std::memory_order_acquire);
            if (dl == 0u || now_ms < dl) continue;
            uint32_t expected = kSlotActive;
            if (!slot.state.compare_exchange_strong(
                    expected, kSlotDelivering, std::memory_order_acq_rel
                )) {
                continue;
            }
            const uint64_t dl2 =
                slot.deadline_ms.load(std::memory_order_acquire);
            if (dl2 == 0u || now_ms < dl2) {
                slot.state.store(kSlotActive, std::memory_order_release);
                slot.state.notify_one();
                continue;
            }
            m_in_flight.fetch_sub(1, std::memory_order_release);
            slot.state.store(kSlotTimedOut, std::memory_order_release);
            slot.state.notify_one();
        }
    }

    void MmsClientDevice::fail_all_service_calls() noexcept {
        for (auto& slot : m_pending_slots) {
            if (slot.state.load(std::memory_order_acquire) != kSlotActive)
                continue;
            if (slot.deadline_ms.load(std::memory_order_acquire) == 0u)
                continue;
            uint32_t expected = kSlotActive;
            if (!slot.state.compare_exchange_strong(
                    expected, kSlotDelivering, std::memory_order_acq_rel
                )) {
                continue;
            }
            if (slot.deadline_ms.load(std::memory_order_acquire) == 0u) {
                slot.state.store(kSlotActive, std::memory_order_release);
                slot.state.notify_one();
                continue;
            }
            m_in_flight.fetch_sub(1, std::memory_order_release);
            slot.state.store(kSlotClosed, std::memory_order_release);
            slot.state.notify_one();
        }
    }

    void MmsClientDevice::rebuild_read_cache() {
        m_cached_read_batches.clear();
        const uint32_t batch_cap =
            (m_cfg.max_batch_vars > 0) ? m_cfg.max_batch_vars : 64u;
        const size_t n_self = self_vars.count();

        for (size_t i = 0; i < n_self; i += batch_cap) {
            const size_t end = std::min(i + batch_cap, n_self);
            std::vector<std::string> paths;
            CachedReadBatch batch;
            paths.reserve(end - i);
            batch.snaps.reserve(end - i);
            for (size_t j = i; j < end; ++j) {
                if (!self_vars[j].snap) continue;
                paths.emplace_back(self_vars[j].name_sv());
                batch.snaps.push_back(self_vars[j].snap);
            }
            if (paths.empty()) continue;

            // Constrói ReadRequest uma única vez e extrai a fatia [A4 <len> ...] (service_tlv)
            std::vector<uint8_t> sample = build_read_request(1, paths);
            size_t off                  = 0;
            uint8_t outer_t             = 0;
            size_t outer_v = 0, outer_l = 0;
            if (read_tlv_fast(
                    sample.data(), sample.size(), off, outer_t, outer_v, outer_l
                )) {
                size_t cur    = outer_v;
                uint8_t inv_t = 0;
                size_t inv_v = 0, inv_l = 0;
                if (read_tlv_fast(
                        sample.data(), outer_v + outer_l, cur, inv_t, inv_v,
                        inv_l
                    )) {
                    batch.service_tlv.assign(
                        sample.data() + cur, sample.data() + outer_v + outer_l
                    );
                    m_cached_read_batches.push_back(std::move(batch));
                }
            }
        }
        m_cached_self_count = n_self;
        m_read_cache_dirty  = false;
    }

    void MmsClientDevice::connect() {
        if (m_alive.load(std::memory_order_acquire)
            || m_connecting.exchange(true, std::memory_order_acq_rel)) {
            return;
        }

        std::string err;
        erim::net::socket_t sock =
            erim::net::connect_tcp(m_cfg.host, m_cfg.port, 5000, err);
        if (sock == erim::net::kInvalidSocket) {
            m_connecting.store(false, std::memory_order_release);
            return;
        }

        std::unique_ptr<erim::tls::TlsConnection> tls_conn;
        if (m_cfg.use_tls) {
            tls_conn = std::make_unique<erim::tls::TlsConnection>(sock);
            if (!tls_conn->handshake_client(m_cfg.host, err)) {
                erim::net::close_socket(sock);
                m_connecting.store(false, std::memory_order_release);
                return;
            }
        }

        auto conn = std::make_unique<MmsConnection>(sock, std::move(tls_conn));
        auto init_req = build_initiate_request();
        std::vector<uint8_t> init_resp;
        InitiateParams accepted;
        if (!conn->client_associate(init_req, init_resp, err)
            || !parse_initiate_response(init_resp, accepted)) {
            conn->close();
            m_connecting.store(false, std::memory_order_release);
            return;
        }

        m_conn = std::move(conn);
        m_alive.store(true, std::memory_order_release);
        m_connecting.store(false, std::memory_order_release);
        if (connected && has_owner_key) {
            mms_submit_write(owner_key, connected, true);
        }

        m_reader_done.store(0u, std::memory_order_release);
        erim::lf::try_grow_io_pool();
        m_reader_routine[0]           = erim::unified::Ticket{};
        m_reader_routine[0].value.ptr = (void*)this;
        m_reader_routine[1]           = erim::unified::Ticket{
                      .head = erim::unified::Ticket::Head::make(
                erim::unified::ServiceId::DeviceCall, 0u,
                erim::unified::IO_POOL
            ),
                      .idx   = 1u,
                      .value = {.ptr = (void*)&MmsClientDevice::reader_thunk}
        };
        m_reader_routine[2] = erim::unified::Ticket{};
        m_reader_routine.store(erim::unified::IO_POOL);
    }

    erim::unified::jump<0> MmsClientDevice::reader_thunk(void* ctx) noexcept {
        auto* self = (MmsClientDevice*)ctx;
        self->reader_loop();
        self->m_reader_done.store(1u, std::memory_order_release);
        return erim::unified::jump<0>::Success;
    }

    void MmsClientDevice::disconnect() {
        if (m_alive.exchange(false, std::memory_order_seq_cst)) {
            if (m_conn) {
                m_conn->send_mms_pdu(build_conclude_request());
                m_conn->close();
            }
        }
        fail_all_service_calls();
        while (m_reader_done.load(std::memory_order_acquire) == 0u) {
            std::this_thread::yield();
        }
        m_conn.reset();
        std::vector<erim::unified::Ticket> aborted_continuations;
        for (auto& slot : m_pending_slots) {
            uint32_t expected = kSlotActive;
            if (slot.state.compare_exchange_strong(
                    expected, kSlotDelivering, std::memory_order_acq_rel
                )) {
                if (slot.req.kind == PendingKind::TicketServiceCall) {
                    if (slot.req.resp_ok_target)
                        *slot.req.resp_ok_target = false;
                    if (!slot.req.continuation.is_noop())
                        aborted_continuations.push_back(slot.req.continuation);
                    slot.req          = PendingReq{};
                    slot.service_resp = BerNode{};
                    slot.deadline_ms.store(0u, std::memory_order_relaxed);
                    slot.state.store(kSlotFree, std::memory_order_release);
                }
                else if (slot.req.kind == PendingKind::ServiceCall) {
                    slot.state.store(kSlotClosed, std::memory_order_release);
                    slot.state.notify_one();
                }
                else {
                    slot.req          = PendingReq{};
                    slot.service_resp = BerNode{};
                    slot.deadline_ms.store(0u, std::memory_order_relaxed);
                    slot.state.store(kSlotFree, std::memory_order_release);
                }
            }
        }
        for (const auto& cont : aborted_continuations) {
            cont.store();
        }
        m_in_flight.store(0, std::memory_order_release);
        m_queued_reads.clear();
        m_queued_writes.clear();
        if (connected && has_owner_key) {
            mms_submit_write(owner_key, connected, false);
        }
    }

    // ── Os 6 hooks virtuais puros: 100% dedicados a variáveis da Gallery ──────
    void MmsClientDevice::pull(PublishedSnap* entry) {
        if (!m_cfg.auto_pull) return;
        if (!m_alive.load(std::memory_order_acquire)) return;
        m_queued_reads.push_back(entry);
    }

    void MmsClientDevice::push(PublishedSnap* entry, Unit in) {
        if (!m_alive.load(std::memory_order_acquire)) return;
        m_queued_writes.push_back({entry, in});
    }

    void MmsClientDevice::push(SubscribedSnap*, Unit) {}

    void MmsClientDevice::sync() {
        if (!m_alive.load(std::memory_order_acquire) || !m_conn) {
            m_queued_reads.clear();
            m_queued_writes.clear();
            return;
        }

        const uint32_t batch_cap =
            (m_cfg.max_batch_vars > 0) ? m_cfg.max_batch_vars : 64u;

        // 1. Batch ReadRequests (caminho quente pré-codificado: ZERO alocações por poll!)
        if (!m_queued_reads.empty()) {
            const bool full_self_batch =
                (m_queued_reads.size() == self_vars.count());
            if (full_self_batch) {
                if (m_read_cache_dirty
                    || m_cached_self_count != self_vars.count()) {
                    rebuild_read_cache();
                }
                for (const auto& batch : m_cached_read_batches) {
                    const uint32_t inv =
                        m_next_invoke.fetch_add(1, std::memory_order_relaxed);
                    PendingSlot* slot = claim_pending_slot(inv);
                    if (!slot) continue;
                    PendingReq pr;
                    pr.kind         = PendingKind::ReadBatch;
                    pr.cached_snaps = &batch.snaps;
                    slot->invoke_id.store(inv, std::memory_order_relaxed);
                    slot->deadline_ms.store(0u, std::memory_order_relaxed);
                    slot->req = std::move(pr);
                    slot->state.store(kSlotActive, std::memory_order_seq_cst);
                    m_in_flight.fetch_add(1, std::memory_order_relaxed);
                    wrap_confirmed_fast(
                        m_tx_pdu_buf, 0xA0, inv, batch.service_tlv.data(),
                        batch.service_tlv.size()
                    );
                    if (!m_conn->send_mms_pdu(m_tx_pdu_buf)) {
                        cancel_pending_slot(slot, true);
                    }
                }
            }
            else {
                for (size_t i = 0; i < m_queued_reads.size(); i += batch_cap) {
                    const size_t end =
                        std::min(i + batch_cap, m_queued_reads.size());
                    std::vector<std::string> paths;
                    PendingReq pr;
                    pr.kind = PendingKind::ReadBatch;
                    paths.reserve(end - i);
                    pr.snaps.reserve(end - i);
                    for (size_t j = i; j < end; ++j) {
                        paths.emplace_back(m_queued_reads[j]->name_sv());
                        pr.snaps.push_back(m_queued_reads[j]->snap);
                    }
                    const uint32_t inv =
                        m_next_invoke.fetch_add(1, std::memory_order_relaxed);
                    PendingSlot* slot = claim_pending_slot(inv);
                    if (!slot) continue;
                    slot->invoke_id.store(inv, std::memory_order_relaxed);
                    slot->deadline_ms.store(0u, std::memory_order_relaxed);
                    slot->req = std::move(pr);
                    slot->state.store(kSlotActive, std::memory_order_seq_cst);
                    m_in_flight.fetch_add(1, std::memory_order_relaxed);
                    if (!m_conn->send_mms_pdu(build_read_request(inv, paths))) {
                        cancel_pending_slot(slot, true);
                    }
                }
            }
            m_queued_reads.clear();
        }

        // 2. Batch WriteRequests (codificação directa Unit -> BER via Snap::type inline!)
        for (size_t i = 0; i < m_queued_writes.size(); i += batch_cap) {
            const size_t end = std::min(i + batch_cap, m_queued_writes.size());
            std::vector<std::pair<std::string, std::vector<uint8_t>>> items;
            PendingReq pr;
            pr.kind        = PendingKind::WriteBatch;
            pr.write_count = end - i;
            items.reserve(end - i);
            for (size_t j = i; j < end; ++j) {
                PublishedSnap* e = m_queued_writes[j].first;
                Unit v  = m_queued_writes[j].second;
                std::vector<uint8_t> ber;
                encode_unified_to_ber(
                    type_code_to_var_type(e->snap->type), v, ber
                );
                items.push_back({std::string(e->name_sv()), std::move(ber)});
            }
            const uint32_t inv =
                m_next_invoke.fetch_add(1, std::memory_order_relaxed);
            PendingSlot* slot = claim_pending_slot(inv);
            if (!slot) continue;
            slot->invoke_id.store(inv, std::memory_order_relaxed);
            slot->deadline_ms.store(0u, std::memory_order_relaxed);
            slot->req = std::move(pr);
            slot->state.store(kSlotActive, std::memory_order_seq_cst);
            m_in_flight.fetch_add(1, std::memory_order_relaxed);
            if (!m_conn->send_mms_pdu(build_write_request(inv, items))) {
                cancel_pending_slot(slot, true);
            }
        }
        m_queued_writes.clear();
    }

    // ── Métodos próprios de serviços MMS (sobre a mesma MmsConnection) ────────
    bool MmsClientDevice::send_service_and_wait(
        uint32_t invoke_id,
        const std::vector<uint8_t>& req_pdu,
        BerNode& resp_out,
        std::string& err_out,
        int timeout_ms
    ) {
        if (!m_alive.load(std::memory_order_acquire) || !m_conn) {
            err_out = "Cliente MMS nao conectado";
            return false;
        }
        PendingSlot* slot = claim_pending_slot(invoke_id);
        if (!slot) {
            err_out = "Limite de requisicoes MMS em voo excedido";
            return false;
        }
        const uint64_t wait_ms = (timeout_ms > 0) ? (uint64_t)timeout_ms : 1u;
        slot->invoke_id.store(invoke_id, std::memory_order_relaxed);
        slot->deadline_ms.store(
            steady_now_ms() + wait_ms, std::memory_order_relaxed
        );
        slot->req          = PendingReq{PendingKind::ServiceCall, {}};
        slot->service_resp = BerNode{};
        slot->state.store(kSlotActive, std::memory_order_seq_cst);
        m_in_flight.fetch_add(1, std::memory_order_relaxed);

        if (!m_alive.load(std::memory_order_seq_cst)) {
            cancel_pending_slot(slot, true);
            err_out = "Conexao MMS encerrada";
            return false;
        }

        if (!m_conn->send_mms_pdu(req_pdu)) {
            cancel_pending_slot(slot, true);
            err_out = "Falha ao enviar PDU MMS";
            return false;
        }

        uint32_t st = slot->state.load(std::memory_order_acquire);
        while (st == kSlotActive || st == kSlotDelivering) {
            /* non-blocking spin */
            st = slot->state.load(std::memory_order_acquire);
        }

        if (st != kSlotReady) {
            slot->req          = PendingReq{};
            slot->service_resp = BerNode{};
            slot->deadline_ms.store(0u, std::memory_order_relaxed);
            slot->state.store(kSlotFree, std::memory_order_release);
            err_out =
                (st == kSlotTimedOut && m_alive.load(std::memory_order_acquire))
                    ? "Timeout aguardando resposta MMS"
                    : "Conexao MMS encerrada";
            return false;
        }

        resp_out           = std::move(slot->service_resp);
        slot->req          = PendingReq{};
        slot->service_resp = BerNode{};
        slot->deadline_ms.store(0u, std::memory_order_relaxed);
        slot->state.store(kSlotFree, std::memory_order_release);

        if (resp_out.tag == 2) {
            std::string detail = "Confirmed-ErrorPDU";
            if (const auto* se = resp_out.find_context(2)) {
                if (const auto* msg = se->find_context(2))
                    detail = decode_string(msg->value);
            }
            err_out = detail;
            return false;
        }
        return true;
    }

    bool MmsClientDevice::identify(
        ClientIdentifyInfo& out, std::string& err_out, int timeout_ms
    ) {
        const uint32_t inv =
            m_next_invoke.fetch_add(1, std::memory_order_relaxed);
        BerNode resp;
        if (!send_service_and_wait(
                inv, build_identify_request(inv), resp, err_out, timeout_ms
            ))
            return false;
        if (resp.children.size() < 2) {
            err_out = "IdentifyResponse invalida";
            return false;
        }
        const auto& idr = resp.children[1];
        if (const auto* v = idr.find_context(0))
            out.vendor = decode_string(v->value);
        if (const auto* m = idr.find_context(1))
            out.model = decode_string(m->value);
        if (const auto* r = idr.find_context(2))
            out.revision = decode_string(r->value);
        return true;
    }

    bool MmsClientDevice::get_name_list(
        std::vector<std::string>& out,
        std::string& err_out,
        std::string_view domain_filter,
        int timeout_ms
    ) {
        out.clear();
        const uint32_t inv =
            m_next_invoke.fetch_add(1, std::memory_order_relaxed);
        BerNode resp;
        if (!send_service_and_wait(
                inv, build_get_name_list_request(inv, domain_filter), resp,
                err_out, timeout_ms
            ))
            return false;
        if (resp.children.size() < 2) return true;
        if (const auto* list = resp.children[1].find_context(0)) {
            for (const auto& item : list->children)
                out.push_back(decode_string(item.value));
        }
        return true;
    }

    bool MmsClientDevice::request_report(
        std::string_view local_name, uint32_t buf_tm_ms, bool enable
    ) {
        if (!m_alive.load(std::memory_order_acquire) || !m_conn) return false;
        std::vector<std::pair<std::string, std::vector<uint8_t>>> writes;
        if (enable && buf_tm_ms >= 2) {
            std::vector<uint8_t> b;
            append_uint(b, buf_tm_ms, TagClass::Context, 6);
            writes.push_back(
                {std::string(local_name) + ".RP.BufTm", std::move(b)}
            );
        }
        {
            std::vector<uint8_t> b;
            append_bool(b, enable, TagClass::Context, 3);
            writes.push_back(
                {std::string(local_name) + ".RP.RptEna", std::move(b)}
            );
        }
        const uint32_t inv =
            m_next_invoke.fetch_add(1, std::memory_order_relaxed);
        PendingSlot* slot = claim_pending_slot(inv);
        if (!slot) return false;
        slot->invoke_id.store(inv, std::memory_order_relaxed);
        slot->deadline_ms.store(0u, std::memory_order_relaxed);
        slot->req = PendingReq{PendingKind::WriteBatch, {}};
        slot->state.store(kSlotActive, std::memory_order_seq_cst);
        m_in_flight.fetch_add(1, std::memory_order_relaxed);
        if (!m_conn->send_mms_pdu(build_write_request(inv, writes))) {
            cancel_pending_slot(slot, true);
            return false;
        }
        return true;
    }

    bool MmsClientDevice::file_directory(
        std::vector<MmsFileEntry>& out,
        std::string& err_out,
        std::string_view filter,
        int timeout_ms
    ) {
        out.clear();
        const uint32_t inv =
            m_next_invoke.fetch_add(1, std::memory_order_relaxed);
        BerNode resp;
        if (!send_service_and_wait(
                inv, build_file_directory_request(inv, filter), resp, err_out,
                timeout_ms
            ))
            return false;
        if (resp.children.size() < 2) return true;
        if (const auto* list = resp.children[1].find_context(0)) {
            for (const auto& entry : list->children) {
                MmsFileEntry fe;
                if (const auto* fn = entry.find_context(0))
                    fe.name = extract_fn(*fn);
                if (const auto* at = entry.find_context(1)) {
                    if (const auto* s = at->find_context(0))
                        decode_uint64(s->value, fe.size);
                    if (const auto* lm = at->find_context(1))
                        fe.last_modified = decode_string(lm->value);
                }
                if (!fe.name.empty()) out.push_back(std::move(fe));
            }
        }
        return true;
    }

    bool MmsClientDevice::download_file(
        std::string_view remote_name,
        const std::string& local_path,
        uint64_t& bytes_out,
        std::string& err_out,
        Snap* progress_snap
    ) {
        bytes_out = 0;
        if (progress_snap)
            mms_write_snap_u(progress_snap, Unit::from_u64(0u));

        const uint32_t inv_open =
            m_next_invoke.fetch_add(1, std::memory_order_relaxed);
        BerNode open_resp;
        if (!send_service_and_wait(
                inv_open, build_file_open_request(inv_open, remote_name, 0),
                open_resp, err_out, 15000
            )) {
            return false;
        }
        if (open_resp.children.size() < 2) {
            err_out = "FileOpenResponse invalida";
            return false;
        }
        int64_t frsm64 = 0;
        if (const auto* fid = open_resp.children[1].find_context(0))
            decode_int64(fid->value, frsm64);
        const int32_t frsm_id = (int32_t)frsm64;

        std::error_code ec;
        auto lp = std::filesystem::path(local_path);
        if (lp.has_parent_path())
            std::filesystem::create_directories(lp.parent_path(), ec);
        std::ofstream fout(lp, std::ios::binary | std::ios::trunc);
        if (!fout) {
            const uint32_t inv_c =
                m_next_invoke.fetch_add(1, std::memory_order_relaxed);
            BerNode ign;
            std::string ierr;
            send_service_and_wait(
                inv_c, build_file_close_request(inv_c, frsm_id), ign, ierr, 3000
            );
            err_out = "Nao foi possivel criar arquivo local: " + local_path;
            return false;
        }

        bool ok = true;
        for (;;) {
            const uint32_t inv_r =
                m_next_invoke.fetch_add(1, std::memory_order_relaxed);
            BerNode rresp;
            if (!send_service_and_wait(
                    inv_r, build_file_read_request(inv_r, frsm_id), rresp,
                    err_out, 30000
                )) {
                ok = false;
                break;
            }
            if (rresp.children.size() < 2) {
                err_out = "FileReadResponse invalida";
                ok      = false;
                break;
            }
            const auto& frr = rresp.children[1];
            if (const auto* fd = frr.find_context(0);
                fd && !fd->value.empty()) {
                fout.write(
                    (const char*)(fd->value.data()),
                    (std::streamsize)(fd->value.size())
                );
                bytes_out += fd->value.size();
                if (progress_snap)
                    mms_write_snap_u(
                        progress_snap, Unit::from_u64(bytes_out)
                    );
            }
            bool more = true;
            if (const auto* mf = frr.find_context(1))
                decode_bool(mf->value, more);
            if (!more) break;
        }
        fout.flush();
        fout.close();

        const uint32_t inv_c =
            m_next_invoke.fetch_add(1, std::memory_order_relaxed);
        BerNode cresp;
        std::string cerr;
        send_service_and_wait(
            inv_c, build_file_close_request(inv_c, frsm_id), cresp, cerr, 5000
        );
        return ok;
    }

    bool MmsClientDevice::upload_file(
        const std::string& local_path,
        std::string_view remote_name,
        uint64_t& bytes_out,
        std::string& err_out,
        Snap* progress_snap
    ) {
        bytes_out = 0;
        if (progress_snap)
            mms_write_snap_u(progress_snap, Unit::from_u64(0u));

        std::ifstream fin(local_path, std::ios::binary | std::ios::ate);
        if (!fin) {
            err_out = "Nao foi possivel abrir arquivo local: " + local_path;
            return false;
        }
        const uint64_t total_sz = (uint64_t)(fin.tellg());
        fin.seekg(0, std::ios::beg);

        constexpr size_t kChunk = 65536u;
        std::vector<uint8_t> buf(kChunk);
        uint64_t offset = 0;

        do {
            size_t to_read =
                (total_sz > offset)
                    ? (size_t)(std::min<uint64_t>(kChunk, total_sz - offset))
                    : 0u;
            if (to_read > 0) {
                fin.read((char*)(buf.data()), (std::streamsize)to_read);
                to_read = (size_t)(fin.gcount());
            }
            const bool more = (offset + to_read < total_sz);
            const uint32_t inv =
                m_next_invoke.fetch_add(1, std::memory_order_relaxed);
            BerNode resp;
            if (!send_service_and_wait(
                    inv,
                    build_obtain_file_chunk_request(
                        inv, remote_name, offset, buf.data(), to_read, more
                    ),
                    resp, err_out, 30000
                )) {
                return false;
            }
            offset += to_read;
            bytes_out = offset;
            if (progress_snap)
                mms_write_snap_u(progress_snap, Unit::from_u64(bytes_out));
        } while (offset < total_sz);

        return true;
    }

    bool MmsClientDevice::delete_file(
        std::string_view remote_name, std::string& err_out, int timeout_ms
    ) {
        const uint32_t inv =
            m_next_invoke.fetch_add(1, std::memory_order_relaxed);
        BerNode resp;
        return send_service_and_wait(
            inv, build_file_delete_request(inv, remote_name), resp, err_out,
            timeout_ms
        );
    }

    // ── ISO 9506-2 File Transfer Cooperativo via Tickets (ServiceId::DeviceCall) ──
    struct alignas(64) MmsClientDevice::AsyncFileTransfer {
        // Offset 0: Routine<18, 2, 1> ([0]=cleanup, [1].dev=client, steps at 2,5,8,11,14, [16]=final Noop)
        erim::unified::Ticket::Routine<18, 2, 1> routine{};

        MmsClientDevice* client{nullptr};
        uint32_t dev_idx{UINT32_MAX};
        std::string remote_name{};
        std::string local_path{};
        FileTransferResult* result{nullptr};
        Snap* progress_snap{nullptr};
        erim::unified::Ticket on_complete{};

        // Estado da transferência
        int32_t frsm_id{0};
        bool frsm_open{false};
        bool failed{false};
        std::string error{};
        uint64_t total_bytes{0};
        uint64_t offset{0};
        size_t chunk_len{0};
        std::vector<uint8_t> chunk_buf{};
        std::ofstream fout{};
        std::ifstream fin{};

        // Resposta BER entregue pelo reader_loop() via hand-off do Master Ticket
        BerNode last_resp{};
        bool resp_ok{false};

        [[nodiscard]] erim::unified::Ticket
        master_at(uint32_t step_idx, erim::unified::PoolNumber p) noexcept {
            using namespace erim::unified;
            return Ticket{
                .head    = Ticket::Head::make(ServiceId::Master, 0, p),
                .idx     = step_idx,
                .routine = routine.tickets
            };
        }

        void fail_and_cleanup_here(
            std::string msg, uint32_t next_noop_idx
        ) noexcept {
            failed = true;
            if (error.empty()) error = std::move(msg);
            // Muta o Noop imediatamente seguinte para disparar [0] cleanup na MESMA thread (zero UAF!)
            routine[next_noop_idx].idx = next_noop_idx;
        }

        static void cleanup(void* raw) noexcept {
            auto* st = (AsyncFileTransfer*)raw;
            if (st->fout.is_open()) {
                st->fout.flush();
                st->fout.close();
            }
            if (st->fin.is_open()) {
                st->fin.close();
            }
            if (st->result) {
                st->result->bytes_transferred.store(
                    st->offset, std::memory_order_release
                );
                if (st->total_bytes > 0) {
                    st->result->total_bytes.store(
                        st->total_bytes, std::memory_order_release
                    );
                }
                if (st->failed) {
                    st->result->error = st->error;
                    st->result->state.store(2u, std::memory_order_release);
                }
                else {
                    st->result->state.store(1u, std::memory_order_release);
                }
            }
            if (!st->on_complete.is_noop()) {
                st->on_complete.store();
            }
            delete st;
        }
    };

    bool MmsClientDevice::send_service_ticket(
        uint32_t invoke_id,
        const std::vector<uint8_t>& req_pdu,
        erim::unified::Ticket continuation,
        BerNode* resp_target,
        bool* resp_ok_target
    ) noexcept {
        if (!m_alive.load(std::memory_order_acquire) || !m_conn) {
            return false;
        }
        PendingSlot* slot = claim_pending_slot(invoke_id);
        if (!slot) return false;
        PendingReq pr{};
        pr.kind           = PendingKind::TicketServiceCall;
        pr.continuation   = continuation;
        pr.resp_target    = resp_target;
        pr.resp_ok_target = resp_ok_target;
        slot->invoke_id.store(invoke_id, std::memory_order_relaxed);
        slot->deadline_ms.store(0u, std::memory_order_relaxed);
        slot->req = std::move(pr);
        slot->state.store(kSlotActive, std::memory_order_seq_cst);
        m_in_flight.fetch_add(1, std::memory_order_relaxed);
        if (!m_conn->send_mms_pdu(req_pdu)) {
            uint32_t expected = kSlotActive;
            if (slot->state.compare_exchange_strong(
                    expected, kSlotDelivering, std::memory_order_acq_rel
                )) {
                slot->req = PendingReq{};
                slot->state.store(kSlotFree, std::memory_order_release);
                m_in_flight.fetch_sub(1, std::memory_order_release);
                return false;
            }
            return true;  // reader_loop already took ownership and will fire continuation
        }
        return true;
    }

    // ── Download ISO 9506-2: FileOpen [72] -> FileRead [73] -> FileClose [74] ─
    // Slots: [0]=cleanup, [1].dev=this
    //        [2]=dl_open_send, [3]=arg, [4]=Noop(suspend)
    //        [5]=dl_open_done, [6]=arg, [7]=Noop(suspend)
    //        [8]=dl_read_send, [9]=arg, [10]=Noop(suspend)
    //        [11]=dl_read_write,[12]=arg,[13]=Noop(suspend)
    //        [14]=dl_close_send,[15]=arg,[16]=Noop(idx=16 -> cleanup)
    erim::unified::jump<1u> MmsClientDevice::dl_open_send(
        DriverVirtualDevice* dev, const Unit (&args)[1]
    ) noexcept {
        auto* self = (MmsClientDevice*)dev;
        auto* st   = (AsyncFileTransfer*)args[0].ptr;

        const uint32_t inv =
            self->m_next_invoke.fetch_add(1, std::memory_order_relaxed);
        auto cont = st->master_at(5u, erim::unified::FILE_POOL);
        if (!self->send_service_ticket(
                inv, build_file_open_request(inv, st->remote_name, 0), cont,
                &st->last_resp, &st->resp_ok
            )) {
            st->fail_and_cleanup_here("Falha ao enviar FileOpenRequest", 4u);
        }
        return erim::unified::jump<1u>::Success;
    }

    erim::unified::jump<1u> MmsClientDevice::dl_open_done(
        DriverVirtualDevice* dev, const Unit (&args)[1]
    ) noexcept {
        auto* self = (MmsClientDevice*)dev;
        auto* st   = (AsyncFileTransfer*)args[0].ptr;
        (void)self;

        if (!st->resp_ok || st->last_resp.children.size() < 2) {
            st->fail_and_cleanup_here(
                "FileOpenResponse invalida ou erro remoto", 7u
            );
            return erim::unified::jump<1u>::Success;
        }

        int64_t frsm64 = 0;
        if (const auto* fid = st->last_resp.children[1].find_context(0)) {
            decode_int64(fid->value, frsm64);
        }
        if (const auto* attrs = st->last_resp.children[1].find_context(1)) {
            if (const auto* sz = attrs->find_context(0)) {
                decode_uint64(sz->value, st->total_bytes);
                if (st->result) {
                    st->result->total_bytes.store(
                        st->total_bytes, std::memory_order_release
                    );
                }
            }
        }
        st->frsm_id   = (int32_t)frsm64;
        st->frsm_open = true;

        std::error_code ec;
        auto lp = std::filesystem::path(st->local_path);
        if (lp.has_parent_path())
            std::filesystem::create_directories(lp.parent_path(), ec);
        st->fout.open(lp, std::ios::binary | std::ios::trunc);
        if (!st->fout) {
            st->failed = true;
            st->error =
                "Nao foi possivel criar arquivo local: " + st->local_path;
            st->master_at(14u, erim::unified::IO_POOL).store();
            return erim::unified::jump<1u>::Success;
        }

        st->master_at(8u, erim::unified::IO_POOL).store();
        return erim::unified::jump<1u>::Success;
    }

    erim::unified::jump<1u> MmsClientDevice::dl_read_send(
        DriverVirtualDevice* dev, const Unit (&args)[1]
    ) noexcept {
        auto* self = (MmsClientDevice*)dev;
        auto* st   = (AsyncFileTransfer*)args[0].ptr;

        const uint32_t inv =
            self->m_next_invoke.fetch_add(1, std::memory_order_relaxed);
        auto cont = st->master_at(11u, erim::unified::FILE_POOL);
        if (!self->send_service_ticket(
                inv, build_file_read_request(inv, st->frsm_id), cont,
                &st->last_resp, &st->resp_ok
            )) {
            st->failed = true;
            st->error  = "Falha ao enviar FileReadRequest";
            st->master_at(14u, erim::unified::IO_POOL).store();
        }
        return erim::unified::jump<1u>::Success;
    }

    erim::unified::jump<1u> MmsClientDevice::dl_read_write(
        DriverVirtualDevice* dev, const Unit (&args)[1]
    ) noexcept {
        auto* self = (MmsClientDevice*)dev;
        auto* st   = (AsyncFileTransfer*)args[0].ptr;
        (void)self;

        if (!st->resp_ok || st->last_resp.children.size() < 2) {
            st->failed = true;
            st->error  = "FileReadResponse invalida ou erro remoto";
            st->master_at(14u, erim::unified::IO_POOL).store();
            return erim::unified::jump<1u>::Success;
        }

        const auto& frr = st->last_resp.children[1];
        if (const auto* fd = frr.find_context(0); fd && !fd->value.empty()) {
            st->fout.write(
                (const char*)fd->value.data(), (std::streamsize)fd->value.size()
            );
            st->offset += fd->value.size();
            if (st->result) {
                st->result->bytes_transferred.store(
                    st->offset, std::memory_order_release
                );
            }
            if (st->progress_snap) {
                mms_write_snap_u(
                    st->progress_snap, Unit::from_u64(st->offset)
                );
            }
        }

        bool more = true;
        if (const auto* mf = frr.find_context(1)) {
            decode_bool(mf->value, more);
        }

        if (more) {
            st->master_at(8u, erim::unified::IO_POOL).store();
        }
        else {
            st->fout.flush();
            st->fout.close();
            st->master_at(14u, erim::unified::IO_POOL).store();
        }
        return erim::unified::jump<1u>::Success;
    }

    erim::unified::jump<1u> MmsClientDevice::dl_close_send(
        DriverVirtualDevice* dev, const Unit (&args)[1]
    ) noexcept {
        auto* self = (MmsClientDevice*)dev;
        auto* st   = (AsyncFileTransfer*)args[0].ptr;

        if (st->frsm_open && self->m_alive.load(std::memory_order_acquire)
            && self->m_conn) {
            const uint32_t inv =
                self->m_next_invoke.fetch_add(1, std::memory_order_relaxed);
            self->m_conn->send_mms_pdu(
                build_file_close_request(inv, st->frsm_id)
            );
            st->frsm_open = false;
        }
        return erim::unified::jump<1u>::Success;
    }

    bool MmsClientDevice::start_download(
        std::string_view remote_name,
        const std::string& local_path,
        FileTransferResult* result,
        Snap* progress_snap,
        erim::unified::Ticket on_complete
    ) noexcept {
        using namespace erim::unified;
        if (result) {
            result->state.store(0u, std::memory_order_release);
            result->bytes_transferred.store(0u, std::memory_order_release);
            result->total_bytes.store(0u, std::memory_order_release);
            result->error.clear();
        }
        if (progress_snap)
            mms_write_snap_u(progress_snap, Unit::from_u64(0u));

        const uint32_t dev_idx = this->device_uid;
        if (dev_idx == UINT32_MAX || !m_alive.load(std::memory_order_acquire)
            || !m_conn) {
            if (result) {
                result->error = (dev_idx == UINT32_MAX)
                                    ? "MmsClientDevice nao registado em "
                                      "erim::unified::devices"
                                    : "Cliente MMS nao conectado";
                result->state.store(2u, std::memory_order_release);
            }
            return false;
        }

        auto* st = new (std::nothrow) AsyncFileTransfer();
        if (!st) return false;

        st->client        = this;
        st->dev_idx       = dev_idx;
        st->remote_name   = std::string(remote_name);
        st->local_path    = local_path;
        st->result        = result;
        st->progress_snap = progress_snap;
        st->on_complete   = on_complete;

        using StepCbFn =
            uint32_t (*)(DriverVirtualDevice*, erim::unified::Ticket*) noexcept;
        auto fn_ptr = [](StepCbFn fn) noexcept -> void* {
            union {
                StepCbFn f;
                void* p;
            } u{fn};
            return u.p;
        };

        static void* const kTransferCallbacks[9] = {
            nullptr,
            fn_ptr(
                [](DriverVirtualDevice* dev,
                   erim::unified::Ticket* tk) noexcept -> uint32_t {
                    const Unit a[1]{tk->value};
                    (void)MmsClientDevice::dl_open_send(dev, a);
                    return 2u;
                }
            ),
            fn_ptr(
                [](DriverVirtualDevice* dev,
                   erim::unified::Ticket* tk) noexcept -> uint32_t {
                    const Unit a[1]{tk->value};
                    (void)MmsClientDevice::dl_open_done(dev, a);
                    return 2u;
                }
            ),
            fn_ptr(
                [](DriverVirtualDevice* dev,
                   erim::unified::Ticket* tk) noexcept -> uint32_t {
                    const Unit a[1]{tk->value};
                    (void)MmsClientDevice::dl_read_send(dev, a);
                    return 2u;
                }
            ),
            fn_ptr(
                [](DriverVirtualDevice* dev,
                   erim::unified::Ticket* tk) noexcept -> uint32_t {
                    const Unit a[1]{tk->value};
                    (void)MmsClientDevice::dl_read_write(dev, a);
                    return 2u;
                }
            ),
            fn_ptr(
                [](DriverVirtualDevice* dev,
                   erim::unified::Ticket* tk) noexcept -> uint32_t {
                    const Unit a[1]{tk->value};
                    (void)MmsClientDevice::dl_close_send(dev, a);
                    return 2u;
                }
            ),
            fn_ptr(
                [](DriverVirtualDevice* dev,
                   erim::unified::Ticket* tk) noexcept -> uint32_t {
                    const Unit a[1]{tk->value};
                    (void)MmsClientDevice::ul_read_chunk(dev, a);
                    return 2u;
                }
            ),
            fn_ptr(
                [](DriverVirtualDevice* dev,
                   erim::unified::Ticket* tk) noexcept -> uint32_t {
                    const Unit a[1]{tk->value};
                    (void)MmsClientDevice::ul_send_chunk(dev, a);
                    return 2u;
                }
            ),
            fn_ptr(
                [](DriverVirtualDevice* dev,
                   erim::unified::Ticket* tk) noexcept -> uint32_t {
                    const Unit a[1]{tk->value};
                    (void)MmsClientDevice::ul_chunk_ack(dev, a);
                    return 2u;
                }
            )
        };

        const Unit st_arg = Unit::from_ptr(st);
        auto set_step          = [&](uint32_t pos, PoolNumber p, uint8_t cb_idx,
                            uint32_t noop_idx = 0u) noexcept {
            st->routine[pos] = Ticket{
                         .head = Ticket::Head::make(
                    ServiceId::DeviceCall, DeviceTask::Call, p, cb_idx
                ),
                         .idx   = (2u << 8u) | ((pos - 1u) & 0xFFu),
                         .value = st_arg
            };
            st->routine[pos + 1u] = Ticket{};
            st->routine[pos + 2u] = Ticket{
                         .head =
                    Ticket::Head::make(ServiceId::Noop, 0u, ROUTINE_POOL),
                         .idx   = noop_idx,
                         .value = Unit::zero()
            };
        };

        st->routine[0] = Ticket{
            .head  = Ticket::Head::make(ServiceId::Noop),
            .idx   = 0u,
            .clean = &AsyncFileTransfer::cleanup
        };
        auto* sess      = (erim::unified::SessionSlot*)(&st->routine[1]);
        sess->dev       = this;
        sess->callbacks = kTransferCallbacks;
        set_step(2u, IO_POOL, 1u);
        set_step(5u, FILE_POOL, 2u);
        set_step(8u, IO_POOL, 3u);
        set_step(11u, FILE_POOL, 4u);
        set_step(14u, IO_POOL, 5u, 16u);

        st->master_at(2u, IO_POOL).store();
        return true;
    }

    // ── Upload ISO 9506-2: ObtainFile [46] em blocos de 64 KB ─────────────────
    // Slots: [0]=cleanup, [1].dev=this
    //        [2]=ul_read_chunk, [3]=arg, [4]=Noop(suspend)
    //        [5]=ul_send_chunk, [6]=arg, [7]=Noop(suspend)
    //        [8]=ul_chunk_ack,  [9]=arg, [10]=Noop(suspend / idx=10 -> cleanup)
    erim::unified::jump<1u> MmsClientDevice::ul_read_chunk(
        DriverVirtualDevice* dev, const Unit (&args)[1]
    ) noexcept {
        auto* self = (MmsClientDevice*)dev;
        auto* st   = (AsyncFileTransfer*)args[0].ptr;
        (void)self;

        constexpr size_t kChunk = 65536u;
        if (st->chunk_buf.size() < kChunk) {
            try {
                st->chunk_buf.resize(kChunk);
            }
            catch (...) {
                st->fail_and_cleanup_here(
                    "Sem memoria para buffer de upload", 4u
                );
                return erim::unified::jump<1u>::Success;
            }
        }

        size_t to_read = (st->total_bytes > st->offset)
                             ? (size_t)std::min<uint64_t>(
                                   kChunk, st->total_bytes - st->offset
                               )
                             : 0u;
        if (to_read > 0) {
            st->fin.read((char*)st->chunk_buf.data(), (std::streamsize)to_read);
            to_read = (size_t)st->fin.gcount();
        }
        st->chunk_len = to_read;

        st->master_at(5u, erim::unified::IO_POOL).store();
        return erim::unified::jump<1u>::Success;
    }

    erim::unified::jump<1u> MmsClientDevice::ul_send_chunk(
        DriverVirtualDevice* dev, const Unit (&args)[1]
    ) noexcept {
        auto* self = (MmsClientDevice*)dev;
        auto* st   = (AsyncFileTransfer*)args[0].ptr;

        const bool more = (st->offset + st->chunk_len < st->total_bytes);
        const uint32_t inv =
            self->m_next_invoke.fetch_add(1, std::memory_order_relaxed);
        auto cont = st->master_at(8u, erim::unified::FILE_POOL);
        if (!self->send_service_ticket(
                inv,
                build_obtain_file_chunk_request(
                    inv, st->remote_name, st->offset, st->chunk_buf.data(),
                    st->chunk_len, more
                ),
                cont, &st->last_resp, &st->resp_ok
            )) {
            st->fail_and_cleanup_here("Falha ao enviar ObtainFile chunk", 7u);
        }
        return erim::unified::jump<1u>::Success;
    }

    erim::unified::jump<1u> MmsClientDevice::ul_chunk_ack(
        DriverVirtualDevice* dev, const Unit (&args)[1]
    ) noexcept {
        auto* self = (MmsClientDevice*)dev;
        auto* st   = (AsyncFileTransfer*)args[0].ptr;
        (void)self;

        if (!st->resp_ok) {
            st->fail_and_cleanup_here("Erro remoto no ObtainFile chunk", 10u);
            return erim::unified::jump<1u>::Success;
        }

        st->offset += st->chunk_len;
        if (st->result) {
            st->result->bytes_transferred.store(
                st->offset, std::memory_order_release
            );
        }
        if (st->progress_snap) {
            mms_write_snap_u(
                st->progress_snap, Unit::from_u64(st->offset)
            );
        }

        if (st->offset < st->total_bytes) {
            st->master_at(2u, erim::unified::FILE_POOL).store();
            return erim::unified::jump<1u>::Success;
        }

        st->fin.close();
        st->routine[10].idx = 10u;
        return erim::unified::jump<1u>::Success;
    }

    bool MmsClientDevice::start_upload(
        const std::string& local_path,
        std::string_view remote_name,
        FileTransferResult* result,
        Snap* progress_snap,
        erim::unified::Ticket on_complete
    ) noexcept {
        using namespace erim::unified;
        if (result) {
            result->state.store(0u, std::memory_order_release);
            result->bytes_transferred.store(0u, std::memory_order_release);
            result->total_bytes.store(0u, std::memory_order_release);
            result->error.clear();
        }
        if (progress_snap)
            mms_write_snap_u(progress_snap, Unit::from_u64(0u));

        const uint32_t dev_idx = this->device_uid;
        if (dev_idx == UINT32_MAX || !m_alive.load(std::memory_order_acquire)
            || !m_conn) {
            if (result) {
                result->error = (dev_idx == UINT32_MAX)
                                    ? "MmsClientDevice nao registado em "
                                      "erim::unified::devices"
                                    : "Cliente MMS nao conectado";
                result->state.store(2u, std::memory_order_release);
            }
            return false;
        }

        auto* st = new (std::nothrow) AsyncFileTransfer();
        if (!st) return false;

        st->fin.open(local_path, std::ios::binary | std::ios::ate);
        if (!st->fin) {
            delete st;
            if (result) {
                result->error =
                    "Nao foi possivel abrir arquivo local: " + local_path;
                result->state.store(2u, std::memory_order_release);
            }
            return false;
        }
        st->total_bytes = (uint64_t)st->fin.tellg();
        st->fin.seekg(0, std::ios::beg);
        if (result)
            result->total_bytes.store(
                st->total_bytes, std::memory_order_release
            );

        st->client        = this;
        st->dev_idx       = dev_idx;
        st->remote_name   = std::string(remote_name);
        st->local_path    = local_path;
        st->result        = result;
        st->progress_snap = progress_snap;
        st->on_complete   = on_complete;

        using StepCbFn =
            uint32_t (*)(DriverVirtualDevice*, erim::unified::Ticket*) noexcept;
        auto fn_ptr = [](StepCbFn fn) noexcept -> void* {
            union {
                StepCbFn f;
                void* p;
            } u{fn};
            return u.p;
        };

        static void* const kUploadCallbacks[4] = {
            nullptr,
            fn_ptr(
                [](DriverVirtualDevice* dev,
                   erim::unified::Ticket* tk) noexcept -> uint32_t {
                    const Unit a[1]{tk->value};
                    (void)MmsClientDevice::ul_read_chunk(dev, a);
                    return 2u;
                }
            ),
            fn_ptr(
                [](DriverVirtualDevice* dev,
                   erim::unified::Ticket* tk) noexcept -> uint32_t {
                    const Unit a[1]{tk->value};
                    (void)MmsClientDevice::ul_send_chunk(dev, a);
                    return 2u;
                }
            ),
            fn_ptr(
                [](DriverVirtualDevice* dev,
                   erim::unified::Ticket* tk) noexcept -> uint32_t {
                    const Unit a[1]{tk->value};
                    (void)MmsClientDevice::ul_chunk_ack(dev, a);
                    return 2u;
                }
            )
        };

        const Unit st_arg = Unit::from_ptr(st);
        auto set_step          = [&](uint32_t pos, PoolNumber p, uint8_t cb_idx,
                            uint32_t noop_idx = 0u) noexcept {
            st->routine[pos] = Ticket{
                         .head = Ticket::Head::make(
                    ServiceId::DeviceCall, DeviceTask::Call, p, cb_idx
                ),
                         .idx   = (2u << 8u) | ((pos - 1u) & 0xFFu),
                         .value = st_arg
            };
            st->routine[pos + 1u] = Ticket{};
            st->routine[pos + 2u] = Ticket{
                         .head =
                    Ticket::Head::make(ServiceId::Noop, 0u, ROUTINE_POOL),
                         .idx   = noop_idx,
                         .value = Unit::zero()
            };
        };

        st->routine[0] = Ticket{
            .head  = Ticket::Head::make(ServiceId::Noop),
            .idx   = 0u,
            .clean = &AsyncFileTransfer::cleanup
        };
        auto* sess      = (erim::unified::SessionSlot*)(&st->routine[1]);
        sess->dev       = this;
        sess->callbacks = kUploadCallbacks;
        set_step(2u, FILE_POOL, 1u);
        set_step(5u, IO_POOL, 2u);
        set_step(8u, FILE_POOL, 3u);

        st->master_at(2u, FILE_POOL).store();
        return true;
    }

    bool MmsClientDevice::try_handle_read_response_fast(
        const std::vector<uint8_t>& pdu
    ) {
        // Fast zero-alloc cursor for Confirmed-ResponsePDU [1] (0xA1) containing ReadResponse [4] (0xA4)
        // or WriteResponse [5] (0xA5)
        size_t off      = 0;
        uint8_t outer_t = 0;
        size_t outer_v = 0, outer_l = 0;
        if (!read_tlv_fast(
                pdu.data(), pdu.size(), off, outer_t, outer_v, outer_l
            )
            || outer_t != 0xA1) {
            return false;
        }
        const size_t outer_end = outer_v + outer_l;
        size_t cur             = outer_v;
        uint8_t inv_t          = 0;
        size_t inv_v = 0, inv_l = 0;
        if (!read_tlv_fast(pdu.data(), outer_end, cur, inv_t, inv_v, inv_l)
            || inv_t != 0x02) {
            return false;
        }
        uint64_t inv64 = 0;
        if (!decode_u64_raw(pdu.data() + inv_v, inv_l, inv64)) return false;
        const uint32_t inv = (uint32_t)inv64;

        uint8_t svc_t = 0;
        size_t svc_v = 0, svc_l = 0;
        if (!read_tlv_fast(pdu.data(), outer_end, cur, svc_t, svc_v, svc_l))
            return false;
        if (svc_t != 0xA4 && svc_t != 0xA5)
            return false;  // only ReadResponse [4] & WriteResponse [5]

        PendingSlot* slot = acquire_active_slot(inv);
        if (!slot) return false;
        if (slot->req.kind == PendingKind::ServiceCall
            || slot->req.kind == PendingKind::TicketServiceCall) {
            slot->state.store(kSlotActive, std::memory_order_release);
            slot->state.notify_one();
            return false;
        }
        PendingReq req = std::move(slot->req);
        slot->req      = PendingReq{};
        slot->state.store(kSlotFree, std::memory_order_release);

        if (svc_t == 0xA5 && req.kind == PendingKind::WriteBatch) {
            m_completed_writes.fetch_add(
                req.write_count, std::memory_order_release
            );
            m_in_flight.fetch_sub(1, std::memory_order_release);
            return true;
        }

        if (svc_t == 0xA4 && req.kind == PendingKind::ReadBatch) {
            const auto& snaps_ref =
                req.cached_snaps ? *req.cached_snaps : req.snaps;
            // Inside ReadResponse [4]: find listOfAccessResult [1] (0xA1)
            size_t rcur       = svc_v;
            const size_t rend = svc_v + svc_l;
            while (rcur < rend) {
                uint8_t ft = 0;
                size_t fv = 0, fl = 0;
                if (!read_tlv_fast(pdu.data(), rend, rcur, ft, fv, fl)) break;
                if (ft == 0xA1) {
                    size_t lcur       = fv;
                    const size_t lend = fv + fl;
                    size_t idx        = 0;
                    while (lcur < lend && idx < snaps_ref.size()) {
                        uint8_t dt = 0;
                        size_t dv = 0, dl = 0;
                        if (!read_tlv_fast(pdu.data(), lend, lcur, dt, dv, dl))
                            break;
                        decode_raw_to_snap_fast(
                            dt, pdu.data() + dv, dl, snaps_ref[idx]
                        );
                        ++idx;
                    }
                    m_completed_reads.fetch_add(idx, std::memory_order_release);
                    break;
                }
            }
            m_in_flight.fetch_sub(1, std::memory_order_release);
            return true;
        }

        m_in_flight.fetch_sub(1, std::memory_order_release);
        return true;
    }

    void MmsClientDevice::reader_loop() {
        std::vector<uint8_t> pdu;
        pdu.reserve(4096);
        uint64_t last_sweep_ms = steady_now_ms();
        while (m_alive.load(std::memory_order_acquire)) {
            int pr = m_conn->poll_readable(25);
            if (pr < 0) break;

            const uint64_t now_ms = steady_now_ms();
            if (pr == 0 || (now_ms - last_sweep_ms) >= 25u) {
                sweep_service_timeouts(now_ms);
                last_sweep_ms = now_ms;
            }
            if (pr == 0) continue;

            if (!m_conn->recv_mms_pdu(pdu)) break;

            // Hot path zero-alloc para ReadResponse [4] e WriteResponse [5]!
            if (!pdu.empty() && pdu[0] == 0xA1
                && try_handle_read_response_fast(pdu)) {
                continue;
            }

            size_t off = 0;
            BerNode root;
            if (!decode_tlv(pdu.data(), pdu.size(), off, root)
                || root.cls != TagClass::Context)
                continue;

            // Unconfirmed-PDU [3]: InformationReport -> directo para Snap::pipe[Output]!
            if (root.tag == 3) {
                m_bind_queue.drain_fifo([&](auto&& kv) {
                    m_name_to_snap[std::move(kv.first)] = kv.second;
                });
                std::vector<std::pair<std::string, BerNode>> items;
                if (parse_information_report(root, items)) {
                    for (const auto& [path, dn] : items) {
                        if (auto it = m_name_to_snap.find(path);
                            it != m_name_to_snap.end()) {
                            decode_ber_to_snap(dn, it->second, Snap::Output);
                            m_completed_reports.fetch_add(
                                1, std::memory_order_release
                            );
                        }
                    }
                }
                continue;
            }

            if ((root.tag != 1 && root.tag != 2) || root.children.empty())
                continue;
            uint64_t inv64 = 0;
            decode_uint64(root.children[0].value, inv64);
            const uint32_t inv = (uint32_t)inv64;

            PendingSlot* slot = acquire_active_slot(inv);
            if (!slot) continue;

            if (slot->req.kind == PendingKind::ServiceCall) {
                slot->service_resp = std::move(root);
                m_in_flight.fetch_sub(1, std::memory_order_release);
                slot->state.store(kSlotReady, std::memory_order_release);
                slot->state.notify_one();
                continue;
            }

            if (slot->req.kind == PendingKind::TicketServiceCall) {
                const auto cont      = slot->req.continuation;
                BerNode* resp_target = slot->req.resp_target;
                bool* ok_target      = slot->req.resp_ok_target;
                slot->req            = PendingReq{};
                slot->state.store(kSlotFree, std::memory_order_release);

                if (resp_target) *resp_target = std::move(root);
                if (ok_target)
                    *ok_target = (resp_target && resp_target->tag == 1);
                m_in_flight.fetch_sub(1, std::memory_order_release);
                if (!cont.is_noop()) {
                    cont.store();
                }
                continue;
            }

            PendingReq req = std::move(slot->req);
            slot->req      = PendingReq{};
            slot->state.store(kSlotFree, std::memory_order_release);

            if (root.tag == 1 && root.children.size() >= 2) {
                const auto& body = root.children[1];
                if (req.kind == PendingKind::ReadBatch) {
                    if (const auto* lst = body.find_context(1)) {
                        const size_t n =
                            std::min(req.snaps.size(), lst->children.size());
                        for (size_t i = 0; i < n; ++i) {
                            const auto& item = lst->children[i];
                            if (!(item.cls == TagClass::Context
                                  && item.tag == 0)) {
                                decode_ber_to_snap(
                                    item, req.snaps[i], Snap::Output
                                );
                            }
                        }
                        m_completed_reads.fetch_add(
                            n, std::memory_order_release
                        );
                    }
                }
                else if (req.kind == PendingKind::WriteBatch) {
                    m_completed_writes.fetch_add(
                        req.write_count, std::memory_order_release
                    );
                }
            }

            m_in_flight.fetch_sub(1, std::memory_order_release);
        }

        m_alive.store(false, std::memory_order_seq_cst);
        fail_all_service_calls();
        if (connected && has_owner_key) {
            mms_submit_write(owner_key, connected, false);
        }
    }

    // =========================================================================
    // MmsServerDevice
    // =========================================================================
    MmsServerDevice::MmsServerDevice(MmsServerConfig cfg)
        : m_cfg(std::move(cfg)) {
        auto init              = std::make_unique<VarRegistry>();
        const VarRegistry* raw = init.get();
        m_vars_owned.push_back(std::move(init));
        m_vars_snapshot.store(raw, std::memory_order_release);
        bind_device<MmsServerDevice>();
    }

    MmsServerDevice::~MmsServerDevice() noexcept { disconnect(); }

    bool MmsServerDevice::expose_snap(
        std::string_view mms_path, Snap* snap, uint32_t default_buf_tm_ms
    ) noexcept {
        if (!snap || mms_path.empty()) return false;
        try {
            m_vars_write_actor.exec([&]() {
                const VarRegistry* cur =
                    m_vars_snapshot.load(std::memory_order_acquire);
                auto next               = std::make_unique<VarRegistry>(*cur);
                auto ev                 = std::make_shared<ExposedVar>();
                ev->path                = std::string(mms_path);
                ev->snap                = snap;
                ev->default_buf_tm_ms   = default_buf_tm_ms;
                next->by_path[ev->path] = ev;
                next->by_snap[snap]     = ev;
                const VarRegistry* raw  = next.get();
                m_vars_owned.push_back(std::move(next));
                m_vars_snapshot.store(raw, std::memory_order_release);
                m_vars_epoch.fetch_add(1, std::memory_order_release);
            });
        } catch (...) {
            return false;
        }
        return add_sub_var(snap);
    }

    size_t
    MmsServerDevice::expose_from_vmd(VmdStore& vmd, uint32_t& next_snap_uid) {
        (void)next_snap_uid;

        constexpr uint32_t kResolveSlots =
            erim::unified::step_slots_v<
                erim::unified::SnapResolveOrCreateReq>;  // erim:allow-check (dynamic MMS IED leaf)
        constexpr uint32_t kStep1Idx = 2u;
        constexpr uint32_t kStep2Idx = kStep1Idx + kResolveSlots;
        constexpr uint32_t kNoopIdx  = kStep2Idx + 1u;
        constexpr size_t kTotalSlots = kNoopIdx + 1u;

        struct alignas(64) ExposeLeafJob {
            // Offset 0: Routine<kTotalSlots, kStep1Idx, 1u>
            //   [0]              = cleanup (CleanKind::CustomPtr -> &cleanup)
            //   [1]              = SessionSlot { kExposeCallbacks, this }
            //   [2..kStep2Idx-1] = Step 1: SnapResolveOrCreate (SNAPSHOT_POOL)
            //   [kStep2Idx]      = Step 2: DeviceCall continuation (IO_POOL)
            //   [kNoopIdx]       = Noop terminator (idx = kNoopIdx -> cleanup)
            erim::unified::Ticket::Routine<kTotalSlots, kStep1Idx, 1u> routine{};

            std::string path{};
            VarType type{VarType::Null};
            uint32_t report_buf_ms{50u};
            uint32_t resolved_uid{0u};
            Snap* resolved_snap{nullptr};
            ErimStr s_val{};
            ErimBytes oct_val{};

            static void cleanup(void* raw) noexcept {
                delete (ExposeLeafJob*)raw;
            }

            static uint32_t on_resolved(
                DriverVirtualDevice* dev, erim::unified::Ticket* tk
            ) noexcept {
                auto* self = (MmsServerDevice*)dev;
                auto* job  = (ExposeLeafJob*)tk->value.ptr;
                if (self && job && job->resolved_snap) {
                    if (job->type == VarType::OctetString
                        && job->oct_val.ptr) {
                        publish_bytes_snap(
                            job->resolved_snap, Snap::Output,
                            job->oct_val.ptr, job->oct_val.count()
                        );
                    }
                    else if (job->s_val.ptr) {
                        publish_string_snap(
                            job->resolved_snap, Snap::Output,
                            to_sv(job->s_val)
                        );
                    }
                    (void)self->expose_snap(
                        job->path, job->resolved_snap, job->report_buf_ms
                    );
                }
                return 1u;
            }
        };

        using StepCbFn =
            uint32_t (*)(DriverVirtualDevice*, erim::unified::Ticket*) noexcept;
        auto fn_ptr = [](StepCbFn fn) noexcept -> void* {
            union {
                StepCbFn f;
                void* p;
            } u{fn};
            return u.p;
        };
        static void* const kExposeCallbacks[2] = {
            nullptr, fn_ptr(&ExposeLeafJob::on_resolved)
        };

        auto leaves  = vmd.snapshot_all_leaves();
        size_t count = 0;
        for (auto& leaf : leaves) {
            Unit init = Unit::zero();
            switch (leaf.type) {
                case VarType::Bool:
                    init = Unit::from_u8(leaf.value.b_val ? 1u : 0u);
                    break;
                case VarType::Int8:
                    init = Unit::from_i8((int8_t)leaf.value.i_val);
                    break;
                case VarType::Int16:
                    init = Unit::from_i16((int16_t)leaf.value.i_val);
                    break;
                case VarType::Int32:
                    init = Unit::from_i32((int32_t)leaf.value.i_val);
                    break;
                case VarType::Int64:
                    init = Unit::from_i64(leaf.value.i_val);
                    break;
                case VarType::UInt8:
                    init = Unit::from_u8((uint8_t)leaf.value.u_val);
                    break;
                case VarType::UInt16:
                    init = Unit::from_u16((uint16_t)leaf.value.u_val);
                    break;
                case VarType::UInt32:
                    init = Unit::from_u32((uint32_t)leaf.value.u_val);
                    break;
                case VarType::UInt64:
                    init = Unit::from_u64(leaf.value.u_val);
                    break;
                case VarType::Float32:
                    init = Unit::from_f32((float)leaf.value.f_val);
                    break;
                case VarType::Float64:
                    init = Unit::from_f64(leaf.value.f_val);
                    break;
                default:
                    break;
            }

            auto* job = new (std::nothrow) ExposeLeafJob{};
            if (!job) continue;

            job->path = std::move(leaf.path);
            job->type = leaf.type;
            job->report_buf_ms =
                leaf.report_buf_ms > 0 ? leaf.report_buf_ms : 50u;
            job->s_val   = std::move(leaf.value.s_val);
            job->oct_val = std::move(leaf.value.oct_val);

            // [0] Cleanup ticket (CustomPtr -> delete ExposeLeafJob)
            job->routine[0] = erim::unified::Ticket{
                .head  = erim::unified::Ticket::Head::make(ServiceId::Noop),
                .idx   = 0u,
                .clean = &ExposeLeafJob::cleanup
            };

            // [1] SessionSlot
            auto* sess      = (erim::unified::SessionSlot*)(&job->routine[1]);
            sess->dev       = this;
            sess->callbacks = kExposeCallbacks;

            // Step 1: SnapResolveOrCreate on SNAPSHOT_POOL
            erim::unified::SnapResolveOrCreateReq rreq{};  // erim:allow-check (dynamic MMS IED leaf)
            rreq.name        = job->path.c_str();
            rreq.snap_uid    = 0u;
            rreq.device_uid  = device_uid;
            rreq.type        = var_type_to_type_code(job->type);
            rreq.initial_val = init;
            rreq.out_uid     = &job->resolved_uid;
            rreq.out_snap    = &job->resolved_snap;
            rreq.out_done    = nullptr;

            constexpr uint32_t kStep1AbortJump = kNoopIdx - kStep1Idx;
            job->routine[kStep1Idx]            = erim::unified::Ticket{
                           .head = erim::unified::Ticket::Head::make(
                    erim::unified::ServiceId::Snapshot,
                    erim::unified::SnapTask::SnapResolveOrCreate,  // erim:allow-check (dynamic MMS IED leaf)
                    erim::unified::SNAPSHOT_POOL,
                    0u
                ),
                           .idx   = (kStep1AbortJump & 0xFFu) << 8u,
                           .value = erim::unified::Unit::from_u32((uint32_t)sizeof(rreq))
            };
            std::memcpy(&job->routine[kStep1Idx + 1u], &rreq, sizeof(rreq));

            // Step 2: Publish string/bytes + expose_snap on IO_POOL
            job->routine[kStep2Idx] = erim::unified::Ticket{
                .head = erim::unified::Ticket::Head::make(
                    erim::unified::ServiceId::DeviceCall,
                    erim::unified::DeviceTask::Call,
                    erim::unified::IO_POOL,
                    1u
                ),
                .idx   = (1u << 8u) | ((kStep2Idx - 1u) & 0xFFu),
                .value = erim::unified::Unit::from_ptr((void*)job)
            };

            // [kNoopIdx] Final Noop terminator -> triggers [0].clean(job)
            job->routine[kNoopIdx] = erim::unified::Ticket{
                .head = erim::unified::Ticket::Head::make(
                    ServiceId::Noop, 0u, erim::unified::IO_POOL
                ),
                .idx   = kNoopIdx,
                .value = erim::unified::Unit::zero()
            };

            job->routine.store(erim::unified::SNAPSHOT_POOL);
            ++count;
        }
        return count;
    }

    void MmsServerDevice::connect() {
        if (m_running.exchange(true, std::memory_order_acq_rel)) return;
        std::string err;
        m_listen_sock = erim::net::create_listen_socket(m_cfg.port, err);
        if (m_listen_sock == erim::net::kInvalidSocket) {
            m_running.store(false, std::memory_order_release);
            return;
        }
        if (connected && has_owner_key) {
            mms_submit_write(owner_key, connected, true);
        }
        m_accept_done.store(0u, std::memory_order_release);
        erim::lf::try_grow_io_pool();
        m_accept_routine[0]           = erim::unified::Ticket{};
        m_accept_routine[0].value.ptr = (void*)this;
        m_accept_routine[1]           = erim::unified::Ticket{
                      .head = erim::unified::Ticket::Head::make(
                erim::unified::ServiceId::DeviceCall, 0u,
                erim::unified::IO_POOL
            ),
                      .idx   = 1u,
                      .value = {.ptr = (void*)&MmsServerDevice::accept_thunk}
        };
        m_accept_routine[2] = erim::unified::Ticket{};
        m_accept_routine.store(erim::unified::IO_POOL);
    }

    erim::unified::jump<0> MmsServerDevice::accept_thunk(void* ctx) noexcept {
        auto* self = (MmsServerDevice*)ctx;
        self->accept_loop();
        self->m_accept_done.store(1u, std::memory_order_release);
        return erim::unified::jump<0>::Success;
    }

    void MmsServerDevice::disconnect() {
        if (m_running.exchange(false, std::memory_order_acq_rel)) {
            if (m_listen_sock != erim::net::kInvalidSocket) {
                erim::net::close_socket(m_listen_sock);
                m_listen_sock = erim::net::kInvalidSocket;
            }
            m_sessions_actor.exec([&]() {
                for (auto& s : m_sessions) {
                    s->alive.store(false, std::memory_order_release);
                    if (s->conn) s->conn->close();
                }
            });
        }
        while (m_accept_done.load(std::memory_order_acquire) == 0u) {
            std::this_thread::yield();
        }
        m_sessions_actor.exec([&]() { m_sessions.clear(); });
        if (connected && has_owner_key) {
            mms_submit_write(owner_key, connected, false);
        }
    }

    void MmsServerDevice::pull(PublishedSnap*) {}
    void MmsServerDevice::push(PublishedSnap*, Unit) {}

    void MmsServerDevice::push(SubscribedSnap* sub, Unit) {
        auto* vars = m_vars_snapshot.load(std::memory_order_acquire);
        if (auto it = vars->by_snap.find(sub->snap);
            it != vars->by_snap.end()) {
            it->second->version.fetch_add(1, std::memory_order_release);
        }
        m_dirty_snaps.push_back(sub->snap);
    }

    void MmsServerDevice::sync() {
        if (m_dirty_snaps.empty()) return;
        const uint64_t now = steady_now_ms();

        std::vector<std::shared_ptr<Session>> live_sessions =
            m_sessions_actor.exec([&]() {
                m_sessions.erase(
                    std::remove_if(
                        m_sessions.begin(), m_sessions.end(),
                        [](const auto& s) {
                            return !s->alive.load(std::memory_order_acquire);
                        }
                    ),
                    m_sessions.end()
                );
                return m_sessions;
            });

        auto vars = m_vars_snapshot.load(std::memory_order_acquire);
        for (auto& sess : live_sessions) {
            // Drain lock-free MPSC subscription updates into single-owner sess->subs
            sess->sub_cmds.drain_fifo([&](SubCmd&& cmd) {
                if (cmd.kind == SubCmd::Kind::SetBufTm) {
                    if (auto it = sess->subs.find(cmd.path);
                        it != sess->subs.end()) {
                        it->second.buf_tm_ms = cmd.buf_tm_ms;
                    }
                }
                else if (cmd.kind == SubCmd::Kind::Disable) {
                    sess->subs.erase(cmd.path);
                }
                else if (cmd.kind == SubCmd::Kind::Enable) {
                    sess->subs[cmd.path] = std::move(cmd.state);
                }
            });

            std::vector<ReportItem> batch;
            for (auto& [path, sub] : sess->subs) {
                auto it = vars->by_snap.find(sub.snap);
                if (it == vars->by_snap.end()) continue;
                const uint64_t cur_ver =
                    it->second->version.load(std::memory_order_acquire);
                if (cur_ver == sub.last_sent_version) continue;
                if (sub.last_sent_ms > 0
                    && (now - sub.last_sent_ms) < sub.buf_tm_ms)
                    continue;

                std::vector<uint8_t> ber;
                encode_snap_to_ber(sub.snap, ber, Snap::Output);
                batch.push_back({path, std::move(ber)});
                sub.last_sent_version = cur_ver;
                sub.last_sent_ms      = now;
            }
            if (!batch.empty() && sess->conn) {
                sess->conn->send_mms_pdu(build_information_report(batch));
            }
        }

        m_dirty_snaps.clear();
    }

    void MmsServerDevice::accept_loop() {
        while (m_running.load(std::memory_order_acquire)) {
            int pr = erim::net::poll_readable(m_listen_sock, 50);
            if (pr < 0) break;
            if (pr == 0) continue;

            std::string peer;
            uint16_t peer_port = 0;
            erim::net::socket_t csock =
                erim::net::accept_client(m_listen_sock, peer, peer_port);
            if (csock == erim::net::kInvalidSocket) continue;

            if (m_client_count.load(std::memory_order_relaxed)
                >= kMaxServerSessions) {
                erim::net::close_socket(csock);
                continue;
            }
            auto sess  = std::make_shared<Session>();
            sess->conn = std::make_shared<MmsConnection>(csock, nullptr);
            struct MmsSessionJob {
                MmsServerDevice* dev;
                std::shared_ptr<Session> sess;
                erim::unified::Ticket::Routine<3, 1, 0> run_routine{};

                static erim::unified::jump<0> run_thunk(void* ctx) noexcept {
                    auto* job = (MmsSessionJob*)ctx;
                    job->dev->session_loop(std::move(job->sess));
                    delete job;
                    return erim::unified::jump<0>::Success;
                }
            };
            auto* job = new (std::nothrow) MmsSessionJob{this, sess, {}};
            if (!job) {
                sess->conn->close();
                continue;
            }
            m_sessions_actor.exec([&]() { m_sessions.push_back(sess); });
            m_client_count.fetch_add(1, std::memory_order_relaxed);
            erim::lf::try_grow_io_pool();
            job->run_routine[0]           = erim::unified::Ticket{};
            job->run_routine[0].value.ptr = (void*)job;
            job->run_routine[1]           = erim::unified::Ticket{
                          .head = erim::unified::Ticket::Head::make(
                    erim::unified::ServiceId::DeviceCall, 0u,
                    erim::unified::IO_POOL
                ),
                          .idx   = 1u,
                          .value = {.ptr = (void*)&MmsSessionJob::run_thunk}
            };
            job->run_routine[2] = erim::unified::Ticket{};
            job->run_routine.store(erim::unified::IO_POOL);
        }
    }

    void MmsServerDevice::session_loop(std::shared_ptr<Session> sess) {
        std::string err;
        auto responder = [](const std::vector<uint8_t>& req,
                            std::vector<uint8_t>& resp,
                            std::string& rerr) -> bool {
            InitiateParams p;
            if (!parse_initiate_request(req, p)) {
                rerr = "Initiate-RequestPDU invalido";
                return false;
            }
            p.local_detail = std::min<uint32_t>(p.local_detail, 65535u);
            resp           = build_initiate_response(p);
            return true;
        };

        if (!sess->conn->server_accept_association(responder, err)) {
            sess->alive.store(false, std::memory_order_release);
            m_client_count.fetch_sub(1, std::memory_order_relaxed);
            return;
        }

        const std::filesystem::path froot =
            m_cfg.files_dir.empty() ? (std::filesystem::temp_directory_path()
                                       / "erim_mms_gallery_files")
                                    : std::filesystem::path(m_cfg.files_dir);

        std::vector<uint8_t> pdu;
        pdu.reserve(4096);
        while (m_running.load(std::memory_order_acquire)
               && sess->alive.load(std::memory_order_acquire)) {
            int pr = sess->conn->poll_readable(50);
            if (pr < 0) break;
            if (pr == 0) continue;

            if (!sess->conn->recv_mms_pdu(pdu)) break;

            // ── Hot Path Zero-Alloc para ReadRequest [4] com cache de VAS na sessão!
            if (!pdu.empty() && pdu[0] == 0xA0) {
                size_t off      = 0;
                uint8_t outer_t = 0;
                size_t outer_v = 0, outer_l = 0;
                if (read_tlv_fast(
                        pdu.data(), pdu.size(), off, outer_t, outer_v, outer_l
                    )
                    && outer_t == 0xA0) {
                    const size_t outer_end = outer_v + outer_l;
                    size_t cur             = outer_v;
                    uint8_t inv_t          = 0;
                    size_t inv_v = 0, inv_l = 0;
                    uint8_t svc_t = 0;
                    size_t svc_v = 0, svc_l = 0;
                    if (read_tlv_fast(
                            pdu.data(), outer_end, cur, inv_t, inv_v, inv_l
                        )
                        && inv_t == 0x02
                        && read_tlv_fast(
                            pdu.data(), outer_end, cur, svc_t, svc_v, svc_l
                        )
                        && svc_t == 0xA4) {
                        uint64_t inv64 = 0;
                        if (decode_u64_raw(pdu.data() + inv_v, inv_l, inv64)) {
                            // Localiza variableAccessSpecification [1] (0xA1) sem alocar BerNode
                            size_t rcur            = svc_v;
                            const size_t rend      = svc_v + svc_l;
                            const uint8_t* vas_ptr = nullptr;
                            size_t vas_len         = 0;
                            while (rcur < rend) {
                                uint8_t ft = 0;
                                size_t fv = 0, fl = 0;
                                if (!read_tlv_fast(
                                        pdu.data(), rend, rcur, ft, fv, fl
                                    ))
                                    break;
                                if (ft == 0xA1) {
                                    vas_ptr = pdu.data() + fv;
                                    vas_len = fl;
                                    break;
                                }
                            }
                            if (vas_ptr && vas_len > 0) {
                                const uint64_t cur_epoch = m_vars_epoch.load(
                                    std::memory_order_acquire
                                );
                                const bool cache_hit =
                                    (sess->cached_vas_epoch == cur_epoch)
                                    && (sess->cached_vas_bytes.size()
                                        == vas_len)
                                    && (std::memcmp(
                                            sess->cached_vas_bytes.data(),
                                            vas_ptr, vas_len
                                        )
                                        == 0);
                                if (!cache_hit) {
                                    sess->cached_vas_bytes.assign(
                                        vas_ptr, vas_ptr + vas_len
                                    );
                                    sess->cached_read_snaps.clear();
                                    size_t voff = 0;
                                    BerNode list_var;
                                    if (decode_tlv(
                                            vas_ptr, vas_len, voff, list_var
                                        )
                                        && list_var.cls == TagClass::Context
                                        && list_var.tag == 0) {
                                        sess->cached_read_snaps.reserve(
                                            list_var.children.size()
                                        );
                                        auto vars = m_vars_snapshot.load(
                                            std::memory_order_acquire
                                        );
                                        for (const auto& item_seq :
                                             list_var.children) {
                                            Snap* found = nullptr;
                                            if (const auto* nw =
                                                    item_seq.find_context(0);
                                                nw && !nw->children.empty()) {
                                                std::string p =
                                                    decode_object_name(
                                                        nw->children[0]
                                                    );
                                                if (auto it =
                                                        vars->by_path.find(p);
                                                    it != vars->by_path.end()) {
                                                    found = it->second->snap;
                                                }
                                            }
                                            sess->cached_read_snaps.push_back(
                                                found
                                            );
                                        }
                                    }
                                    sess->cached_vas_epoch = cur_epoch;
                                }

                                // Codifica os valores lock-free directamente num único buffer reutilizado!
                                sess->tx_list_buf.clear();
                                for (Snap* s : sess->cached_read_snaps) {
                                    append_snap_ber_fast(s, sess->tx_list_buf);
                                }
                                // [A4] ReadResponse { [A1] listOfAccessResult }
                                sess->tx_resp_buf.clear();
                                // inner [A1]
                                const size_t inner_len =
                                    1
                                    + (sess->tx_list_buf.size() < 0x80u
                                           ? 1u
                                           : (sess->tx_list_buf.size() <= 0xFFu
                                                  ? 2u
                                                  : (sess->tx_list_buf.size()
                                                             <= 0xFFFFu
                                                         ? 3u
                                                         : (sess->tx_list_buf
                                                                    .size()
                                                                <= 0xFFFFFFu
                                                                ? 4u
                                                                : 5u))))
                                    + sess->tx_list_buf.size();
                                sess->tx_resp_buf.push_back(0xA4);
                                append_length(sess->tx_resp_buf, inner_len);
                                sess->tx_resp_buf.push_back(0xA1);
                                append_length(
                                    sess->tx_resp_buf, sess->tx_list_buf.size()
                                );
                                sess->tx_resp_buf.insert(
                                    sess->tx_resp_buf.end(),
                                    sess->tx_list_buf.begin(),
                                    sess->tx_list_buf.end()
                                );

                                wrap_confirmed_fast(
                                    sess->tx_pdu_buf, 0xA1, (uint32_t)inv64,
                                    sess->tx_resp_buf.data(),
                                    sess->tx_resp_buf.size()
                                );
                                sess->conn->send_mms_pdu(sess->tx_pdu_buf);
                                continue;
                            }
                        }
                    }
                }
            }

            size_t off = 0;
            BerNode root;
            if (!decode_tlv(pdu.data(), pdu.size(), off, root)
                || root.cls != TagClass::Context)
                continue;

            if (root.tag == 11) {
                sess->conn->send_mms_pdu(build_conclude_response());
                break;
            }

            if (root.tag != 0 || root.children.size() < 2) continue;
            uint64_t inv64 = 0;
            decode_uint64(root.children[0].value, inv64);
            const uint32_t inv = (uint32_t)inv64;
            const auto& svc    = root.children[1];
            if (svc.cls != TagClass::Context) continue;

            // Identify [82]
            if (svc.tag == 82) {
                sess->conn->send_mms_pdu(build_identify_response(
                    inv, m_cfg.vendor, m_cfg.model, m_cfg.revision
                ));
            }
            // GetNameList [1]
            else if (svc.tag == 1) {
                std::string filter;
                if (const auto* scope = svc.find_context(1)) {
                    if (const auto* dom = scope->find_context(1))
                        filter = decode_string(dom->value);
                }
                std::vector<std::string> names;
                auto* vars = m_vars_snapshot.load(std::memory_order_acquire);
                for (const auto& [path, _] : vars->by_path) {
                    if (filter.empty() || path.rfind(filter, 0) == 0)
                        names.push_back(path);
                }
                std::sort(names.begin(), names.end());
                sess->conn->send_mms_pdu(
                    build_get_name_list_response(inv, names)
                );
            }
            // GetVariableAccessAttributes [6]
            else if (svc.tag == 6) {
                std::string path;
                if (const auto* nw = svc.find_context(0);
                    nw && !nw->children.empty()) {
                    path = decode_object_name(nw->children[0]);
                }
                Snap* snap = nullptr;
                auto* vars = m_vars_snapshot.load(std::memory_order_acquire);
                if (auto it = vars->by_path.find(path);
                    it != vars->by_path.end())
                    snap = it->second->snap;
                if (snap) {
                    std::vector<uint8_t> tber;
                    append_type_spec_for_vartype(
                        type_code_to_var_type(snap->type), tber
                    );
                    sess->conn->send_mms_pdu(
                        build_get_var_attrs_response(inv, tber)
                    );
                }
                else {
                    sess->conn->send_mms_pdu(build_confirmed_error(
                        inv, 2, 10, "Variavel nao encontrada"
                    ));
                }
            }
            // Read [4]: leitura lock-free directa de Snap::pipe[Output] -> BER!
            else if (svc.tag == 4) {
                std::vector<std::string> req_paths;
                if (const auto* vas = svc.find_context(1)) {
                    if (const auto* lv = vas->find_context(0)) {
                        req_paths.reserve(lv->children.size());
                        for (const auto& item_seq : lv->children) {
                            if (const auto* nw = item_seq.find_context(0);
                                nw && !nw->children.empty()) {
                                req_paths.push_back(
                                    decode_object_name(nw->children[0])
                                );
                            }
                        }
                    }
                }
                std::vector<Snap*> snaps(req_paths.size(), nullptr);
                auto* vars = m_vars_snapshot.load(std::memory_order_acquire);
                for (size_t i = 0; i < req_paths.size(); ++i) {
                    if (auto it = vars->by_path.find(req_paths[i]);
                        it != vars->by_path.end()) {
                        snaps[i] = it->second->snap;
                    }
                }
                std::vector<std::pair<bool, std::vector<uint8_t>>> res;
                res.reserve(snaps.size());
                for (Snap* s : snaps) {
                    if (!s) {
                        res.push_back({false, {}});
                    }
                    else {
                        std::vector<uint8_t> ber;
                        encode_snap_to_ber(s, ber, Snap::Output);
                        res.push_back({true, std::move(ber)});
                    }
                }
                sess->conn->send_mms_pdu(build_read_response(inv, res));
            }
            // Write [5]: escreve directo no Snap (e trata RCB $RP$BufTm / $RP$RptEna)
            else if (svc.tag == 5) {
                std::vector<std::string> req_paths;
                const BerNode* list_data = nullptr;
                if (svc.children.size() >= 2) {
                    req_paths.reserve(svc.children[0].children.size());
                    for (const auto& item_seq : svc.children[0].children) {
                        if (const auto* nw = item_seq.find_context(0);
                            nw && !nw->children.empty()) {
                            req_paths.push_back(
                                decode_object_name(nw->children[0])
                            );
                        }
                    }
                    list_data = &svc.children[1];
                }

                std::vector<int32_t> write_results;
                write_results.reserve(req_paths.size());
                for (size_t i = 0; i < req_paths.size(); ++i) {
                    if (!list_data || i >= list_data->children.size()) {
                        write_results.push_back(7);
                        continue;
                    }
                    const std::string& p = req_paths[i];
                    const BerNode& dn    = list_data->children[i];

                    constexpr std::string_view kBufTm  = ".RP.BufTm";
                    constexpr std::string_view kRptEna = ".RP.RptEna";
                    if (p.size() > kBufTm.size() && p.ends_with(kBufTm)) {
                        std::string base =
                            p.substr(0, p.size() - kBufTm.size());
                        uint64_t ms = 0;
                        if (!decode_uint64(dn.value, ms) || ms <= 1u
                            || ms > 0xFFFFFFFFu) {
                            write_results.push_back(11);
                            continue;
                        }
                        const uint32_t ms32        = (uint32_t)ms;
                        sess->pending_buf_tm[base] = ms32;
                        SubCmd cmd;
                        cmd.kind      = SubCmd::Kind::SetBufTm;
                        cmd.path      = std::move(base);
                        cmd.buf_tm_ms = ms32;
                        sess->sub_cmds.push(std::move(cmd));
                        write_results.push_back(-1);
                        continue;
                    }
                    if (p.size() > kRptEna.size() && p.ends_with(kRptEna)) {
                        std::string base =
                            p.substr(0, p.size() - kRptEna.size());
                        bool ena = false;
                        if (!decode_bool(dn.value, ena)) {
                            write_results.push_back(7);
                            continue;
                        }
                        if (!ena) {
                            SubCmd cmd;
                            cmd.kind = SubCmd::Kind::Disable;
                            cmd.path = std::move(base);
                            sess->sub_cmds.push(std::move(cmd));
                            write_results.push_back(-1);
                            continue;
                        }
                        std::shared_ptr<ExposedVar> ev;
                        auto* vars =
                            m_vars_snapshot.load(std::memory_order_acquire);
                        if (auto it = vars->by_path.find(base);
                            it != vars->by_path.end())
                            ev = it->second;
                        if (!ev) {
                            write_results.push_back(10);
                            continue;
                        }
                        uint32_t ms = ev->default_buf_tm_ms;
                        if (auto pit = sess->pending_buf_tm.find(base);
                            pit != sess->pending_buf_tm.end())
                            ms = pit->second;
                        SubState st;
                        st.path      = base;
                        st.snap      = ev->snap;
                        st.buf_tm_ms = (ms >= 2) ? ms : 50u;
                        st.last_sent_version =
                            ev->version.load(std::memory_order_acquire);
                        st.last_sent_ms = 0;
                        SubCmd cmd;
                        cmd.kind  = SubCmd::Kind::Enable;
                        cmd.path  = std::move(base);
                        cmd.state = std::move(st);
                        sess->sub_cmds.push(std::move(cmd));
                        write_results.push_back(-1);
                        continue;
                    }

                    std::shared_ptr<ExposedVar> ev;
                    auto* vars =
                        m_vars_snapshot.load(std::memory_order_acquire);
                    if (auto it = vars->by_path.find(p);
                        it != vars->by_path.end())
                        ev = it->second;
                    if (!ev || !ev->snap) {
                        write_results.push_back(10);
                        continue;
                    }
                    if (decode_ber_to_snap(dn, ev->snap, Snap::Output)) {
                        ev->version.fetch_add(1, std::memory_order_release);
                        write_results.push_back(-1);
                    }
                    else {
                        write_results.push_back(7);
                    }
                }
                sess->conn->send_mms_pdu(
                    build_write_response(inv, write_results)
                );
            }
            // FileDirectory [77]
            else if (svc.tag == 77) {
                std::string filter;
                if (const auto* fspec = svc.find_context(0))
                    filter = extract_fn(*fspec);
                std::vector<MmsFileEntry> entries;
                std::error_code ec;
                if (std::filesystem::exists(froot, ec)) {
                    for (const auto& de :
                         std::filesystem::recursive_directory_iterator(
                             froot,
                             std::filesystem::directory_options::
                                 skip_permission_denied,
                             ec
                         )) {
                        if (de.is_symlink(ec) || !de.is_regular_file(ec))
                            continue;
                        std::string rel =
                            std::filesystem::relative(de.path(), froot, ec)
                                .generic_string();
                        if (!filter.empty()
                            && rel.find(filter) == std::string::npos)
                            continue;
                        entries.push_back(
                            {rel, (uint64_t)(de.file_size(ec)), ""}
                        );
                    }
                }
                sess->conn->send_mms_pdu(
                    build_file_directory_response(inv, entries, false)
                );
            }
            // FileOpen [72]
            else if (svc.tag == 72) {
                std::string fname;
                uint64_t init_pos = 0;
                if (const auto* fn = svc.find_context(0))
                    fname = extract_fn(*fn);
                if (const auto* ip = svc.find_context(1))
                    decode_uint64(ip->value, init_pos);
                std::filesystem::path fpath;
                std::error_code ec;
                if (sess->open_files.size() >= kMaxOpenFiles) {
                    sess->conn->send_mms_pdu(build_confirmed_error(
                        inv, 11, 2, "Too many open files"
                    ));
                }
                else if (!resolve_safe_rel_path(froot, fname, fpath)
                         || !std::filesystem::is_regular_file(fpath, ec)) {
                    sess->conn->send_mms_pdu(
                        build_confirmed_error(inv, 11, 7, "File non-existent")
                    );
                }
                else {
                    auto ifs = std::make_unique<std::ifstream>(
                        fpath, std::ios::binary
                    );
                    uint64_t fsz =
                        (uint64_t)(std::filesystem::file_size(fpath, ec));
                    if (!ifs || !ifs->is_open() || ec) {
                        sess->conn->send_mms_pdu(build_confirmed_error(
                            inv, 11, 2, "Cannot open file"
                        ));
                    }
                    else {
                        if (init_pos > fsz) init_pos = fsz;
                        ifs->seekg((std::streamoff)init_pos, std::ios::beg);
                        int32_t fid = sess->next_frsm_id++;
                        sess->open_files[fid] =
                            OpenFile{std::move(ifs), fsz, init_pos};
                        sess->conn->send_mms_pdu(
                            build_file_open_response(inv, fid, fsz)
                        );
                    }
                }
            }
            // FileRead [73] (64 KB streaming)
            else if (svc.tag == 73) {
                int64_t fid64 = 0;
                decode_int64(svc.value, fid64);
                auto it = sess->open_files.find((int32_t)fid64);
                if (it == sess->open_files.end() || !it->second.stream) {
                    sess->conn->send_mms_pdu(
                        build_confirmed_error(inv, 11, 7, "Invalid frsmID")
                    );
                }
                else {
                    constexpr size_t kChunk = 65536u;
                    std::vector<uint8_t> buf(kChunk);
                    it->second.stream->read(
                        (char*)(buf.data()), (std::streamsize)kChunk
                    );
                    size_t got = (size_t)(it->second.stream->gcount());
                    it->second.pos += got;
                    bool more =
                        (it->second.pos < it->second.total_size) && (got > 0);
                    sess->conn->send_mms_pdu(
                        build_file_read_response(inv, buf.data(), got, more)
                    );
                }
            }
            // FileClose [74]
            else if (svc.tag == 74) {
                int64_t fid64 = 0;
                decode_int64(svc.value, fid64);
                sess->open_files.erase((int32_t)fid64);
                sess->conn->send_mms_pdu(build_file_close_response(inv));
            }
            // FileDelete [76]
            else if (svc.tag == 76) {
                std::string fname = extract_fn(svc);
                std::filesystem::path fpath;
                std::error_code ec;
                if (!resolve_safe_rel_path(froot, fname, fpath)
                    || !std::filesystem::remove(fpath, ec)) {
                    sess->conn->send_mms_pdu(
                        build_confirmed_error(inv, 11, 7, "Cannot delete file")
                    );
                }
                else {
                    sess->conn->send_mms_pdu(build_file_delete_response(inv));
                }
            }
            // ObtainFile [46] (tags [1]=filename, [2]=offset, [3]=data, [4]=more)
            // Mantém o handle aberto na sessão durante todo o streaming até more == false!
            else if (svc.tag == 46) {
                std::string fname;
                uint64_t offset          = 0;
                bool more                = false;
                const BerNode* data_node = svc.find_context(3);
                if (const auto* fn = svc.find_context(1))
                    fname = extract_fn(*fn);
                if (const auto* of = svc.find_context(2))
                    decode_uint64(of->value, offset);
                if (const auto* mf = svc.find_context(4))
                    decode_bool(mf->value, more);

                std::filesystem::path fpath;
                if (!resolve_safe_rel_path(froot, fname, fpath) || !data_node) {
                    sess->conn->send_mms_pdu(build_confirmed_error(
                        inv, 11, 1, "Invalid destination file path"
                    ));
                }
                else {
                    const std::string upload_key = fpath.generic_string();
                    auto it = sess->open_uploads.find(upload_key);
                    if (offset == 0 || it == sess->open_uploads.end()
                        || !it->second) {
                        if (it == sess->open_uploads.end()
                            && sess->open_uploads.size() >= kMaxOpenUploads) {
                            sess->conn->send_mms_pdu(build_confirmed_error(
                                inv, 11, 2, "Too many open uploads"
                            ));
                            continue;
                        }
                        std::error_code ec;
                        std::filesystem::create_directories(
                            fpath.parent_path(), ec
                        );
                        std::ios::openmode mode =
                            std::ios::binary | std::ios::out
                            | (offset == 0 ? std::ios::trunc : std::ios::in);
                        auto fs = std::make_unique<std::fstream>(fpath, mode);
                        if (!fs || !(*fs)) {
                            sess->conn->send_mms_pdu(build_confirmed_error(
                                inv, 11, 2, "Failed to open destination file"
                            ));
                            continue;
                        }
                        it = sess->open_uploads
                                 .insert_or_assign(upload_key, std::move(fs))
                                 .first;
                    }

                    std::fstream& fs = *it->second;
                    if (offset > 0 && (uint64_t)(fs.tellp()) != offset) {
                        fs.seekp((std::streamoff)offset, std::ios::beg);
                    }
                    if (!data_node->value.empty()) {
                        fs.write(
                            (const char*)(data_node->value.data()),
                            (std::streamsize)(data_node->value.size())
                        );
                    }
                    bool io_ok = fs.good();
                    if (!more) {
                        fs.flush();
                        io_ok = io_ok && fs.good();
                        fs.close();
                        sess->open_uploads.erase(it);
                    }
                    if (!io_ok) {
                        if (more) sess->open_uploads.erase(it);
                        sess->conn->send_mms_pdu(build_confirmed_error(
                            inv, 11, 2, "Failed writing destination file"
                        ));
                    }
                    else {
                        sess->conn->send_mms_pdu(
                            build_obtain_file_response(inv)
                        );
                    }
                }
            }
        }

        sess->alive.store(false, std::memory_order_release);
        m_client_count.fetch_sub(1, std::memory_order_relaxed);
    }

}  // namespace erim::mms
