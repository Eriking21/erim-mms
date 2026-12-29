#include "vmd_ast.hpp"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <limits>
#include <sstream>

namespace erim::mms
{
    namespace
    {
        std::string to_lower_copy(std::string_view s) {
            std::string out(s);
            for (char& c : out) c = (char)(std::tolower((unsigned char)(c)));
            return out;
        }

        std::string trim_copy(std::string_view s) {
            size_t b = 0;
            while (b < s.size() && std::isspace((unsigned char)(s[b]))) ++b;
            size_t e = s.size();
            while (e > b && std::isspace((unsigned char)(s[e - 1]))) --e;
            return std::string(s.substr(b, e - b));
        }

        bool is_valid_segment(std::string_view seg) {
            if (seg.empty()) return false;
            for (char c : seg) {
                bool ok = std::isalnum((unsigned char)(c)) || c == '_'
                          || c == '-' || c == '$';
                if (!ok) return false;
            }
            return true;
        }

        std::string sanitize_asn1_type_id(
            std::string_view raw, std::map<std::string, int>& used
        ) {
            std::string out;
            out.reserve(raw.size() + 4);
            bool cap_next = true;
            for (char c : raw) {
                if (std::isalnum((unsigned char)(c))) {
                    out.push_back(
                        cap_next ? (char)(std::toupper((unsigned char)(c))) : c
                    );
                    cap_next = false;
                }
                else {
                    cap_next = true;
                }
            }
            if (out.empty() || !std::isalpha((unsigned char)(out[0]))) {
                out.insert(out.begin(), 'T');
            }
            int& cnt = used[out];
            ++cnt;
            if (cnt > 1) out += std::to_string(cnt);
            return out;
        }

        std::string bytes_to_hex(const uint8_t* p, size_t n) {
            static constexpr char kHex[] = "0123456789ABCDEF";
            std::string out;
            out.reserve(2 + n * 2);
            out += "0x";
            for (size_t i = 0; i < n; ++i) {
                out.push_back(kHex[(p[i] >> 4) & 0x0Fu]);
                out.push_back(kHex[p[i] & 0x0Fu]);
            }
            return out;
        }

        bool hex_to_bytes(std::string_view s, std::vector<uint8_t>& out) {
            out.clear();
            std::string clean;
            if (s.size() >= 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X'))
                s.remove_prefix(2);
            for (char c : s) {
                if (std::isspace((unsigned char)(c)) || c == ':') continue;
                if (!std::isxdigit((unsigned char)(c))) return false;
                clean.push_back(c);
            }
            if (clean.size() % 2 != 0) return false;
            for (size_t i = 0; i < clean.size(); i += 2) {
                auto hex_val = [](char c) -> uint8_t {
                    if (c >= '0' && c <= '9') return (uint8_t)(c - '0');
                    if (c >= 'a' && c <= 'f') return (uint8_t)(10 + (c - 'a'));
                    return (uint8_t)(10 + (c - 'A'));
                };
                out.push_back((uint8_t)((hex_val(clean[i]) << 4)
                                        | hex_val(clean[i + 1])));
            }
            return true;
        }

        // Simple ASN.1 lexer for ISO 9506 / MMS subset
        struct AsnToken {
            enum class Kind {
                Ident,
                Number,
                Assign,
                LBrace,
                RBrace,
                LBracket,
                RBracket,
                LParen,
                RParen,
                Comma,
                Semi,
                Eof
            };
            Kind kind{Kind::Eof};
            std::string text;
            uint32_t pending_report_ms{0};
        };

        std::vector<AsnToken> lex_asn1(std::string_view src) {
            std::vector<AsnToken> toks;
            size_t i                = 0;
            uint32_t next_report_ms = 0;

            while (i < src.size()) {
                char c = src[i];
                if (std::isspace((unsigned char)(c))) {
                    ++i;
                    continue;
                }
                // Line comment -- ... (supports metadata "-- @report: 500ms")
                if (c == '-' && i + 1 < src.size() && src[i + 1] == '-') {
                    size_t start = i + 2;
                    size_t end   = src.find('\n', start);
                    if (end == std::string_view::npos) end = src.size();
                    std::string_view comment = src.substr(start, end - start);
                    auto rpos                = comment.find("@report:");
                    if (rpos != std::string_view::npos) {
                        std::string spec = trim_copy(comment.substr(rpos + 8));
                        uint32_t ms      = 0;
                        std::string ignore_err;
                        if (parse_report_interval(spec, ms, ignore_err)) {
                            next_report_ms = ms;
                        }
                    }
                    i = end;
                    continue;
                }
                if (c == ':' && i + 2 < src.size() && src[i + 1] == ':'
                    && src[i + 2] == '=') {
                    toks.push_back({AsnToken::Kind::Assign, "::=", 0});
                    i += 3;
                    continue;
                }
                if (c == '{') {
                    toks.push_back({AsnToken::Kind::LBrace, "{", 0});
                    ++i;
                    continue;
                }
                if (c == '}') {
                    toks.push_back({AsnToken::Kind::RBrace, "}", 0});
                    ++i;
                    continue;
                }
                if (c == '[') {
                    toks.push_back({AsnToken::Kind::LBracket, "[", 0});
                    ++i;
                    continue;
                }
                if (c == ']') {
                    toks.push_back({AsnToken::Kind::RBracket, "]", 0});
                    ++i;
                    continue;
                }
                if (c == '(') {
                    toks.push_back({AsnToken::Kind::LParen, "(", 0});
                    ++i;
                    continue;
                }
                if (c == ')') {
                    toks.push_back({AsnToken::Kind::RParen, ")", 0});
                    ++i;
                    continue;
                }
                if (c == ',') {
                    toks.push_back({AsnToken::Kind::Comma, ",", 0});
                    ++i;
                    continue;
                }
                if (c == ';') {
                    toks.push_back({AsnToken::Kind::Semi, ";", 0});
                    ++i;
                    continue;
                }
                if (std::isdigit((unsigned char)(c))) {
                    size_t s = i;
                    while (i < src.size()
                           && std::isdigit((unsigned char)(src[i])))
                        ++i;
                    toks.push_back(
                        {AsnToken::Kind::Number,
                         std::string(src.substr(s, i - s)), 0}
                    );
                    continue;
                }
                if (std::isalpha((unsigned char)(c)) || c == '_') {
                    size_t s = i;
                    while (i < src.size()) {
                        char ch = src[i];
                        if (std::isalnum((unsigned char)(ch)) || ch == '_'
                            || ch == '$') {
                            ++i;
                        }
                        else if (ch == '-'
                                 && (i + 1 >= src.size()
                                     || src[i + 1] != '-')) {
                            ++i;
                        }
                        else {
                            break;
                        }
                    }
                    toks.push_back(
                        {AsnToken::Kind::Ident,
                         std::string(src.substr(s, i - s)), next_report_ms}
                    );
                    next_report_ms = 0;
                    continue;
                }
                ++i;
            }
            toks.push_back({AsnToken::Kind::Eof, {}, 0});
            return toks;
        }
    }  // namespace

    const char* var_type_cli_name(VarType t) noexcept {
        switch (t) {
            case VarType::Node:
                return "node";
            case VarType::Array:
                return "array";
            case VarType::Bool:
                return "bool";
            case VarType::Int8:
                return "int8";
            case VarType::Int16:
                return "int16";
            case VarType::Int32:
                return "int32";
            case VarType::Int64:
                return "int64";
            case VarType::UInt8:
                return "uint8";
            case VarType::UInt16:
                return "uint16";
            case VarType::UInt32:
                return "uint32";
            case VarType::UInt64:
                return "uint64";
            case VarType::Float32:
                return "float";
            case VarType::Float64:
                return "double";
            case VarType::BitString:
                return "bitstring";
            case VarType::OctetString:
                return "octetstring";
            case VarType::Utf8String:
                return "utf8string";
            case VarType::VisibleString:
                return "visiblestring";
            case VarType::Ia5String:
                return "ia5string";
            case VarType::UtcTime:
                return "utctime";
            case VarType::GeneralizedTime:
                return "gentime";
            case VarType::ObjectId:
                return "oid";
            case VarType::Null:
                return "null";
        }
        return "null";
    }

    const char* var_type_asn1_name(VarType t) noexcept {
        switch (t) {
            case VarType::Node:
                return "SEQUENCE";
            case VarType::Array:
                return "SEQUENCE OF";
            case VarType::Bool:
                return "BOOLEAN";
            case VarType::Int8:
            case VarType::Int16:
            case VarType::Int32:
            case VarType::Int64:
                return "INTEGER";
            case VarType::UInt8:
            case VarType::UInt16:
            case VarType::UInt32:
            case VarType::UInt64:
                return "UNSIGNED";
            case VarType::Float32:
                return "FLOAT32";
            case VarType::Float64:
                return "FLOAT64";
            case VarType::BitString:
                return "BIT STRING";
            case VarType::OctetString:
                return "OCTET STRING";
            case VarType::Utf8String:
                return "UTF8String";
            case VarType::VisibleString:
                return "VisibleString";
            case VarType::Ia5String:
                return "IA5String";
            case VarType::UtcTime:
                return "UTCTime";
            case VarType::GeneralizedTime:
                return "GeneralizedTime";
            case VarType::ObjectId:
                return "OBJECT IDENTIFIER";
            case VarType::Null:
                return "NULL";
        }
        return "NULL";
    }

    bool parse_var_type(std::string_view name, VarType& out) noexcept {
        std::string lo = to_lower_copy(trim_copy(name));
        if (lo == "node" || lo == "struct" || lo == "sequence") {
            out = VarType::Node;
            return true;
        }
        if (lo == "array") {
            out = VarType::Array;
            return true;
        }
        if (lo == "bool" || lo == "boolean") {
            out = VarType::Bool;
            return true;
        }
        if (lo == "int8" || lo == "i8") {
            out = VarType::Int8;
            return true;
        }
        if (lo == "int16" || lo == "i16") {
            out = VarType::Int16;
            return true;
        }
        if (lo == "int" || lo == "int32" || lo == "i32" || lo == "integer") {
            out = VarType::Int32;
            return true;
        }
        if (lo == "int64" || lo == "i64") {
            out = VarType::Int64;
            return true;
        }
        if (lo == "uint8" || lo == "u8") {
            out = VarType::UInt8;
            return true;
        }
        if (lo == "uint16" || lo == "u16") {
            out = VarType::UInt16;
            return true;
        }
        if (lo == "uint" || lo == "uint32" || lo == "u32" || lo == "unsigned") {
            out = VarType::UInt32;
            return true;
        }
        if (lo == "uint64" || lo == "u64") {
            out = VarType::UInt64;
            return true;
        }
        if (lo == "float" || lo == "float32" || lo == "f32" || lo == "real") {
            out = VarType::Float32;
            return true;
        }
        if (lo == "double" || lo == "float64" || lo == "f64") {
            out = VarType::Float64;
            return true;
        }
        if (lo == "bitstring" || lo == "bits" || lo == "bit string") {
            out = VarType::BitString;
            return true;
        }
        if (lo == "octetstring" || lo == "octets" || lo == "bytes"
            || lo == "octet string") {
            out = VarType::OctetString;
            return true;
        }
        if (lo == "utf8" || lo == "utf8string" || lo == "string"
            || lo == "mmsstring") {
            out = VarType::Utf8String;
            return true;
        }
        if (lo == "visible" || lo == "visiblestring") {
            out = VarType::VisibleString;
            return true;
        }
        if (lo == "ia5" || lo == "ia5string") {
            out = VarType::Ia5String;
            return true;
        }
        if (lo == "utctime" || lo == "utc") {
            out = VarType::UtcTime;
            return true;
        }
        if (lo == "gentime" || lo == "generalizedtime") {
            out = VarType::GeneralizedTime;
            return true;
        }
        if (lo == "oid" || lo == "objectidentifier"
            || lo == "object identifier") {
            out = VarType::ObjectId;
            return true;
        }
        if (lo == "null") {
            out = VarType::Null;
            return true;
        }
        return false;
    }

    bool parse_report_interval(
        std::string_view spec, uint32_t& ms_out, std::string& err_out
    ) {
        std::string lo = to_lower_copy(trim_copy(spec));
        if (lo.empty() || lo == "none" || lo == "stop") {
            ms_out = 0;
            return true;
        }
        if (lo.size() > 2 && lo.ends_with("ms")) {
            lo.resize(lo.size() - 2);
        }
        if (lo.empty()) {
            err_out =
                "Intervalo de report invalido: '" + std::string(spec) + "'";
            return false;
        }
        for (char c : lo) {
            if (!std::isdigit((unsigned char)(c))) {
                err_out = "Intervalo de report invalido: '" + std::string(spec)
                          + "' (use 'none' ou inteiro > 1ms)";
                return false;
            }
        }
        uint64_t val = 0;
        for (char c : lo) {
            val = val * 10u + (uint64_t)(c - '0');
            if (val > (uint64_t)(std::numeric_limits<uint32_t>::max())) {
                err_out =
                    "Intervalo de report excede uint32_t (max 4294967295ms): '"
                    + std::string(spec) + "'";
                return false;
            }
        }
        if (val <= 1u) {
            err_out = "Intervalo de report deve ser maior que 1ms (recebido "
                      + std::to_string(val) + "ms)";
            return false;
        }
        ms_out = (uint32_t)(val);
        return true;
    }

    std::string MmsValue::to_display_string() const {
        switch (type) {
            case VarType::Node:
                return "<node>";
            case VarType::Array:
                return "<array>";
            case VarType::Bool:
                return b_val ? "true" : "false";
            case VarType::Int8:
            case VarType::Int16:
            case VarType::Int32:
            case VarType::Int64:
                return std::to_string(i_val);
            case VarType::UInt8:
            case VarType::UInt16:
            case VarType::UInt32:
            case VarType::UInt64:
                return std::to_string(u_val);
            case VarType::Float32:
            case VarType::Float64: {
                std::ostringstream oss;
                oss << std::setprecision(type == VarType::Float32 ? 7 : 15)
                    << f_val;
                return oss.str();
            }
            case VarType::BitString:
                return "b'" + to_std_str(s_val) + "'";
            case VarType::OctetString:
                return bytes_to_hex(oct_val.ptr, oct_val.count());
            case VarType::Utf8String:
            case VarType::VisibleString:
            case VarType::Ia5String:
            case VarType::UtcTime:
            case VarType::GeneralizedTime:
            case VarType::ObjectId:
                return to_std_str(s_val);
            case VarType::Null:
                return "null";
        }
        return "null";
    }

    nlohmann::json MmsValue::to_json() const {
        switch (type) {
            case VarType::Bool:
                return b_val;
            case VarType::Int8:
            case VarType::Int16:
            case VarType::Int32:
            case VarType::Int64:
                return i_val;
            case VarType::UInt8:
            case VarType::UInt16:
            case VarType::UInt32:
            case VarType::UInt64:
                return u_val;
            case VarType::Float32:
            case VarType::Float64:
                return f_val;
            case VarType::OctetString:
                return bytes_to_hex(oct_val.ptr, oct_val.count());
            case VarType::BitString:
            case VarType::Utf8String:
            case VarType::VisibleString:
            case VarType::Ia5String:
            case VarType::UtcTime:
            case VarType::GeneralizedTime:
            case VarType::ObjectId:
                return to_std_str(s_val);
            case VarType::Null:
            case VarType::Node:
            case VarType::Array:
                return nullptr;
        }
        return nullptr;
    }

    bool parse_value_for_type(
        VarType type, std::string_view text, MmsValue& out, std::string& err_out
    ) {
        out           = MmsValue{};
        out.type      = type;
        std::string s = trim_copy(text);

        switch (type) {
            case VarType::Node:
            case VarType::Array:
                err_out =
                    "Use JSON {...} ou [...] para atribuir a um node SEQUENCE "
                    "ou ARRAY";
                return false;
            case VarType::Null:
                return true;
            case VarType::Bool: {
                std::string lo = to_lower_copy(s);
                if (lo == "true" || lo == "1" || lo == "on") {
                    out.b_val = true;
                    return true;
                }
                if (lo == "false" || lo == "0" || lo == "off") {
                    out.b_val = false;
                    return true;
                }
                err_out = "Valor booleano invalido: '" + s + "'";
                return false;
            }
            case VarType::Int8:
            case VarType::Int16:
            case VarType::Int32:
            case VarType::Int64: {
                try {
                    size_t idx  = 0;
                    long long v = std::stoll(s, &idx, 0);
                    if (idx != s.size())
                        throw std::invalid_argument("trailing");
                    if (type == VarType::Int8 && (v < -128 || v > 127))
                        throw std::out_of_range("int8");
                    if (type == VarType::Int16 && (v < -32768 || v > 32767))
                        throw std::out_of_range("int16");
                    if (type == VarType::Int32
                        && (v < std::numeric_limits<int32_t>::min()
                            || v > std::numeric_limits<int32_t>::max()))
                        throw std::out_of_range("int32");
                    out.i_val = (int64_t)(v);
                    return true;
                } catch (...) {
                    err_out = "Valor inteiro invalido para "
                              + std::string(var_type_cli_name(type)) + ": '" + s
                              + "'";
                    return false;
                }
            }
            case VarType::UInt8:
            case VarType::UInt16:
            case VarType::UInt32:
            case VarType::UInt64: {
                if (s.empty() || s[0] == '-') {
                    err_out =
                        "Valor sem sinal nao pode ser negativo: '" + s + "'";
                    return false;
                }
                try {
                    size_t idx           = 0;
                    unsigned long long v = std::stoull(s, &idx, 0);
                    if (idx != s.size())
                        throw std::invalid_argument("trailing");
                    if (type == VarType::UInt8 && v > 0xFFu)
                        throw std::out_of_range("uint8");
                    if (type == VarType::UInt16 && v > 0xFFFFu)
                        throw std::out_of_range("uint16");
                    if (type == VarType::UInt32 && v > 0xFFFFFFFFu)
                        throw std::out_of_range("uint32");
                    out.u_val = (uint64_t)(v);
                    return true;
                } catch (...) {
                    err_out = "Valor unsigned invalido para "
                              + std::string(var_type_cli_name(type)) + ": '" + s
                              + "'";
                    return false;
                }
            }
            case VarType::Float32:
            case VarType::Float64: {
                try {
                    size_t idx = 0;
                    double v   = std::stod(s, &idx);
                    if (idx != s.size() || !std::isfinite(v))
                        throw std::invalid_argument("float");
                    out.f_val =
                        (type == VarType::Float32) ? (double)((float)(v)) : v;
                    return true;
                } catch (...) {
                    err_out = "Valor ponto-flutuante invalido: '" + s + "'";
                    return false;
                }
            }
            case VarType::BitString: {
                if (s.size() >= 3 && (s[0] == 'b' || s[0] == 'B')
                    && s[1] == '\'' && s.back() == '\'') {
                    s = s.substr(2, s.size() - 3);
                }
                for (char c : s) {
                    if (c != '0' && c != '1') {
                        err_out =
                            "BitString aceita apenas '0' e '1': '" + s + "'";
                        return false;
                    }
                }
                out.s_val = make_erim_str(s);
                return true;
            }
            case VarType::OctetString: {
                if (!s.empty() && s[0] == '@') {
                    std::string fpath = trim_copy(s.substr(1));
                    std::ifstream fin(fpath, std::ios::binary | std::ios::ate);
                    if (!fin) {
                        err_out = "Nao foi possivel abrir arquivo binario: '"
                                  + fpath + "'";
                        return false;
                    }
                    auto sz = fin.tellg();
                    if (sz < 0 || (uint64_t)(sz) > 48ull * 1024ull * 1024ull) {
                        err_out =
                            "Arquivo excede limite para OCTET STRING (48 MB); "
                            "use --upload/--download (ISO 9506 File Transfer)";
                        return false;
                    }
                    fin.seekg(0, std::ios::beg);
                    if (sz > 0) {
                        std::vector<uint8_t> buf((size_t)(sz));
                        if (!fin.read((char*)(buf.data()), sz)) {
                            err_out =
                                "Falha ao ler arquivo binario: '" + fpath + "'";
                            return false;
                        }
                        out.oct_val = ErimBytes(buf.data(), buf.size());
                    }
                    return true;
                }
                std::vector<uint8_t> bytes;
                if (!hex_to_bytes(s, bytes)) {
                    err_out =
                        "OctetString deve ser hexadecimal par (ex: 0xDEADBEEF) "
                        "ou @<arquivo>: '"
                        + s + "'";
                    return false;
                }
                if (!bytes.empty())
                    out.oct_val = ErimBytes(bytes.data(), bytes.size());
                return true;
            }
            case VarType::ObjectId: {
                auto enc = erim::ber::encode_oid_bytes(s);
                if (enc.empty()) {
                    err_out = "OID invalido (ex: 1.0.9506.2.1): '" + s + "'";
                    return false;
                }
                out.s_val = make_erim_str(s);
                return true;
            }
            case VarType::Utf8String:
            case VarType::VisibleString:
            case VarType::Ia5String:
            case VarType::UtcTime:
            case VarType::GeneralizedTime:
                if (s.size() >= 2 && s.front() == '"' && s.back() == '"') {
                    s = s.substr(1, s.size() - 2);
                }
                out.s_val = make_erim_str(s);
                return true;
        }
        return false;
    }

    uint64_t VmdStore::steady_now_ms() noexcept {
        return erim::unified::clock_hardware_now_us() / 1000ULL;
    }

    VmdStore::VmdStore() {
        m_root.name = make_erim_str("VMD");
        m_root.type = VarType::Node;
    }

    bool VmdStore::split_path(
        std::string_view path,
        std::vector<std::string>& parts,
        std::string& err_out
    ) {
        parts.clear();
        std::string p = trim_copy(path);
        if (p.empty()) {
            err_out = "Caminho de variavel vazio";
            return false;
        }
        // Normalize bracket indexing "Harmonics[2].x" -> "Harmonics.2.x"
        std::string norm;
        norm.reserve(p.size() + 4);
        for (size_t i = 0; i < p.size(); ++i) {
            if (p[i] == '[') {
                if (!norm.empty() && norm.back() != '.') norm.push_back('.');
            }
            else if (p[i] == ']') {
                // Skip closing bracket
            }
            else {
                norm.push_back(p[i]);
            }
        }
        size_t pos = 0;
        while (pos <= norm.size()) {
            size_t dot = norm.find('.', pos);
            if (dot == std::string::npos) dot = norm.size();
            std::string seg = norm.substr(pos, dot - pos);
            if (!is_valid_segment(seg)) {
                err_out = "Segmento de nome invalido em '" + p
                          + "' (use letras, digitos, '_', '-', '$', '[idx]')";
                return false;
            }
            parts.push_back(std::move(seg));
            if (dot == norm.size()) break;
            pos = dot + 1;
        }
        return !parts.empty();
    }

    AstNode*
    VmdStore::find_child(AstNode& parent, std::string_view name) noexcept {
        for (size_t i = 0; i < parent.children.count(); ++i) {
            if (parent.children[i] && to_sv(parent.children[i]->name) == name)
                return parent.children[i];
        }
        return nullptr;
    }

    const AstNode* VmdStore::find_child(
        const AstNode& parent, std::string_view name
    ) noexcept {
        for (size_t i = 0; i < parent.children.count(); ++i) {
            if (parent.children[i] && to_sv(parent.children[i]->name) == name)
                return parent.children[i];
        }
        return nullptr;
    }

    AstNode* VmdStore::append_child(AstNode& parent, AstNode&& child) {
        size_t idx = parent.children.count();
        parent.children.reallocate(idx + 1);
        if (!parent.children.ptr) return nullptr;
        auto* node           = new AstNode(std::move(child));
        node->asn1_tag       = (uint32_t)(idx);
        parent.children[idx] = node;
        return node;
    }

    bool VmdStore::erase_child(AstNode& parent, std::string_view name) {
        size_t n   = parent.children.count();
        size_t idx = n;
        for (size_t i = 0; i < n; ++i) {
            if (parent.children[i] && to_sv(parent.children[i]->name) == name) {
                idx = i;
                break;
            }
        }
        if (idx == n) return false;
        delete parent.children[idx];
        for (size_t i = idx; i + 1 < n; ++i) {
            parent.children[i]           = parent.children[i + 1];
            parent.children[i]->asn1_tag = (uint32_t)(i);
        }
        parent.children[n - 1] = nullptr;
        parent.children.reallocate(n - 1);
        return true;
    }

    AstNode*
    VmdStore::find_node_mut(const std::vector<std::string>& parts) noexcept {
        AstNode* cur = &m_root;
        for (const auto& seg : parts) {
            cur = find_child(*cur, seg);
            if (!cur) return nullptr;
        }
        return cur;
    }

    const AstNode* VmdStore::find_node_const(
        const std::vector<std::string>& parts
    ) const noexcept {
        const AstNode* cur = &m_root;
        for (const auto& seg : parts) {
            cur = find_child(*cur, seg);
            if (!cur) return nullptr;
        }
        return cur;
    }

    bool VmdStore::populate_array_elements(
        AstNode& arr_node,
        size_t count,
        uint32_t report_buf_ms,
        std::string_view source_file,
        std::string& err_out,
        int depth
    ) {
        if (count > 4096u) {
            err_out = "Tamanho de array excede limite maximo (4096)";
            return false;
        }
        // Shrink if needed
        while (arr_node.children.count() > count) {
            erase_child(
                arr_node,
                to_sv(arr_node.children[arr_node.children.count() - 1]->name)
            );
        }
        // Grow if needed
        for (size_t i = arr_node.children.count(); i < count; ++i) {
            AstNode elem;
            elem.name           = make_erim_str(std::to_string(i));
            elem.source_file    = make_erim_str(source_file);
            elem.report_buf_ms  = report_buf_ms;
            elem.last_change_ms = steady_now_ms();
            std::string alias   = to_std_str(arr_node.elem_type_alias);
            if (!alias.empty()) {
                auto it = m_types.find(alias);
                if (it != m_types.end()) {
                    if (!instantiate_typedef(
                            elem, it->second, report_buf_ms, source_file,
                            err_out, depth + 1
                        )) {
                        return false;
                    }
                }
                else {
                    elem.type       = arr_node.elem_type;
                    elem.value.type = arr_node.elem_type;
                }
            }
            else {
                elem.type       = arr_node.elem_type;
                elem.value.type = arr_node.elem_type;
            }
            append_child(arr_node, std::move(elem));
        }
        return true;
    }

    bool VmdStore::instantiate_typedef(
        AstNode& target,
        const TypeDef& td,
        uint32_t report_buf_ms,
        std::string_view source_file,
        std::string& err_out,
        int depth
    ) {
        if (depth > 16) {
            err_out = "Recursao excessiva de tipos ASN.1 em '" + td.name + "'";
            return false;
        }
        if (td.is_array) {
            target.type            = VarType::Array;
            target.elem_type       = td.alias_type;
            target.elem_type_alias = make_erim_str(td.elem_ref_type);
            target.type_alias      = make_erim_str(td.name);
            target.report_buf_ms   = report_buf_ms;
            target.explicit_node   = true;
            return populate_array_elements(
                target, td.array_size, report_buf_ms, source_file, err_out,
                depth + 1
            );
        }
        if (!td.is_sequence) {
            target.type          = td.alias_type;
            target.type_alias    = make_erim_str(td.name);
            target.report_buf_ms = report_buf_ms;
            target.value         = MmsValue{};
            target.value.type    = td.alias_type;
            return true;
        }
        target.type          = VarType::Node;
        target.type_alias    = make_erim_str(td.name);
        target.explicit_node = true;
        target.report_buf_ms = report_buf_ms;
        for (const auto& f : td.fields) {
            AstNode child;
            child.name        = make_erim_str(f.name);
            child.source_file = make_erim_str(source_file);
            uint32_t eff_report =
                f.report_buf_ms > 0 ? f.report_buf_ms : report_buf_ms;
            child.report_buf_ms = eff_report;
            if (f.is_array) {
                child.type            = VarType::Array;
                child.elem_type       = f.type;
                child.elem_type_alias = make_erim_str(f.ref_type);
                child.explicit_node   = true;
                if (!populate_array_elements(
                        child, f.array_size, eff_report, source_file, err_out,
                        depth + 1
                    )) {
                    return false;
                }
            }
            else if (!f.ref_type.empty()) {
                auto it = m_types.find(f.ref_type);
                if (it != m_types.end()) {
                    if (!instantiate_typedef(
                            child, it->second, eff_report, source_file, err_out,
                            depth + 1
                        )) {
                        return false;
                    }
                }
                else {
                    child.type       = VarType::Utf8String;
                    child.value.type = VarType::Utf8String;
                }
            }
            else {
                child.type       = f.type;
                child.value.type = f.type;
            }
            if (AstNode* existing = find_child(target, f.name)) {
                *existing = std::move(child);
            }
            else {
                append_child(target, std::move(child));
            }
        }
        return true;
    }

    bool VmdStore::add_var(
        std::string_view path,
        std::string_view type_spec,
        uint32_t report_buf_ms,
        std::string& err_out,
        std::string_view source_file
    ) {
        std::vector<std::string> parts;
        if (!split_path(path, parts, err_out)) return false;

        return m_actor.exec([&]() -> bool {
            VarType prim_type       = VarType::Null;
            const TypeDef* named_td = nullptr;
            bool is_arr_cli         = false;
            VarType arr_elem_t      = VarType::Null;
            std::string arr_alias;
            size_t arr_init_n = 0;

            std::string ts = trim_copy(type_spec);
            // Support array<ElemType> or array<ElemType,Count>
            if (ts.size() > 7 && to_lower_copy(ts.substr(0, 6)) == "array<"
                && ts.back() == '>') {
                std::string inner  = trim_copy(ts.substr(6, ts.size() - 7));
                auto comma         = inner.find(',');
                std::string elem_s = (comma == std::string::npos)
                                         ? inner
                                         : trim_copy(inner.substr(0, comma));
                if (comma != std::string::npos) {
                    std::string cnt_s = trim_copy(inner.substr(comma + 1));
                    try {
                        arr_init_n = (size_t)(std::stoul(cnt_s));
                    } catch (...) {
                        err_out = "Tamanho de array invalido em '" + ts + "'";
                        return false;
                    }
                }
                if (parse_var_type(elem_s, arr_elem_t)
                    && arr_elem_t != VarType::Node
                    && arr_elem_t != VarType::Array) {
                    is_arr_cli = true;
                    prim_type  = VarType::Array;
                }
                else if (auto it = m_types.find(elem_s); it != m_types.end()) {
                    is_arr_cli = true;
                    prim_type  = VarType::Array;
                    arr_elem_t = it->second.is_sequence ? VarType::Node
                                                        : it->second.alias_type;
                    arr_alias  = elem_s;
                }
                else {
                    err_out = "Tipo de elemento invalido em '" + ts + "'";
                    return false;
                }
            }
            else if (!parse_var_type(ts, prim_type)) {
                auto it = m_types.find(ts);
                if (it == m_types.end()) {
                    err_out = "Tipo invalido ou desconhecido: '" + ts + "'";
                    return false;
                }
                named_td = &it->second;
            }

            // Navigate / auto-create intermediate SEQUENCE nodes
            AstNode* cur = &m_root;
            for (size_t i = 0; i + 1 < parts.size(); ++i) {
                AstNode* next = find_child(*cur, parts[i]);
                if (!next) {
                    AstNode mid;
                    mid.name        = make_erim_str(parts[i]);
                    mid.type        = VarType::Node;
                    mid.source_file = make_erim_str(source_file);
                    next            = append_child(*cur, std::move(mid));
                }
                else if (next->type != VarType::Node
                         && next->type != VarType::Array) {
                    err_out =
                        "Conflito na AST: '" + parts[i]
                        + "' ja e uma variavel escalar, nao pode ter filhos";
                    return false;
                }
                cur = next;
            }

            const std::string& leaf_name = parts.back();
            AstNode* existing            = find_child(*cur, leaf_name);
            bool want_composite =
                (prim_type == VarType::Node || prim_type == VarType::Array
                 || (named_td
                     && (named_td->is_sequence || named_td->is_array)));

            if (existing) {
                bool is_composite =
                    (existing->type == VarType::Node
                     || existing->type == VarType::Array);
                if (is_composite && !want_composite) {
                    err_out = "Conflito na AST: '" + std::string(path)
                              + "' ja e um node/array com filhos";
                    return false;
                }
                if (!is_composite && want_composite) {
                    err_out = "Conflito na AST: '" + std::string(path)
                              + "' ja e uma folha escalar";
                    return false;
                }
                if (named_td) {
                    return instantiate_typedef(
                        *existing, *named_td, report_buf_ms, source_file,
                        err_out, 0
                    );
                }
                if (is_arr_cli) {
                    existing->type            = VarType::Array;
                    existing->elem_type       = arr_elem_t;
                    existing->elem_type_alias = make_erim_str(arr_alias);
                    existing->report_buf_ms   = report_buf_ms;
                    return populate_array_elements(
                        *existing, arr_init_n, report_buf_ms, source_file,
                        err_out, 0
                    );
                }
                if (existing->type != prim_type) {
                    existing->type       = prim_type;
                    existing->value      = MmsValue{};
                    existing->value.type = prim_type;
                    existing->version++;
                    existing->last_change_ms = steady_now_ms();
                }
                existing->report_buf_ms = report_buf_ms;
                if (!source_file.empty())
                    existing->source_file = make_erim_str(source_file);
                return true;
            }

            AstNode created;
            created.name           = make_erim_str(leaf_name);
            created.source_file    = make_erim_str(source_file);
            created.report_buf_ms  = report_buf_ms;
            created.last_change_ms = steady_now_ms();

            if (named_td) {
                if (!instantiate_typedef(
                        created, *named_td, report_buf_ms, source_file, err_out,
                        0
                    ))
                    return false;
            }
            else if (is_arr_cli) {
                created.type            = VarType::Array;
                created.elem_type       = arr_elem_t;
                created.elem_type_alias = make_erim_str(arr_alias);
                created.explicit_node   = true;
                if (!populate_array_elements(
                        created, arr_init_n, report_buf_ms, source_file,
                        err_out, 0
                    ))
                    return false;
            }
            else {
                created.type          = prim_type;
                created.explicit_node = (prim_type == VarType::Node);
                created.value.type    = prim_type;
            }

            append_child(*cur, std::move(created));
            return true;
        });
    }

    bool VmdStore::remove_var(std::string_view path, std::string& err_out) {
        std::vector<std::string> parts;
        if (!split_path(path, parts, err_out)) return false;

        return m_actor.exec([&]() -> bool {
            AstNode* parent = &m_root;
            for (size_t i = 0; i + 1 < parts.size(); ++i) {
                parent = find_child(*parent, parts[i]);
                if (!parent) {
                    err_out = "Variavel/node nao encontrado: '"
                              + std::string(path) + "'";
                    return false;
                }
            }
            if (!erase_child(*parent, parts.back())) {
                err_out =
                    "Variavel/node nao encontrado: '" + std::string(path) + "'";
                return false;
            }
            return true;
        });
    }

    nlohmann::json VmdStore::node_to_json(const AstNode& node) {
        if (node.type == VarType::Array) {
            nlohmann::json arr = nlohmann::json::array();
            for (size_t i = 0; i < node.children.count(); ++i) {
                arr.push_back(node_to_json(*node.children[i]));
            }
            return arr;
        }
        if (node.type != VarType::Node) return node.value.to_json();
        nlohmann::json obj = nlohmann::json::object();
        for (size_t i = 0; i < node.children.count(); ++i) {
            const auto* c            = node.children[i];
            obj[to_std_str(c->name)] = node_to_json(*c);
        }
        return obj;
    }

    bool VmdStore::get_value_json(
        std::string_view path, nlohmann::json& out, std::string& err_out
    ) const {
        std::vector<std::string> parts;
        if (!split_path(path, parts, err_out)) return false;
        return m_actor.exec([&]() -> bool {
            const AstNode* n = find_node_const(parts);
            if (!n) {
                err_out =
                    "Variavel nao encontrada: '" + std::string(path) + "'";
                return false;
            }
            out = node_to_json(*n);
            return true;
        });
    }

    bool VmdStore::get_value_ber(
        std::string_view path,
        std::vector<uint8_t>& ber_out,
        std::string& err_out
    ) const {
        std::vector<std::string> parts;
        if (!split_path(path, parts, err_out)) return false;
        return m_actor.exec([&]() -> bool {
            const AstNode* n = find_node_const(parts);
            if (!n) {
                err_out =
                    "Variavel nao encontrada: '" + std::string(path) + "'";
                return false;
            }
            ber_out.clear();
            encode_mms_data(*n, ber_out);
            return true;
        });
    }

    bool VmdStore::get_var_info_json(
        std::string_view path, nlohmann::json& out, std::string& err_out
    ) const {
        std::vector<std::string> parts;
        if (!split_path(path, parts, err_out)) return false;
        return m_actor.exec([&]() -> bool {
            const AstNode* n = find_node_const(parts);
            if (!n) {
                err_out =
                    "Variavel nao encontrada: '" + std::string(path) + "'";
                return false;
            }
            out = {
                {"path", std::string(path)},
                {"type", var_type_cli_name(n->type)},
                {"asn1_type", var_type_asn1_name(n->type)},
                {"report_ms", n->report_buf_ms},
                {"version", n->version},
                {"source", to_std_str(n->source_file)}
            };
            if (n->type == VarType::Node || n->type == VarType::Array) {
                if (n->type == VarType::Array) {
                    std::string ea = to_std_str(n->elem_type_alias);
                    out["elem_type"] =
                        ea.empty() ? var_type_cli_name(n->elem_type) : ea;
                    out["length"] = n->children.count();
                }
                nlohmann::json kids = nlohmann::json::array();
                for (size_t i = 0; i < n->children.count(); ++i) {
                    kids.push_back(
                        {{"name", to_std_str(n->children[i]->name)},
                         {"type", var_type_cli_name(n->children[i]->type)},
                         {"report_ms", n->children[i]->report_buf_ms}}
                    );
                }
                out["children"] = std::move(kids);
                out["value"]    = node_to_json(*n);
            }
            else {
                out["value"] = n->value.to_json();
            }
            return true;
        });
    }

    void VmdStore::encode_type_spec_ber(
        const AstNode& node, std::vector<uint8_t>& out
    ) {
        using namespace erim::ber;
        // ISO 9506 TypeSpecification ::= CHOICE {
        //   array [1] IMPLICIT SEQUENCE { packed [0] BOOLEAN, numberOfElements [1] Unsigned32, elementType [2] TypeSpecification },
        //   structure [2] IMPLICIT SEQUENCE { components [1] IMPLICIT SEQUENCE OF Component },
        //   boolean [3] IMPLICIT NULL, bit-string [4] IMPLICIT Integer32,
        //   integer [5] IMPLICIT Unsigned8, unsigned [6] IMPLICIT Unsigned8,
        //   floating-point [7] IMPLICIT SEQUENCE { format-width Unsigned8, exponent-width Unsigned8 },
        //   octet-string [9] IMPLICIT Integer32, visible-string [10] IMPLICIT Integer32,
        //   generalized-time [11] IMPLICIT NULL, mms-string [16] IMPLICIT Integer32, utc-time [17] IMPLICIT NULL
        // }
        switch (node.type) {
            case VarType::Array: {
                std::vector<uint8_t> arr_body;
                append_bool(arr_body, false, TagClass::Context, 0);
                append_uint(
                    arr_body, (uint64_t)(node.children.count()),
                    TagClass::Context, 1
                );
                std::vector<uint8_t> etype;
                if (node.children.count() > 0 && node.children[0]) {
                    encode_type_spec_ber(*node.children[0], etype);
                }
                else {
                    AstNode dummy;
                    dummy.type = node.elem_type;
                    encode_type_spec_ber(dummy, etype);
                }
                append_tlv(arr_body, TagClass::Context, true, 2, etype);
                append_tlv(out, TagClass::Context, true, 1, arr_body);
                break;
            }
            case VarType::Node: {
                std::vector<uint8_t> comps;
                for (size_t i = 0; i < node.children.count(); ++i) {
                    const auto* c = node.children[i];
                    std::vector<uint8_t> comp_seq;
                    append_string(
                        comp_seq, to_sv(c->name), TagClass::Context, 0
                    );
                    std::vector<uint8_t> ctype;
                    encode_type_spec_ber(*c, ctype);
                    append_tlv(comp_seq, TagClass::Context, true, 1, ctype);
                    append_tlv(
                        comps, TagClass::Universal, true,
                        UniversalTag::Sequence, comp_seq
                    );
                }
                std::vector<uint8_t> st;
                append_tlv(st, TagClass::Context, true, 1, comps);
                append_tlv(out, TagClass::Context, true, 2, st);
                break;
            }
            case VarType::Bool:
                append_null(out, TagClass::Context, 3);
                break;
            case VarType::BitString:
                append_int(out, 0, TagClass::Context, 4);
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
                append_int(fp, 32);
                append_int(fp, 8);
                append_tlv(out, TagClass::Context, true, 7, fp);
                break;
            }
            case VarType::Float64: {
                std::vector<uint8_t> fp;
                append_int(fp, 64);
                append_int(fp, 11);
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
            case VarType::Null:
                append_null(out, TagClass::Universal, UniversalTag::Null);
                break;
        }
    }

    bool VmdStore::get_var_type_ber(
        std::string_view path,
        std::vector<uint8_t>& ber_out,
        std::string& err_out
    ) const {
        std::vector<std::string> parts;
        if (!split_path(path, parts, err_out)) return false;
        return m_actor.exec([&]() -> bool {
            const AstNode* n = find_node_const(parts);
            if (!n) {
                err_out =
                    "Variavel nao encontrada: '" + std::string(path) + "'";
                return false;
            }
            ber_out.clear();
            encode_type_spec_ber(*n, ber_out);
            return true;
        });
    }

    bool VmdStore::assign_node_from_json(
        AstNode& node, const nlohmann::json& j, std::string& err_out
    ) {
        if (node.type == VarType::Node) {
            if (j.is_object()) {
                for (auto it = j.begin(); it != j.end(); ++it) {
                    AstNode* child = find_child(node, it.key());
                    if (!child) {
                        err_out = "Campo '" + it.key()
                                  + "' nao existe em SEQUENCE '"
                                  + to_std_str(node.name) + "'";
                        return false;
                    }
                    if (!assign_node_from_json(*child, it.value(), err_out))
                        return false;
                }
                node.version++;
                node.last_change_ms = steady_now_ms();
                return true;
            }
            if (j.is_array()) {
                if (j.size() != node.children.count()) {
                    err_out = "Numero de elementos (" + std::to_string(j.size())
                              + ") difere dos campos de SEQUENCE '"
                              + to_std_str(node.name) + "' ("
                              + std::to_string(node.children.count()) + ")";
                    return false;
                }
                for (size_t i = 0; i < j.size(); ++i) {
                    if (!assign_node_from_json(
                            *node.children[i], j[i], err_out
                        ))
                        return false;
                }
                node.version++;
                node.last_change_ms = steady_now_ms();
                return true;
            }
            err_out = "Valor para SEQUENCE '" + to_std_str(node.name)
                      + "' deve ser objeto JSON {...} ou array [...]";
            return false;
        }
        if (node.type == VarType::Array) {
            if (!j.is_array()) {
                err_out = "Valor para ARRAY '" + to_std_str(node.name)
                          + "' deve ser um array JSON [...]";
                return false;
            }
            if (!populate_array_elements(
                    node, j.size(), node.report_buf_ms, to_sv(node.source_file),
                    err_out, 0
                )) {
                return false;
            }
            for (size_t i = 0; i < j.size(); ++i) {
                if (!assign_node_from_json(*node.children[i], j[i], err_out))
                    return false;
            }
            node.version++;
            node.last_change_ms = steady_now_ms();
            return true;
        }

        std::string text;
        if (j.is_string())
            text = j.get<std::string>();
        else if (j.is_boolean())
            text = j.get<bool>() ? "true" : "false";
        else if (j.is_null())
            text = "";
        else
            text = j.dump();

        MmsValue parsed;
        if (!parse_value_for_type(node.type, text, parsed, err_out))
            return false;
        bool changed =
            (node.value.to_display_string() != parsed.to_display_string());
        node.value = std::move(parsed);
        if (changed) {
            node.version++;
            node.last_change_ms = steady_now_ms();
        }
        return true;
    }

    bool VmdStore::parse_composite_json(
        std::string_view text, nlohmann::json& out, std::string& err_out
    ) {
        try {
            out = nlohmann::json::parse(text.begin(), text.end());
            return true;
        } catch (const std::exception& first_err) {
            // Fallback for shells (e.g., Windows PowerShell 5.1) that strip quotes around JSON keys: {V:220.5,Freq:60}
            std::string normalized;
            normalized.reserve(text.size() + 16);
            bool in_str = false;
            for (size_t i = 0; i < text.size();) {
                char c = text[i];
                if (c == '"' && (i == 0 || text[i - 1] != '\\')) {
                    in_str = !in_str;
                    normalized.push_back(c);
                    ++i;
                    continue;
                }
                if (!in_str && (std::isalpha((unsigned char)(c)) || c == '_')) {
                    size_t s = i;
                    while (i < text.size()
                           && (std::isalnum((unsigned char)(text[i]))
                               || text[i] == '_' || text[i] == '-'
                               || text[i] == '$')) {
                        ++i;
                    }
                    std::string_view tok = text.substr(s, i - s);
                    size_t j             = i;
                    while (j < text.size()
                           && std::isspace((unsigned char)(text[j])))
                        ++j;
                    if (j < text.size() && text[j] == ':') {
                        normalized.push_back('"');
                        normalized.append(tok);
                        normalized.push_back('"');
                    }
                    else {
                        normalized.append(tok);
                    }
                    continue;
                }
                normalized.push_back(c);
                ++i;
            }
            try {
                out = nlohmann::json::parse(normalized);
                return true;
            } catch (...) {
                err_out = first_err.what();
                return false;
            }
        }
    }

    bool VmdStore::set_value_text(
        std::string_view path, std::string_view value_text, std::string& err_out
    ) {
        std::vector<std::string> parts;
        if (!split_path(path, parts, err_out)) return false;
        return m_actor.exec([&]() -> bool {
            AstNode* n = find_node_mut(parts);
            if (!n) {
                err_out =
                    "Variavel nao encontrada: '" + std::string(path) + "'";
                return false;
            }
            if (n->type == VarType::Node || n->type == VarType::Array) {
                nlohmann::json j;
                std::string perr;
                if (!parse_composite_json(value_text, j, perr)) {
                    err_out = "JSON invalido para node/array '"
                              + std::string(path) + "': " + perr;
                    return false;
                }
                return assign_node_from_json(*n, j, err_out);
            }
            MmsValue parsed;
            if (!parse_value_for_type(n->type, value_text, parsed, err_out))
                return false;

            bool changed =
                (n->value.to_display_string() != parsed.to_display_string());
            n->value = std::move(parsed);
            if (changed) {
                n->version++;
                n->last_change_ms = steady_now_ms();
            }
            return true;
        });
    }

    bool VmdStore::assign_node_from_ber(
        AstNode& node, const erim::ber::BerNode& data_node, std::string& err_out
    ) {
        using namespace erim::ber;
        if (data_node.cls != TagClass::Context) {
            err_out = "Data PDU MMS invalido (esperado tag de contexto)";
            return false;
        }
        if (node.type == VarType::Node) {
            if (data_node.tag != 2) {
                err_out = "Esperado structure [2] (0xA2) para SEQUENCE '"
                          + to_std_str(node.name) + "'";
                return false;
            }
            if (data_node.children.size() != node.children.count()) {
                err_out = "Numero de campos BER ("
                          + std::to_string(data_node.children.size())
                          + ") difere de SEQUENCE '" + to_std_str(node.name)
                          + "' (" + std::to_string(node.children.count()) + ")";
                return false;
            }
            for (size_t i = 0; i < node.children.count(); ++i) {
                if (!assign_node_from_ber(
                        *node.children[i], data_node.children[i], err_out
                    ))
                    return false;
            }
            node.version++;
            node.last_change_ms = steady_now_ms();
            return true;
        }
        if (node.type == VarType::Array) {
            if (data_node.tag != 1) {
                err_out = "Esperado array [1] (0xA1) para ARRAY '"
                          + to_std_str(node.name) + "'";
                return false;
            }
            if (!populate_array_elements(
                    node, data_node.children.size(), node.report_buf_ms,
                    to_sv(node.source_file), err_out, 0
                )) {
                return false;
            }
            for (size_t i = 0; i < data_node.children.size(); ++i) {
                if (!assign_node_from_ber(
                        *node.children[i], data_node.children[i], err_out
                    ))
                    return false;
            }
            node.version++;
            node.last_change_ms = steady_now_ms();
            return true;
        }

        MmsValue next{};
        next.type = node.type;
        bool ok   = false;
        switch (node.type) {
            case VarType::Bool:
                ok = (data_node.tag == 3)
                     && decode_bool(data_node.value, next.b_val);
                break;
            case VarType::Int8:
            case VarType::Int16:
            case VarType::Int32:
            case VarType::Int64:
                ok = (data_node.tag == 5 || data_node.tag == 6)
                     && decode_int64(data_node.value, next.i_val);
                break;
            case VarType::UInt8:
            case VarType::UInt16:
            case VarType::UInt32:
            case VarType::UInt64:
                ok = (data_node.tag == 6 || data_node.tag == 5)
                     && decode_uint64(data_node.value, next.u_val);
                break;
            case VarType::Float32:
            case VarType::Float64: {
                if (data_node.tag == 7) {
                    ok = decode_float_mms(data_node.value, next.f_val);
                }
                else if (data_node.tag == 5) {
                    int64_t iv = 0;
                    ok         = decode_int64(data_node.value, iv);
                    if (ok) next.f_val = (double)(iv);
                }
                break;
            }
            case VarType::BitString: {
                std::vector<bool> bits;
                ok = (data_node.tag == 4)
                     && decode_bitstring(data_node.value, bits);
                if (ok) {
                    std::string bs;
                    for (bool b : bits) bs.push_back(b ? '1' : '0');
                    next.s_val = make_erim_str(bs);
                }
                break;
            }
            case VarType::OctetString:
                ok = (data_node.tag == 9);
                if (ok && !data_node.value.empty()) {
                    next.oct_val = ErimBytes(
                        data_node.value.data(), data_node.value.size()
                    );
                }
                break;
            case VarType::Utf8String:
            case VarType::VisibleString:
            case VarType::Ia5String:
            case VarType::UtcTime:
            case VarType::GeneralizedTime:
            case VarType::ObjectId:
                ok =
                    (data_node.tag == 10 || data_node.tag == 11
                     || data_node.tag == 16 || data_node.tag == 17);
                if (ok)
                    next.s_val = make_erim_str(decode_string(data_node.value));
                break;
            case VarType::Null:
                ok = true;
                break;
            case VarType::Node:
            case VarType::Array:
                break;
        }
        if (!ok) {
            err_out = "Tipo do valor MMS incompativel com '"
                      + to_std_str(node.name) + "' ("
                      + var_type_cli_name(node.type) + ")";
            return false;
        }

        bool changed =
            (node.value.to_display_string() != next.to_display_string());
        node.value = std::move(next);
        if (changed) {
            node.version++;
            node.last_change_ms = steady_now_ms();
        }
        return true;
    }

    bool VmdStore::set_value_ber(
        std::string_view path,
        const erim::ber::BerNode& data_node,
        std::string& err_out
    ) {
        std::vector<std::string> parts;
        if (!split_path(path, parts, err_out)) return false;
        return m_actor.exec([&]() -> bool {
            AstNode* n = find_node_mut(parts);
            if (!n) {
                err_out =
                    "Variavel nao encontrada: '" + std::string(path) + "'";
                return false;
            }
            return assign_node_from_ber(*n, data_node, err_out);
        });
    }

    void VmdStore::collect_paths(
        const AstNode& node,
        const std::string& prefix,
        std::vector<std::string>& out
    ) {
        for (size_t i = 0; i < node.children.count(); ++i) {
            const auto* c    = node.children[i];
            std::string full = prefix.empty()
                                   ? to_std_str(c->name)
                                   : (prefix + "." + to_std_str(c->name));
            bool comp = (c->type == VarType::Node || c->type == VarType::Array);
            if (!comp || c->children.count() == 0) {
                out.push_back(full);
            }
            else {
                collect_paths(*c, full, out);
            }
        }
    }

    void VmdStore::collect_leaves(
        const AstNode& node,
        const std::string& prefix,
        std::vector<LeafSnapshot>& out
    ) {
        for (size_t i = 0; i < node.children.count(); ++i) {
            const auto* c    = node.children[i];
            std::string full = prefix.empty()
                                   ? to_std_str(c->name)
                                   : (prefix + "." + to_std_str(c->name));
            if (c->type == VarType::Node || c->type == VarType::Array) {
                collect_leaves(*c, full, out);
            }
            else {
                LeafSnapshot s;
                s.path           = full;
                s.type           = c->type;
                s.report_buf_ms  = c->report_buf_ms;
                s.version        = c->version;
                s.last_change_ms = c->last_change_ms;
                s.value          = c->value;
                out.push_back(std::move(s));
            }
        }
    }

    std::vector<std::string>
    VmdStore::list_paths(std::string_view prefix) const {
        return m_actor.exec([&]() -> std::vector<std::string> {
            std::vector<std::string> out;
            if (prefix.empty()) {
                collect_paths(m_root, {}, out);
                return out;
            }
            std::vector<std::string> parts;
            std::string ignore_err;
            if (!split_path(prefix, parts, ignore_err)) return out;
            const AstNode* n = find_node_const(parts);
            if (!n) return out;
            if (n->type != VarType::Node && n->type != VarType::Array) {
                out.push_back(std::string(prefix));
            }
            else {
                collect_paths(*n, std::string(prefix), out);
            }
            return out;
        });
    }

    std::vector<LeafSnapshot> VmdStore::snapshot_all_leaves() const {
        return m_actor.exec([&]() -> std::vector<LeafSnapshot> {
            std::vector<LeafSnapshot> out;
            collect_leaves(m_root, {}, out);
            return out;
        });
    }

    bool VmdStore::get_leaf_snapshot(
        std::string_view path, LeafSnapshot& out
    ) const {
        std::vector<std::string> parts;
        std::string ignore_err;
        if (!split_path(path, parts, ignore_err)) return false;
        return m_actor.exec([&]() -> bool {
            const AstNode* n = find_node_const(parts);
            if (!n || n->type == VarType::Node || n->type == VarType::Array)
                return false;
            out.path           = std::string(path);
            out.type           = n->type;
            out.report_buf_ms  = n->report_buf_ms;
            out.version        = n->version;
            out.last_change_ms = n->last_change_ms;
            out.value          = n->value;
            return true;
        });
    }

    size_t VmdStore::leaf_count() const { return snapshot_all_leaves().size(); }

    namespace
    {
        nlohmann::json build_ast_tree_json(
            const AstNode& node,
            const std::string& parent_path,
            bool parent_is_array
        ) {
            std::string cname = to_std_str(node.name);
            std::string full_path;
            if (parent_path.empty()) {
                full_path = (cname == "VMD") ? "" : cname;
            }
            else if (parent_is_array) {
                full_path = parent_path + "[" + cname + "]";
            }
            else {
                full_path = parent_path + "." + cname;
            }

            nlohmann::json j = {
                {"name", cname},
                {"path", full_path},
                {"type", var_type_cli_name(node.type)},
                {"asn1_type", var_type_asn1_name(node.type)},
                {"report_ms", node.report_buf_ms},
                {"version", node.version}
            };
            if (node.type == VarType::Array) {
                std::string ea = to_std_str(node.elem_type_alias);
                j["elem_type"] =
                    ea.empty() ? var_type_cli_name(node.elem_type) : ea;
                j["length"] = node.children.count();
            }
            if (node.type == VarType::Node || node.type == VarType::Array) {
                nlohmann::json kids = nlohmann::json::array();
                for (size_t i = 0; i < node.children.count(); ++i) {
                    if (node.children[i]) {
                        kids.push_back(build_ast_tree_json(
                            *node.children[i], full_path,
                            node.type == VarType::Array
                        ));
                    }
                }
                j["children"] = std::move(kids);
                j["value"]    = VmdStore::node_to_json(node);
            }
            else {
                j["value"] = node.value.to_json();
            }
            return j;
        }
    }  // namespace

    nlohmann::json VmdStore::export_tree_json() const {
        return m_actor.exec([&]() {
            return build_ast_tree_json(m_root, {}, false);
        });
    }

    bool VmdStore::load_asn1_file(
        const std::string& filepath, std::string& err_out, size_t& loaded_vars
    ) {
        std::ifstream fin(filepath);
        if (!fin) {
            err_out = "Nao foi possivel abrir arquivo ASN.1: " + filepath;
            return false;
        }
        std::ostringstream oss;
        oss << fin.rdbuf();
        std::string tag = std::filesystem::path(filepath).filename().string();
        return load_asn1_text(oss.str(), tag, err_out, loaded_vars);
    }

    bool VmdStore::load_asn1_text(
        std::string_view text,
        std::string_view source_tag,
        std::string& err_out,
        size_t& loaded_vars
    ) {
        loaded_vars = 0;
        auto toks   = lex_asn1(text);
        size_t p    = 0;

        auto peek = [&]() -> const AsnToken& {
            return toks[p < toks.size() ? p : toks.size() - 1];
        };
        auto next = [&]() -> const AsnToken& {
            const auto& t = peek();
            if (p + 1 < toks.size()) ++p;
            return t;
        };

        // Optional header: ModuleName DEFINITIONS ... ::= BEGIN
        if (peek().kind == AsnToken::Kind::Ident) {
            size_t save = p;
            next();
            if (peek().kind == AsnToken::Kind::Ident
                && to_lower_copy(peek().text) == "definitions") {
                while (peek().kind != AsnToken::Kind::Eof) {
                    if (peek().kind == AsnToken::Kind::Ident
                        && to_lower_copy(peek().text) == "begin") {
                        next();
                        break;
                    }
                    next();
                }
            }
            else {
                p = save;
            }
        }

        std::vector<TypeDef> parsed_types;
        auto parse_type_token = [&](VarType& vt,
                                    std::string& ref_name) -> bool {
            if (peek().kind != AsnToken::Kind::Ident) return false;
            std::string w1 = next().text;
            std::string lo = to_lower_copy(w1);
            if ((lo == "bit" || lo == "octet")
                && peek().kind == AsnToken::Kind::Ident
                && to_lower_copy(peek().text) == "string") {
                next();
                vt = (lo == "bit") ? VarType::BitString : VarType::OctetString;
                return true;
            }
            if (lo == "object" && peek().kind == AsnToken::Kind::Ident
                && to_lower_copy(peek().text) == "identifier") {
                next();
                vt = VarType::ObjectId;
                return true;
            }
            if (parse_var_type(w1, vt)) return true;
            ref_name = w1;
            vt       = VarType::Node;
            return true;
        };

        while (peek().kind != AsnToken::Kind::Eof) {
            if (peek().kind == AsnToken::Kind::Ident
                && to_lower_copy(peek().text) == "end") {
                next();
                break;
            }
            if (peek().kind != AsnToken::Kind::Ident) {
                next();
                continue;
            }

            std::string def_name = next().text;
            if (peek().kind != AsnToken::Kind::Assign) continue;
            next();  // consume "::="

            // Skip optional [N] IMPLICIT/EXPLICIT tag prefix on type definition
            if (peek().kind == AsnToken::Kind::LBracket) {
                while (peek().kind != AsnToken::Kind::RBracket
                       && peek().kind != AsnToken::Kind::Eof)
                    next();
                if (peek().kind == AsnToken::Kind::RBracket) next();
            }
            if (peek().kind == AsnToken::Kind::Ident) {
                std::string kw = to_lower_copy(peek().text);
                if (kw == "implicit" || kw == "explicit") next();
            }

            TypeDef td;
            td.name        = def_name;
            td.source_file = std::string(source_tag);

            auto parse_optional_size_clause = [&]() -> uint32_t {
                uint32_t sz = 0;
                if (peek().kind == AsnToken::Kind::LParen) {
                    next();
                    if (peek().kind == AsnToken::Kind::Ident
                        && to_lower_copy(peek().text) == "size") {
                        next();
                        if (peek().kind == AsnToken::Kind::LParen) {
                            next();
                            if (peek().kind == AsnToken::Kind::Number) {
                                sz = (uint32_t)(std::stoul(next().text));
                            }
                            while (peek().kind != AsnToken::Kind::RParen
                                   && peek().kind != AsnToken::Kind::Eof)
                                next();
                            if (peek().kind == AsnToken::Kind::RParen) next();
                        }
                    }
                    while (peek().kind != AsnToken::Kind::RParen
                           && peek().kind != AsnToken::Kind::Eof)
                        next();
                    if (peek().kind == AsnToken::Kind::RParen) next();
                }
                return sz;
            };

            if (peek().kind == AsnToken::Kind::Ident
                && (to_lower_copy(peek().text) == "sequence"
                    || to_lower_copy(peek().text) == "choice"
                    || to_lower_copy(peek().text) == "set")) {
                next();  // SEQUENCE / CHOICE / SET
                uint32_t seq_size = parse_optional_size_clause();
                if (peek().kind == AsnToken::Kind::Ident
                    && to_lower_copy(peek().text) == "of") {
                    next();
                    VarType vt = VarType::Null;
                    std::string rn;
                    parse_type_token(vt, rn);
                    td.is_sequence   = false;
                    td.is_array      = true;
                    td.array_size    = seq_size;
                    td.alias_type    = vt;
                    td.elem_ref_type = rn;
                    parsed_types.push_back(std::move(td));
                    continue;
                }
                td.is_sequence = true;
                if (peek().kind == AsnToken::Kind::LBrace) {
                    next();
                    uint32_t auto_tag = 0;
                    while (peek().kind != AsnToken::Kind::RBrace
                           && peek().kind != AsnToken::Kind::Eof) {
                        if (peek().kind == AsnToken::Kind::Comma
                            || peek().kind == AsnToken::Kind::Semi) {
                            next();
                            continue;
                        }
                        if (peek().kind != AsnToken::Kind::Ident) {
                            next();
                            continue;
                        }
                        const AsnToken& ftok = next();
                        TypeFieldDef f;
                        f.name          = ftok.text;
                        f.report_buf_ms = ftok.pending_report_ms;
                        f.tag           = auto_tag++;

                        if (peek().kind == AsnToken::Kind::LBracket) {
                            next();
                            if (peek().kind == AsnToken::Kind::Number) {
                                f.tag = (uint32_t)(std::stoul(next().text));
                            }
                            while (peek().kind != AsnToken::Kind::RBracket
                                   && peek().kind != AsnToken::Kind::Eof)
                                next();
                            if (peek().kind == AsnToken::Kind::RBracket) next();
                        }
                        if (peek().kind == AsnToken::Kind::Ident) {
                            std::string kw = to_lower_copy(peek().text);
                            if (kw == "implicit" || kw == "explicit") next();
                        }

                        // Support inline SEQUENCE [ (SIZE(N)) ] OF <ElemType> inside a SEQUENCE field!
                        if (peek().kind == AsnToken::Kind::Ident
                            && to_lower_copy(peek().text) == "sequence") {
                            size_t save_seq = p;
                            next();
                            uint32_t f_sz = parse_optional_size_clause();
                            if (peek().kind == AsnToken::Kind::Ident
                                && to_lower_copy(peek().text) == "of") {
                                next();
                                f.is_array   = true;
                                f.array_size = f_sz;
                                if (!parse_type_token(f.type, f.ref_type)) {
                                    err_out = "Erro de sintaxe ASN.1 no array '"
                                              + f.name + "' de '" + def_name
                                              + "'";
                                    return false;
                                }
                            }
                            else {
                                p = save_seq;
                                if (!parse_type_token(f.type, f.ref_type)) {
                                    err_out = "Erro de sintaxe ASN.1 no campo '"
                                              + f.name + "' de '" + def_name
                                              + "'";
                                    return false;
                                }
                            }
                        }
                        else if (!parse_type_token(f.type, f.ref_type)) {
                            err_out = "Erro de sintaxe ASN.1 no campo '"
                                      + f.name + "' de '" + def_name + "'";
                            return false;
                        }

                        // Skip optional trailing OPTIONAL or nested anonymous { ... }
                        if (peek().kind == AsnToken::Kind::LBrace) {
                            int br = 1;
                            next();
                            while (br > 0
                                   && peek().kind != AsnToken::Kind::Eof) {
                                if (peek().kind == AsnToken::Kind::LBrace)
                                    ++br;
                                else if (peek().kind == AsnToken::Kind::RBrace)
                                    --br;
                                next();
                            }
                        }
                        if (peek().kind == AsnToken::Kind::Ident
                            && to_lower_copy(peek().text) == "optional") {
                            f.optional = true;
                            next();
                        }
                        td.fields.push_back(std::move(f));
                    }
                    if (peek().kind == AsnToken::Kind::RBrace) next();
                }
                parsed_types.push_back(std::move(td));
            }
            else {
                VarType vt = VarType::Null;
                std::string rn;
                if (parse_type_token(vt, rn)) {
                    td.is_sequence = false;
                    td.alias_type  = vt;
                    parsed_types.push_back(std::move(td));
                }
            }
        }

        if (parsed_types.empty()) {
            err_out = "Nenhuma definicao ASN.1 encontrada em '"
                      + std::string(source_tag) + "'";
            return false;
        }

        // Register all named types first
        m_actor.exec([&]() {
            for (const auto& td : parsed_types) {
                m_types[td.name] = td;
            }
        });

        // Determine root types (types not referenced by any other type in this file) to instantiate in VMD
        std::map<std::string, bool> referenced;
        for (const auto& td : parsed_types) {
            if (!td.elem_ref_type.empty()) referenced[td.elem_ref_type] = true;
            for (const auto& f : td.fields) {
                if (!f.ref_type.empty()) referenced[f.ref_type] = true;
            }
        }

        // If a "VmdRoot" type exists (our exported root), instantiate its direct children at VMD root!
        const TypeDef* vmd_root_td = nullptr;
        for (const auto& td : parsed_types) {
            if (td.name == "VmdRoot" && td.is_sequence) {
                vmd_root_td = &td;
                break;
            }
        }

        if (vmd_root_td) {
            for (const auto& f : vmd_root_td->fields) {
                std::string tspec;
                if (f.is_array) {
                    std::string et = f.ref_type.empty()
                                         ? var_type_cli_name(f.type)
                                         : f.ref_type;
                    tspec = "array<" + et + "," + std::to_string(f.array_size)
                            + ">";
                }
                else {
                    tspec = f.ref_type.empty() ? var_type_cli_name(f.type)
                                               : f.ref_type;
                }
                if (!add_var(
                        f.name, tspec, f.report_buf_ms, err_out, source_tag
                    ))
                    return false;
                ++loaded_vars;
            }
        }
        else {
            for (const auto& td : parsed_types) {
                if (!referenced[td.name]) {
                    if (!add_var(td.name, td.name, 0, err_out, source_tag))
                        return false;
                    ++loaded_vars;
                }
            }
        }

        return true;
    }

    size_t
    VmdStore::prune_by_source(AstNode& parent, std::string_view source_tag) {
        size_t removed = 0;
        size_t i       = 0;
        while (i < parent.children.count()) {
            AstNode* c = parent.children[i];
            if (to_sv(c->source_file) == source_tag) {
                erase_child(parent, to_sv(c->name));
                ++removed;
            }
            else {
                if (c->type == VarType::Node || c->type == VarType::Array) {
                    removed += prune_by_source(*c, source_tag);
                }
                ++i;
            }
        }
        return removed;
    }

    bool VmdStore::unload_asn1_source(
        std::string_view source_tag, size_t& removed_count
    ) {
        std::string key =
            std::filesystem::path(std::string(source_tag)).filename().string();
        return m_actor.exec([&]() -> bool {
            removed_count = prune_by_source(m_root, key);
            for (auto it = m_types.begin(); it != m_types.end();) {
                if (it->second.source_file == key) {
                    it = m_types.erase(it);
                    ++removed_count;
                }
                else {
                    ++it;
                }
            }
            return removed_count > 0;
        });
    }

    void VmdStore::export_node_asn1(
        const AstNode& node,
        const std::string& type_id,
        std::vector<std::string>& type_blocks,
        std::map<std::string, int>& used_names
    ) {
        std::vector<std::pair<const AstNode*, std::string>> child_type_names;
        for (size_t i = 0; i < node.children.count(); ++i) {
            const auto* c = node.children[i];
            if (c->type == VarType::Node) {
                std::string c_tid =
                    sanitize_asn1_type_id(to_sv(c->name), used_names);
                export_node_asn1(*c, c_tid, type_blocks, used_names);
                child_type_names.push_back({c, c_tid});
            }
            else if (c->type == VarType::Array) {
                std::string elem_tid;
                if (c->children.count() > 0
                    && c->children[0]->type == VarType::Node) {
                    elem_tid = sanitize_asn1_type_id(
                        to_std_str(c->name) + "Elem", used_names
                    );
                    export_node_asn1(
                        *c->children[0], elem_tid, type_blocks, used_names
                    );
                }
                else {
                    elem_tid = var_type_asn1_name(c->elem_type);
                }
                std::string arr_expr = "SEQUENCE";
                if (c->children.count() > 0) {
                    arr_expr +=
                        " (SIZE(" + std::to_string(c->children.count()) + "))";
                }
                arr_expr += " OF " + elem_tid;
                child_type_names.push_back({c, arr_expr});
            }
            else {
                child_type_names.push_back({c, var_type_asn1_name(c->type)});
            }
        }

        std::ostringstream oss;
        oss << type_id << " ::= SEQUENCE {\n";
        for (size_t i = 0; i < child_type_names.size(); ++i) {
            const AstNode* c       = child_type_names[i].first;
            const std::string& tid = child_type_names[i].second;
            if (c->report_buf_ms > 0) {
                oss << "    -- @report: " << c->report_buf_ms << "ms\n";
            }
            oss << "    " << to_std_str(c->name) << " [" << i << "] IMPLICIT "
                << tid;
            if (i + 1 < child_type_names.size()) oss << ",";
            oss << "\n";
        }
        oss << "}";
        type_blocks.push_back(oss.str());
    }

    std::string VmdStore::export_asn1(std::string_view module_name) const {
        return m_actor.exec([&]() -> std::string {
            std::vector<std::string> blocks;
            std::map<std::string, int> used;
            used["VmdRoot"] = 1;
            export_node_asn1(m_root, "VmdRoot", blocks, used);

            std::ostringstream oss;
            oss << "-- Generated by erim-mms (ISO 9506 / IEC 61850-8-1 AST)\n";
            oss << module_name << " DEFINITIONS ::= BEGIN\n\n";
            for (const auto& b : blocks) {
                oss << b << "\n\n";
            }
            oss << "END\n";
            return oss.str();
        });
    }

    void
    VmdStore::encode_mms_scalar(const MmsValue& v, std::vector<uint8_t>& out) {
        using namespace erim::ber;
        switch (v.type) {
            case VarType::Bool:
                append_bool(out, v.b_val, TagClass::Context, 3);
                break;
            case VarType::BitString: {
                std::vector<bool> bits;
                for (char c : to_sv(v.s_val)) bits.push_back(c == '1');
                append_bitstring(out, bits, TagClass::Context, 4);
                break;
            }
            case VarType::Int8:
            case VarType::Int16:
            case VarType::Int32:
            case VarType::Int64:
                append_int(out, v.i_val, TagClass::Context, 5);
                break;
            case VarType::UInt8:
            case VarType::UInt16:
            case VarType::UInt32:
            case VarType::UInt64:
                append_uint(out, v.u_val, TagClass::Context, 6);
                break;
            case VarType::Float32: {
                auto bytes = encode_float32_mms_bytes((float)(v.f_val));
                append_tlv(out, TagClass::Context, false, 7, bytes);
                break;
            }
            case VarType::Float64: {
                auto bytes = encode_float64_mms_bytes(v.f_val);
                append_tlv(out, TagClass::Context, false, 7, bytes);
                break;
            }
            case VarType::OctetString:
                append_tlv(
                    out, TagClass::Context, false, 9, v.oct_val.ptr,
                    v.oct_val.count()
                );
                break;
            case VarType::VisibleString:
            case VarType::Ia5String:
            case VarType::ObjectId:
                append_string(out, to_sv(v.s_val), TagClass::Context, 10);
                break;
            case VarType::GeneralizedTime:
                append_string(out, to_sv(v.s_val), TagClass::Context, 11);
                break;
            case VarType::Utf8String:
                append_string(out, to_sv(v.s_val), TagClass::Context, 16);
                break;
            case VarType::UtcTime:
                append_string(out, to_sv(v.s_val), TagClass::Context, 17);
                break;
            case VarType::Null:
            case VarType::Node:
            case VarType::Array:
                append_null(out, TagClass::Context, 0);
                break;
        }
    }

    void
    VmdStore::encode_mms_data(const AstNode& node, std::vector<uint8_t>& out) {
        using namespace erim::ber;
        if (node.type == VarType::Array) {
            std::vector<uint8_t> body;
            for (size_t i = 0; i < node.children.count(); ++i) {
                encode_mms_data(*node.children[i], body);
            }
            append_tlv(
                out, TagClass::Context, true, 1, body
            );  // array [1] IMPLICIT SEQUENCE OF Data
            return;
        }
        if (node.type != VarType::Node) {
            encode_mms_scalar(node.value, out);
            return;
        }
        std::vector<uint8_t> body;
        for (size_t i = 0; i < node.children.count(); ++i) {
            encode_mms_data(*node.children[i], body);
        }
        append_tlv(
            out, TagClass::Context, true, 2, body
        );  // structure [2] IMPLICIT SEQUENCE OF Data
    }

    bool VmdStore::decode_mms_data_to_json(
        const erim::ber::BerNode& n, nlohmann::json& out
    ) {
        using namespace erim::ber;
        if (n.cls != TagClass::Context) {
            out = nullptr;
            return false;
        }
        switch (n.tag) {
            case 1:  // array
            case 2:  // structure
            {
                nlohmann::json arr = nlohmann::json::array();
                for (const auto& c : n.children) {
                    nlohmann::json item;
                    decode_mms_data_to_json(c, item);
                    arr.push_back(std::move(item));
                }
                out = std::move(arr);
                return true;
            }
            case 3: {
                bool b = false;
                if (!decode_bool(n.value, b)) return false;
                out = b;
                return true;
            }
            case 4: {
                std::vector<bool> bits;
                if (!decode_bitstring(n.value, bits)) return false;
                std::string s;
                for (bool b : bits) s.push_back(b ? '1' : '0');
                out = s;
                return true;
            }
            case 5: {
                int64_t v = 0;
                if (!decode_int64(n.value, v)) return false;
                out = v;
                return true;
            }
            case 6: {
                uint64_t v = 0;
                if (!decode_uint64(n.value, v)) return false;
                out = v;
                return true;
            }
            case 7: {
                double d = 0.0;
                if (!decode_float_mms(n.value, d)) return false;
                out = d;
                return true;
            }
            case 9:
                out = bytes_to_hex(n.value.data(), n.value.size());
                return true;
            case 10:
            case 11:
            case 16:
            case 17:
                out = decode_string(n.value);
                return true;
            default:
                out = nullptr;
                return true;
        }
    }

    std::string VmdStore::format_mms_data_ber(const erim::ber::BerNode& n) {
        nlohmann::json j;
        if (!decode_mms_data_to_json(n, j)) return "<invalid>";
        if (j.is_string()) return j.get<std::string>();
        return j.dump();
    }
}  // namespace erim::mms
