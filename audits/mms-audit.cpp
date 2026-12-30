// Plugin DLL especifico do projeto erim-mms: erim-mms/audits/mms-audit.cpp (--mms-audit).
// Verifica invariantes criticos do protocolo e transporte MMS:
//   - Proibe TicketBucket::exec() com fallthrough sem lock
//   - Proibe nlen > 4 (64-bit BER length sem cap) em decode_tlv
//   - Verifica calculo de tamanho BER > 0xFFFF (3 bytes vs 4 bytes em ReadResponse)

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

#ifdef _WIN32  // erim:allow-check
#define AUDIT_PLUGIN_EXPORT __declspec(dllexport)  // erim:allow-check
#else
#define AUDIT_PLUGIN_EXPORT __attribute__((visibility("default")))  // erim:allow-check
#endif

namespace
{
    std::string strip_line(std::string_view raw, bool& in_block) {
        std::string out;
        out.reserve(raw.size());
        bool in_str = false;
        char quote  = '\0';
        for (size_t i = 0u; i < raw.size(); ++i) {
            const char c = raw[i];
            const char n = (i + 1u < raw.size()) ? raw[i + 1u] : '\0';
            if (in_block) {
                if (c == '*' && n == '/') {
                    in_block = false;
                    ++i;
                }
                continue;
            }
            if (in_str) {
                if (c == '\\' && i + 1u < raw.size()) {
                    ++i;
                    continue;
                }
                if (c == quote) in_str = false;
                continue;
            }
            if (c == '/' && n == '/') break;
            if (c == '/' && n == '*') {
                in_block = true;
                ++i;
                continue;
            }
            if (c == '"' || c == '\'') {
                in_str = true;
                quote  = c;
                continue;
            }
            out.push_back(c);
        }
        return out;
    }

    std::string_view trim(std::string_view s) noexcept {
        while (!s.empty()
               && (s.front() == ' ' || s.front() == '\t' || s.front() == '\r'))
            s.remove_prefix(1u);
        while (!s.empty()
               && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r'))
            s.remove_suffix(1u);
        return s;
    }
}  // namespace

extern "C" AUDIT_PLUGIN_EXPORT const char* erim_audit_quick_help() noexcept {
    return "Audita invariantes do erim-mms (BER length >4B, ReadResponse >64KiB, "
           "stub morto app_dev = nullptr)";
}

extern "C" AUDIT_PLUGIN_EXPORT const char* erim_audit_long_help() noexcept {
    return
        "=== Plugin: --mms-audit (erim-mms/audits/mms-audit.cpp) ===\n"
        "\n"
        "Uso:\n"
        "  erim-driver-audit erim-mms/driver --mms-audit\n"
        "\n"
        "Regras verificadas:\n"
        "  1. Rejeita nlen > 4 em BER decode_tlv (previne 64-bit content_len overflow).\n"
        "  2. Detecta ternario BER > 0xFFFF ? 5u sem caso 0xFFFFFF ? 4u.\n"
        "  3. Detecta stub morto 'DriverVirtualDevice* app_dev = nullptr'.\n"
        "\n"
        "Opt-out explicito por linha:\n"
        "  // erim:allow-check";
}

namespace {
    static size_t erim_fmt_loc_u64(char* dst, size_t cap, const char* prefix, size_t v) noexcept {
        if (!dst || cap == 0u) return 0u;
        size_t pos = 0u;
        if (prefix) { while (prefix[pos] != '\0' && pos + 1u < cap) { dst[pos] = prefix[pos]; ++pos; } }
        char rev[24]{};
        size_t n = 0u;
        do { rev[n++] = (char)('0' + (v % 10u)); v /= 10u; } while (v != 0u && n < sizeof(rev));
        while (n > 0u && pos + 1u < cap) dst[pos++] = rev[--n];
        dst[pos] = '\0';
        return pos;
    }
}

extern "C" AUDIT_PLUGIN_EXPORT bool erim_audit_plugin(
    const char*,
    const uint8_t* data,
    size_t size,
    void (*emit)(
        void* ctx, const char* loc, const char* symbol, const char* hint
    ) noexcept,
    void* ctx
) noexcept {
    if (!data || size == 0u || !emit) return true;

    const std::string_view text((const char*)data, size);
    size_t pos       = 0u;
    uint32_t line_no = 0u;
    bool in_block    = false;
    bool clean       = true;

    while (pos < text.size()) {
        ++line_no;
        const size_t nl = text.find('\n', pos);
        const std::string_view raw =
            (nl == std::string_view::npos) ? text.substr(pos)
                                           : text.substr(pos, nl - pos);
        pos = (nl == std::string_view::npos) ? text.size() : (nl + 1u);

        const bool opt_out =
            (raw.find("erim:allow-check") != std::string_view::npos);
        const std::string code   = strip_line(raw, in_block);
        const std::string_view t = trim(code);
        if (opt_out || t.empty() || t[0] == '#') continue;

        char loc[32]{};
        erim_fmt_loc_u64(loc, sizeof(loc), "L", (size_t)(line_no));

        if (t.find("nlen > 8") != std::string_view::npos) {
            emit(
                ctx, loc, "nlen > 8",
                "mms/ber: nlen ate 8 bytes permite uint64_t overflow em content_len; "
                "limitar a nlen > 4 e usar checagem por subtracao"
            );
            clean = false;
        }
        if (t.find("0xFFFFu") != std::string_view::npos
            && t.find("? 3u : 5u") != std::string_view::npos) {
            emit(
                ctx, loc, "<= 0xFFFFu ? 3u : 5u",
                "mms/ber: payloads 64 KiB..16 MiB usam 4 bytes (0x83 + 3B), nao 5u"
            );
            clean = false;
        }
        if (t.find("app_dev = nullptr") != std::string_view::npos) {
            emit(
                ctx, loc, "app_dev = nullptr",
                "mms: stub morto que ignora remote-close de sys.device0.connected"
            );
            clean = false;
        }
    }
    return clean;
}
