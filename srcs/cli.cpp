#include "cli.hpp"
#include "vmd_ast.hpp"

#include <cctype>
#include <iostream>

namespace erim::cli
{
    namespace
    {
        std::string trim(std::string_view s) {
            size_t b = 0;
            while (b < s.size() && std::isspace(static_cast<unsigned char>(s[b]))) ++b;
            size_t e = s.size();
            while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1]))) --e;
            return std::string(s.substr(b, e - b));
        }

        std::string to_lower(std::string_view s) {
            std::string out(s);
            for (char& c : out) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            return out;
        }

        std::vector<std::string> split_csv_quoted(std::string_view s) {
            std::vector<std::string> parts;
            std::string              cur;
            bool                     in_quotes = false;
            int                      depth_ang = 0;
            int                      depth_sq  = 0;
            int                      depth_cur = 0;
            for (size_t i = 0; i < s.size(); ++i) {
                char c = s[i];
                if (c == '"' && (i == 0 || s[i - 1] != '\\')) {
                    in_quotes = !in_quotes;
                    cur.push_back(c);
                }
                else if (!in_quotes && c == '<') { ++depth_ang; cur.push_back(c); }
                else if (!in_quotes && c == '>' && depth_ang > 0) { --depth_ang; cur.push_back(c); }
                else if (!in_quotes && c == '[') { ++depth_sq; cur.push_back(c); }
                else if (!in_quotes && c == ']' && depth_sq > 0) { --depth_sq; cur.push_back(c); }
                else if (!in_quotes && c == '{') { ++depth_cur; cur.push_back(c); }
                else if (!in_quotes && c == '}' && depth_cur > 0) { --depth_cur; cur.push_back(c); }
                else if (c == ',' && !in_quotes && depth_ang == 0 && depth_sq == 0 && depth_cur == 0) {
                    parts.push_back(trim(cur));
                    cur.clear();
                }
                else {
                    cur.push_back(c);
                }
            }
            if (!cur.empty()) parts.push_back(trim(cur));
            return parts;
        }

        bool parse_port(std::string_view s, uint16_t& out) {
            std::string t = trim(s);
            if (t.empty()) return false;
            uint32_t v = 0;
            for (char c : t) {
                if (!std::isdigit(static_cast<unsigned char>(c))) return false;
                v = v * 10u + static_cast<uint32_t>(c - '0');
                if (v > 65535u) return false;
            }
            if (v == 0) return false;
            out = static_cast<uint16_t>(v);
            return true;
        }

        bool is_valid_alias(std::string_view a) {
            if (a.empty()) return false;
            // Alias must not be purely digits (so it never clashes with numeric #id)
            bool all_digits = true;
            for (char c : a) {
                if (!std::isalnum(static_cast<unsigned char>(c)) && c != '_' && c != '-') return false;
                if (!std::isdigit(static_cast<unsigned char>(c))) all_digits = false;
            }
            return !all_digits;
        }

        // Parses a single target: [mms://|mmss://]<host>[:<port>][:<alias>]
        // IPv6 must use brackets when port or alias is appended: [::1]:10102:ied1 or [::1]::ied1
        bool parse_single_url(
            std::string_view              raw,
            bool                          default_tls,
            erim::mms::ClientTargetSpec&  out,
            std::string&                  err_out
        ) {
            std::string s = trim(raw);
            out           = erim::mms::ClientTargetSpec{};
            out.tls       = default_tls;

            if (s.rfind("mmss://", 0) == 0) {
                out.tls = true;
                s.erase(0, 7);
            }
            else if (s.rfind("mms://", 0) == 0) {
                s.erase(0, 6);
            }
            out.port = out.tls ? uint16_t{3782} : uint16_t{102};

            if (s.empty()) {
                err_out = "URL vazia";
                return false;
            }

            std::string rest;
            if (s.front() == '[') {
                auto rb = s.find(']');
                if (rb == std::string::npos) {
                    err_out = "IPv6 sem ']' em '" + std::string(raw) + "'";
                    return false;
                }
                out.host = s.substr(1, rb - 1);
                if (rb + 1 < s.size()) {
                    if (s[rb + 1] != ':') {
                        err_out = "Esperado ':' apos ']' em '" + std::string(raw) + "'";
                        return false;
                    }
                    rest = s.substr(rb + 2);
                }
            }
            else {
                // Count colons: 0 = host only; 1 = host:port (or host:alias); 2 = host:port:alias
                size_t colons = 0;
                for (char c : s) if (c == ':') ++colons;
                if (colons == 0) {
                    out.host = s;
                }
                else if (colons <= 2) {
                    auto c1  = s.find(':');
                    out.host = s.substr(0, c1);
                    rest     = s.substr(c1 + 1);
                }
                else {
                    // Raw IPv6 without brackets and without port/alias
                    out.host = s;
                }
            }

            if (out.host.empty()) {
                err_out = "Host vazio em '" + std::string(raw) + "'";
                return false;
            }

            if (!rest.empty()) {
                auto c2 = rest.find(':');
                if (c2 == std::string::npos) {
                    uint16_t p = 0;
                    if (parse_port(rest, p)) {
                        out.port = p;
                    }
                    else if (is_valid_alias(rest)) {
                        out.alias = rest;
                    }
                    else {
                        err_out = "Porta ou alias invalido em '" + std::string(raw) + "'";
                        return false;
                    }
                }
                else {
                    std::string p_str = trim(rest.substr(0, c2));
                    std::string a_str = trim(rest.substr(c2 + 1));
                    if (!p_str.empty()) {
                        if (!parse_port(p_str, out.port)) {
                            err_out = "Porta invalida '" + p_str + "' em '" + std::string(raw) + "'";
                            return false;
                        }
                    }
                    if (!a_str.empty()) {
                        if (!is_valid_alias(a_str)) {
                            err_out = "Alias invalido '" + a_str + "' (use letras/digitos/'_'/'-', nao puramente numerico)";
                            return false;
                        }
                        out.alias = a_str;
                    }
                }
            }
            return true;
        }
    } // namespace

    bool parse_add_list(std::string_view spec, std::vector<erim::mms::DaemonAddSpec>& out, std::string& err_out) {
        auto items = split_csv_quoted(spec);
        if (items.empty()) {
            err_out = "Especificacao --add vazia";
            return false;
        }
        for (const auto& item : items) {
            if (item.empty()) continue;
            auto c1 = item.find(':');
            if (c1 == std::string::npos) {
                err_out = "Sintaxe invalida em --add: '" + item + "' (esperado <path:type[:none|<ms>]>)";
                return false;
            }
            std::string path = trim(item.substr(0, c1));
            std::string rest = item.substr(c1 + 1);
            std::string type_s;
            std::string rep_s;
            auto        c2 = rest.find(':');
            if (c2 == std::string::npos) {
                type_s = trim(rest);
            }
            else {
                type_s = trim(rest.substr(0, c2));
                rep_s  = trim(rest.substr(c2 + 1));
            }
            if (path.empty() || type_s.empty()) {
                err_out = "Sintaxe invalida em --add: '" + item + "'";
                return false;
            }
            uint32_t ms = 0;
            if (!rep_s.empty()) {
                if (!erim::mms::parse_report_interval(rep_s, ms, err_out)) return false;
            }
            out.push_back({std::move(path), std::move(type_s), ms});
        }
        return true;
    }

    bool parse_set_list(std::string_view spec, std::vector<std::pair<std::string, std::string>>& out, std::string& err_out) {
        auto items = split_csv_quoted(spec);
        if (items.empty()) {
            err_out = "Especificacao --set vazia";
            return false;
        }
        for (const auto& item : items) {
            if (item.empty()) continue;
            auto c1 = item.find(':');
            if (c1 == std::string::npos) {
                err_out = "Sintaxe invalida em --set: '" + item + "' (esperado <[#id|#alias.]path:value>)";
                return false;
            }
            std::string path = trim(item.substr(0, c1));
            std::string val  = trim(item.substr(c1 + 1));
            if (path.empty()) {
                err_out = "Caminho vazio em --set: '" + item + "'";
                return false;
            }
            out.push_back({std::move(path), std::move(val)});
        }
        return true;
    }

    bool parse_report_list(std::string_view spec, std::vector<ReportRequestSpec>& out, std::string& err_out) {
        auto items = split_csv_quoted(spec);
        if (items.empty()) {
            err_out = "Especificacao --report vazia";
            return false;
        }
        for (const auto& item : items) {
            if (item.empty()) continue;
            ReportRequestSpec r;
            auto              c1 = item.find(':');
            if (c1 == std::string::npos) {
                r.path      = trim(item);
                r.stop      = false;
                r.buf_tm_ms = 0;
            }
            else {
                r.path          = trim(item.substr(0, c1));
                std::string arg = to_lower(trim(item.substr(c1 + 1)));
                if (arg == "stop" || arg == "none" || arg == "off") {
                    r.stop      = true;
                    r.buf_tm_ms = 0;
                }
                else {
                    r.stop = false;
                    if (!erim::mms::parse_report_interval(arg, r.buf_tm_ms, err_out)) return false;
                    if (r.buf_tm_ms == 0) r.stop = true;
                }
            }
            if (r.path.empty()) {
                err_out = "Caminho vazio em --report: '" + item + "'";
                return false;
            }
            out.push_back(std::move(r));
        }
        return true;
    }

    bool parse_csv_paths(std::string_view spec, std::vector<std::string>& out, std::string& err_out) {
        auto items = split_csv_quoted(spec);
        if (items.empty()) {
            err_out = "Lista vazia";
            return false;
        }
        for (const auto& it : items) {
            if (!it.empty()) out.push_back(it);
        }
        return !out.empty();
    }

    bool parse_url_list(
        std::string_view                          spec,
        bool                                      default_tls,
        std::vector<erim::mms::ClientTargetSpec>& out,
        std::string&                              err_out
    ) {
        auto items = split_csv_quoted(spec);
        if (items.empty()) {
            err_out = "Lista --url vazia";
            return false;
        }
        for (const auto& item : items) {
            if (item.empty()) continue;
            erim::mms::ClientTargetSpec t;
            if (!parse_single_url(item, default_tls, t, err_out)) return false;
            out.push_back(std::move(t));
        }
        return !out.empty();
    }

    bool parse_args(int argc, char** argv, CliOptions& opts, std::string& err_out) {
        opts          = CliOptions{};
        opts.raw_argc = argc;

        std::vector<std::string> raw_url_specs;

        auto need_short_val = [&](int& i, const char* flag, std::string& val_out) -> bool {
            if (i + 1 >= argc) {
                err_out = std::string("Flag ") + flag + " requer um valor";
                return false;
            }
            val_out = argv[++i];
            return true;
        };

        auto split_long = [](std::string_view arg, std::string_view prefix, std::string& val_out) -> bool {
            if (arg.rfind(prefix, 0) != 0) return false;
            val_out = std::string(arg.substr(prefix.size()));
            return true;
        };

        for (int i = 1; i < argc; ++i) {
            std::string_view arg = argv[i];
            std::string      val;

            if (arg == "-h" || arg == "--help") { opts.show_help = true; return true; }
            if (arg == "-l" || arg == "--list") { opts.list_daemons = true; continue; }
            if (arg == "--logs") { opts.show_logs = true; continue; }
            if (arg == "--tls") { opts.tls = true; continue; }
            if (arg == "--json") { opts.json_output = true; continue; }
            if (arg == "--connections") { opts.show_connections = true; continue; }

            if ((arg == "-m" && need_short_val(i, "-m", val)) || split_long(arg, "--mode=", val)) {
                std::string lo = to_lower(val);
                if (lo == "server") opts.mode = Mode::Server;
                else if (lo == "daemon") opts.mode = Mode::Daemon;
                else if (lo == "client") opts.mode = Mode::Client;
                else {
                    err_out = "Modo invalido: '" + val + "' (use server, daemon ou client)";
                    return false;
                }
                opts.mode_explicit = true;
                continue;
            }
            if (arg == "-m") return false;

            if ((arg == "-p" && need_short_val(i, "-p", val)) || split_long(arg, "--port=", val)) {
                if (!parse_port(val, opts.port)) {
                    err_out = "Porta invalida: '" + val + "'";
                    return false;
                }
                opts.port_explicit = true;
                continue;
            }
            if (arg == "-p") return false;

            if ((arg == "-d" && need_short_val(i, "-d", val)) || split_long(arg, "--dir=", val)) {
                opts.dir = trim(val);
                if (opts.dir.empty()) {
                    err_out = "Caminho vazio em -d / --dir=";
                    return false;
                }
                continue;
            }
            if (arg == "-d") return false;

            if ((arg == "-u" && need_short_val(i, "-u", val)) || split_long(arg, "--url=", val)) {
                raw_url_specs.push_back(val);
                continue;
            }
            if (arg == "-u") return false;

            if ((arg == "-c" && need_short_val(i, "-c", val)) || split_long(arg, "--cmd=", val)) {
                opts.cmd_line = val;
                continue;
            }
            if (arg == "-c") return false;

            if ((arg == "-a" && need_short_val(i, "-a", val)) || split_long(arg, "--add=", val)) {
                if (!parse_add_list(val, opts.adds, err_out)) return false;
                continue;
            }
            if (arg == "-a") return false;

            if ((arg == "-r" && need_short_val(i, "-r", val)) || split_long(arg, "--remove=", val)) {
                if (!parse_csv_paths(val, opts.removes, err_out)) return false;
                continue;
            }
            if (arg == "-r") return false;

            if (split_long(arg, "--load=", val)) {
                if (!parse_csv_paths(val, opts.loads, err_out)) return false;
                continue;
            }
            if (split_long(arg, "--unload=", val)) {
                if (!parse_csv_paths(val, opts.unloads, err_out)) return false;
                continue;
            }

            if ((arg == "-e" && need_short_val(i, "-e", val)) || split_long(arg, "--export=", val)) {
                opts.export_target = val;
                continue;
            }
            if (arg == "-e") return false;

            if ((arg == "-g" && need_short_val(i, "-g", val)) || split_long(arg, "--get=", val)) {
                if (!parse_csv_paths(val, opts.gets, err_out)) return false;
                continue;
            }
            if (arg == "-g") return false;

            if (split_long(arg, "--set=", val)) {
                if (!parse_set_list(val, opts.sets, err_out)) return false;
                continue;
            }

            if (split_long(arg, "--report=", val)) {
                if (!parse_report_list(val, opts.reports, err_out)) return false;
                continue;
            }

            if (arg == "--files") {
                opts.list_files = true;
                continue;
            }
            if (split_long(arg, "--files=", val)) {
                opts.list_files     = true;
                opts.list_files_ref = trim(val);
                continue;
            }
            if (split_long(arg, "--upload=", val)) {
                opts.uploads.push_back(trim(val));
                continue;
            }
            if (split_long(arg, "--download=", val)) {
                opts.downloads.push_back(trim(val));
                continue;
            }
            if (split_long(arg, "--delete-file=", val)) {
                opts.delete_files.push_back(trim(val));
                continue;
            }
            if (split_long(arg, "--save-var=", val)) {
                opts.save_vars.push_back(trim(val));
                continue;
            }

            if ((arg == "-s" && need_short_val(i, "-s", val)) || split_long(arg, "--stop=", val)) {
                opts.has_stop    = true;
                opts.stop_target = val;
                continue;
            }
            if (arg == "-s") return false;

            err_out = "Parametro desconhecido ou sintaxe incorreta: '" + std::string(arg)
                    + "' (use -x val ou --flag=val; -h para ajuda)";
            return false;
        }

        if (opts.tls && !opts.port_explicit) opts.port = 3782;

        for (const auto& rs : raw_url_specs) {
            if (!parse_url_list(rs, opts.tls, opts.urls, err_out)) return false;
        }

        if (!opts.mode_explicit
            && (!opts.urls.empty() || opts.show_connections || !opts.reports.empty() || !opts.uploads.empty()
                || !opts.downloads.empty() || !opts.delete_files.empty() || !opts.save_vars.empty()))
        {
            opts.mode = Mode::Client;
        }
        return true;
    }

    void print_help() {
        std::cout
            << "\n=== erim-mms (C++23 Native ISO 9506 / IEC 61850-8-1 MMS Suite) ===\n\n"
            << "Arquitetura (1 daemon por diretorio -d, ou temporario automatico):\n"
            << "  Server daemon (-m server / -m daemon -p): VMD + TCP/TLS MMS + IPC local\n"
            << "  Client daemon (-m client / -m daemon -u): Pool multi-servidor MMS + IPC local + <dir>/reports.log\n\n"
            << "Flags:\n"
            << "  -m, --mode=<server|daemon|client>      Modo de operacao (padrao: server)\n"
            << "  -d, --dir=<caminho>                    Diretorio da instancia (cria temporario se omitido)\n"
            << "  -p, --port=<porta>                     Porta TCP do servidor MMS (padrao: 102, ou 3782 c/ --tls)\n"
            << "  -u, --url=<host>[:port][:alias],...    Servidor(es) MMS no client (ex: 127.0.0.1:10101:norte,[::1]:10102:sul)\n"
            << "      --connections                      (client) Lista tabela | ID | URL | PORTA | TLS | ALIAS |\n"
            << "  -c, --cmd=\"<comandos>\"                 Executa comando(s) separados por ';' e sai (sem -c abre REPL)\n"
            << "  -a, --add=<path:type[:none|<ms>],..>   (server) Adiciona nos/variaveis (SEQUENCE, array<T,N>, escalares)\n"
            << "  -r, --remove=<path1,path2,...>         (server) Remove folha ou subarvore da AST\n"
            << "      --load=<arquivo.asn1>              (server) Carrega tipos e variaveis de .asn1 na AST\n"
            << "      --unload=<arquivo.asn1>            (server) Descarrega itens carregados desse .asn1\n"
            << "  -e, --export=<arquivo.asn1|->          (server) Exporta a AST atual como .asn1 ('-' = stdout)\n"
            << "  -g, --get=<[#id|#alias.]path,...>      Le valores (suporta indices [i], SEQUENCE e ARRAY)\n"
            << "      --set=<[#id|#alias.]path:val,...>  Define valores (escalar, JSON {...}/[...], ou @arquivo p/ octetstring)\n"
            << "      --save-var=<[#id|#alias.]p=arq>    (client) Le variavel OCTET STRING e grava binario direto em arquivo\n"
            << "      --report=<[#id|#alias.]p[:stop|<ms>]> (client) Subscreve/para InformationReport on-change (BufTm > 1ms)\n"
            << "      --files[=#id|#alias]               Lista ficheiros (ISO 9506 FileDirectory [77])\n"
            << "      --upload=[#id|#alias:]<local>[=<remoto>]  Envia ficheiro grande em blocos 64KB (ObtainFile [46])\n"
            << "      --download=[#id|#alias:]<remoto>[=<local>] Baixa ficheiro em blocos 64KB (FileOpen/Read/Close [72-74])\n"
            << "      --delete-file=[#id|#alias:]<remoto>       Remove ficheiro remoto (FileDelete [76])\n"
            << "      --tls                              Ativa TLS sobre TCP (IEC 62351)\n"
            << "  -l, --list                             Lista todos os daemons (server e client) ativos\n"
            << "  -s, --stop=<dir|porta|pid|all>         Encerra daemon por diretorio, porta, PID ou todos\n"
            << "      --logs                             Exibe logs/reports (do -d informado ou log global)\n"
            << "      --json                             Saida estruturada em JSON\n"
            << "  -h, --help                             Exibe esta ajuda\n\n"
            << "Exemplos:\n"
            << "  erim-mms-cli -m daemon -p 10201 -d C:\\se_norte -a SE.Meter.V:float:150ms,SE.Harmonics:array<float,4>:100ms\n"
            << "  erim-mms-cli -m daemon -p 10202 -d C:\\se_sul   -a SE.Meter.V:float:150ms,SE.Breaker.Pos:bool:50ms\n"
            << "  erim-mms-cli -m client -d C:\\despacho -u 127.0.0.1:10201:norte,[::1]:10202:sul --connections\n"
            << "  erim-mms-cli -m client -d C:\\despacho --set=#norte.SE.Harmonics:[1.5,2.5,3.5,4.5]\n"
            << "  erim-mms-cli -m client -d C:\\despacho -g #norte.SE.Harmonics[2],#sul.SE.Meter.V --json\n"
            << "  erim-mms-cli -m client -d C:\\despacho --report=#1.SE.Meter.V:120ms,#sul.SE.Breaker.Pos:50ms\n"
            << "  erim-mms-cli -s C:\\despacho\n";
    }
} // namespace erim::cli
