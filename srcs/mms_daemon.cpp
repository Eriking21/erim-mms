#include "mms_daemon.hpp"
#include "activity_log.hpp"
#include "ber.hpp"
#include "ipc_channel.hpp"
#include "lockfree_primitives.hpp"
#include "mms_pdu.hpp"
#include "mms_transport.hpp"
#include "net_socket.hpp"
#include "process_mgr.hpp"
#include "registry.hpp"
#include "tls_transport.hpp"

#include <chrono>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <nlohmann/json.hpp>
#include <thread>

namespace erim::mms
{
    namespace
    {
        using json = nlohmann::json;

        std::filesystem::path files_root_for(const std::string& daemon_dir) {
            std::filesystem::path base = daemon_dir.empty() ? std::filesystem::temp_directory_path() : std::filesystem::path(daemon_dir);
            return base / "files";
        }

        bool resolve_safe_file(const std::filesystem::path& root, std::string_view rel, std::filesystem::path& out) {
            if (rel.empty() || rel.size() > 512) return false;
            std::string s(rel);
            std::replace(s.begin(), s.end(), '\\', '/');
            while (!s.empty() && s.front() == '/') s.erase(s.begin());
            if (s.empty() || s.find(':') != std::string::npos) return false;
            std::filesystem::path p(s);
            for (const auto& part : p) {
                if (part == ".." || part == ".") return false;
            }
            out = root / p;
            return true;
        }

        std::string extract_mms_filename(const erim::ber::BerNode& fn_node) {
            std::string out;
            if (!fn_node.children.empty()) {
                for (const auto& c : fn_node.children) {
                    out += erim::ber::decode_string(c.value);
                }
            }
            else if (!fn_node.value.empty()) {
                out = erim::ber::decode_string(fn_node.value);
            }
            return out;
        }

        struct ReportSubscription {
            std::string path;
            uint32_t    buf_tm_ms{100};
            uint64_t    last_sent_version{0};
            uint64_t    last_sent_ms{0};
        };

        struct OpenFileHandle {
            std::unique_ptr<std::ifstream> stream;
            uint64_t                       total_size{0};
            uint64_t                       pos{0};
        };

        struct SubCmd {
            enum class Kind : uint8_t { SetBufTm, UnsubPrefix, SubLeaf };
            Kind               kind{Kind::SubLeaf};
            std::string        base{};
            uint32_t           buf_tm_ms{0};
            ReportSubscription sub{};
        };

        struct ClientSession {
            uint64_t                                id{0};
            std::string                             peer;
            std::shared_ptr<MmsConnection>          conn;
            std::atomic<bool>                       alive{true};
            erim::lf::MpscQueue<SubCmd>             sub_cmds;       // Producer: session thread; consumer: report_thread
            std::map<std::string, ReportSubscription> subs;         // Single-owner: report_thread
            std::map<std::string, uint32_t>         pending_buf_tm; // Single-owner: session thread
            int32_t                                              next_frsm_id{1};
            std::map<int32_t, OpenFileHandle>                    open_files;
            std::map<std::string, std::unique_ptr<std::fstream>> open_uploads;
        };

        std::string handle_ipc_json(
            std::string_view                                  req_text,
            const DaemonConfig&                               cfg,
            VmdStore&                                         vmd,
            std::atomic<bool>&                                stop_flag,
            const std::atomic<size_t>&                        client_count,
            const std::chrono::steady_clock::time_point&      started_at
        ) {
            uint16_t port        = cfg.port;
            bool     tls_enabled = cfg.tls;
            auto ok_json = [](json payload = json::object()) {
                payload["ok"] = true;
                return payload.dump();
            };
            auto err_json = [](const std::string& msg) {
                return json{{"ok", false}, {"error", msg}}.dump();
            };

            try {
                json req = json::parse(req_text);
                std::string op = req.value("op", std::string{});

                if (op == "ping" || op == "status") {
                    auto up = std::chrono::duration_cast<std::chrono::seconds>(
                        std::chrono::steady_clock::now() - started_at
                    ).count();
                    return ok_json({
                        {"role", "server"},
                        {"port", port},
                        {"dir", cfg.dir},
                        {"ipc_id", cfg.ipc_id},
                        {"pid", erim::proc::get_current_pid()},
                        {"tls", tls_enabled},
                        {"vars", vmd.leaf_count()},
                        {"clients", client_count.load()},
                        {"uptime_s", up}
                    });
                }
                if (op == "stop") {
                    erim::log::append_event(port, "IPC", "Shutdown solicitado via IPC");
                    stop_flag.store(true, std::memory_order_release);
                    return ok_json({{"message", "Daemon encerrando"}});
                }
                if (op == "add") {
                    std::string path      = req.value("path", std::string{});
                    std::string type      = req.value("type", std::string{});
                    uint32_t    report_ms = req.value("report_ms", uint32_t{0});
                    std::string err;
                    if (!vmd.add_var(path, type, report_ms, err)) return err_json(err);
                    erim::log::append_event(port, "VMD", "ADD " + path + ":" + type
                        + (report_ms > 0 ? (":" + std::to_string(report_ms) + "ms") : ""));
                    return ok_json({{"path", path}, {"type", type}, {"report_ms", report_ms}});
                }
                if (op == "remove") {
                    std::string path = req.value("path", std::string{});
                    std::string err;
                    if (!vmd.remove_var(path, err)) return err_json(err);
                    erim::log::append_event(port, "VMD", "REMOVE " + path);
                    return ok_json({{"removed", path}});
                }
                if (op == "get") {
                    json results = json::object();
                    for (const auto& p : req.value("paths", std::vector<std::string>{})) {
                        json        val;
                        std::string err;
                        if (!vmd.get_value_json(p, val, err)) return err_json(err);
                        results[p] = std::move(val);
                    }
                    return ok_json({{"values", std::move(results)}});
                }
                if (op == "set") {
                    json updated = json::object();
                    for (const auto& item : req.value("items", json::array())) {
                        std::string path = item.value("path", std::string{});
                        std::string val  = item.value("value", std::string{});
                        std::string err;
                        if (!vmd.set_value_text(path, val, err)) return err_json(err);
                        json new_val;
                        vmd.get_value_json(path, new_val, err);
                        updated[path] = std::move(new_val);
                        erim::log::append_event(port, "VMD", "SET " + path + "=" + val);
                    }
                    return ok_json({{"updated", std::move(updated)}});
                }
                if (op == "list") {
                    std::string prefix = req.value("prefix", std::string{});
                    auto        paths  = vmd.list_paths(prefix);
                    json        items  = json::array();
                    for (const auto& p : paths) {
                        json        info;
                        std::string err;
                        if (vmd.get_var_info_json(p, info, err)) items.push_back(std::move(info));
                    }
                    return ok_json({{"paths", paths}, {"items", std::move(items)}});
                }
                if (op == "tree") {
                    return ok_json({{"tree", vmd.export_tree_json()}});
                }
                if (op == "info") {
                    std::string path = req.value("path", std::string{});
                    json        info;
                    std::string err;
                    if (!vmd.get_var_info_json(path, info, err)) return err_json(err);
                    return ok_json({{"info", std::move(info)}});
                }
                if (op == "load") {
                    std::string file = req.value("file", std::string{});
                    std::string err;
                    size_t      loaded = 0;
                    if (!vmd.load_asn1_file(file, err, loaded)) return err_json(err);
                    erim::log::append_event(port, "ASN1", "LOAD " + file + " (" + std::to_string(loaded) + " root defs)");
                    return ok_json({{"file", file}, {"loaded", loaded}});
                }
                if (op == "unload") {
                    std::string file = req.value("file", std::string{});
                    size_t      rem  = 0;
                    if (!vmd.unload_asn1_source(file, rem)) {
                        return err_json("Nenhum item carregado de '" + file + "' encontrado na AST");
                    }
                    erim::log::append_event(port, "ASN1", "UNLOAD " + file + " (" + std::to_string(rem) + " items)");
                    return ok_json({{"file", file}, {"removed", rem}});
                }
                if (op == "export") {
                    std::string mod  = req.value("module", std::string{"ErimMmsModel"});
                    std::string asn1 = vmd.export_asn1(mod);
                    return ok_json({{"asn1", std::move(asn1)}});
                }
                if (op == "logs") {
                    size_t limit = req.value("limit", size_t{50});
                    return ok_json({{"lines", erim::log::read_recent_lines(limit)}});
                }
                if (op == "files") {
                    auto froot = files_root_for(cfg.dir);
                    json flist = json::array();
                    std::error_code ec;
                    if (std::filesystem::exists(froot, ec)) {
                        for (const auto& de : std::filesystem::recursive_directory_iterator(froot, ec)) {
                            if (!de.is_regular_file(ec)) continue;
                            auto rel = std::filesystem::relative(de.path(), froot, ec).generic_string();
                            flist.push_back({{"name", rel}, {"size", de.file_size(ec)}});
                        }
                    }
                    return ok_json({{"dir", froot.string()}, {"files", std::move(flist)}});
                }
                return err_json("Operacao IPC desconhecida: '" + op + "'");
            }
            catch (const std::exception& ex) {
                return err_json(std::string("Erro JSON IPC: ") + ex.what());
            }
        }

        void handle_mms_client(
            std::shared_ptr<ClientSession> session,
            uint16_t                       port,
            const std::string&             daemon_dir,
            VmdStore&                      vmd,
            const std::atomic<bool>&       stop_flag
        ) {
            using namespace erim::ber;

            std::string err;
            auto responder = [&](const std::vector<uint8_t>& req, std::vector<uint8_t>& resp, std::string& rerr) -> bool {
                InitiateParams p;
                if (!parse_initiate_request(req, p)) {
                    rerr = "Initiate-RequestPDU invalido";
                    return false;
                }
                p.local_detail = std::min<uint32_t>(p.local_detail, 65535u);
                resp           = build_initiate_response(p);
                return true;
            };

            if (!session->conn->server_accept_association(responder, err)) {
                erim::log::append_event(port, "MMS", "Falha na associacao de " + session->peer + ": " + err);
                session->alive.store(false, std::memory_order_release);
                return;
            }

            erim::log::append_event(
                port,
                "MMS",
                "Associacao aceita de " + session->peer
                    + (session->conn->is_osi_mode() ? " (OSI completo)" : " (COTP direto)")
                    + (session->conn->is_tls() ? " [TLS]" : "")
            );

            while (!stop_flag.load(std::memory_order_acquire) && session->alive.load(std::memory_order_acquire)) {
                int pr = session->conn->poll_readable(100);
                if (pr < 0) break;
                if (pr == 0) continue;

                std::vector<uint8_t> pdu_bytes;
                if (!session->conn->recv_mms_pdu(pdu_bytes)) break;

                size_t  off = 0;
                BerNode root;
                if (!decode_tlv(pdu_bytes.data(), pdu_bytes.size(), off, root) || root.cls != TagClass::Context) {
                    continue;
                }

                // Conclude-RequestPDU [11]
                if (root.tag == 11) {
                    session->conn->send_mms_pdu(build_conclude_response());
                    break;
                }

                // Confirmed-RequestPDU [0]
                if (root.tag == 0 && root.children.size() >= 2) {
                    uint64_t invoke_id = 0;
                    decode_uint64(root.children[0].value, invoke_id);
                    const auto& svc = root.children[1];
                    if (svc.cls != TagClass::Context) continue;

                    uint32_t inv = static_cast<uint32_t>(invoke_id);

                    // Identify [82]
                    if (svc.tag == 82) {
                        session->conn->send_mms_pdu(build_identify_response(inv, "ErimCompany", "erim-mms", "1.2.0"));
                    }
                    // GetNameList [1]
                    else if (svc.tag == 1) {
                        std::string filter;
                        if (const auto* scope = svc.find_context(1)) {
                            if (const auto* dom = scope->find_context(1)) {
                                filter = decode_string(dom->value);
                            }
                        }
                        auto names = vmd.list_paths(filter);
                        session->conn->send_mms_pdu(build_get_name_list_response(inv, names));
                    }
                    // GetVariableAccessAttributes [6]
                    else if (svc.tag == 6) {
                        std::string path;
                        if (const auto* nw = svc.find_context(0); nw && !nw->children.empty()) {
                            path = decode_object_name(nw->children[0]);
                        }
                        std::vector<uint8_t> tber;
                        std::string          terr;
                        if (vmd.get_var_type_ber(path, tber, terr)) {
                            session->conn->send_mms_pdu(build_get_var_attrs_response(inv, tber));
                        }
                        else {
                            session->conn->send_mms_pdu(build_confirmed_error(inv, 2, 10, terr));
                        }
                    }
                    // Read [4]
                    else if (svc.tag == 4) {
                        std::vector<std::string> req_paths;
                        if (const auto* vas_wrap = svc.find_context(1)) {
                            if (const auto* list_var = vas_wrap->find_context(0)) {
                                for (const auto& item_seq : list_var->children) {
                                    if (const auto* nw = item_seq.find_context(0); nw && !nw->children.empty()) {
                                        req_paths.push_back(decode_object_name(nw->children[0]));
                                    }
                                }
                            }
                        }
                        std::vector<std::pair<bool, std::vector<uint8_t>>> res;
                        for (const auto& p : req_paths) {
                            std::vector<uint8_t> data_ber;
                            std::string          rerr;
                            bool                 ok = vmd.get_value_ber(p, data_ber, rerr);
                            res.push_back({ok, std::move(data_ber)});
                        }
                        session->conn->send_mms_pdu(build_read_response(inv, res));
                    }
                    // Write [5] (handles normal variable writes AND IEC 61850 RCB $RP$BufTm / $RP$RptEna!)
                    else if (svc.tag == 5) {
                        std::vector<std::string> req_paths;
                        const BerNode*           list_data = nullptr;
                        // In WriteRequest: [0] variableAccessSpec (listOfVariable [0]), followed by [0] listOfData
                        if (svc.children.size() >= 2) {
                            const auto& vas_node = svc.children[0];
                            for (const auto& item_seq : vas_node.children) {
                                if (const auto* nw = item_seq.find_context(0); nw && !nw->children.empty()) {
                                    req_paths.push_back(decode_object_name(nw->children[0]));
                                }
                            }
                            list_data = &svc.children[1];
                        }

                        std::vector<int32_t> write_results;
                        for (size_t i = 0; i < req_paths.size(); ++i) {
                            if (!list_data || i >= list_data->children.size()) {
                                write_results.push_back(7); // type-inconsistent
                                continue;
                            }
                            const std::string& p  = req_paths[i];
                            const BerNode&     dn = list_data->children[i];

                            // Check IEC 61850 RCB subscription control: "<path>.RP.BufTm" or "<path>.RP.RptEna"
                            constexpr std::string_view kBufTmSuffix  = ".RP.BufTm";
                            constexpr std::string_view kRptEnaSuffix = ".RP.RptEna";

                            if (p.size() > kBufTmSuffix.size() && p.ends_with(kBufTmSuffix)) {
                                std::string base = p.substr(0, p.size() - kBufTmSuffix.size());
                                uint64_t    ms   = 0;
                                if (!decode_uint64(dn.value, ms) || ms <= 1u || ms > 0xFFFFFFFFu) {
                                    write_results.push_back(11); // object-value-invalid
                                    continue;
                                }
                                const uint32_t ms32           = static_cast<uint32_t>(ms);
                                session->pending_buf_tm[base] = ms32;
                                SubCmd cmd;
                                cmd.kind      = SubCmd::Kind::SetBufTm;
                                cmd.base      = std::move(base);
                                cmd.buf_tm_ms = ms32;
                                session->sub_cmds.push(std::move(cmd));
                                write_results.push_back(-1);
                                continue;
                            }

                            if (p.size() > kRptEnaSuffix.size() && p.ends_with(kRptEnaSuffix)) {
                                std::string base = p.substr(0, p.size() - kRptEnaSuffix.size());
                                bool        ena  = false;
                                if (!decode_bool(dn.value, ena)) {
                                    write_results.push_back(7);
                                    continue;
                                }
                                if (!ena) {
                                    session->pending_buf_tm.erase(base);
                                    erim::log::append_event(port, "REPORT", session->peer + " UNSUB " + base);
                                    SubCmd cmd;
                                    cmd.kind = SubCmd::Kind::UnsubPrefix;
                                    cmd.base = std::move(base);
                                    session->sub_cmds.push(std::move(cmd));
                                    write_results.push_back(-1);
                                    continue;
                                }
                                // Enable subscription for leaf (or all leaves under node!)
                                auto targets = vmd.list_paths(base);
                                if (targets.empty()) {
                                    write_results.push_back(10); // object-non-existent
                                    continue;
                                }
                                uint32_t override_ms = 0;
                                if (auto pit = session->pending_buf_tm.find(base); pit != session->pending_buf_tm.end()) {
                                    override_ms = pit->second;
                                }
                                bool any_enabled = false;
                                for (const auto& leaf_path : targets) {
                                    LeafSnapshot snap;
                                    if (!vmd.get_leaf_snapshot(leaf_path, snap)) continue;
                                    uint32_t eff_ms = override_ms > 0 ? override_ms : snap.report_buf_ms;
                                    if (eff_ms <= 1u) continue; // Variable has report=none and client gave no valid BufTm
                                    ReportSubscription sub;
                                    sub.path              = leaf_path;
                                    sub.buf_tm_ms         = eff_ms;
                                    sub.last_sent_version = snap.version; // Only send on FUTURE changes (on-change!)
                                    sub.last_sent_ms      = 0;            // First change fires immediately!
                                    SubCmd cmd;
                                    cmd.kind = SubCmd::Kind::SubLeaf;
                                    cmd.base = leaf_path;
                                    cmd.sub  = std::move(sub);
                                    session->sub_cmds.push(std::move(cmd));
                                    any_enabled = true;
                                    erim::log::append_event(
                                        port, "REPORT",
                                        session->peer + " SUB " + leaf_path + " (BufTm=" + std::to_string(eff_ms) + "ms)"
                                    );
                                }
                                write_results.push_back(any_enabled ? -1 : 3); // 3 = object-access-denied if no valid BufTm
                                continue;
                            }

                            // Regular VMD variable Write
                            std::string werr;
                            if (vmd.set_value_ber(p, dn, werr)) {
                                erim::log::append_event(port, "MMS", session->peer + " WRITE " + p);
                                write_results.push_back(-1);
                            }
                            else {
                                write_results.push_back(10);
                            }
                        }
                        session->conn->send_mms_pdu(build_write_response(inv, write_results));
                    }
                    // FileDirectory [77]
                    else if (svc.tag == 77) {
                        auto froot = files_root_for(daemon_dir);
                        std::string filter;
                        if (const auto* fspec = svc.find_context(0)) filter = extract_mms_filename(*fspec);
                        std::vector<MmsFileEntry> entries;
                        std::error_code           ec;
                        if (std::filesystem::exists(froot, ec)) {
                            for (const auto& de : std::filesystem::recursive_directory_iterator(froot, ec)) {
                                if (!de.is_regular_file(ec)) continue;
                                std::string rel = std::filesystem::relative(de.path(), froot, ec).generic_string();
                                if (!filter.empty() && rel.find(filter) == std::string::npos) continue;
                                entries.push_back({rel, static_cast<uint64_t>(de.file_size(ec)), ""});
                            }
                        }
                        session->conn->send_mms_pdu(build_file_directory_response(inv, entries, false));
                    }
                    // FileOpen [72]
                    else if (svc.tag == 72) {
                        std::string fname;
                        uint64_t    init_pos = 0;
                        if (const auto* fn = svc.find_context(0)) fname = extract_mms_filename(*fn);
                        if (const auto* ip = svc.find_context(1)) decode_uint64(ip->value, init_pos);

                        std::filesystem::path fpath;
                        auto                  froot = files_root_for(daemon_dir);
                        std::error_code       ec;
                        if (!resolve_safe_file(froot, fname, fpath) || !std::filesystem::is_regular_file(fpath, ec)) {
                            session->conn->send_mms_pdu(build_confirmed_error(inv, 11, 7, "File non-existent: " + fname));
                        }
                        else {
                            auto ifs = std::make_unique<std::ifstream>(fpath, std::ios::binary);
                            if (!ifs || !(*ifs)) {
                                session->conn->send_mms_pdu(build_confirmed_error(inv, 11, 2, "File access denied"));
                            }
                            else {
                                uint64_t fsz = static_cast<uint64_t>(std::filesystem::file_size(fpath, ec));
                                if (init_pos > fsz) init_pos = fsz;
                                ifs->seekg(static_cast<std::streamoff>(init_pos), std::ios::beg);
                                int32_t fid               = session->next_frsm_id++;
                                session->open_files[fid]  = OpenFileHandle{std::move(ifs), fsz, init_pos};
                                erim::log::append_event(port, "FILE", session->peer + " OPEN " + fname + " (" + std::to_string(fsz) + " B)");
                                session->conn->send_mms_pdu(build_file_open_response(inv, fid, fsz));
                            }
                        }
                    }
                    // FileRead [73] (streams 64KB chunks)
                    else if (svc.tag == 73) {
                        int64_t fid64 = 0;
                        decode_int64(svc.value, fid64);
                        auto it = session->open_files.find(static_cast<int32_t>(fid64));
                        if (it == session->open_files.end() || !it->second.stream) {
                            session->conn->send_mms_pdu(build_confirmed_error(inv, 11, 7, "Invalid frsmID"));
                        }
                        else {
                            constexpr size_t     kChunk = 65536u;
                            std::vector<uint8_t> buf(kChunk);
                            it->second.stream->read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(kChunk));
                            size_t got = static_cast<size_t>(it->second.stream->gcount());
                            it->second.pos += got;
                            bool more = (it->second.pos < it->second.total_size) && (got > 0);
                            session->conn->send_mms_pdu(build_file_read_response(inv, buf.data(), got, more));
                        }
                    }
                    // FileClose [74]
                    else if (svc.tag == 74) {
                        int64_t fid64 = 0;
                        decode_int64(svc.value, fid64);
                        session->open_files.erase(static_cast<int32_t>(fid64));
                        session->conn->send_mms_pdu(build_file_close_response(inv));
                    }
                    // FileDelete [76]
                    else if (svc.tag == 76) {
                        std::string           fname = extract_mms_filename(svc);
                        std::filesystem::path fpath;
                        auto                  froot = files_root_for(daemon_dir);
                        std::error_code       ec;
                        if (!resolve_safe_file(froot, fname, fpath) || !std::filesystem::remove(fpath, ec)) {
                            session->conn->send_mms_pdu(build_confirmed_error(inv, 11, 7, "Cannot delete file: " + fname));
                        }
                        else {
                            erim::log::append_event(port, "FILE", session->peer + " DELETE " + fname);
                            session->conn->send_mms_pdu(build_file_delete_response(inv));
                        }
                    }
                    // ObtainFile [46] (Chunked Upload Client -> Server)
                    else if (svc.tag == 46) {
                        std::string fname;
                        uint64_t    offset = 0;
                        bool        more   = false;
                        const BerNode* data_node = svc.find_context(3);
                        if (const auto* fn = svc.find_context(1)) fname = extract_mms_filename(*fn);
                        if (const auto* of = svc.find_context(2)) decode_uint64(of->value, offset);
                        if (const auto* mf = svc.find_context(4)) decode_bool(mf->value, more);

                        std::filesystem::path fpath;
                        auto                  froot = files_root_for(daemon_dir);
                        std::error_code       ec;
                        if (!resolve_safe_file(froot, fname, fpath) || !data_node) {
                            session->conn->send_mms_pdu(build_confirmed_error(inv, 11, 1, "Invalid destination file path"));
                        }
                        else {
                            auto u_it = session->open_uploads.find(fname);
                            if (offset == 0 || u_it == session->open_uploads.end() || !u_it->second) {
                                std::filesystem::create_directories(fpath.parent_path(), ec);
                                std::ios::openmode mode = std::ios::binary | std::ios::out;
                                if (offset == 0) mode |= std::ios::trunc;
                                else mode |= std::ios::in;
                                auto fs = std::make_unique<std::fstream>(fpath, mode);
                                if (!fs || !(*fs)) {
                                    session->conn->send_mms_pdu(build_confirmed_error(inv, 11, 2, "Failed to open destination file"));
                                    continue;
                                }
                                u_it = session->open_uploads.insert_or_assign(fname, std::move(fs)).first;
                            }

                            std::fstream& fs = *u_it->second;
                            if (offset > 0 && static_cast<uint64_t>(fs.tellp()) != offset) {
                                fs.seekp(static_cast<std::streamoff>(offset), std::ios::beg);
                            }
                            if (!data_node->value.empty()) {
                                fs.write(reinterpret_cast<const char*>(data_node->value.data()),
                                         static_cast<std::streamsize>(data_node->value.size()));
                            }
                            if (!more) {
                                fs.flush();
                                fs.close();
                                session->open_uploads.erase(u_it);
                                erim::log::append_event(
                                    port, "FILE",
                                    session->peer + " UPLOAD COMPLETE " + fname + " ("
                                        + std::to_string(offset + data_node->value.size()) + " B)"
                                );
                            }
                            session->conn->send_mms_pdu(build_obtain_file_response(inv));
                        }
                    }
                    else {
                        session->conn->send_mms_pdu(build_confirmed_error(inv, 1, 0, "Service not supported"));
                    }
                }
            }

            session->alive.store(false, std::memory_order_release);
            session->conn->close();
            erim::log::append_event(port, "MMS", "Associacao encerrada: " + session->peer);
        }
    } // namespace

    bool run_mms_daemon(
        const DaemonConfig&          cfg,
        const std::function<void()>& on_ready,
        std::string&                 err_out
    ) {
        if (!erim::net::init_network()) {
            err_out = "Falha ao inicializar rede";
            return false;
        }

        VmdStore vmd;
        for (const auto& f : cfg.load_files) {
            size_t loaded = 0;
            if (!vmd.load_asn1_file(f, err_out, loaded)) {
                erim::net::shutdown_network();
                return false;
            }
        }
        for (const auto& a : cfg.initial_adds) {
            if (!vmd.add_var(a.path, a.type, a.report_ms, err_out)) {
                erim::net::shutdown_network();
                return false;
            }
        }
        for (const auto& [k, v] : cfg.initial_sets) {
            if (!vmd.set_value_text(k, v, err_out)) {
                erim::net::shutdown_network();
                return false;
            }
        }

        erim::tls::TlsServerContext tls_ctx;
        if (cfg.tls) {
            if (!tls_ctx.initialize(err_out)) {
                erim::net::shutdown_network();
                return false;
            }
        }

        erim::net::socket_t listen_fd = erim::net::create_listen_socket(cfg.port, err_out);
        if (listen_fd == erim::net::kInvalidSocket) {
            erim::net::shutdown_network();
            return false;
        }

        std::error_code dir_ec;
        if (!cfg.dir.empty()) std::filesystem::create_directories(cfg.dir, dir_ec);

        std::string ipc_id = cfg.ipc_id.empty()
                           ? erim::reg::make_ipc_id("server", cfg.dir.empty() ? std::to_string(cfg.port) : cfg.dir)
                           : cfg.ipc_id;

        std::atomic<bool>   stop_flag{false};
        std::atomic<size_t> client_count{0};
        auto                started_at = std::chrono::steady_clock::now();

        // Start local IPC control server thread (Named Pipe / Unix Domain Socket)
        std::atomic<bool> ipc_ready{false};
        std::atomic<bool> ipc_failed{false};
        std::string       ipc_err;
        std::thread       ipc_thread([&]() {
            auto handler = [&](std::string_view req) {
                return handle_ipc_json(req, cfg, vmd, stop_flag, client_count, started_at);
            };
            ipc_ready.store(true, std::memory_order_release);
            if (!erim::ipc::run_ipc_server(ipc_id, stop_flag, handler, ipc_err)) {
                ipc_failed.store(true, std::memory_order_release);
                stop_flag.store(true, std::memory_order_release);
            }
        });

        std::this_thread::sleep_for(std::chrono::milliseconds(40));
        if (ipc_failed.load(std::memory_order_acquire)) {
            err_out = ipc_err;
            erim::net::close_socket(listen_fd);
            if (ipc_thread.joinable()) ipc_thread.join();
            erim::net::shutdown_network();
            return false;
        }

        // Register in instances.json and signal readiness to launcher
        erim::reg::DaemonRecord rec;
        rec.pid         = erim::proc::get_current_pid();
        rec.port        = cfg.port;
        rec.tls         = cfg.tls;
        rec.role        = "server";
        rec.ipc_id      = ipc_id;
        rec.dir         = cfg.dir;
        rec.is_temp_dir = cfg.is_temp_dir;
        rec.started_at  = erim::reg::current_timestamp();
        erim::reg::register_daemon(rec);
        erim::log::append_event(cfg.port, "DAEMON", std::string("Servidor MMS iniciado") + (cfg.tls ? " [TLS]" : "") + " dir=" + cfg.dir);

        if (on_ready) on_ready();

        // Active client sessions list + background BufTm on-change InformationReport scheduler
        erim::lf::TicketBucket<erim::tickets::PoolNumber::COMMUNICATION_MANAGERS> sessions_actor;
        std::vector<std::shared_ptr<ClientSession>> sessions;
        uint64_t                                    next_client_id = 1;

        std::thread report_thread([&]() {
            while (!stop_flag.load(std::memory_order_acquire) && !erim::proc::is_stop_requested()) {
                std::this_thread::sleep_for(std::chrono::milliseconds(5));
                uint64_t now_ms = VmdStore::steady_now_ms();

                std::vector<std::shared_ptr<ClientSession>> active = sessions_actor.exec([&]() {
                    sessions.erase(
                        std::remove_if(sessions.begin(), sessions.end(), [](const auto& s) {
                            return !s->alive.load(std::memory_order_acquire);
                        }),
                        sessions.end()
                    );
                    return sessions;
                });

                for (auto& s : active) {
                    // Drain lock-free MPSC subscription updates into single-owner s->subs
                    s->sub_cmds.drain_fifo([&](SubCmd&& cmd) {
                        if (cmd.kind == SubCmd::Kind::SetBufTm) {
                            if (auto it = s->subs.find(cmd.base); it != s->subs.end()) {
                                it->second.buf_tm_ms = cmd.buf_tm_ms;
                            }
                        }
                        else if (cmd.kind == SubCmd::Kind::UnsubPrefix) {
                            std::string pref = cmd.base + ".";
                            for (auto it = s->subs.begin(); it != s->subs.end();) {
                                if (it->first == cmd.base || it->first.rfind(pref, 0) == 0) {
                                    it = s->subs.erase(it);
                                }
                                else {
                                    ++it;
                                }
                            }
                        }
                        else if (cmd.kind == SubCmd::Kind::SubLeaf) {
                            s->subs[cmd.base] = std::move(cmd.sub);
                        }
                    });

                    std::vector<ReportItem> to_send;
                    for (auto& [path, sub] : s->subs) {
                        LeafSnapshot snap;
                        if (!vmd.get_leaf_snapshot(path, snap)) continue;
                        if (snap.version == sub.last_sent_version) continue; // On-change only!
                        if (sub.last_sent_ms != 0 && (now_ms - sub.last_sent_ms) < sub.buf_tm_ms) {
                            continue; // Respect BufTm minimum interval
                        }
                        std::vector<uint8_t> data_ber;
                        VmdStore::encode_mms_scalar(snap.value, data_ber);
                        to_send.push_back({path, std::move(data_ber)});
                        sub.last_sent_version = snap.version;
                        sub.last_sent_ms      = now_ms;
                    }
                    if (!to_send.empty()) {
                        auto pdu = build_information_report(to_send);
                        if (!s->conn->send_mms_pdu(pdu)) {
                            s->alive.store(false, std::memory_order_release);
                        }
                    }
                }
            }
        });

        // Main TCP accept loop
        while (!stop_flag.load(std::memory_order_acquire) && !erim::proc::is_stop_requested()) {
            int pr = erim::net::poll_readable(listen_fd, 100);
            if (pr <= 0) continue;

            std::string peer_ip;
            uint16_t    peer_port = 0;
            auto        c_sock    = erim::net::accept_client(listen_fd, peer_ip, peer_port);
            if (c_sock == erim::net::kInvalidSocket) continue;

            std::string peer = peer_ip + ":" + std::to_string(peer_port);

            std::unique_ptr<erim::tls::TlsConnection> tls_conn;
            if (cfg.tls) {
                tls_conn = std::make_unique<erim::tls::TlsConnection>(tls_ctx, c_sock);
                std::string terr;
                if (!tls_conn->handshake_server(terr)) {
                    erim::log::append_event(cfg.port, "TLS", "Handshake falhou com " + peer + ": " + terr);
                    erim::net::close_socket(c_sock);
                    continue;
                }
            }

            auto sess   = std::make_shared<ClientSession>();
            sess->id    = next_client_id++;
            sess->peer  = peer;
            sess->conn  = std::make_shared<MmsConnection>(c_sock, std::move(tls_conn));
            sessions_actor.exec([&]() { sessions.push_back(sess); });
            client_count.fetch_add(1);

            std::thread([sess, port = cfg.port, ddir = cfg.dir, &vmd, &stop_flag, &client_count]() {
                handle_mms_client(sess, port, ddir, vmd, stop_flag);
                client_count.fetch_sub(1);
            }).detach();
        }

        stop_flag.store(true, std::memory_order_release);
        erim::net::close_socket(listen_fd);
        sessions_actor.exec([&]() {
            for (auto& s : sessions) {
                s->alive.store(false, std::memory_order_release);
                s->conn->close();
            }
        });
        if (report_thread.joinable()) report_thread.join();
        if (ipc_thread.joinable()) ipc_thread.join();
        erim::reg::unregister_pid(rec.pid);
        if (cfg.is_temp_dir && !cfg.dir.empty()) {
            std::error_code ec;
            std::filesystem::remove_all(cfg.dir, ec);
        }
        erim::log::append_event(cfg.port, "DAEMON", "Servidor MMS encerrado");
        erim::net::shutdown_network();
        return true;
    }
} // namespace erim::mms
