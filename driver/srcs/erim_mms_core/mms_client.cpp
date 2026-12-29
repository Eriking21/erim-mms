#include "mms_client.hpp"
#include "mms_pdu.hpp"
#include "net_socket.hpp"
#include "tls_transport.hpp"
#include "vmd_ast.hpp"

#include <chrono>
#include <filesystem>
#include <fstream>
#include <thread>

namespace erim::mms
{
    using namespace erim::ber;

    MmsClient::~MmsClient() { disconnect(); }

    void MmsClient::set_report_callback(ReportCallback cb) {
        m_cb_actor.exec([&]() { m_report_cb = std::move(cb); });
    }

    bool MmsClient::connect(
        std::string_view host, uint16_t port, bool use_tls, std::string& err_out
    ) {
        disconnect();
        erim::net::socket_t sock =
            erim::net::connect_tcp(host, port, 5000, err_out);
        if (sock == erim::net::kInvalidSocket) return false;

        std::unique_ptr<erim::tls::TlsConnection> tls_conn;
        if (use_tls) {
            tls_conn = std::make_unique<erim::tls::TlsConnection>(sock);
            if (!tls_conn->handshake_client(host, err_out)) {
                erim::net::close_socket(sock);
                return false;
            }
        }

        m_conn = std::make_unique<MmsConnection>(sock, std::move(tls_conn));

        auto init_req = build_initiate_request();
        std::vector<uint8_t> init_resp;
        if (!m_conn->client_associate(init_req, init_resp, err_out)) {
            m_conn->close();
            m_conn.reset();
            return false;
        }
        InitiateParams accepted;
        if (!parse_initiate_response(init_resp, accepted)) {
            err_out = "Initiate-ResponsePDU invalido";
            m_conn->close();
            m_conn.reset();
            return false;
        }

        m_connected.store(true, std::memory_order_release);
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
                      .value = {.ptr = (void*)&MmsClient::reader_thunk}
        };
        m_reader_routine[2] = erim::unified::Ticket{};
        m_reader_routine.store(erim::unified::IO_POOL);
        return true;
    }

    erim::unified::jump<0> MmsClient::reader_thunk(void* ctx) noexcept {
        auto* self = (MmsClient*)ctx;
        self->reader_loop();
        self->m_reader_done.store(1u, std::memory_order_release);
        return erim::unified::jump<0>::Success;
    }

    void MmsClient::sweep_pending_timeouts(uint64_t now_ms) {
        for (auto& slot : m_pending_slots) {
            if (slot.state.load(std::memory_order_acquire) != kSlotWaiting)
                continue;
            const uint64_t dl =
                slot.deadline_ms.load(std::memory_order_acquire);
            if (dl == 0 || now_ms < dl) continue;
            uint32_t expected = kSlotWaiting;
            if (!slot.state.compare_exchange_strong(
                    expected, kSlotDelivering, std::memory_order_acq_rel
                )) {
                continue;
            }
            const uint64_t dl2 =
                slot.deadline_ms.load(std::memory_order_acquire);
            if (dl2 == 0 || now_ms < dl2) {
                slot.state.store(kSlotWaiting, std::memory_order_release);
                slot.state.notify_one();
                continue;
            }
            slot.state.store(kSlotTimedOut, std::memory_order_release);
            slot.state.notify_one();
        }
    }

    void MmsClient::fail_all_pending() {
        for (auto& slot : m_pending_slots) {
            uint32_t expected = kSlotWaiting;
            if (slot.state.compare_exchange_strong(
                    expected, kSlotClosed, std::memory_order_acq_rel
                )) {
                slot.state.notify_one();
            }
        }
    }

    void MmsClient::disconnect() {
        if (m_connected.exchange(false, std::memory_order_seq_cst)) {
            if (m_conn) {
                m_conn->send_mms_pdu(build_conclude_request());
                m_conn->close();
            }
        }
        fail_all_pending();
        while (m_reader_done.load(std::memory_order_acquire) == 0u) {
            std::this_thread::yield();
        }
        fail_all_pending();
        m_conn.reset();
    }

    void MmsClient::reader_loop() {
        uint64_t last_sweep_ms = VmdStore::steady_now_ms();
        while (m_connected.load(std::memory_order_acquire)) {
            int pr = m_conn->poll_readable(25);
            if (pr < 0) break;

            const uint64_t now_ms = VmdStore::steady_now_ms();
            if (pr == 0 || (now_ms - last_sweep_ms) >= 25u) {
                sweep_pending_timeouts(now_ms);
                last_sweep_ms = now_ms;
            }
            if (pr == 0) continue;

            std::vector<uint8_t> pdu;
            if (!m_conn->recv_mms_pdu(pdu)) break;

            size_t off = 0;
            BerNode root;
            if (!decode_tlv(pdu.data(), pdu.size(), off, root)
                || root.cls != TagClass::Context)
                continue;

            // Unconfirmed-PDU [3] (InformationReport!)
            if (root.tag == 3) {
                std::vector<std::pair<std::string, BerNode>> items;
                if (parse_information_report(root, items)) {
                    ReportCallback cb =
                        m_cb_actor.exec([&]() { return m_report_cb; });
                    if (cb) {
                        for (const auto& [path, dn] : items) {
                            nlohmann::json j;
                            VmdStore::decode_mms_data_to_json(dn, j);
                            cb(path, j);
                        }
                    }
                }
                continue;
            }

            // Confirmed-ResponsePDU [1] or Confirmed-ErrorPDU [2]
            if ((root.tag == 1 || root.tag == 2) && !root.children.empty()) {
                uint64_t inv64 = 0;
                decode_uint64(root.children[0].value, inv64);
                const uint32_t inv = (uint32_t)(inv64);
                const size_t start = inv & (kMaxPendingSlots - 1u);
                for (size_t i = 0; i < kMaxPendingSlots; ++i) {
                    auto& slot =
                        m_pending_slots[(start + i) & (kMaxPendingSlots - 1u)];
                    if (slot.state.load(std::memory_order_acquire)
                        != kSlotWaiting)
                        continue;
                    if (slot.invoke_id.load(std::memory_order_acquire) != inv)
                        continue;
                    uint32_t expected = kSlotWaiting;
                    if (!slot.state.compare_exchange_strong(
                            expected, kSlotDelivering, std::memory_order_acq_rel
                        )) {
                        continue;
                    }
                    if (slot.invoke_id.load(std::memory_order_acquire) != inv) {
                        slot.state.store(
                            kSlotWaiting, std::memory_order_release
                        );
                        slot.state.notify_one();
                        continue;
                    }
                    slot.resp = std::move(root);
                    slot.state.store(kSlotReady, std::memory_order_release);
                    slot.state.notify_one();
                    break;
                }
            }
        }
        m_connected.store(false, std::memory_order_seq_cst);
        fail_all_pending();
    }

    bool MmsClient::send_and_wait(
        uint32_t invoke_id,
        const std::vector<uint8_t>& req_pdu,
        BerNode& resp_out,
        std::string& err_out,
        int timeout_ms
    ) {
        if (!m_connected.load(std::memory_order_acquire) || !m_conn) {
            err_out = "Cliente nao conectado";
            return false;
        }

        // Claim a slot in the lock-free FlatTable before sending
        PendingSlot* claimed = nullptr;
        const size_t start   = invoke_id & (kMaxPendingSlots - 1u);
        for (size_t i = 0; i < kMaxPendingSlots; ++i) {
            auto& slot = m_pending_slots[(start + i) & (kMaxPendingSlots - 1u)];
            uint32_t expected = kSlotFree;
            if (slot.state.compare_exchange_strong(
                    expected, kSlotClaiming, std::memory_order_acq_rel
                )) {
                claimed = &slot;
                break;
            }
        }
        if (!claimed) {
            err_out = "Limite de requisicoes MMS simultaneas excedido";
            return false;
        }

        const uint64_t now_ms  = VmdStore::steady_now_ms();
        const uint64_t wait_ms = (timeout_ms > 0) ? (uint64_t)(timeout_ms) : 1u;
        claimed->invoke_id.store(invoke_id, std::memory_order_relaxed);
        claimed->deadline_ms.store(now_ms + wait_ms, std::memory_order_relaxed);
        claimed->resp = BerNode{};
        claimed->state.store(kSlotWaiting, std::memory_order_seq_cst);

        auto cancel_slot = [&]() {
            uint32_t expected = kSlotWaiting;
            if (!claimed->state.compare_exchange_strong(
                    expected, kSlotFree, std::memory_order_acq_rel
                )) {
                uint32_t st = claimed->state.load(std::memory_order_acquire);
                while (st == kSlotDelivering) {
                    /* non-blocking spin */
                    st = claimed->state.load(std::memory_order_acquire);
                }
                claimed->resp = BerNode{};
                claimed->state.store(kSlotFree, std::memory_order_release);
            }
        };

        if (!m_connected.load(std::memory_order_seq_cst)) {
            cancel_slot();
            err_out = "Conexao MMS encerrada";
            return false;
        }

        if (!m_conn->send_mms_pdu(req_pdu)) {
            cancel_slot();
            err_out = "Falha ao enviar PDU MMS";
            return false;
        }

        // Passive wait via C++20 std::atomic<uint32_t>::wait (zero polling)
        uint32_t st = claimed->state.load(std::memory_order_acquire);
        while (st == kSlotWaiting || st == kSlotDelivering) {
            /* non-blocking spin */
            st = claimed->state.load(std::memory_order_acquire);
        }

        if (st != kSlotReady) {
            claimed->resp = BerNode{};
            claimed->state.store(kSlotFree, std::memory_order_release);
            err_out = (st == kSlotTimedOut
                       && m_connected.load(std::memory_order_acquire))
                          ? "Timeout aguardando resposta MMS"
                          : "Conexao MMS encerrada";
            return false;
        }

        resp_out      = std::move(claimed->resp);
        claimed->resp = BerNode{};
        claimed->state.store(kSlotFree, std::memory_order_release);

        if (resp_out.tag == 2) {
            std::string detail = "Confirmed-ErrorPDU retornado pelo servidor";
            if (const auto* se = resp_out.find_context(2)) {
                if (const auto* msg = se->find_context(2)) {
                    detail = decode_string(msg->value);
                }
            }
            err_out = detail;
            return false;
        }
        return true;
    }

    bool MmsClient::identify(ClientIdentifyInfo& out, std::string& err_out) {
        uint32_t inv = m_next_invoke.fetch_add(1);
        BerNode resp;
        if (!send_and_wait(inv, build_identify_request(inv), resp, err_out))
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

    bool MmsClient::get_name_list(
        std::vector<std::string>& out,
        std::string& err_out,
        std::string_view domain_filter
    ) {
        out.clear();
        uint32_t inv = m_next_invoke.fetch_add(1);
        BerNode resp;
        if (!send_and_wait(
                inv, build_get_name_list_request(inv, domain_filter), resp,
                err_out
            ))
            return false;
        if (resp.children.size() < 2) return true;
        const auto& gnl = resp.children[1];
        if (const auto* list = gnl.find_context(0)) {
            for (const auto& item : list->children) {
                out.push_back(decode_string(item.value));
            }
        }
        return true;
    }

    namespace
    {
        nlohmann::json describe_type_spec(const BerNode& ts) {
            if (ts.cls != TagClass::Context) return "null";
            switch (ts.tag) {
                case 1: {
                    uint64_t cnt        = 0;
                    nlohmann::json elem = "null";
                    if (const auto* n = ts.find_context(1))
                        decode_uint64(n->value, cnt);
                    if (const auto* et = ts.find_context(2);
                        et && !et->children.empty()) {
                        elem = describe_type_spec(et->children[0]);
                    }
                    return {
                        {"type", "array"},
                        {"size", cnt},
                        {"element", std::move(elem)}
                    };
                }
                case 2: {
                    nlohmann::json fields = nlohmann::json::array();
                    if (const auto* comps = ts.find_context(1)) {
                        for (const auto& c : comps->children) {
                            std::string cname;
                            if (const auto* n = c.find_context(0))
                                cname = decode_string(n->value);
                            if (const auto* t = c.find_context(1);
                                t && !t->children.empty()) {
                                fields.push_back(
                                    {{"name", cname},
                                     {"schema",
                                      describe_type_spec(t->children[0])}}
                                );
                            }
                        }
                    }
                    return {{"type", "node"}, {"fields", std::move(fields)}};
                }
                case 3:
                    return "bool";
                case 4:
                    return "bitstring";
                case 5: {
                    int64_t bits = 32;
                    decode_int64(ts.value, bits);
                    return "int" + std::to_string(bits);
                }
                case 6: {
                    int64_t bits = 32;
                    decode_int64(ts.value, bits);
                    return "uint" + std::to_string(bits);
                }
                case 7: {
                    int64_t bits = 32;
                    if (!ts.children.empty())
                        decode_int64(ts.children[0].value, bits);
                    return bits >= 64 ? "double" : "float";
                }
                case 9:
                    return "octetstring";
                case 10:
                    return "visiblestring";
                case 11:
                    return "gentime";
                case 16:
                    return "utf8string";
                case 17:
                    return "utctime";
                default:
                    return "unknown";
            }
        }

        bool encode_json_with_schema(
            const nlohmann::json& schema,
            const nlohmann::json& jval,
            std::vector<uint8_t>& out,
            std::string& err_out
        ) {
            if (schema.is_string()) {
                VarType vt = VarType::Utf8String;
                if (!parse_var_type(schema.get<std::string>(), vt)) {
                    err_out = "Tipo remoto desconhecido: "
                              + schema.get<std::string>();
                    return false;
                }
                std::string text;
                if (jval.is_string())
                    text = jval.get<std::string>();
                else if (jval.is_boolean())
                    text = jval.get<bool>() ? "true" : "false";
                else if (jval.is_null())
                    text = "";
                else
                    text = jval.dump();

                MmsValue mv;
                if (!parse_value_for_type(vt, text, mv, err_out)) return false;
                VmdStore::encode_mms_scalar(mv, out);
                return true;
            }
            if (!schema.is_object() || !schema.contains("type")) {
                err_out = "Schema remoto invalido";
                return false;
            }
            std::string kind = schema["type"].get<std::string>();
            if (kind == "array") {
                if (!jval.is_array()) {
                    err_out =
                        "Valor para tipo ARRAY deve ser um array JSON [...]";
                    return false;
                }
                std::vector<uint8_t> body;
                for (const auto& item : jval) {
                    if (!encode_json_with_schema(
                            schema["element"], item, body, err_out
                        ))
                        return false;
                }
                append_tlv(out, TagClass::Context, true, 1, body);  // array [1]
                return true;
            }
            if (kind == "node") {
                const auto& fields = schema["fields"];
                if (!fields.is_array()) {
                    err_out = "Schema SEQUENCE sem lista ordenada de campos";
                    return false;
                }
                std::vector<uint8_t> body;
                if (jval.is_object()) {
                    for (const auto& f : fields) {
                        std::string fname = f["name"].get<std::string>();
                        if (!jval.contains(fname)) {
                            err_out =
                                "Campo obrigatorio ausente no JSON de "
                                "SEQUENCE: '"
                                + fname + "'";
                            return false;
                        }
                        if (!encode_json_with_schema(
                                f["schema"], jval[fname], body, err_out
                            ))
                            return false;
                    }
                }
                else if (jval.is_array()) {
                    if (jval.size() != fields.size()) {
                        err_out = "Numero de elementos JSON ("
                                  + std::to_string(jval.size())
                                  + ") difere dos campos da SEQUENCE ("
                                  + std::to_string(fields.size()) + ")";
                        return false;
                    }
                    for (size_t i = 0; i < fields.size(); ++i) {
                        if (!encode_json_with_schema(
                                fields[i]["schema"], jval[i], body, err_out
                            ))
                            return false;
                    }
                }
                else {
                    err_out =
                        "Valor para tipo SEQUENCE deve ser objeto JSON {...} "
                        "ou array posicional [...]";
                    return false;
                }
                append_tlv(
                    out, TagClass::Context, true, 2, body
                );  // structure [2]
                return true;
            }
            err_out = "Tipo de schema desconhecido: " + kind;
            return false;
        }
    }  // namespace

    bool MmsClient::get_var_attrs(
        std::string_view path, nlohmann::json& out, std::string& err_out
    ) {
        uint32_t inv = m_next_invoke.fetch_add(1);
        BerNode resp;
        if (!send_and_wait(
                inv, build_get_var_attrs_request(inv, path), resp, err_out
            ))
            return false;
        if (resp.children.size() < 2) {
            err_out = "GetVariableAccessAttributesResponse invalida";
            return false;
        }
        const auto& gva = resp.children[1];
        const auto* td  = gva.find_context(2);
        if (!td || td->children.empty()) {
            err_out = "TypeDescription ausente";
            return false;
        }
        out = {
            {"path", std::string(path)},
            {"schema", describe_type_spec(td->children[0])}
        };
        return true;
    }

    bool MmsClient::read_vars(
        const std::vector<std::string>& paths,
        nlohmann::json& values_out,
        std::string& err_out
    ) {
        uint32_t inv = m_next_invoke.fetch_add(1);
        BerNode resp;
        if (!send_and_wait(inv, build_read_request(inv, paths), resp, err_out))
            return false;
        if (resp.children.size() < 2) {
            err_out = "ReadResponse invalida";
            return false;
        }
        const auto& rr  = resp.children[1];
        const auto* lst = rr.find_context(1);
        if (!lst) {
            err_out = "listOfAccessResult ausente";
            return false;
        }
        values_out = nlohmann::json::object();
        for (size_t i = 0; i < paths.size() && i < lst->children.size(); ++i) {
            const auto& item = lst->children[i];
            if (item.cls == TagClass::Context && item.tag == 0) {
                err_out = "Variavel '" + paths[i]
                          + "' nao existe ou acesso negado no servidor";
                return false;
            }
            nlohmann::json v;
            VmdStore::decode_mms_data_to_json(item, v);
            values_out[paths[i]] = std::move(v);
        }
        return true;
    }

    bool MmsClient::infer_and_encode_value(
        std::string_view path,
        std::string_view value_text,
        std::vector<uint8_t>& ber_out,
        std::string& err_out
    ) {
        // Query server for variable type so we encode the exact expected MMS Data BER tag!
        nlohmann::json attrs;
        if (!get_var_attrs(path, attrs, err_out)) return false;
        ber_out.clear();
        if (attrs["schema"].is_string()) {
            VarType vt = VarType::Utf8String;
            if (!parse_var_type(attrs["schema"].get<std::string>(), vt)) {
                err_out =
                    "Tipo remoto desconhecido para '" + std::string(path) + "'";
                return false;
            }
            MmsValue mv;
            if (!parse_value_for_type(vt, value_text, mv, err_out))
                return false;
            VmdStore::encode_mms_scalar(mv, ber_out);
            return true;
        }
        // Composite SEQUENCE or ARRAY: parse JSON value and encode recursively as BER 0xA2 / 0xA1
        nlohmann::json jval;
        std::string perr;
        if (!VmdStore::parse_composite_json(value_text, jval, perr)) {
            err_out = "JSON invalido para escrita composta em '"
                      + std::string(path) + "': " + perr;
            return false;
        }
        return encode_json_with_schema(attrs["schema"], jval, ber_out, err_out);
    }

    bool MmsClient::write_var_text(
        std::string_view path, std::string_view value_text, std::string& err_out
    ) {
        std::vector<uint8_t> ber_val;
        if (!infer_and_encode_value(path, value_text, ber_val, err_out))
            return false;

        uint32_t inv = m_next_invoke.fetch_add(1);
        BerNode resp;
        if (!send_and_wait(
                inv, build_write_request(inv, {{std::string(path), ber_val}}),
                resp, err_out, 30000
            )) {
            return false;
        }
        if (resp.children.size() < 2 || resp.children[1].children.empty()) {
            err_out = "WriteResponse invalida";
            return false;
        }
        const auto& r0 = resp.children[1].children[0];
        if (r0.cls == TagClass::Context && r0.tag == 1)
            return true;  // success [1] NULL
        err_out =
            "Escrita recusada pelo servidor para '" + std::string(path) + "'";
        return false;
    }

    bool MmsClient::configure_report(
        std::string_view path,
        bool stop,
        uint32_t buf_tm_ms,
        std::string& err_out
    ) {
        std::vector<std::pair<std::string, std::vector<uint8_t>>> writes;
        if (!stop && buf_tm_ms >= 2u) {
            std::vector<uint8_t> b;
            append_uint(b, buf_tm_ms, TagClass::Context, 6);
            writes.push_back({std::string(path) + ".RP.BufTm", std::move(b)});
        }
        {
            std::vector<uint8_t> b;
            append_bool(b, !stop, TagClass::Context, 3);
            writes.push_back({std::string(path) + ".RP.RptEna", std::move(b)});
        }

        uint32_t inv = m_next_invoke.fetch_add(1);
        BerNode resp;
        if (!send_and_wait(
                inv, build_write_request(inv, writes), resp, err_out
            ))
            return false;
        if (resp.children.size() < 2 || resp.children[1].children.empty()) {
            err_out = "WriteResponse (Report) invalida";
            return false;
        }
        for (const auto& r : resp.children[1].children) {
            if (r.cls == TagClass::Context && r.tag == 0) {
                int64_t code = 0;
                decode_int64(r.value, code);
                if (code == 3) {
                    err_out = "Variavel '" + std::string(path)
                            + "' esta com report=none no servidor; informe um intervalo > 1ms (ex: "
                            + std::string(path) + ":200ms)";
                }
                else if (code == 10) {
                    err_out = "Variavel '" + std::string(path)
                              + "' nao encontrada no servidor";
                }
                else {
                    err_out = "Falha ao configurar report para '"
                              + std::string(path) + "' (codigo "
                              + std::to_string(code) + ")";
                }
                return false;
            }
        }
        return true;
    }

    bool MmsClient::file_directory(
        std::vector<MmsFileEntry>& out,
        std::string& err_out,
        std::string_view filter
    ) {
        out.clear();
        uint32_t inv = m_next_invoke.fetch_add(1);
        BerNode resp;
        if (!send_and_wait(
                inv, build_file_directory_request(inv, filter), resp, err_out,
                15000
            ))
            return false;
        if (resp.children.size() < 2) return true;
        const auto& fdr = resp.children[1];
        if (const auto* list = fdr.find_context(0)) {
            for (const auto& entry : list->children) {
                MmsFileEntry fe;
                if (const auto* fn = entry.find_context(0)) {
                    for (const auto& s : fn->children)
                        fe.name += decode_string(s.value);
                    if (fe.name.empty() && !fn->value.empty())
                        fe.name = decode_string(fn->value);
                }
                if (const auto* attrs = entry.find_context(1)) {
                    if (const auto* sz = attrs->find_context(0))
                        decode_uint64(sz->value, fe.size);
                    if (const auto* lm = attrs->find_context(1))
                        fe.last_modified = decode_string(lm->value);
                }
                if (!fe.name.empty()) out.push_back(std::move(fe));
            }
        }
        return true;
    }

    bool MmsClient::download_file(
        std::string_view remote_name,
        const std::string& local_path,
        uint64_t& bytes_out,
        std::string& err_out
    ) {
        bytes_out = 0;
        // 1. FileOpen [72]
        uint32_t inv_open = m_next_invoke.fetch_add(1);
        BerNode open_resp;
        if (!send_and_wait(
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
        if (const auto* fid = open_resp.children[1].find_context(0)) {
            decode_int64(fid->value, frsm64);
        }
        int32_t frsm_id = (int32_t)(frsm64);

        std::error_code ec;
        auto lp = std::filesystem::path(local_path);
        if (lp.has_parent_path())
            std::filesystem::create_directories(lp.parent_path(), ec);
        std::ofstream fout(lp, std::ios::binary | std::ios::trunc);
        if (!fout) {
            uint32_t inv_c = m_next_invoke.fetch_add(1);
            BerNode ign;
            std::string ierr;
            send_and_wait(
                inv_c, build_file_close_request(inv_c, frsm_id), ign, ierr, 3000
            );
            err_out = "Nao foi possivel criar arquivo local: " + local_path;
            return false;
        }

        // 2. Loop FileRead [73] until moreFollows == false
        bool ok = true;
        while (true) {
            uint32_t inv_r = m_next_invoke.fetch_add(1);
            BerNode rresp;
            if (!send_and_wait(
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
            }
            bool more = true;
            if (const auto* mf = frr.find_context(1))
                decode_bool(mf->value, more);
            if (!more) break;
        }
        fout.flush();
        fout.close();

        // 3. FileClose [74]
        uint32_t inv_c = m_next_invoke.fetch_add(1);
        BerNode cresp;
        std::string cerr;
        send_and_wait(
            inv_c, build_file_close_request(inv_c, frsm_id), cresp, cerr, 5000
        );
        return ok;
    }

    bool MmsClient::upload_file(
        const std::string& local_path,
        std::string_view remote_name,
        uint64_t& bytes_out,
        std::string& err_out
    ) {
        bytes_out = 0;
        std::ifstream fin(local_path, std::ios::binary | std::ios::ate);
        if (!fin) {
            err_out = "Nao foi possivel abrir arquivo local: " + local_path;
            return false;
        }
        const std::streampos pos = fin.tellg();
        if (pos < 0) {
            err_out = "Falha ao determinar tamanho do arquivo local: " + local_path;
            return false;
        }
        uint64_t total_sz = (uint64_t)pos;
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
                fin.read((char*)(buf.data()), (std::streamsize)(to_read));
                to_read = (size_t)(fin.gcount());
                if (to_read == 0u) {
                    err_out = "Leitura interrompida antes do fim do arquivo: "
                              + local_path;
                    return false;
                }
            }
            bool more    = (offset + to_read < total_sz);
            uint32_t inv = m_next_invoke.fetch_add(1);
            BerNode resp;
            if (!send_and_wait(
                    inv,
                    build_obtain_file_chunk_request(
                        inv, remote_name, offset, buf.data(), to_read, more
                    ),
                    resp,
                    err_out,
                    30000
                )) {
                return false;
            }
            offset += to_read;
            bytes_out = offset;
        } while (offset < total_sz);

        return true;
    }

    bool
    MmsClient::delete_file(std::string_view remote_name, std::string& err_out) {
        uint32_t inv = m_next_invoke.fetch_add(1);
        BerNode resp;
        return send_and_wait(
            inv, build_file_delete_request(inv, remote_name), resp, err_out,
            15000
        );
    }

    bool MmsClient::read_var_to_file(
        std::string_view var_path,
        const std::string& local_path,
        uint64_t& bytes_out,
        std::string& err_out
    ) {
        bytes_out    = 0;
        uint32_t inv = m_next_invoke.fetch_add(1);
        BerNode resp;
        if (!send_and_wait(
                inv, build_read_request(inv, {std::string(var_path)}), resp,
                err_out, 30000
            ))
            return false;
        if (resp.children.size() < 2) {
            err_out = "ReadResponse invalida";
            return false;
        }
        const auto* lst = resp.children[1].find_context(1);
        if (!lst || lst->children.empty()) {
            err_out = "listOfAccessResult ausente";
            return false;
        }
        const auto& item = lst->children[0];
        if (item.cls == TagClass::Context && item.tag == 0) {
            err_out = "Variavel '" + std::string(var_path)
                      + "' nao encontrada no servidor";
            return false;
        }
        std::error_code ec;
        auto lp = std::filesystem::path(local_path);
        if (lp.has_parent_path())
            std::filesystem::create_directories(lp.parent_path(), ec);
        std::ofstream fout(lp, std::ios::binary | std::ios::trunc);
        if (!fout) {
            err_out = "Nao foi possivel criar arquivo local: " + local_path;
            return false;
        }
        if (!item.value.empty()) {
            fout.write(
                (const char*)(item.value.data()),
                (std::streamsize)(item.value.size())
            );
            bytes_out = item.value.size();
        }
        return true;
    }
}  // namespace erim::mms
