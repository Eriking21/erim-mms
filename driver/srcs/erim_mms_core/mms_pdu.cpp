#include "mms_pdu.hpp"

#include <algorithm>

namespace erim::mms
{
    using namespace erim::ber;

    void encode_object_name(
        std::vector<uint8_t>& out, std::string_view dotted_path
    ) {
        auto dot = dotted_path.find('.');
        if (dot == std::string_view::npos) {
            // vmd-specific [0] IMPLICIT Identifier
            append_string(out, dotted_path, TagClass::Context, 0);
            return;
        }
        // domain-specific [1] IMPLICIT SEQUENCE { domainId, itemId } (IEC 61850 uses '$' inside itemId)
        std::string_view domain = dotted_path.substr(0, dot);
        std::string item(dotted_path.substr(dot + 1));
        std::replace(item.begin(), item.end(), '.', '$');

        std::vector<uint8_t> body;
        append_string(
            body, domain, TagClass::Universal, UniversalTag::VisibleString
        );
        append_string(
            body, item, TagClass::Universal, UniversalTag::VisibleString
        );
        append_tlv(out, TagClass::Context, true, 1, body);
    }

    std::string decode_object_name(const BerNode& obj_name_node) {
        if (obj_name_node.cls == TagClass::Context && obj_name_node.tag == 0) {
            return decode_string(obj_name_node.value);
        }
        if (obj_name_node.cls == TagClass::Context && obj_name_node.tag == 1
            && obj_name_node.children.size() >= 2) {
            std::string domain = decode_string(obj_name_node.children[0].value);
            std::string item   = decode_string(obj_name_node.children[1].value);
            std::replace(item.begin(), item.end(), '$', '.');
            return domain + "." + item;
        }
        return {};
    }

    namespace
    {
        std::vector<uint8_t>
        build_init_common(uint32_t outer_tag, const InitiateParams& p) {
            std::vector<uint8_t> detail;
            append_int(detail, p.version, TagClass::Context, 0);
            // ParameterCBB (11 bits: str1, str2, vnam, valt, vadr, vsca, tpy, vlis, real, cei)
            std::vector<bool> param_cbb = {true,  true,  true,  true,
                                           false, false, false, true,
                                           false, false, false};
            append_bitstring(detail, param_cbb, TagClass::Context, 1);
            // ServicesSupportedCalling/Called (85 bits — enable GetNameList, Identify, Read, Write, GetVarAttrs, InformationReport, Conclude)
            std::vector<bool> svcs(85, false);
            svcs[1]  = true;  // getNameList
            svcs[2]  = true;  // identify
            svcs[4]  = true;  // read
            svcs[5]  = true;  // write
            svcs[6]  = true;  // getVariableAccessAttributes
            svcs[46] = true;  // obtainFile
            svcs[72] = true;  // fileOpen
            svcs[73] = true;  // fileRead
            svcs[74] = true;  // fileClose
            svcs[76] = true;  // fileDelete
            svcs[77] = true;  // fileDirectory
            svcs[79] = true;  // informationReport
            svcs[82] = true;  // conclude
            append_bitstring(detail, svcs, TagClass::Context, 2);

            std::vector<uint8_t> body;
            append_int(body, p.local_detail, TagClass::Context, 0);
            append_int(body, p.max_calling, TagClass::Context, 1);
            append_int(body, p.max_called, TagClass::Context, 2);
            append_int(body, p.nest_level, TagClass::Context, 3);
            append_tlv(body, TagClass::Context, true, 4, detail);

            std::vector<uint8_t> pdu;
            append_tlv(pdu, TagClass::Context, true, outer_tag, body);
            return pdu;
        }

        bool parse_init_common(
            const std::vector<uint8_t>& pdu,
            uint32_t expected_tag,
            InitiateParams& out
        ) {
            size_t off = 0;
            BerNode root;
            if (!decode_tlv(pdu.data(), pdu.size(), off, root)) return false;
            if (root.cls != TagClass::Context || root.tag != expected_tag)
                return false;
            int64_t tmp = 0;
            if (const auto* n = root.find_context(0);
                n && decode_int64(n->value, tmp) && tmp > 0)
                out.local_detail = (uint32_t)(tmp);
            if (const auto* n = root.find_context(1);
                n && decode_int64(n->value, tmp) && tmp > 0)
                out.max_calling = (uint16_t)(tmp);
            if (const auto* n = root.find_context(2);
                n && decode_int64(n->value, tmp) && tmp > 0)
                out.max_called = (uint16_t)(tmp);
            if (const auto* n = root.find_context(3);
                n && decode_int64(n->value, tmp) && tmp > 0)
                out.nest_level = (uint8_t)(tmp);
            if (const auto* det = root.find_context(4)) {
                if (const auto* v = det->find_context(0);
                    v && decode_int64(v->value, tmp))
                    out.version = (uint16_t)(tmp);
            }
            return true;
        }

        std::vector<uint8_t> wrap_confirmed(
            uint32_t pdu_tag,
            uint32_t invoke_id,
            uint32_t svc_tag,
            bool svc_constructed,
            const std::vector<uint8_t>& svc_body
        ) {
            std::vector<uint8_t> body;
            append_uint(body, invoke_id);
            append_tlv(
                body, TagClass::Context, svc_constructed, svc_tag, svc_body
            );
            std::vector<uint8_t> pdu;
            append_tlv(pdu, TagClass::Context, true, pdu_tag, body);
            return pdu;
        }

        std::vector<uint8_t>
        build_var_access_spec(const std::vector<std::string>& paths) {
            std::vector<uint8_t> list_of_var;
            for (const auto& p : paths) {
                std::vector<uint8_t> obj_name;
                encode_object_name(obj_name, p);
                std::vector<uint8_t> var_spec;
                append_tlv(
                    var_spec, TagClass::Context, true, 0, obj_name
                );  // name [0] ObjectName
                std::vector<uint8_t> item_seq;
                append_tlv(
                    item_seq,
                    TagClass::Universal,
                    true,
                    UniversalTag::Sequence,
                    var_spec
                );
                list_of_var.insert(
                    list_of_var.end(), item_seq.begin(), item_seq.end()
                );
            }
            std::vector<uint8_t> vas;
            append_tlv(
                vas, TagClass::Context, true, 0, list_of_var
            );  // listOfVariable [0]
            return vas;
        }
    }  // namespace

    std::vector<uint8_t> build_initiate_request(const InitiateParams& p) {
        return build_init_common(8, p);
    }
    bool parse_initiate_request(
        const std::vector<uint8_t>& pdu, InitiateParams& out
    ) {
        return parse_init_common(pdu, 8, out);
    }
    std::vector<uint8_t> build_initiate_response(const InitiateParams& p) {
        return build_init_common(9, p);
    }
    bool parse_initiate_response(
        const std::vector<uint8_t>& pdu, InitiateParams& out
    ) {
        return parse_init_common(pdu, 9, out);
    }

    std::vector<uint8_t> build_conclude_request() {
        std::vector<uint8_t> out;
        append_null(out, TagClass::Context, 11);
        return out;
    }

    std::vector<uint8_t> build_conclude_response() {
        std::vector<uint8_t> out;
        append_null(out, TagClass::Context, 12);
        return out;
    }

    std::vector<uint8_t> build_identify_request(uint32_t invoke_id) {
        return wrap_confirmed(0, invoke_id, 82, false, {});
    }

    std::vector<uint8_t> build_get_name_list_request(
        uint32_t invoke_id, std::string_view domain_filter
    ) {
        std::vector<uint8_t> req;
        // objectClass [0] -> basicObjectClass [0] = 0 (namedVariable)
        std::vector<uint8_t> ocls;
        append_int(ocls, 0, TagClass::Context, 0);
        append_tlv(req, TagClass::Context, true, 0, ocls);

        // objectScope [1] -> vmdSpecific [0] NULL OR domainSpecific [1] Identifier
        std::vector<uint8_t> scope;
        if (domain_filter.empty()) {
            append_null(scope, TagClass::Context, 0);
        }
        else {
            append_string(scope, domain_filter, TagClass::Context, 1);
        }
        append_tlv(req, TagClass::Context, true, 1, scope);
        return wrap_confirmed(0, invoke_id, 1, true, req);
    }

    std::vector<uint8_t> build_get_var_attrs_request(
        uint32_t invoke_id, std::string_view dotted_path
    ) {
        std::vector<uint8_t> obj_name;
        encode_object_name(obj_name, dotted_path);
        std::vector<uint8_t> req;
        append_tlv(
            req, TagClass::Context, true, 0, obj_name
        );  // name [0] ObjectName
        return wrap_confirmed(0, invoke_id, 6, true, req);
    }

    std::vector<uint8_t> build_read_request(
        uint32_t invoke_id, const std::vector<std::string>& paths
    ) {
        std::vector<uint8_t> req;
        append_bool(
            req, true, TagClass::Context, 0
        );  // specificationWithResult = true
        auto vas = build_var_access_spec(paths);
        append_tlv(
            req, TagClass::Context, true, 1, vas
        );  // variableAccessSpecification [1]
        return wrap_confirmed(0, invoke_id, 4, true, req);
    }

    std::vector<uint8_t> build_write_request(
        uint32_t invoke_id,
        const std::vector<std::pair<std::string, std::vector<uint8_t>>>&
            path_and_ber_data
    ) {
        std::vector<std::string> paths;
        std::vector<uint8_t> list_of_data;
        for (const auto& [p, d] : path_and_ber_data) {
            paths.push_back(p);
            list_of_data.insert(list_of_data.end(), d.begin(), d.end());
        }
        std::vector<uint8_t> req = build_var_access_spec(paths);
        append_tlv(
            req, TagClass::Context, true, 0, list_of_data
        );  // listOfData [0] IMPLICIT SEQUENCE OF Data
        return wrap_confirmed(0, invoke_id, 5, true, req);
    }

    std::vector<uint8_t> build_confirmed_error(
        uint32_t invoke_id,
        int32_t error_class,
        int32_t error_code,
        std::string_view msg
    ) {
        std::vector<uint8_t> err_cls;
        append_int(
            err_cls, error_code, TagClass::Context, (uint32_t)(error_class)
        );
        std::vector<uint8_t> svc_err;
        append_tlv(svc_err, TagClass::Context, true, 0, err_cls);
        if (!msg.empty()) append_string(svc_err, msg, TagClass::Context, 2);

        std::vector<uint8_t> body;
        append_uint(body, invoke_id, TagClass::Context, 0);
        append_tlv(body, TagClass::Context, true, 2, svc_err);

        std::vector<uint8_t> pdu;
        append_tlv(
            pdu, TagClass::Context, true, 2, body
        );  // Confirmed-ErrorPDU [2]
        return pdu;
    }

    std::vector<uint8_t> build_identify_response(
        uint32_t invoke_id,
        std::string_view vendor,
        std::string_view model,
        std::string_view rev
    ) {
        std::vector<uint8_t> resp;
        append_string(resp, vendor, TagClass::Context, 0);
        append_string(resp, model, TagClass::Context, 1);
        append_string(resp, rev, TagClass::Context, 2);
        return wrap_confirmed(1, invoke_id, 82, true, resp);
    }

    std::vector<uint8_t> build_get_name_list_response(
        uint32_t invoke_id, const std::vector<std::string>& names
    ) {
        std::vector<uint8_t> id_list;
        for (const auto& name : names) {
            append_string(
                id_list, name, TagClass::Universal, UniversalTag::VisibleString
            );
        }
        std::vector<uint8_t> resp;
        append_tlv(
            resp, TagClass::Context, true, 0, id_list
        );  // listOfIdentifier [0]
        append_bool(
            resp, false, TagClass::Context, 1
        );  // moreFollows [1] = false
        return wrap_confirmed(1, invoke_id, 1, true, resp);
    }

    std::vector<uint8_t> build_get_var_attrs_response(
        uint32_t invoke_id, const std::vector<uint8_t>& type_spec_ber
    ) {
        std::vector<uint8_t> resp;
        append_bool(resp, true, TagClass::Context, 0);  // mmsDeletable = true
        append_tlv(
            resp, TagClass::Context, true, 2, type_spec_ber
        );  // typeDescription [2]
        return wrap_confirmed(1, invoke_id, 6, true, resp);
    }

    std::vector<uint8_t> build_read_response(
        uint32_t invoke_id,
        const std::vector<std::pair<bool, std::vector<uint8_t>>>& results
    ) {
        std::vector<uint8_t> list_of_res;
        for (const auto& [ok, ber_data] : results) {
            if (ok) {
                // AccessResult ::= CHOICE { failure [0] DataAccessError, success Data }
                list_of_res.insert(
                    list_of_res.end(), ber_data.begin(), ber_data.end()
                );
            }
            else {
                append_int(
                    list_of_res, 10, TagClass::Context, 0
                );  // 10 = object-non-existent
            }
        }
        std::vector<uint8_t> resp;
        append_tlv(
            resp, TagClass::Context, true, 1, list_of_res
        );  // listOfAccessResult [1]
        return wrap_confirmed(1, invoke_id, 4, true, resp);
    }

    std::vector<uint8_t> build_write_response(
        uint32_t invoke_id, const std::vector<int32_t>& results
    ) {
        std::vector<uint8_t> resp;
        for (int32_t rc : results) {
            if (rc < 0) {
                append_null(
                    resp, TagClass::Context, 1
                );  // success [1] IMPLICIT NULL
            }
            else {
                append_int(
                    resp, rc, TagClass::Context, 0
                );  // failure [0] IMPLICIT DataAccessError
            }
        }
        return wrap_confirmed(1, invoke_id, 5, true, resp);
    }

    std::vector<uint8_t>
    build_information_report(const std::vector<ReportItem>& items) {
        std::vector<std::string> paths;
        std::vector<uint8_t> list_of_res;
        for (const auto& it : items) {
            paths.push_back(it.path);
            list_of_res.insert(
                list_of_res.end(), it.data_ber.begin(), it.data_ber.end()
            );
        }
        // InformationReport ::= SEQUENCE { variableAccessSpecification [0], listOfAccessResult [1] }
        auto vas = build_var_access_spec(paths);
        std::vector<uint8_t> ir_body;
        append_tlv(ir_body, TagClass::Context, true, 0, vas);
        append_tlv(ir_body, TagClass::Context, true, 1, list_of_res);

        // Unconfirmed-PDU ::= [3] IMPLICIT SEQUENCE { service CHOICE { informationReport [0] } }
        std::vector<uint8_t> unconf_body;
        append_tlv(unconf_body, TagClass::Context, true, 0, ir_body);
        std::vector<uint8_t> pdu;
        append_tlv(pdu, TagClass::Context, true, 3, unconf_body);
        return pdu;
    }

    bool parse_information_report(
        const BerNode& unconfirmed_pdu,
        std::vector<std::pair<std::string, BerNode>>& items_out
    ) {
        items_out.clear();
        if (unconfirmed_pdu.cls != TagClass::Context
            || unconfirmed_pdu.tag != 3)
            return false;
        const auto* ir = unconfirmed_pdu.find_context(0);
        if (!ir) return false;

        std::vector<std::string> names;
        if (const auto* vas_wrap = ir->find_context(0)) {
            const auto* list_var = vas_wrap->find_context(0);
            if (list_var) {
                for (const auto& seq : list_var->children) {
                    if (const auto* name_wrap = seq.find_context(0);
                        name_wrap && !name_wrap->children.empty()) {
                        names.push_back(
                            decode_object_name(name_wrap->children[0])
                        );
                    }
                }
            }
        }
        const auto* list_res = ir->find_context(1);
        if (!list_res) return false;

        for (size_t i = 0; i < list_res->children.size(); ++i) {
            std::string nm =
                (i < names.size()) ? names[i] : ("var" + std::to_string(i));
            items_out.push_back({std::move(nm), list_res->children[i]});
        }
        return true;
    }

    // ==================== ISO 9506-2 File Transfer PDUs ====================
    std::vector<uint8_t>
    build_file_directory_request(uint32_t invoke_id, std::string_view spec) {
        std::vector<uint8_t> req;
        if (!spec.empty()) {
            std::vector<uint8_t> fn;
            append_string(
                fn, spec, TagClass::Universal, UniversalTag::VisibleString
            );
            append_tlv(
                req, TagClass::Context, true, 0, fn
            );  // fileSpecification [0] IMPLICIT FileName
        }
        return wrap_confirmed(0, invoke_id, 77, true, req);
    }

    std::vector<uint8_t> build_file_directory_response(
        uint32_t invoke_id,
        const std::vector<MmsFileEntry>& entries,
        bool more_follows
    ) {
        std::vector<uint8_t> list_entries;
        for (const auto& e : entries) {
            std::vector<uint8_t> fn;
            append_string(
                fn, e.name, TagClass::Universal, UniversalTag::VisibleString
            );

            std::vector<uint8_t> attrs;
            append_uint(
                attrs, e.size, TagClass::Context, 0
            );  // sizeOfFile [0] Unsigned32/64
            if (!e.last_modified.empty()) {
                append_string(
                    attrs, e.last_modified, TagClass::Context, 1
                );  // lastModified [1] GeneralizedTime
            }

            std::vector<uint8_t> entry_body;
            append_tlv(entry_body, TagClass::Context, true, 0, fn);
            append_tlv(entry_body, TagClass::Context, true, 1, attrs);
            append_tlv(
                list_entries,
                TagClass::Universal,
                true,
                UniversalTag::Sequence,
                entry_body
            );
        }

        std::vector<uint8_t> resp;
        append_tlv(
            resp, TagClass::Context, true, 0, list_entries
        );  // listOfDirectoryEntry [0]
        append_bool(
            resp, more_follows, TagClass::Context, 1
        );  // moreFollows [1]
        return wrap_confirmed(1, invoke_id, 77, true, resp);
    }

    std::vector<uint8_t> build_file_open_request(
        uint32_t invoke_id, std::string_view file_name, uint32_t initial_pos
    ) {
        std::vector<uint8_t> fn;
        append_string(
            fn, file_name, TagClass::Universal, UniversalTag::VisibleString
        );
        std::vector<uint8_t> req;
        append_tlv(
            req, TagClass::Context, true, 0, fn
        );  // fileName [0] IMPLICIT FileName
        append_uint(
            req, initial_pos, TagClass::Context, 1
        );  // initialPosition [1] IMPLICIT Unsigned32
        return wrap_confirmed(0, invoke_id, 72, true, req);
    }

    std::vector<uint8_t> build_file_open_response(
        uint32_t invoke_id,
        int32_t frsm_id,
        uint64_t file_size,
        std::string_view last_modified
    ) {
        std::vector<uint8_t> attrs;
        append_uint(attrs, file_size, TagClass::Context, 0);
        if (!last_modified.empty()) {
            append_string(attrs, last_modified, TagClass::Context, 1);
        }
        std::vector<uint8_t> resp;
        append_int(
            resp, frsm_id, TagClass::Context, 0
        );  // frsmID [0] IMPLICIT Integer32
        append_tlv(
            resp, TagClass::Context, true, 1, attrs
        );  // fileAttributes [1]
        return wrap_confirmed(1, invoke_id, 72, true, resp);
    }

    std::vector<uint8_t>
    build_file_read_request(uint32_t invoke_id, int32_t frsm_id) {
        std::vector<uint8_t> body;
        append_uint(body, invoke_id);
        append_int(
            body, frsm_id, TagClass::Context, 73
        );  // fileRead [73] IMPLICIT Integer32
        std::vector<uint8_t> pdu;
        append_tlv(pdu, TagClass::Context, true, 0, body);
        return pdu;
    }

    std::vector<uint8_t> build_file_read_response(
        uint32_t invoke_id, const uint8_t* data, size_t len, bool more_follows
    ) {
        std::vector<uint8_t> resp;
        append_tlv(
            resp, TagClass::Context, false, 0, data, len
        );  // fileData [0] IMPLICIT OCTET STRING
        append_bool(
            resp, more_follows, TagClass::Context, 1
        );  // moreFollows [1] IMPLICIT BOOLEAN
        return wrap_confirmed(1, invoke_id, 73, true, resp);
    }

    std::vector<uint8_t>
    build_file_close_request(uint32_t invoke_id, int32_t frsm_id) {
        std::vector<uint8_t> body;
        append_uint(body, invoke_id);
        append_int(
            body, frsm_id, TagClass::Context, 74
        );  // fileClose [74] IMPLICIT Integer32
        std::vector<uint8_t> pdu;
        append_tlv(pdu, TagClass::Context, true, 0, body);
        return pdu;
    }

    std::vector<uint8_t> build_file_close_response(uint32_t invoke_id) {
        return wrap_confirmed(1, invoke_id, 74, false, {});
    }

    std::vector<uint8_t>
    build_file_delete_request(uint32_t invoke_id, std::string_view file_name) {
        std::vector<uint8_t> fn;
        append_string(
            fn, file_name, TagClass::Universal, UniversalTag::VisibleString
        );
        return wrap_confirmed(0, invoke_id, 76, true, fn);
    }

    std::vector<uint8_t> build_file_delete_response(uint32_t invoke_id) {
        return wrap_confirmed(1, invoke_id, 76, false, {});
    }

    std::vector<uint8_t> build_obtain_file_chunk_request(
        uint32_t invoke_id,
        std::string_view remote_name,
        uint64_t offset,
        const uint8_t* data,
        size_t len,
        bool more_follows
    ) {
        std::vector<uint8_t> fn;
        append_string(
            fn, remote_name, TagClass::Universal, UniversalTag::VisibleString
        );

        std::vector<uint8_t> req;
        append_tlv(
            req, TagClass::Context, true, 1, fn
        );  // destinationFile [1] FileName
        append_uint(
            req, offset, TagClass::Context, 2
        );  // offset [2] Unsigned64
        append_tlv(
            req, TagClass::Context, false, 3, data, len
        );  // fileData [3] OCTET STRING
        append_bool(
            req, more_follows, TagClass::Context, 4
        );  // moreFollows [4] BOOLEAN
        return wrap_confirmed(0, invoke_id, 46, true, req);
    }

    std::vector<uint8_t> build_obtain_file_response(uint32_t invoke_id) {
        return wrap_confirmed(1, invoke_id, 46, false, {});
    }
}  // namespace erim::mms
