#pragma once

#include "ber.hpp"
#include "vmd_ast.hpp"

#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace erim::mms
{
    struct InitiateParams {
        uint32_t local_detail{65535};
        uint16_t max_calling{10};
        uint16_t max_called{10};
        uint8_t  nest_level{10};
        uint16_t version{1};
    };

    // Convert dotted path ("SE1.Bay1.Meter.V") <-> ISO 9506 ObjectName (domain-specific or vmd-specific)
    void        encode_object_name(std::vector<uint8_t>& out, std::string_view dotted_path);
    std::string decode_object_name(const erim::ber::BerNode& obj_name_node);

    // Association PDUs (TCC Appendix A)
    std::vector<uint8_t> build_initiate_request(const InitiateParams& p = {});
    bool                 parse_initiate_request(const std::vector<uint8_t>& pdu, InitiateParams& out);
    std::vector<uint8_t> build_initiate_response(const InitiateParams& p = {});
    bool                 parse_initiate_response(const std::vector<uint8_t>& pdu, InitiateParams& out);
    std::vector<uint8_t> build_conclude_request();
    std::vector<uint8_t> build_conclude_response();

    // Confirmed Requests (Client -> Server)
    std::vector<uint8_t> build_identify_request(uint32_t invoke_id);
    std::vector<uint8_t> build_get_name_list_request(uint32_t invoke_id, std::string_view domain_filter = {});
    std::vector<uint8_t> build_get_var_attrs_request(uint32_t invoke_id, std::string_view dotted_path);
    std::vector<uint8_t> build_read_request(uint32_t invoke_id, const std::vector<std::string>& paths);
    std::vector<uint8_t> build_write_request(
        uint32_t                                                    invoke_id,
        const std::vector<std::pair<std::string, std::vector<uint8_t>>>& path_and_ber_data
    );

    // Confirmed Responses & Errors (Server -> Client)
    std::vector<uint8_t> build_confirmed_error(uint32_t invoke_id, int32_t error_class, int32_t error_code, std::string_view msg = {});
    std::vector<uint8_t> build_identify_response(uint32_t invoke_id, std::string_view vendor, std::string_view model, std::string_view rev);
    std::vector<uint8_t> build_get_name_list_response(uint32_t invoke_id, const std::vector<std::string>& names);
    std::vector<uint8_t> build_get_var_attrs_response(uint32_t invoke_id, const std::vector<uint8_t>& type_spec_ber);
    std::vector<uint8_t> build_read_response(
        uint32_t                                                    invoke_id,
        const std::vector<std::pair<bool, std::vector<uint8_t>>>&   results // true=BER Data, false=AccessError(10=object-non-existent)
    );
    std::vector<uint8_t> build_write_response(uint32_t invoke_id, const std::vector<int32_t>& results); // -1 = success, >=0 = error code

    // Unconfirmed InformationReport (Server -> Client, TCC Appendix B)
    struct ReportItem {
        std::string          path;
        std::vector<uint8_t> data_ber;
    };
    std::vector<uint8_t> build_information_report(const std::vector<ReportItem>& items);
    bool                 parse_information_report(
        const erim::ber::BerNode&                                 unconfirmed_pdu,
        std::vector<std::pair<std::string, erim::ber::BerNode>>&  items_out
    );
} // namespace erim::mms
