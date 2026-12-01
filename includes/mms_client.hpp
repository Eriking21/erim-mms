#pragma once

#include "ber.hpp"
#include "mms_transport.hpp"

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <nlohmann/json.hpp>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace erim::mms
{
    struct ClientIdentifyInfo {
        std::string vendor;
        std::string model;
        std::string revision;
    };

    using ReportCallback = std::function<void(const std::string& path, const nlohmann::json& val)>;

    class MmsClient {
       public:
        MmsClient() = default;
        ~MmsClient();
        MmsClient(const MmsClient&)            = delete;
        MmsClient& operator=(const MmsClient&) = delete;

        bool connect(std::string_view host, uint16_t port, bool use_tls, std::string& err_out);
        void disconnect();
        bool is_connected() const noexcept { return m_connected.load(std::memory_order_acquire); }

        void set_report_callback(ReportCallback cb);

        bool identify(ClientIdentifyInfo& out, std::string& err_out);
        bool get_name_list(std::vector<std::string>& out, std::string& err_out, std::string_view domain_filter = {});
        bool get_var_attrs(std::string_view path, nlohmann::json& out, std::string& err_out);
        bool read_vars(const std::vector<std::string>& paths, nlohmann::json& values_out, std::string& err_out);
        bool write_var_text(std::string_view path, std::string_view value_text, std::string& err_out);

        // Configure on-change report on server via MMS WriteRequest ($RP$BufTm / $RP$RptEna):
        // stop=true -> RptEna=false; stop=false -> optional BufTm (if buf_tm_ms >= 2) + RptEna=true
        bool configure_report(std::string_view path, bool stop, uint32_t buf_tm_ms, std::string& err_out);

       private:
        std::unique_ptr<MmsConnection>            m_conn;
        std::atomic<bool>                         m_connected{false};
        std::atomic<uint32_t>                     m_next_invoke{1};
        std::thread                               m_reader_thread;

        std::mutex                                m_cb_mtx;
        ReportCallback                            m_report_cb;

        std::mutex                                m_resp_mtx;
        std::condition_variable                   m_resp_cv;
        std::map<uint32_t, erim::ber::BerNode>    m_responses;

        void reader_loop();
        bool send_and_wait(uint32_t invoke_id, const std::vector<uint8_t>& req_pdu, erim::ber::BerNode& resp_out, std::string& err_out, int timeout_ms = 5000);
        bool infer_and_encode_value(std::string_view path, std::string_view value_text, std::vector<uint8_t>& ber_out, std::string& err_out);
    };
} // namespace erim::mms
