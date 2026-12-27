#pragma once

#include "ber.hpp"
#include "lockfree_primitives.hpp"
#include "mms_pdu.hpp"
#include "mms_transport.hpp"

#include <array>
#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <nlohmann/json.hpp>
#include <string>
#include <string_view>
#include <utility>
#include <vector>
#include "snapshot.hpp"

namespace erim::mms
{
    struct ClientIdentifyInfo {
        std::string vendor;
        std::string model;
        std::string revision;
    };

    using ReportCallback =
        std::function<void(const std::string& path, const nlohmann::json& val)>;

    class MmsClient {
       public:
        MmsClient() = default;
        ~MmsClient();
        MmsClient(const MmsClient&)            = delete;
        MmsClient& operator=(const MmsClient&) = delete;

        bool connect(
            std::string_view host,
            uint16_t port,
            bool use_tls,
            std::string& err_out
        );
        void disconnect();
        bool is_connected() const noexcept {
            return m_connected.load(std::memory_order_acquire);
        }

        void set_report_callback(ReportCallback cb);

        bool identify(ClientIdentifyInfo& out, std::string& err_out);
        bool get_name_list(
            std::vector<std::string>& out,
            std::string& err_out,
            std::string_view domain_filter = {}
        );
        bool get_var_attrs(
            std::string_view path, nlohmann::json& out, std::string& err_out
        );
        bool read_vars(
            const std::vector<std::string>& paths,
            nlohmann::json& values_out,
            std::string& err_out
        );
        bool write_var_text(
            std::string_view path,
            std::string_view value_text,
            std::string& err_out
        );

        // Configure on-change report on server via MMS WriteRequest ($RP$BufTm / $RP$RptEna):
        // stop=true -> RptEna=false; stop=false -> optional BufTm (if buf_tm_ms >= 2) + RptEna=true
        bool configure_report(
            std::string_view path,
            bool stop,
            uint32_t buf_tm_ms,
            std::string& err_out
        );

        // ISO 9506-2 File Transfer Services (streaming 64KB chunks, arbitrary file sizes)
        bool file_directory(
            std::vector<MmsFileEntry>& out,
            std::string& err_out,
            std::string_view filter = {}
        );
        bool download_file(
            std::string_view remote_name,
            const std::string& local_path,
            uint64_t& bytes_out,
            std::string& err_out
        );
        bool upload_file(
            const std::string& local_path,
            std::string_view remote_name,
            uint64_t& bytes_out,
            std::string& err_out
        );
        bool delete_file(std::string_view remote_name, std::string& err_out);

        // Read a remote OCTET STRING (or scalar) variable and write raw binary bytes directly to local_path
        bool read_var_to_file(
            std::string_view var_path,
            const std::string& local_path,
            uint64_t& bytes_out,
            std::string& err_out
        );

       private:
        static constexpr size_t kMaxPendingSlots  = 64u;
        static constexpr uint32_t kSlotFree       = 0u;
        static constexpr uint32_t kSlotClaiming   = 1u;
        static constexpr uint32_t kSlotWaiting    = 2u;
        static constexpr uint32_t kSlotDelivering = 3u;
        static constexpr uint32_t kSlotReady      = 4u;
        static constexpr uint32_t kSlotTimedOut   = 5u;
        static constexpr uint32_t kSlotClosed     = 6u;

        struct PendingSlot {
            std::atomic<uint32_t> state{kSlotFree};
            std::atomic<uint32_t> invoke_id{0};
            std::atomic<uint64_t> deadline_ms{0};
            erim::ber::BerNode resp{};
        };

        std::unique_ptr<MmsConnection> m_conn;
        std::atomic<bool> m_connected{false};
        std::atomic<uint32_t> m_next_invoke{1};
        erim::pool::Ticket::Routine<3, 1, 0> m_reader_routine{};
        std::atomic<uint32_t> m_reader_done{1u};
        static erim::pool::jump<0> reader_thunk(void* ctx) noexcept;

        erim::lf::TicketBucket<erim::pool::PoolNumber::COMMUNICATION_MANAGERS>
            m_cb_actor;
        ReportCallback m_report_cb;

        std::array<PendingSlot, kMaxPendingSlots> m_pending_slots;

        void sweep_pending_timeouts(uint64_t now_ms);
        void fail_all_pending();
        void reader_loop();
        bool send_and_wait(
            uint32_t invoke_id,
            const std::vector<uint8_t>& req_pdu,
            erim::ber::BerNode& resp_out,
            std::string& err_out,
            int timeout_ms = 5000
        );
        bool infer_and_encode_value(
            std::string_view path,
            std::string_view value_text,
            std::vector<uint8_t>& ber_out,
            std::string& err_out
        );
    };
}  // namespace erim::mms
