#pragma once

#include "ber.hpp"
#include "snapshot.hxx"
#include "lockfree_primitives.hpp"
#include "mms_client.hpp"
#include "mms_pdu.hpp"
#include "mms_transport.hpp"
#include "net_socket.hpp"
#include "vmd_ast.hpp"

#include <array>
#include <atomic>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace erim::mms
{
    // ── Conversão bijectiva 1-para-1 MMS VarType <-> erim_snapshot::TypeCode ──
    // Cada Snap de 32 B carrega o seu TypeCode de 8 bytes inline (ex: VARboo01,
    // VECbit01, VECoct08, VECvis08, VECutc08, VECarr64, VECstr64), preservando
    // todas as tags ASN.1 BER sem type_uid nem saltos ao Header.
    erim::snapshot::TypeCode var_type_to_type_code(VarType t) noexcept;
    VarType                 type_code_to_var_type(erim::snapshot::TypeCode tc) noexcept;

    // ── Codec directo BER <-> Unified_t / Snap (zero nlohmann::json) ──────────
    void encode_unified_to_ber(
        VarType                  vt,
        erim::snapshot::Unified_t val,
        std::vector<uint8_t>&    ber_out
    );

    void encode_snap_to_ber(
        const erim::snapshot::Snap* snap,
        std::vector<uint8_t>&      ber_out,
        erim::snapshot::Snap::Pipe  pipe = erim::snapshot::Snap::Output
    );

    bool decode_ber_to_snap(
        const erim::ber::BerNode& dn,
        erim::snapshot::Snap*      snap,
        erim::snapshot::Snap::Pipe target_pipe = erim::snapshot::Snap::Output
    );

    // Helpers de conveniência para Snaps 'VEC' (TicketHead)
    void publish_string_snap(
        erim::snapshot::Snap*      snap,
        erim::snapshot::Snap::Pipe pipe,
        std::string_view          text
    ) noexcept;

    void publish_bytes_snap(
        erim::snapshot::Snap*      snap,
        erim::snapshot::Snap::Pipe pipe,
        const uint8_t*            data,
        size_t                    len
    ) noexcept;

    std::string read_string_snap(
        const erim::snapshot::Snap* snap,
        erim::snapshot::Snap::Pipe  pipe = erim::snapshot::Snap::Output
    );

    // ── MmsClientDevice : VirtualDevice ───────────────────────────────────────
    // Arquitetura limpa e segregada:
    //   1. Os 6 métodos virtuais de VirtualDevice ficam 100% dedicados ao ciclo
    //      SCADA em tempo real (connected, ReadRequest/WriteRequest em batch no
    //      sync(), e InformationReport on-change directo para Snap::pipe[0]).
    //   2. Os serviços de protocolo MMS (Identify, GetNameList, RCB reports e
    //      ISO 9506-2 File Transfer em blocos de 64 KB) são métodos próprios
    //      não-virtuais da classe, reutilizando a mesma MmsConnection TCP/TLS
    //      já aberta — podendo opcionalmente publicar progresso num Snap*!
    struct MmsClientConfig {
        std::string host{"127.0.0.1"};
        uint16_t    port{102};
        bool        use_tls{false};
        uint32_t    max_batch_vars{64};
        bool        auto_pull{true}; // false se usar apenas InformationReport
    };

    class MmsClientDevice final : public erim::snapshot::VirtualDevice {
       public:
        explicit MmsClientDevice(MmsClientConfig cfg);
        ~MmsClientDevice() noexcept;

        MmsClientDevice(const MmsClientDevice&)            = delete;
        MmsClientDevice& operator=(const MmsClientDevice&) = delete;

        // Associa uma variável VMD local_name <-> Snap* (regista em self_vars e mapa de reports)
        bool bind_var(erim::snapshot::Snap* snap, std::string_view local_name) noexcept;

        // Métricas e controlo do ciclo
        uint64_t completed_reads() const noexcept { return m_completed_reads.load(std::memory_order_acquire); }
        uint64_t completed_writes() const noexcept { return m_completed_writes.load(std::memory_order_acquire); }
        uint64_t completed_reports() const noexcept { return m_completed_reports.load(std::memory_order_acquire); }
        uint32_t in_flight_count() const noexcept { return m_in_flight.load(std::memory_order_acquire); }
        void     set_auto_pull(bool en) noexcept { m_cfg.auto_pull = en; }

        // ── Os 6 hooks dedicados à Gallery (0 vtables!)
        void connect();
        void disconnect();
        void pull(erim::snapshot::SelfEntry* entry);
        void push(erim::snapshot::SelfEntry* entry, erim::snapshot::Unified_t in);
        void push(erim::snapshot::SubEntry*  sub,   erim::snapshot::Unified_t out);
        void sync();

        // ── Métodos próprios de protocolo MMS (sobre a mesma associação TCP/TLS)
        bool identify(ClientIdentifyInfo& out, std::string& err_out, int timeout_ms = 5000);
        bool get_name_list(std::vector<std::string>& out, std::string& err_out, std::string_view domain_filter = {}, int timeout_ms = 5000);
        bool request_report(std::string_view local_name, uint32_t buf_tm_ms = 50, bool enable = true);

        // ISO 9506-2 File Transfer (64 KB streaming; progress_snap opcional p/ HMI)
        struct FileTransferResult {
            std::atomic<uint8_t>  state{0}; // 0=Running, 1=Done, 2=Error
            std::atomic<uint64_t> bytes_transferred{0};
            std::atomic<uint64_t> total_bytes{0};
            std::string           error{};
        };

        bool file_directory(std::vector<MmsFileEntry>& out, std::string& err_out, std::string_view filter = {}, int timeout_ms = 10000);
        bool download_file(
            std::string_view     remote_name,
            const std::string&   local_path,
            uint64_t&            bytes_out,
            std::string&         err_out,
            erim::snapshot::Snap* progress_snap = nullptr
        );
        bool upload_file(
            const std::string&   local_path,
            std::string_view     remote_name,
            uint64_t&            bytes_out,
            std::string&         err_out,
            erim::snapshot::Snap* progress_snap = nullptr
        );
        bool delete_file(std::string_view remote_name, std::string& err_out, int timeout_ms = 10000);

        // ISO 9506-2 File Transfer cooperativo via Tickets (ServiceId::DeviceCall):
        // Separa rede (COMMUNICATION_MANAGERS) e disco (FILE_MANAGERS) em blocos de 64 KB
        // com hand-off directo do Master Ticket a partir de reader_loop() (0 polling, 0 threads extra).
        bool start_download(
            std::string_view      remote_name,
            const std::string&    local_path,
            FileTransferResult*   result        = nullptr,
            erim::snapshot::Snap*  progress_snap = nullptr,
            erim::tickets::Ticket on_complete   = {}
        ) noexcept;

        bool start_upload(
            const std::string&    local_path,
            std::string_view      remote_name,
            FileTransferResult*   result        = nullptr,
            erim::snapshot::Snap*  progress_snap = nullptr,
            erim::tickets::Ticket on_complete   = {}
        ) noexcept;

       private:
        enum class PendingKind : uint8_t {
            ReadBatch,
            WriteBatch,
            ServiceCall,       // Identify, GetNameList, FileDirectory/Open/Read/Close/Delete/ObtainFile (síncrono)
            TicketServiceCall  // Hand-off cooperativo: reader_loop entrega resposta e dispara continuation.store()
        };

        struct PendingReq {
            PendingKind                              kind{PendingKind::ReadBatch};
            std::vector<erim::snapshot::Snap*>        snaps;
            const std::vector<erim::snapshot::Snap*>* cached_snaps{nullptr};
            size_t                                   write_count{0};
            erim::tickets::Ticket                    continuation{};
            erim::ber::BerNode*                      resp_target{nullptr};
            bool*                                    resp_ok_target{nullptr};
        };

        struct CachedReadBatch {
            std::vector<uint8_t>              service_tlv; // [A4 <len> ReadRequest body]
            std::vector<erim::snapshot::Snap*> snaps;
        };

        MmsClientConfig m_cfg;

        std::unique_ptr<MmsConnection> m_conn;
        std::atomic<bool>              m_connecting{false};
        std::atomic<bool>              m_alive{false};
        std::atomic<uint32_t>          m_next_invoke{1};
        erim::tickets::Ticket::Routine<3, 1, 0> m_reader_routine{};
        std::atomic<uint32_t>                   m_reader_done{1u};
        static erim::tickets::jump<0>           reader_thunk(void* ctx) noexcept;

        // Filas acumuladas durante poll() e drenadas em batch no sync()
        std::vector<erim::snapshot::SelfEntry*>                                      m_queued_reads;
        std::vector<std::pair<erim::snapshot::SelfEntry*, erim::snapshot::Unified_t>> m_queued_writes;

        // Cache pré-codificada de ReadRequest (0 alocações por poll no caminho quente!)
        bool                         m_read_cache_dirty{true};
        size_t                       m_cached_self_count{0};
        std::vector<CachedReadBatch> m_cached_read_batches;
        std::vector<uint8_t>         m_tx_pdu_buf;

        // Correlação assíncrona lock-free (FlatTable de slots + MPSC queue para bind_var)
        static constexpr size_t   kPendingCap     = 256u;
        static constexpr uint32_t kSlotFree       = 0u;
        static constexpr uint32_t kSlotClaiming   = 1u;
        static constexpr uint32_t kSlotActive     = 2u;
        static constexpr uint32_t kSlotDelivering = 3u;
        static constexpr uint32_t kSlotReady      = 4u;
        static constexpr uint32_t kSlotTimedOut   = 5u;
        static constexpr uint32_t kSlotClosed     = 6u;

        struct PendingSlot {
            std::atomic<uint32_t> state{kSlotFree};
            std::atomic<uint32_t> invoke_id{0};
            std::atomic<uint64_t> deadline_ms{0};
            PendingReq            req{};
            erim::ber::BerNode    service_resp{};
        };

        std::array<PendingSlot, kPendingCap>                                 m_pending_slots;
        erim::lf::MpscQueue<std::pair<std::string, erim::snapshot::Snap*>>    m_bind_queue;
        std::unordered_map<std::string, erim::snapshot::Snap*>                m_name_to_snap; // Single-owner: reader_loop()

        std::atomic<uint64_t> m_completed_reads{0};
        std::atomic<uint64_t> m_completed_writes{0};
        std::atomic<uint64_t> m_completed_reports{0};
        std::atomic<uint32_t> m_in_flight{0};

        PendingSlot* claim_pending_slot(uint32_t inv) noexcept;
        PendingSlot* acquire_active_slot(uint32_t inv) noexcept;
        void         cancel_pending_slot(PendingSlot* slot, bool dec_in_flight) noexcept;
        void         sweep_service_timeouts(uint64_t now_ms) noexcept;
        void         fail_all_service_calls() noexcept;

        void rebuild_read_cache();
        bool try_handle_read_response_fast(const std::vector<uint8_t>& pdu);
        bool send_service_and_wait(
            uint32_t                    invoke_id,
            const std::vector<uint8_t>& req_pdu,
            erim::ber::BerNode&         resp_out,
            std::string&                err_out,
            int                         timeout_ms = 10000
        );
        bool send_service_ticket(
            uint32_t                    invoke_id,
            const std::vector<uint8_t>& req_pdu,
            erim::tickets::Ticket       continuation,
            erim::ber::BerNode*         resp_target,
            bool*                       resp_ok_target
        ) noexcept;
        void reader_loop();

        struct AsyncFileTransfer;
        static erim::tickets::jump<1u> dl_open_send(erim::snapshot::VirtualDevice* dev, const erim::snapshot::Unified_t (&args)[1]) noexcept;
        static erim::tickets::jump<1u> dl_open_done(erim::snapshot::VirtualDevice* dev, const erim::snapshot::Unified_t (&args)[1]) noexcept;
        static erim::tickets::jump<1u> dl_read_send(erim::snapshot::VirtualDevice* dev, const erim::snapshot::Unified_t (&args)[1]) noexcept;
        static erim::tickets::jump<1u> dl_read_write(erim::snapshot::VirtualDevice* dev, const erim::snapshot::Unified_t (&args)[1]) noexcept;
        static erim::tickets::jump<1u> dl_close_send(erim::snapshot::VirtualDevice* dev, const erim::snapshot::Unified_t (&args)[1]) noexcept;
        static erim::tickets::jump<1u> ul_read_chunk(erim::snapshot::VirtualDevice* dev, const erim::snapshot::Unified_t (&args)[1]) noexcept;
        static erim::tickets::jump<1u> ul_send_chunk(erim::snapshot::VirtualDevice* dev, const erim::snapshot::Unified_t (&args)[1]) noexcept;
        static erim::tickets::jump<1u> ul_chunk_ack(erim::snapshot::VirtualDevice* dev, const erim::snapshot::Unified_t (&args)[1]) noexcept;
    };

    // ── MmsServerDevice : VirtualDevice ───────────────────────────────────────
    // Servidor MMS (TCP/TLS, porta estática) directamente acoplado aos Snap* da
    // Gallery:
    //   - Read [4] lê Snap::pull() -> BER directo (zero mutex de valor!)
    //   - Write [5] escreve directo no Snap (e trata RCB $RP$BufTm / $RP$RptEna)
    //   - InformationReport on-change via subscribed_vars + push(SubEntry*) + sync()
    //   - Serviços ISO 9506-2 File Transfer completos (64 KB streaming)
    struct MmsServerConfig {
        uint16_t    port{102};
        bool        use_tls{false};
        std::string files_dir;
        std::string vendor{"ErimCompany"};
        std::string model{"erim-mms-gallery"};
        std::string revision{"2.0.0"};
    };

    class MmsServerDevice final : public erim::snapshot::VirtualDevice {
       public:
        explicit MmsServerDevice(MmsServerConfig cfg);
        ~MmsServerDevice() noexcept;

        MmsServerDevice(const MmsServerDevice&)            = delete;
        MmsServerDevice& operator=(const MmsServerDevice&) = delete;

        bool   expose_snap(std::string_view mms_path, erim::snapshot::Snap* snap, uint32_t default_buf_tm_ms = 50) noexcept;
        size_t expose_from_vmd(VmdStore& vmd, uint32_t& next_snap_uid);

        uint16_t bound_port() const noexcept { return m_cfg.port; }
        size_t   active_clients() const noexcept { return m_client_count.load(std::memory_order_acquire); }

        // Os 6 hooks dedicados à Gallery (0 vtables!)
        void connect();
        void disconnect();
        void pull(erim::snapshot::SelfEntry* entry);
        void push(erim::snapshot::SelfEntry* entry, erim::snapshot::Unified_t in);
        void push(erim::snapshot::SubEntry*  sub,   erim::snapshot::Unified_t out);
        void sync();

       private:
        struct ExposedVar {
            std::string           path;
            erim::snapshot::Snap*  snap{nullptr};
            uint32_t              default_buf_tm_ms{50};
            std::atomic<uint64_t> version{1};
        };

        struct SubState {
            std::string          path;
            erim::snapshot::Snap* snap{nullptr};
            uint32_t             buf_tm_ms{50};
            uint64_t             last_sent_version{0};
            uint64_t             last_sent_ms{0};
        };

        struct OpenFile {
            std::unique_ptr<std::ifstream> stream;
            uint64_t                       total_size{0};
            uint64_t                       pos{0};
        };

        struct SubCmd {
            enum class Kind : uint8_t { SetBufTm, Disable, Enable };
            Kind        kind{Kind::Enable};
            std::string path{};
            uint32_t    buf_tm_ms{50};
            SubState    state{};
        };

        struct VarRegistry {
            std::unordered_map<std::string, std::shared_ptr<ExposedVar>>                by_path;
            std::unordered_map<const erim::snapshot::Snap*, std::shared_ptr<ExposedVar>> by_snap;
        };

        struct Session {
            std::shared_ptr<MmsConnection>                            conn;
            std::atomic<bool>                                         alive{true};
            erim::lf::MpscQueue<SubCmd>                               sub_cmds;       // Producer: session_loop; consumer: sync()
            std::map<std::string, SubState>                           subs;           // Single-owner: sync()
            std::map<std::string, uint32_t>                           pending_buf_tm; // Single-owner: session_loop()
            int32_t                                                   next_frsm_id{1};
            std::map<int32_t, OpenFile>                               open_files;
            std::map<std::string, std::unique_ptr<std::fstream>>      open_uploads;

            // Cache por sessão do último ReadRequest VAS + buffers TX reutilizáveis (zero alloc!)
            uint64_t                          cached_vas_epoch{0};
            std::vector<uint8_t>              cached_vas_bytes;
            std::vector<erim::snapshot::Snap*> cached_read_snaps;
            std::vector<uint8_t>              tx_list_buf;
            std::vector<uint8_t>              tx_resp_buf;
            std::vector<uint8_t>              tx_pdu_buf;
        };

        MmsServerConfig     m_cfg;
        erim::net::socket_t m_listen_sock{erim::net::kInvalidSocket};
        std::atomic<bool>   m_running{false};
        std::atomic<size_t> m_client_count{0};
        erim::tickets::Ticket::Routine<3, 1, 0> m_accept_routine{};
        std::atomic<uint32_t>                   m_accept_done{1u};
        static erim::tickets::jump<0>           accept_thunk(void* ctx) noexcept;

        erim::lf::TicketBucket<erim::tickets::PoolNumber::COMMUNICATION_MANAGERS> m_vars_write_actor;
        std::atomic<const VarRegistry*>           m_vars_snapshot{nullptr}; // 100% wait-free raw ptr (0 refcount bounce!)
        std::vector<std::unique_ptr<VarRegistry>> m_vars_owned;
        std::atomic<uint64_t>                     m_vars_epoch{1};

        erim::lf::TicketBucket<erim::tickets::PoolNumber::COMMUNICATION_MANAGERS> m_sessions_actor;
        std::vector<std::shared_ptr<Session>> m_sessions;

        std::vector<const erim::snapshot::Snap*> m_dirty_snaps;

        void accept_loop();
        void session_loop(std::shared_ptr<Session> sess);
    };

} // namespace erim::mms
