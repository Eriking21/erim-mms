#pragma once

#include "ber.hpp"
#include "snapshot.hxx"
#include "lockfree_primitives.hpp"

#include <atomic>
#include <cstdint>
#include <cstring>
#include <map>
#include <new>
#include <nlohmann/json.hpp>
#include <string>
#include <string_view>
#include <vector>

namespace erim::mms
{
    using ErimStr   = erim::Varlen<char>;
    using ErimBytes = erim::Varlen<uint8_t>;

    inline std::string_view to_sv(const ErimStr& s) noexcept {
        return s.ptr ? std::string_view(s.ptr, s.count()) : std::string_view{};
    }

    inline std::string to_std_str(const ErimStr& s) {
        return std::string(to_sv(s));
    }

    inline ErimStr make_erim_str(std::string_view sv) {
        if (sv.empty()) return ErimStr{};
        return ErimStr(sv.data(), sv.size());
    }

    enum class VarType : uint8_t {
        Node = 0,   // SEQUENCE (named struct node containing children)
        Array,      // SEQUENCE OF (indexed homogeneous array, ISO 9506 tag [1])
        Bool,       // BOOLEAN
        Int8,       // INTEGER (8-bit signed)
        Int16,      // INTEGER (16-bit signed)
        Int32,      // INTEGER (32-bit signed)
        Int64,      // INTEGER (64-bit signed)
        UInt8,      // UNSIGNED (8-bit)
        UInt16,     // UNSIGNED (16-bit)
        UInt32,     // UNSIGNED (32-bit)
        UInt64,     // UNSIGNED (64-bit)
        Float32,    // FLOATING-POINT (IEEE 754 binary32)
        Float64,    // FLOATING-POINT (IEEE 754 binary64)
        BitString,  // BIT STRING
        OctetString,      // OCTET STRING
        Utf8String,       // UTF8String (MMSString)
        VisibleString,    // VisibleString
        Ia5String,        // IA5String
        UtcTime,          // UTCTime
        GeneralizedTime,  // GeneralizedTime
        ObjectId,         // OBJECT IDENTIFIER
        Null              // NULL
    };

    const char* var_type_cli_name(VarType t) noexcept;
    const char* var_type_asn1_name(VarType t) noexcept;
    bool parse_var_type(std::string_view name, VarType& out) noexcept;

    // Parses report spec: "" or "none" -> 0; "<N>" or "<N>ms" -> N (must satisfy 2 <= N <= UINT32_MAX).
    bool parse_report_interval(
        std::string_view spec, uint32_t& ms_out, std::string& err_out
    );

    struct MmsValue {
        VarType type{VarType::Null};
        bool b_val{false};
        int64_t i_val{0};
        uint64_t u_val{0};
        double f_val{0.0};
        ErimStr s_val{};      // strings, bitstring ("0101"), OID, timestamps
        ErimBytes oct_val{};  // octet string raw bytes

        std::string to_display_string() const;
        nlohmann::json to_json() const;
    };

    bool parse_value_for_type(
        VarType type, std::string_view text, MmsValue& out, std::string& err_out
    );

    // Embedded dynamic header for erim::Varlen child arrays (current erim_primitives)
    struct AstChildrenHead {
        std::atomic<uint32_t> refs{1};
        uint32_t count{0};
        uint32_t schema_rev{1};
        uint32_t flags{0};

        template <typename T, size_t padding>
        static inline T* alloc(size_t n) noexcept {
            void* raw = std::malloc(padding + n * sizeof(T));
            if (!raw) return nullptr;
            auto* h  = new (raw) AstChildrenHead();
            h->count = (uint32_t)(n);
            h->refs.store(1, std::memory_order_relaxed);
            T* ptr = (T*)((char*)(raw)
                          + erim::TrivialVarlen<T, AstChildrenHead>::offset);
            for (size_t i = 0; i < n; ++i) new (&ptr[i]) T();
            return ptr;
        }

        template <typename T>
        static inline void subscribe(AstChildrenHead& h) noexcept {
            h.refs.fetch_add(1, std::memory_order_relaxed);
        }

        template <typename T>
        static inline void unsubscribe(AstChildrenHead& h) noexcept {
            if (h.refs.fetch_sub(1, std::memory_order_acq_rel) == 1) {
                std::free(&h);
            }
        }
    };

    struct AstNode;

    struct AstChildren : erim::Varlen<AstNode*, AstChildrenHead> {
        using Base = erim::Varlen<AstNode*, AstChildrenHead>;
        using Base::Base;
        using Base::operator=;

        inline bool is_unique() const noexcept {
            return this->ptr
                   && this->head().refs.load(std::memory_order_acquire) == 1;
        }

        inline void reallocate(size_t new_n) noexcept {
            if (new_n == 0) {
                this->unsubscribe();
                this->ptr = nullptr;
                return;
            }
            const size_t old_n = this->count();
            AstNode** next =
                AstChildrenHead::alloc<AstNode*, Base::padding>(new_n);
            if (!next) return;
            const size_t copy_n = (old_n < new_n) ? old_n : new_n;
            if (copy_n > 0 && this->ptr) {
                std::memcpy(next, this->ptr, copy_n * sizeof(AstNode*));
            }
            this->unsubscribe();
            this->ptr = next;
        }
    };

    struct AstNode {
        ErimStr name{};
        VarType type{VarType::Node};
        VarType elem_type{
            VarType::Null
        };  // Element type when type == VarType::Array
        ErimStr
            elem_type_alias{};  // Named ASN.1 element type when Array of custom SEQUENCE
        ErimStr type_alias{};   // Optional named ASN.1 type name
        ErimStr source_file{};  // Non-empty when loaded from --load=<file.asn1>
        uint32_t asn1_tag{0};   // Context tag index inside parent SEQUENCE
        uint32_t report_buf_ms{
            0
        };  // 0 = none, >= 2 = on-change with BufTm (ms)
        bool explicit_node{false};
        uint64_t version{1};         // Incremented on every value change
        uint64_t last_change_ms{0};  // Steady-clock ms of last value mutation
        erim::snapshot::Snap* gallery_snap{
            nullptr
        };  // Optional lock-free Snap backing this leaf in Gallery
        MmsValue value{};
        AstChildren children{};

        AstNode() = default;
        ~AstNode() noexcept {
            if (children.is_unique()) {
                for (size_t i = 0; i < children.count(); ++i) {
                    delete children[i];
                    children[i] = nullptr;
                }
            }
        }
        AstNode(const AstNode&)            = delete;
        AstNode& operator=(const AstNode&) = delete;
        AstNode(AstNode&&) noexcept        = default;
        AstNode& operator=(AstNode&& o) noexcept {
            if (this != &o) {
                if (children.is_unique()) {
                    for (size_t i = 0; i < children.count(); ++i) {
                        delete children[i];
                        children[i] = nullptr;
                    }
                }
                name            = std::move(o.name);
                type            = o.type;
                elem_type       = o.elem_type;
                elem_type_alias = std::move(o.elem_type_alias);
                type_alias      = std::move(o.type_alias);
                source_file     = std::move(o.source_file);
                asn1_tag        = o.asn1_tag;
                report_buf_ms   = o.report_buf_ms;
                explicit_node   = o.explicit_node;
                version         = o.version;
                last_change_ms  = o.last_change_ms;
                gallery_snap    = o.gallery_snap;
                o.gallery_snap  = nullptr;
                value           = std::move(o.value);
                children        = std::move(o.children);
            }
            return *this;
        }
    };

    struct TypeFieldDef {
        std::string name;
        VarType type{VarType::Null};
        std::string ref_type;  // If referencing another named TypeDef
        bool is_array{false};
        uint32_t array_size{0};
        uint32_t tag{0};
        uint32_t report_buf_ms{0};
        bool optional{false};
    };

    struct TypeDef {
        std::string name;
        bool is_sequence{false};
        bool is_array{false};
        uint32_t array_size{0};
        VarType alias_type{VarType::Null};
        std::string elem_ref_type;
        std::vector<TypeFieldDef> fields;
        std::string source_file;
    };

    struct LeafSnapshot {
        std::string path;
        VarType type{VarType::Null};
        uint32_t report_buf_ms{0};
        uint64_t version{0};
        uint64_t last_change_ms{0};
        MmsValue value;
    };

    class VmdStore {
       public:
        VmdStore();

        // Add or update a node/variable by dotted path (e.g., "SE1.Bay1.Meter.V")
        // type_spec can be a primitive type name or a named type loaded via load_asn1.
        bool add_var(
            std::string_view path,
            std::string_view type_spec,
            uint32_t report_buf_ms,
            std::string& err_out,
            std::string_view source_file = {}
        );

        // Remove leaf or entire subtree by dotted path
        bool remove_var(std::string_view path, std::string& err_out);

        // Get value (leaf or SEQUENCE JSON/BER)
        bool get_value_json(
            std::string_view path, nlohmann::json& out, std::string& err_out
        ) const;
        bool get_value_ber(
            std::string_view path,
            std::vector<uint8_t>& ber_out,
            std::string& err_out
        ) const;
        bool get_var_info_json(
            std::string_view path, nlohmann::json& out, std::string& err_out
        ) const;
        bool get_var_type_ber(
            std::string_view path,
            std::vector<uint8_t>& ber_out,
            std::string& err_out
        ) const;

        // Set scalar leaf value from text or decoded MMS Data BER node
        bool set_value_text(
            std::string_view path,
            std::string_view value_text,
            std::string& err_out
        );
        bool set_value_ber(
            std::string_view path,
            const erim::ber::BerNode& data_node,
            std::string& err_out
        );

        // List variables (flat dotted paths) or direct children of a domain/prefix
        std::vector<std::string> list_paths(std::string_view prefix = {}) const;
        std::vector<LeafSnapshot> snapshot_all_leaves() const;
        bool get_leaf_snapshot(std::string_view path, LeafSnapshot& out) const;
        size_t leaf_count() const;
        nlohmann::json export_tree_json() const;

        // ASN.1 file loading, unloading, and exporting from the live AST
        bool load_asn1_file(
            const std::string& filepath,
            std::string& err_out,
            size_t& loaded_vars
        );
        bool load_asn1_text(
            std::string_view text,
            std::string_view source_tag,
            std::string& err_out,
            size_t& loaded_vars
        );
        bool
        unload_asn1_source(std::string_view source_tag, size_t& removed_count);
        std::string
        export_asn1(std::string_view module_name = "ErimMmsModel") const;

        // Encode/decode MMS Data BER <-> MmsValue (also used by MMS client!)
        static bool parse_composite_json(
            std::string_view text, nlohmann::json& out, std::string& err_out
        );
        static void
        encode_mms_data(const AstNode& node, std::vector<uint8_t>& out);
        static void
        encode_mms_scalar(const MmsValue& v, std::vector<uint8_t>& out);
        static bool decode_mms_data_to_json(
            const erim::ber::BerNode& data_node, nlohmann::json& out
        );
        static std::string
        format_mms_data_ber(const erim::ber::BerNode& data_node);

        static uint64_t steady_now_ms() noexcept;

        static nlohmann::json node_to_json(const AstNode& node);

       private:
        mutable erim::lf::TicketBucket<
            erim::pool::PoolNumber::COMMUNICATION_MANAGERS>
            m_actor;
        AstNode m_root;
        std::map<std::string, TypeDef> m_types;

        static bool split_path(
            std::string_view path,
            std::vector<std::string>& parts,
            std::string& err_out
        );
        static AstNode*
        find_child(AstNode& parent, std::string_view name) noexcept;
        static const AstNode*
        find_child(const AstNode& parent, std::string_view name) noexcept;
        static AstNode* append_child(AstNode& parent, AstNode&& child);
        static bool erase_child(AstNode& parent, std::string_view name);

        AstNode* find_node_mut(const std::vector<std::string>& parts) noexcept;
        const AstNode*
        find_node_const(const std::vector<std::string>& parts) const noexcept;

        bool instantiate_typedef(
            AstNode& target,
            const TypeDef& td,
            uint32_t report_buf_ms,
            std::string_view source_file,
            std::string& err_out,
            int depth
        );

        bool populate_array_elements(
            AstNode& arr_node,
            size_t count,
            uint32_t report_buf_ms,
            std::string_view source_file,
            std::string& err_out,
            int depth
        );

        bool assign_node_from_json(
            AstNode& node, const nlohmann::json& j, std::string& err_out
        );
        bool assign_node_from_ber(
            AstNode& node,
            const erim::ber::BerNode& data_node,
            std::string& err_out
        );

        static void collect_paths(
            const AstNode& node,
            const std::string& prefix,
            std::vector<std::string>& out
        );
        static void collect_leaves(
            const AstNode& node,
            const std::string& prefix,
            std::vector<LeafSnapshot>& out
        );
        static size_t
        prune_by_source(AstNode& parent, std::string_view source_tag);
        static void
        encode_type_spec_ber(const AstNode& node, std::vector<uint8_t>& out);
        static void export_node_asn1(
            const AstNode& node,
            const std::string& type_id,
            std::vector<std::string>& type_blocks,
            std::map<std::string, int>& used_names
        );
    };
}  // namespace erim::mms
