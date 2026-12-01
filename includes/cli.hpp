#pragma once

#include "client_daemon.hpp"
#include "mms_daemon.hpp"

#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace erim::cli
{
    enum class Mode {
        Server,
        Daemon,
        Client
    };

    struct ReportRequestSpec {
        std::string path;
        bool        stop{false};
        uint32_t    buf_tm_ms{0}; // 0 = use server default (when !stop)
    };

    struct CliOptions {
        Mode        mode{Mode::Server};
        bool        mode_explicit{false};
        uint16_t    port{102};
        bool        port_explicit{false};
        std::string dir; // -d / --dir=<caminho> (optional; temp dir if omitted)
        bool        tls{false};
        bool        json_output{false};

        // Client target(s) (-u / --url=<host>[:port][:alias],...)
        std::vector<erim::mms::ClientTargetSpec> urls;
        bool                                     show_connections{false}; // --connections

        // Action flags
        std::string                                       cmd_line;      // -c / --cmd=
        std::vector<erim::mms::DaemonAddSpec>             adds;          // -a / --add=
        std::vector<std::string>                          removes;       // -r / --remove=
        std::vector<std::string>                          loads;         // --load=
        std::vector<std::string>                          unloads;       // --unload=
        std::string                                       export_target; // -e / --export=
        std::vector<std::string>                          gets;          // -g / --get=
        std::vector<std::pair<std::string, std::string>>  sets;          // --set=
        std::vector<ReportRequestSpec>                    reports;       // --report=

        // ISO 9506-2 File Transfer & binary OCTET STRING file save
        bool                     list_files{false};     // --files[=#ref]
        std::string              list_files_ref;
        std::vector<std::string> uploads;               // --upload=[#ref:]<local>[=<remote>]
        std::vector<std::string> downloads;             // --download=[#ref:]<remote>[=<local>]
        std::vector<std::string> delete_files;          // --delete-file=[#ref:]<remote>
        std::vector<std::string> save_vars;             // --save-var=<[#ref.]var>=<local>

        // Management commands
        bool        show_help{false};
        bool        list_daemons{false};
        bool        show_logs{false};
        bool        has_stop{false};
        std::string stop_target;

        int raw_argc{0};
    };

    bool parse_add_list(std::string_view spec, std::vector<erim::mms::DaemonAddSpec>& out, std::string& err_out);
    bool parse_set_list(std::string_view spec, std::vector<std::pair<std::string, std::string>>& out, std::string& err_out);
    bool parse_report_list(std::string_view spec, std::vector<ReportRequestSpec>& out, std::string& err_out);
    bool parse_csv_paths(std::string_view spec, std::vector<std::string>& out, std::string& err_out);
    bool parse_url_list(std::string_view spec, bool default_tls, std::vector<erim::mms::ClientTargetSpec>& out, std::string& err_out);

    bool parse_args(int argc, char** argv, CliOptions& opts, std::string& err_out);
    void print_help();
} // namespace erim::cli
