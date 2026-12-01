#include "gui_app.hpp"

#include "activity_log.hpp"
#include "cli.hpp"
#include "client_daemon.hpp"
#include "daemon_launcher.hpp"
#include "mms_daemon.hpp"
#include "registry.hpp"
#include "resource_ids.hpp"
#include "vmd_ast.hpp"

#include <commctrl.h>
#include <dwmapi.h>
#include <objidl.h>
#include <shellapi.h>
#include <shobjidl.h>
#include <uxtheme.h>

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <nlohmann/json.hpp>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

// GDI+ requires min/max in scope when NOMINMAX is defined
using std::max;
using std::min;
#include <gdiplus.h>

namespace erim::gui
{
    namespace
    {
        using json = nlohmann::json;

        enum ControlId : int {
            // Header controls
            kIdTabServer      = 101,
            kIdTabClient      = 102,
            kIdBtnRefresh     = 103,
            kIdBtnStopAll     = 104,
            kIdBtnTray        = 105,

            // Server Tab controls
            kIdSrvEditDir     = 201,
            kIdSrvBtnBrowse   = 202,
            kIdSrvEditPort    = 203,
            kIdSrvChkTls      = 204,
            kIdSrvBtnStart    = 205,
            kIdSrvComboInst   = 206,
            kIdSrvBtnStop     = 207,
            kIdSrvBtnOpenDir  = 208,
            kIdSrvBtnLoad     = 209,
            kIdSrvBtnUnload   = 210,
            kIdSrvBtnExport   = 211,
            kIdSrvListVars    = 212,
            kIdSrvEditPath    = 213,
            kIdSrvComboType   = 214,
            kIdSrvEditBufTm   = 215,
            kIdSrvBtnAddVar   = 216,
            kIdSrvBtnRemVar   = 217,
            kIdSrvEditValue   = 218,
            kIdSrvBtnSetVal   = 219,
            kIdSrvBtnGetVal   = 220,
            kIdSrvEditLogs    = 221,
            kIdSrvBtnClrLogs  = 222,

            // Client Tab controls
            kIdCliEditDir     = 301,
            kIdCliBtnBrowse   = 302,
            kIdCliBtnStart    = 303,
            kIdCliComboInst   = 304,
            kIdCliBtnStop     = 305,
            kIdCliBtnOpenDir  = 306,
            kIdCliEditTarget  = 307,
            kIdCliChkTls      = 308,
            kIdCliBtnConnect  = 309,
            kIdCliBtnDisconn  = 310,
            kIdCliListConns   = 311,
            kIdCliBtnIdentify = 312,
            kIdCliBtnListVars = 313,
            kIdCliBtnUpload   = 323,
            kIdCliBtnDownload = 324,
            kIdCliListVars    = 314,
            kIdCliEditPath    = 315,
            kIdCliEditValue   = 316,
            kIdCliEditBufTm   = 317,
            kIdCliBtnGet      = 318,
            kIdCliBtnSet      = 319,
            kIdCliBtnSub      = 320,
            kIdCliBtnUnsub    = 321,
            kIdCliEditReports = 322
        };

        enum TrayMenuId : UINT {
            kMenuTrayToggle  = 4001,
            kMenuTrayStopAll = 4002,
            kMenuTrayExit    = 4003
        };

        constexpr UINT     kMsgTrayIcon  = WM_APP + 10;
        constexpr UINT_PTR kTimerRefresh = 1;

        enum class BtnStyle { Primary, Emerald, Neutral, Danger, TabActive, TabInactive };

        struct BtnMeta {
            BtnStyle style{BtnStyle::Neutral};
            bool     hovered{false};
        };

        // Slate Dark Theme Palette (aligned with erim-ftp)
        constexpr COLORREF kColBg       = RGB(15, 23, 42);    // #0F172A
        constexpr COLORREF kColCard     = RGB(22, 32, 50);    // #162032
        constexpr COLORREF kColInput    = RGB(11, 18, 32);    // #0B1220
        constexpr COLORREF kColHeaderBg = RGB(30, 41, 59);    // #1E293B
        constexpr COLORREF kColRowA     = RGB(15, 23, 42);    // #0F172A
        constexpr COLORREF kColRowB     = RGB(20, 30, 48);    // #141E30
        constexpr COLORREF kColText     = RGB(248, 250, 252); // #F8FAFC
        constexpr COLORREF kColMuted    = RGB(148, 163, 184); // #94A3B8
        constexpr COLORREF kColCyan     = RGB(56, 189, 248);  // #38BDF8
        constexpr COLORREF kColEmerald  = RGB(52, 211, 153);  // #34D399
        constexpr COLORREF kColRose     = RGB(251, 113, 133); // #FB7185

        std::wstring utf8_to_wide(std::string_view s) {
            if (s.empty()) return {};
            int len = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
            std::wstring out(static_cast<size_t>(len), L'\0');
            MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), len);
            return out;
        }

        std::string wide_to_utf8(std::wstring_view ws) {
            if (ws.empty()) return {};
            int len = WideCharToMultiByte(CP_UTF8, 0, ws.data(), static_cast<int>(ws.size()), nullptr, 0, nullptr, nullptr);
            std::string out(static_cast<size_t>(len), '\0');
            WideCharToMultiByte(CP_UTF8, 0, ws.data(), static_cast<int>(ws.size()), out.data(), len, nullptr, nullptr);
            return out;
        }

        std::string trim_copy(std::string_view s) {
            size_t b = 0;
            while (b < s.size() && std::isspace(static_cast<unsigned char>(s[b]))) ++b;
            size_t e = s.size();
            while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1]))) --e;
            return std::string(s.substr(b, e - b));
        }

        std::string get_ctrl_utf8(HWND hwnd) {
            int len = GetWindowTextLengthW(hwnd);
            if (len <= 0) return {};
            std::wstring ws(static_cast<size_t>(len + 1), L'\0');
            GetWindowTextW(hwnd, ws.data(), len + 1);
            ws.resize(static_cast<size_t>(len));
            return wide_to_utf8(ws);
        }

        void set_ctrl_utf8(HWND hwnd, std::string_view s) {
            SetWindowTextW(hwnd, utf8_to_wide(s).c_str());
        }

        HMENU as_menu(int id) {
            return reinterpret_cast<HMENU>(static_cast<intptr_t>(id));
        }

        void add_rounded_rect(Gdiplus::GraphicsPath& path, float x, float y, float w, float h, float r) {
            float d = min(r * 2.0f, min(w, h));
            path.AddArc(x, y, d, d, 180.0f, 90.0f);
            path.AddArc(x + w - d, y, d, d, 270.0f, 90.0f);
            path.AddArc(x + w - d, y + h - d, d, d, 0.0f, 90.0f);
            path.AddArc(x, y + h - d, d, d, 90.0f, 90.0f);
            path.CloseFigure();
        }

        void draw_app_emblem(Gdiplus::Graphics& g, float x, float y, float sz) {
            float s = sz / 256.0f;
            Gdiplus::GraphicsPath bg;
            add_rounded_rect(bg, x, y, sz, sz, 52.0f * s);
            Gdiplus::LinearGradientBrush bg_br(
                Gdiplus::PointF(x, y),
                Gdiplus::PointF(x + sz, y + sz),
                Gdiplus::Color(255, 15, 23, 42),
                Gdiplus::Color(255, 14, 52, 92)
            );
            g.FillPath(&bg_br, &bg);
            Gdiplus::Pen border(Gdiplus::Color(235, 56, 189, 248), max(1.2f, 6.5f * s));
            g.DrawPath(&border, &bg);

            Gdiplus::Pen ring(Gdiplus::Color(150, 52, 211, 153), max(1.0f, 5.5f * s));
            g.DrawEllipse(&ring, x + 54.0f * s, y + 54.0f * s, 148.0f * s, 148.0f * s);

            Gdiplus::SolidBrush dot(Gdiplus::Color(255, 52, 211, 153));
            float nr = max(1.6f, 11.0f * s);
            const float pts[3][2] = {{128.0f, 54.0f}, {64.0f, 165.0f}, {192.0f, 165.0f}};
            for (const auto& pt : pts) {
                g.FillEllipse(&dot, x + pt[0] * s - nr, y + pt[1] * s - nr, nr * 2.0f, nr * 2.0f);
            }

            Gdiplus::PointF bolt[6] = {
                {x + 142.0f * s, y + 62.0f * s},
                {x + 90.0f * s,  y + 136.0f * s},
                {x + 126.0f * s, y + 136.0f * s},
                {x + 114.0f * s, y + 196.0f * s},
                {x + 168.0f * s, y + 120.0f * s},
                {x + 132.0f * s, y + 120.0f * s}
            };
            Gdiplus::LinearGradientBrush bolt_br(
                Gdiplus::PointF(x + 90.0f * s, y + 62.0f * s),
                Gdiplus::PointF(x + 168.0f * s, y + 196.0f * s),
                Gdiplus::Color(255, 56, 189, 248),
                Gdiplus::Color(255, 52, 211, 153)
            );
            g.FillPolygon(&bolt_br, bolt, 6);
        }

        std::optional<std::string> browse_folder_dialog(HWND owner, const wchar_t* title) {
            IFileOpenDialog* dlg = nullptr;
            if (FAILED(CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_ALL, IID_IFileOpenDialog, reinterpret_cast<void**>(&dlg)))) {
                return std::nullopt;
            }
            DWORD opts = 0;
            dlg->GetOptions(&opts);
            dlg->SetOptions(opts | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM);
            dlg->SetTitle(title);

            std::optional<std::string> result;
            if (SUCCEEDED(dlg->Show(owner))) {
                IShellItem* item = nullptr;
                if (SUCCEEDED(dlg->GetResult(&item)) && item) {
                    PWSTR path = nullptr;
                    if (SUCCEEDED(item->GetDisplayName(SIGDN_FILESYSPATH, &path)) && path) {
                        result = wide_to_utf8(path);
                        CoTaskMemFree(path);
                    }
                    item->Release();
                }
            }
            dlg->Release();
            return result;
        }

        std::optional<std::string> browse_asn1_file(HWND owner, bool save_mode, const wchar_t* title) {
            COMDLG_FILTERSPEC filters[2] = {
                {L"Definicoes ASN.1 (*.asn1;*.asn)", L"*.asn1;*.asn"},
                {L"Todos os arquivos (*.*)", L"*.*"}
            };
            std::optional<std::string> result;
            if (!save_mode) {
                IFileOpenDialog* dlg = nullptr;
                if (FAILED(CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_ALL, IID_IFileOpenDialog, reinterpret_cast<void**>(&dlg)))) {
                    return std::nullopt;
                }
                dlg->SetFileTypes(2, filters);
                dlg->SetTitle(title);
                if (SUCCEEDED(dlg->Show(owner))) {
                    IShellItem* item = nullptr;
                    if (SUCCEEDED(dlg->GetResult(&item)) && item) {
                        PWSTR path = nullptr;
                        if (SUCCEEDED(item->GetDisplayName(SIGDN_FILESYSPATH, &path)) && path) {
                            result = wide_to_utf8(path);
                            CoTaskMemFree(path);
                        }
                        item->Release();
                    }
                }
                dlg->Release();
            }
            else {
                IFileSaveDialog* dlg = nullptr;
                if (FAILED(CoCreateInstance(CLSID_FileSaveDialog, nullptr, CLSCTX_ALL, IID_IFileSaveDialog, reinterpret_cast<void**>(&dlg)))) {
                    return std::nullopt;
                }
                dlg->SetFileTypes(2, filters);
                dlg->SetDefaultExtension(L"asn1");
                dlg->SetFileName(L"vmd_export.asn1");
                dlg->SetTitle(title);
                if (SUCCEEDED(dlg->Show(owner))) {
                    IShellItem* item = nullptr;
                    if (SUCCEEDED(dlg->GetResult(&item)) && item) {
                        PWSTR path = nullptr;
                        if (SUCCEEDED(item->GetDisplayName(SIGDN_FILESYSPATH, &path)) && path) {
                            result = wide_to_utf8(path);
                            CoTaskMemFree(path);
                        }
                        item->Release();
                    }
                }
                dlg->Release();
            }
            return result;
        }

        // Subclass ListView to dark-paint its Header control
        LRESULT CALLBACK dark_listview_subclass(
            HWND hwnd, UINT msg, WPARAM wp, LPARAM lp, UINT_PTR, DWORD_PTR
        ) {
            if (msg == WM_NOTIFY) {
                auto* hdr = reinterpret_cast<NMHDR*>(lp);
                if (hdr && hdr->code == NM_CUSTOMDRAW && hdr->hwndFrom == ListView_GetHeader(hwnd)) {
                    auto* cd = reinterpret_cast<NMCUSTOMDRAW*>(lp);
                    if (cd->dwDrawStage == CDDS_PREPAINT) {
                        return CDRF_NOTIFYITEMDRAW;
                    }
                    if (cd->dwDrawStage == CDDS_ITEMPREPAINT) {
                        HBRUSH br = CreateSolidBrush(kColHeaderBg);
                        FillRect(cd->hdc, &cd->rc, br);
                        DeleteObject(br);

                        HPEN pen = CreatePen(PS_SOLID, 1, RGB(51, 65, 85));
                        auto old = SelectObject(cd->hdc, pen);
                        MoveToEx(cd->hdc, cd->rc.right - 1, cd->rc.top + 4, nullptr);
                        LineTo(cd->hdc, cd->rc.right - 1, cd->rc.bottom - 4);
                        MoveToEx(cd->hdc, cd->rc.left, cd->rc.bottom - 1, nullptr);
                        LineTo(cd->hdc, cd->rc.right, cd->rc.bottom - 1);
                        SelectObject(cd->hdc, old);
                        DeleteObject(pen);

                        wchar_t buf[128]{};
                        HDITEMW hdi{};
                        hdi.mask       = HDI_TEXT;
                        hdi.pszText    = buf;
                        hdi.cchTextMax = 127;
                        Header_GetItem(hdr->hwndFrom, static_cast<int>(cd->dwItemSpec), &hdi);

                        RECT tr = cd->rc;
                        tr.left += 8;
                        tr.right -= 4;
                        SetBkMode(cd->hdc, TRANSPARENT);
                        SetTextColor(cd->hdc, kColCyan);
                        DrawTextW(cd->hdc, buf, -1, &tr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
                        return CDRF_SKIPDEFAULT;
                    }
                }
            }
            return DefSubclassProc(hwnd, msg, wp, lp);
        }

        // Track mouse hover for owner-drawn buttons
        LRESULT CALLBACK hover_btn_subclass(
            HWND hwnd, UINT msg, WPARAM wp, LPARAM lp, UINT_PTR, DWORD_PTR ref_data
        ) {
            auto* meta = reinterpret_cast<BtnMeta*>(ref_data);
            if (meta) {
                if (msg == WM_MOUSEMOVE && !meta->hovered) {
                    meta->hovered = true;
                    TRACKMOUSEEVENT tme{sizeof(tme), TME_LEAVE, hwnd, 0};
                    TrackMouseEvent(&tme);
                    InvalidateRect(hwnd, nullptr, FALSE);
                }
                else if (msg == WM_MOUSELEAVE && meta->hovered) {
                    meta->hovered = false;
                    InvalidateRect(hwnd, nullptr, FALSE);
                }
            }
            return DefSubclassProc(hwnd, msg, wp, lp);
        }

        struct GuiState {
            HWND      hwnd{nullptr};
            HINSTANCE hinst{nullptr};
            HICON     icon_big{nullptr};
            HICON     icon_small{nullptr};
            HFONT     font_ui{nullptr};
            HFONT     font_bold{nullptr};
            HFONT     font_title{nullptr};
            HFONT     font_mono{nullptr};
            HBRUSH    br_bg{nullptr};
            HBRUSH    br_card{nullptr};
            HBRUSH    br_input{nullptr};

            int         active_tab{0}; // 0 = Server, 1 = Client
            std::string status_text{"Pronto — erim-mms v1.1.0 (ISO 9506 / IEC 61850-8-1 + File Transfer)"};
            COLORREF    status_color{kColEmerald};
            bool        tray_added{false};

            std::unordered_map<int, BtnMeta> btn_meta;
            std::vector<HWND>                server_ctrls;
            std::vector<HWND>                client_ctrls;

            // Control handles
            HWND btn_tab_srv{nullptr}, btn_tab_cli{nullptr}, btn_refresh{nullptr}, btn_stop_all{nullptr}, btn_tray{nullptr};

            // Server tab
            HWND srv_dir{nullptr}, srv_browse{nullptr}, srv_port{nullptr}, srv_tls{nullptr}, srv_start{nullptr};
            HWND srv_combo{nullptr}, srv_stop{nullptr}, srv_open{nullptr};
            HWND srv_load{nullptr}, srv_unload{nullptr}, srv_export{nullptr};
            HWND srv_list{nullptr};
            HWND srv_path{nullptr}, srv_type{nullptr}, srv_buftm{nullptr}, srv_add{nullptr}, srv_rem{nullptr};
            HWND srv_val{nullptr}, srv_set{nullptr}, srv_get{nullptr};
            HWND srv_logs{nullptr}, srv_clr_logs{nullptr};

            // Client tab
            HWND cli_dir{nullptr}, cli_browse{nullptr}, cli_start{nullptr};
            HWND cli_combo{nullptr}, cli_stop{nullptr}, cli_open{nullptr};
            HWND cli_target{nullptr}, cli_tls{nullptr}, cli_conn{nullptr}, cli_disconn{nullptr};
            HWND cli_list_conns{nullptr};
            HWND cli_identify{nullptr}, cli_list_btn{nullptr}, cli_upload{nullptr}, cli_download{nullptr};
            HWND cli_list_vars{nullptr};
            HWND cli_path{nullptr}, cli_val{nullptr}, cli_buftm{nullptr};
            HWND cli_get{nullptr}, cli_set{nullptr}, cli_sub{nullptr}, cli_unsub{nullptr};
            HWND cli_reports{nullptr};

            // Cached daemon lists
            std::vector<erim::reg::DaemonRecord> servers;
            std::vector<erim::reg::DaemonRecord> clients;
            std::string                            selected_server_ipc;
            std::string                            selected_client_ipc;
            std::string                            selected_client_dir;
            std::string                            last_loaded_asn1;

            void set_status(std::string_view msg, bool is_err = false) {
                status_text  = std::string(msg);
                status_color = is_err ? kColRose : kColEmerald;
                RECT rc{};
                GetClientRect(hwnd, &rc);
                RECT sb{0, rc.bottom - 30, rc.right, rc.bottom};
                InvalidateRect(hwnd, &sb, FALSE);
            }

            HWND make_btn(int id, const wchar_t* text, BtnStyle style, int tab_group) {
                HWND h = CreateWindowExW(
                    0, L"BUTTON", text, WS_CHILD | WS_VISIBLE | BS_OWNERDRAW | WS_TABSTOP,
                    0, 0, 100, 30, hwnd, as_menu(id), hinst, nullptr
                );
                SendMessageW(h, WM_SETFONT, reinterpret_cast<WPARAM>(font_bold), TRUE);
                btn_meta[id] = BtnMeta{style, false};
                SetWindowSubclass(h, hover_btn_subclass, 1, reinterpret_cast<DWORD_PTR>(&btn_meta[id]));
                if (tab_group == 0) server_ctrls.push_back(h);
                else if (tab_group == 1) client_ctrls.push_back(h);
                return h;
            }

            HWND make_edit(int id, const wchar_t* text, DWORD extra, int tab_group, bool mono = false) {
                HWND h = CreateWindowExW(
                    WS_EX_CLIENTEDGE, L"EDIT", text,
                    WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL | extra,
                    0, 0, 100, 26, hwnd, as_menu(id), hinst, nullptr
                );
                SendMessageW(h, WM_SETFONT, reinterpret_cast<WPARAM>(mono ? font_mono : font_ui), TRUE);
                SetWindowTheme(h, L"DarkMode_CFD", nullptr);
                if (tab_group == 0) server_ctrls.push_back(h);
                else if (tab_group == 1) client_ctrls.push_back(h);
                return h;
            }

            HWND make_combo(int id, DWORD style, int tab_group) {
                HWND h = CreateWindowExW(
                    0, L"COMBOBOX", L"", WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_VSCROLL | style,
                    0, 0, 140, 240, hwnd, as_menu(id), hinst, nullptr
                );
                SendMessageW(h, WM_SETFONT, reinterpret_cast<WPARAM>(font_ui), TRUE);
                SetWindowTheme(h, L"DarkMode_CFD", nullptr);
                if (tab_group == 0) server_ctrls.push_back(h);
                else if (tab_group == 1) client_ctrls.push_back(h);
                return h;
            }

            HWND make_check(int id, const wchar_t* text, int tab_group) {
                HWND h = CreateWindowExW(
                    0, L"BUTTON", text, WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX,
                    0, 0, 100, 24, hwnd, as_menu(id), hinst, nullptr
                );
                SendMessageW(h, WM_SETFONT, reinterpret_cast<WPARAM>(font_ui), TRUE);
                SetWindowTheme(h, L"", L"");
                if (tab_group == 0) server_ctrls.push_back(h);
                else if (tab_group == 1) client_ctrls.push_back(h);
                return h;
            }

            HWND make_listview(int id, int tab_group, const std::vector<std::pair<const wchar_t*, int>>& cols) {
                HWND h = CreateWindowExW(
                    0, WC_LISTVIEWW, L"",
                    WS_CHILD | WS_VISIBLE | LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS | WS_BORDER,
                    0, 0, 100, 100, hwnd, as_menu(id), hinst, nullptr
                );
                SendMessageW(h, WM_SETFONT, reinterpret_cast<WPARAM>(font_ui), TRUE);
                ListView_SetExtendedListViewStyle(h, LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER);
                ListView_SetBkColor(h, kColRowA);
                ListView_SetTextBkColor(h, kColRowA);
                ListView_SetTextColor(h, kColText);
                SetWindowTheme(h, L"DarkMode_Explorer", nullptr);
                SetWindowSubclass(h, dark_listview_subclass, 1, 0);

                for (size_t i = 0; i < cols.size(); ++i) {
                    LVCOLUMNW col{};
                    col.mask    = LVCF_TEXT | LVCF_WIDTH | LVCF_SUBITEM;
                    col.pszText = const_cast<wchar_t*>(cols[i].first);
                    col.cx      = cols[i].second;
                    col.iSubItem = static_cast<int>(i);
                    ListView_InsertColumn(h, static_cast<int>(i), &col);
                }
                if (tab_group == 0) server_ctrls.push_back(h);
                else if (tab_group == 1) client_ctrls.push_back(h);
                return h;
            }

            void switch_tab(int tab) {
                active_tab = tab;
                btn_meta[kIdTabServer].style = (tab == 0) ? BtnStyle::TabActive : BtnStyle::TabInactive;
                btn_meta[kIdTabClient].style = (tab == 1) ? BtnStyle::TabActive : BtnStyle::TabInactive;
                for (HWND h : server_ctrls) ShowWindow(h, tab == 0 ? SW_SHOW : SW_HIDE);
                for (HWND h : client_ctrls) ShowWindow(h, tab == 1 ? SW_SHOW : SW_HIDE);
                InvalidateRect(hwnd, nullptr, TRUE);
                refresh_all(true);
            }

            void layout() {
                RECT rc{};
                GetClientRect(hwnd, &rc);
                int W = max(920, static_cast<int>(rc.right - rc.left));
                int H = max(660, static_cast<int>(rc.bottom - rc.top));
                int pad = 16;

                // Header bar (height 68)
                MoveWindow(btn_tab_srv,  270, 18, 178, 34, TRUE);
                MoveWindow(btn_tab_cli,  456, 18, 210, 34, TRUE);
                MoveWindow(btn_refresh,  W - 318, 20, 92, 30, TRUE);
                MoveWindow(btn_stop_all, W - 218, 20, 108, 30, TRUE);
                MoveWindow(btn_tray,     W - 102, 20, 86, 30, TRUE);

                int y0    = 80;
                int cardW = W - 2 * pad;
                int innerL = pad + 14;
                int innerR = W - pad - 14;
                int innerW = innerR - innerL;

                // ===== TAB 0: SERVER =====
                // Card 1: Server Daemon Management (y: 80..186, h: 106)
                int r1 = y0 + 34;
                int dirW = max(180, innerW - 430);
                MoveWindow(srv_dir,    innerL + 58, r1, dirW, 26, TRUE);
                MoveWindow(srv_browse, innerL + 64 + dirW, r1 - 1, 90, 28, TRUE);
                MoveWindow(srv_port,   innerL + 196 + dirW, r1, 70, 26, TRUE);
                MoveWindow(srv_tls,    innerL + 274 + dirW, r1 + 2, 54, 22, TRUE);
                MoveWindow(srv_start,  innerR - 140, r1 - 2, 140, 30, TRUE);

                int r2 = y0 + 68;
                int selW = max(240, innerW - 360);
                MoveWindow(srv_combo,    innerL + 102, r2, selW, 220, TRUE);
                MoveWindow(srv_stop,     innerR - 232, r2 - 2, 114, 28, TRUE);
                MoveWindow(srv_open,     innerR - 110, r2 - 2, 110, 28, TRUE);

                // Card 2: VMD AST Explorer (y: 198 .. H - 186)
                int c2Y = 198;
                int logH = 136;
                int c2H  = max(260, (H - 36 - logH - 12) - c2Y);
                MoveWindow(srv_load,   innerR - 388, c2Y + 8, 124, 26, TRUE);
                MoveWindow(srv_unload, innerR - 258, c2Y + 8, 126, 26, TRUE);
                MoveWindow(srv_export, innerR - 126, c2Y + 8, 126, 26, TRUE);

                int lvY = c2Y + 42;
                int lvH = max(110, c2H - 120);
                MoveWindow(srv_list, innerL, lvY, innerW, lvH, TRUE);

                int rowAdd = lvY + lvH + 10;
                int pathW  = max(170, innerW - 470);
                MoveWindow(srv_path,  innerL + 62, rowAdd, pathW, 26, TRUE);
                MoveWindow(srv_type,  innerL + 104 + pathW, rowAdd, 134, 220, TRUE);
                MoveWindow(srv_buftm, innerL + 286 + pathW, rowAdd, 64, 26, TRUE);
                MoveWindow(srv_add,   innerR - 208, rowAdd - 1, 108, 28, TRUE);
                MoveWindow(srv_rem,   innerR - 94, rowAdd - 1, 94, 28, TRUE);

                int rowVal = rowAdd + 34;
                int valW   = max(220, innerW - 294);
                MoveWindow(srv_val, innerL + 62, rowVal, valW, 26, TRUE);
                MoveWindow(srv_set, innerR - 224, rowVal - 1, 122, 28, TRUE);
                MoveWindow(srv_get, innerR - 96, rowVal - 1, 96, 28, TRUE);

                // Card 3: Activity Logs
                int c3Y = c2Y + c2H + 12;
                MoveWindow(srv_clr_logs, innerR - 86, c3Y + 6, 86, 24, TRUE);
                MoveWindow(srv_logs, innerL, c3Y + 34, innerW, max(60, logH - 42), TRUE);

                // ===== TAB 1: CLIENT =====
                // Card 1: Client Daemon & Connection Pool (y: 80..294, h: 214)
                int cr1 = y0 + 34;
                int cdirW = max(160, innerW - 600);
                MoveWindow(cli_dir,    innerL + 58, cr1, cdirW, 26, TRUE);
                MoveWindow(cli_browse, innerL + 64 + cdirW, cr1 - 1, 86, 28, TRUE);
                MoveWindow(cli_start,  innerL + 156 + cdirW, cr1 - 1, 128, 28, TRUE);
                int ccombX = innerL + 292 + cdirW;
                int ccombW = max(120, (innerR - 216) - ccombX);
                MoveWindow(cli_combo, ccombX, cr1, ccombW, 220, TRUE);
                MoveWindow(cli_stop,  innerR - 210, cr1 - 1, 104, 28, TRUE);
                MoveWindow(cli_open,  innerR - 100, cr1 - 1, 100, 28, TRUE);

                int cr2 = y0 + 70;
                int tgtW = max(200, innerW - 350);
                MoveWindow(cli_target,  innerL + 58, cr2, tgtW, 26, TRUE);
                MoveWindow(cli_tls,     innerL + 66 + tgtW, cr2 + 2, 54, 22, TRUE);
                MoveWindow(cli_conn,    innerR - 226, cr2 - 1, 112, 28, TRUE);
                MoveWindow(cli_disconn, innerR - 108, cr2 - 1, 108, 28, TRUE);

                MoveWindow(cli_list_conns, innerL, y0 + 104, innerW, 100, TRUE);

                // Card 2: Remote Variables & Operations
                int cc2Y = 306;
                int repH = 128;
                int cc2H = max(180, (H - 36 - repH - 12) - cc2Y);
                MoveWindow(cli_upload,   innerR - 538, cc2Y + 8, 124, 26, TRUE);
                MoveWindow(cli_download, innerR - 408, cc2Y + 8, 124, 26, TRUE);
                MoveWindow(cli_identify, innerR - 278, cc2Y + 8, 118, 26, TRUE);
                MoveWindow(cli_list_btn, innerR - 154, cc2Y + 8, 154, 26, TRUE);

                int clvY = cc2Y + 40;
                int clvH = max(72, cc2H - 114);
                MoveWindow(cli_list_vars, innerL, clvY, innerW, clvH, TRUE);

                int cop1 = clvY + clvH + 8;
                int cpW  = max(180, (innerW - 220) / 2);
                MoveWindow(cli_path,  innerL + 64, cop1, cpW, 26, TRUE);
                MoveWindow(cli_val,   innerL + 114 + cpW, cop1, max(120, innerW - 114 - cpW - 134), 26, TRUE);
                MoveWindow(cli_buftm, innerR - 72, cop1, 72, 26, TRUE);

                int cop2 = cop1 + 34;
                int bw   = (innerW - 24) / 4;
                MoveWindow(cli_get,   innerL, cop2, bw, 28, TRUE);
                MoveWindow(cli_set,   innerL + bw + 8, cop2, bw, 28, TRUE);
                MoveWindow(cli_sub,   innerL + 2 * (bw + 8), cop2, bw, 28, TRUE);
                MoveWindow(cli_unsub, innerL + 3 * (bw + 8), cop2, innerW - 3 * (bw + 8), 28, TRUE);

                // Card 3: Live InformationReport feed
                int cc3Y = cc2Y + cc2H + 12;
                MoveWindow(cli_reports, innerL, cc3Y + 32, innerW, max(60, repH - 40), TRUE);

                (void)cardW;
            }

            void refresh_instances() {
                auto all = erim::reg::load_active_records();
                servers.clear();
                clients.clear();
                for (const auto& inst : all) {
                    if (inst.role == "client") clients.push_back(inst);
                    else servers.push_back(inst);
                }

                // Populate server combo
                int sel_srv_idx = -1;
                SendMessageW(srv_combo, CB_RESETCONTENT, 0, 0);
                for (size_t i = 0; i < servers.size(); ++i) {
                    const auto& s = servers[i];
                    std::string label = ":" + std::to_string(s.port) + (s.tls ? " [TLS] | " : " | ")
                                      + s.dir + " (PID " + std::to_string(s.pid) + ")";
                    SendMessageW(srv_combo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(utf8_to_wide(label).c_str()));
                    if (s.ipc_id == selected_server_ipc) sel_srv_idx = static_cast<int>(i);
                }
                if (sel_srv_idx < 0 && !servers.empty()) {
                    sel_srv_idx         = 0;
                    selected_server_ipc = servers[0].ipc_id;
                }
                else if (servers.empty()) {
                    selected_server_ipc.clear();
                }
                if (sel_srv_idx >= 0) SendMessageW(srv_combo, CB_SETCURSEL, static_cast<WPARAM>(sel_srv_idx), 0);

                // Populate client combo
                int sel_cli_idx = -1;
                SendMessageW(cli_combo, CB_RESETCONTENT, 0, 0);
                for (size_t i = 0; i < clients.size(); ++i) {
                    const auto& c = clients[i];
                    std::string label = c.dir + " (PID " + std::to_string(c.pid) + ")";
                    SendMessageW(cli_combo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(utf8_to_wide(label).c_str()));
                    if (c.ipc_id == selected_client_ipc) sel_cli_idx = static_cast<int>(i);
                }
                if (sel_cli_idx < 0 && !clients.empty()) {
                    sel_cli_idx         = 0;
                    selected_client_ipc = clients[0].ipc_id;
                    selected_client_dir = clients[0].dir;
                }
                else if (clients.empty()) {
                    selected_client_ipc.clear();
                    selected_client_dir.clear();
                }
                else if (sel_cli_idx >= 0) {
                    selected_client_dir = clients[static_cast<size_t>(sel_cli_idx)].dir;
                }
                if (sel_cli_idx >= 0) SendMessageW(cli_combo, CB_SETCURSEL, static_cast<WPARAM>(sel_cli_idx), 0);
            }

            void refresh_server_vars() {
                ListView_DeleteAllItems(srv_list);
                if (selected_server_ipc.empty()) return;

                json        resp;
                std::string err;
                if (!erim::mms::ipc_call(selected_server_ipc, {{"op", "list"}}, resp, err)) return;

                int row = 0;
                for (const auto& item : resp.value("items", json::array())) {
                    std::string p     = item.value("path", std::string{});
                    std::string t     = item.value("type", std::string{});
                    if (t == "array" && item.contains("elem_type")) {
                        t = "array<" + item.value("elem_type", std::string{"?"}) + ","
                          + std::to_string(item.value("length", 0)) + ">";
                    }
                    uint32_t    bms   = item.value("report_ms", uint32_t{0});
                    std::string rep_s = bms > 0 ? (std::to_string(bms) + " ms") : "none";
                    std::string val_s = item.contains("value")
                                            ? (item["value"].is_string() ? item["value"].get<std::string>() : item["value"].dump())
                                            : "";

                    std::wstring wp = utf8_to_wide(p);
                    LVITEMW      lvi{};
                    lvi.mask    = LVIF_TEXT;
                    lvi.iItem   = row;
                    lvi.pszText = wp.data();
                    ListView_InsertItem(srv_list, &lvi);

                    std::wstring wt = utf8_to_wide(t);
                    std::wstring wr = utf8_to_wide(rep_s);
                    std::wstring wv = utf8_to_wide(val_s);
                    ListView_SetItemText(srv_list, row, 1, wt.data());
                    ListView_SetItemText(srv_list, row, 2, wr.data());
                    ListView_SetItemText(srv_list, row, 3, wv.data());
                    ++row;
                }
            }

            void refresh_server_logs() {
                auto        lines = erim::log::read_recent_lines(60);
                std::string joined;
                for (const auto& l : lines) {
                    joined += l;
                    joined += "\r\n";
                }
                if (joined != get_ctrl_utf8(srv_logs)) {
                    set_ctrl_utf8(srv_logs, joined);
                    int len = GetWindowTextLengthW(srv_logs);
                    SendMessageW(srv_logs, EM_SETSEL, static_cast<WPARAM>(len), static_cast<LPARAM>(len));
                    SendMessageW(srv_logs, EM_SCROLLCARET, 0, 0);
                }
            }

            void refresh_client_conns() {
                ListView_DeleteAllItems(cli_list_conns);
                if (selected_client_ipc.empty()) return;

                json        resp;
                std::string err;
                if (!erim::mms::ipc_call(selected_client_ipc, {{"op", "connections"}}, resp, err)) return;

                int row = 0;
                for (const auto& c : resp.value("connections", json::array())) {
                    std::wstring wid = utf8_to_wide("#" + std::to_string(c.value("id", 0)));
                    std::wstring wu  = utf8_to_wide(c.value("url", std::string{}));
                    std::wstring wp  = utf8_to_wide(std::to_string(c.value("port", 0)));
                    std::wstring wt  = utf8_to_wide(c.value("tls", false) ? "Sim" : "Nao");
                    std::wstring wa  = utf8_to_wide(c.value("alias", std::string{}));

                    LVITEMW lvi{};
                    lvi.mask    = LVIF_TEXT;
                    lvi.iItem   = row;
                    lvi.pszText = wid.data();
                    ListView_InsertItem(cli_list_conns, &lvi);
                    ListView_SetItemText(cli_list_conns, row, 1, wu.data());
                    ListView_SetItemText(cli_list_conns, row, 2, wp.data());
                    ListView_SetItemText(cli_list_conns, row, 3, wt.data());
                    ListView_SetItemText(cli_list_conns, row, 4, wa.data());
                    ++row;
                }
            }

            void refresh_client_reports() {
                if (selected_client_dir.empty()) {
                    set_ctrl_utf8(cli_reports, "(Nenhum daemon cliente selecionado)");
                    return;
                }
                auto rp = std::filesystem::path(selected_client_dir) / "reports.log";
                std::ifstream fin(rp);
                if (!fin) {
                    set_ctrl_utf8(cli_reports, "(Aguardando InformationReport em " + rp.string() + " ...)");
                    return;
                }
                std::vector<std::string> lines;
                std::string              line;
                while (std::getline(fin, line)) {
                    if (!line.empty() && line.back() == '\r') line.pop_back();
                    lines.push_back(std::move(line));
                }
                size_t      start = lines.size() > 80 ? (lines.size() - 80) : 0;
                std::string joined;
                for (size_t i = start; i < lines.size(); ++i) {
                    joined += lines[i];
                    joined += "\r\n";
                }
                if (joined != get_ctrl_utf8(cli_reports)) {
                    set_ctrl_utf8(cli_reports, joined);
                    int len = GetWindowTextLengthW(cli_reports);
                    SendMessageW(cli_reports, EM_SETSEL, static_cast<WPARAM>(len), static_cast<LPARAM>(len));
                    SendMessageW(cli_reports, EM_SCROLLCARET, 0, 0);
                }
            }

            void refresh_all(bool refresh_tables) {
                refresh_instances();
                if (active_tab == 0) {
                    if (refresh_tables) refresh_server_vars();
                    refresh_server_logs();
                }
                else {
                    if (refresh_tables) refresh_client_conns();
                    refresh_client_reports();
                }
            }

            std::string selected_conn_selector() const {
                int idx = ListView_GetNextItem(cli_list_conns, -1, LVNI_SELECTED);
                if (idx < 0) return {};
                wchar_t alias[128]{}, idbuf[32]{};
                ListView_GetItemText(cli_list_conns, idx, 4, alias, 127);
                ListView_GetItemText(cli_list_conns, idx, 0, idbuf, 31);
                std::string a = trim_copy(wide_to_utf8(alias));
                if (!a.empty()) return "#" + a;
                return trim_copy(wide_to_utf8(idbuf));
            }

            // ===== ACTIONS =====
            void on_start_server() {
                std::string dir_s  = trim_copy(get_ctrl_utf8(srv_dir));
                std::string port_s = trim_copy(get_ctrl_utf8(srv_port));
                bool        tls    = (SendMessageW(srv_tls, BM_GETCHECK, 0, 0) == BST_CHECKED);

                uint16_t port = tls ? uint16_t{3782} : uint16_t{10102};
                if (!port_s.empty()) {
                    try {
                        unsigned long v = std::stoul(port_s);
                        if (v == 0 || v > 65535) throw std::out_of_range("port");
                        port = static_cast<uint16_t>(v);
                    }
                    catch (...) {
                        set_status("Porta invalida: " + port_s, true);
                        return;
                    }
                }

                erim::mms::DaemonConfig cfg;
                cfg.port = port;
                cfg.tls  = tls;
                if (dir_s.empty()) {
                    cfg.dir         = erim::reg::normalize_dir(erim::reg::make_temp_dir("srv-" + std::to_string(port)));
                    cfg.is_temp_dir = true;
                }
                else {
                    std::error_code ec;
                    std::filesystem::create_directories(dir_s, ec);
                    cfg.dir = erim::reg::normalize_dir(std::filesystem::path(dir_s));
                }
                cfg.ipc_id = erim::reg::make_ipc_id("server", cfg.dir);

                uint64_t    pid = 0;
                std::string err;
                if (!erim::mms::launch_server_daemon(cfg, pid, err)) {
                    set_status("Erro ao iniciar servidor: " + err, true);
                    return;
                }
                selected_server_ipc = cfg.ipc_id;
                set_status("Servidor MMS iniciado na porta " + std::to_string(port) + " (PID " + std::to_string(pid) + ")");
                refresh_all(true);
            }

            void on_stop_selected_server() {
                if (selected_server_ipc.empty()) { set_status("Nenhum servidor selecionado", true); return; }
                json        resp;
                std::string err;
                if (!erim::mms::ipc_call(selected_server_ipc, {{"op", "stop"}}, resp, err)) {
                    set_status("Erro ao parar servidor: " + err, true);
                    return;
                }
                set_status("Servidor encerrado com sucesso.");
                Sleep(150);
                refresh_all(true);
            }

            void on_server_add_var() {
                if (selected_server_ipc.empty()) { set_status("Inicie ou selecione um servidor primeiro.", true); return; }
                std::string p   = trim_copy(get_ctrl_utf8(srv_path));
                std::string t   = trim_copy(get_ctrl_utf8(srv_type));
                std::string bms = trim_copy(get_ctrl_utf8(srv_buftm));
                if (p.empty() || t.empty()) { set_status("Informe Caminho e Tipo (ex: SE.Meter.V / float ou array<float,4>).", true); return; }

                uint32_t    report_ms = 0;
                std::string err;
                if (!bms.empty() && bms != "0") {
                    if (!erim::mms::parse_report_interval(bms, report_ms, err)) {
                        set_status(err, true);
                        return;
                    }
                }
                json resp;
                if (!erim::mms::ipc_call(selected_server_ipc, {{"op", "add"}, {"path", p}, {"type", t}, {"report_ms", report_ms}}, resp, err)) {
                    set_status("Erro --add: " + err, true);
                    return;
                }
                set_status("Adicionado: " + p + " (" + t + ")");
                refresh_server_vars();
            }

            void on_server_rem_var() {
                if (selected_server_ipc.empty()) return;
                std::string p = trim_copy(get_ctrl_utf8(srv_path));
                if (p.empty()) { set_status("Informe ou selecione o caminho para remover.", true); return; }
                json        resp;
                std::string err;
                if (!erim::mms::ipc_call(selected_server_ipc, {{"op", "remove"}, {"path", p}}, resp, err)) {
                    set_status("Erro --remove: " + err, true);
                    return;
                }
                set_status("Removido: " + p);
                refresh_server_vars();
            }

            void on_server_set_val() {
                if (selected_server_ipc.empty()) return;
                std::string p = trim_copy(get_ctrl_utf8(srv_path));
                std::string v = trim_copy(get_ctrl_utf8(srv_val));
                if (p.empty()) { set_status("Informe o caminho da variavel/node.", true); return; }
                json req = {{"op", "set"}, {"items", json::array({{{"path", p}, {"value", v}}})}};
                json resp;
                std::string err;
                if (!erim::mms::ipc_call(selected_server_ipc, req, resp, err)) {
                    set_status("Erro --set: " + err, true);
                    return;
                }
                set_status("Valor definido em " + p + " = " + v);
                refresh_server_vars();
            }

            void on_server_get_val() {
                if (selected_server_ipc.empty()) return;
                std::string p = trim_copy(get_ctrl_utf8(srv_path));
                if (p.empty()) { set_status("Informe o caminho para ler.", true); return; }
                json        resp;
                std::string err;
                if (!erim::mms::ipc_call(selected_server_ipc, {{"op", "get"}, {"paths", {p}}}, resp, err)) {
                    set_status("Erro --get: " + err, true);
                    return;
                }
                const auto& v = resp["values"][p];
                std::string s = v.is_string() ? v.get<std::string>() : v.dump();
                set_ctrl_utf8(srv_val, s);
                set_status("GET " + p + " = " + s);
            }

            void on_server_load_asn1() {
                if (selected_server_ipc.empty()) { set_status("Inicie ou selecione um servidor primeiro.", true); return; }
                auto path = browse_asn1_file(hwnd, false, L"Carregar definicoes ASN.1 na AST do Servidor");
                if (!path) return;
                json        resp;
                std::string err;
                if (!erim::mms::ipc_call(selected_server_ipc, {{"op", "load"}, {"file", *path}}, resp, err)) {
                    set_status("Erro --load: " + err, true);
                    return;
                }
                last_loaded_asn1 = *path;
                set_status("ASN.1 carregado: " + std::filesystem::path(*path).filename().string()
                           + " (" + std::to_string(resp.value("loaded", 0)) + " definicoes)");
                refresh_server_vars();
            }

            void on_server_unload_asn1() {
                if (selected_server_ipc.empty()) return;
                std::string target = last_loaded_asn1;
                if (target.empty()) {
                    auto path = browse_asn1_file(hwnd, false, L"Selecionar arquivo ASN.1 para descarregar");
                    if (!path) return;
                    target = *path;
                }
                json        resp;
                std::string err;
                if (!erim::mms::ipc_call(selected_server_ipc, {{"op", "unload"}, {"file", target}}, resp, err)) {
                    set_status("Erro --unload: " + err, true);
                    return;
                }
                last_loaded_asn1.clear();
                set_status("Descarregado (" + std::to_string(resp.value("removed", 0)) + " itens removidos).");
                refresh_server_vars();
            }

            void on_server_export_asn1() {
                if (selected_server_ipc.empty()) return;
                auto path = browse_asn1_file(hwnd, true, L"Exportar AST VMD como arquivo .asn1");
                if (!path) return;
                json        resp;
                std::string err;
                if (!erim::mms::ipc_call(selected_server_ipc, {{"op", "export"}}, resp, err)) {
                    set_status("Erro --export: " + err, true);
                    return;
                }
                std::ofstream fout(*path, std::ios::binary);
                if (!fout) { set_status("Nao foi possivel gravar " + *path, true); return; }
                fout << resp.value("asn1", std::string{});
                set_status("AST exportada para " + *path);
            }

            void on_start_client() {
                std::string dir_s = trim_copy(get_ctrl_utf8(cli_dir));
                erim::mms::ClientDaemonConfig cfg;
                if (dir_s.empty()) {
                    cfg.dir         = erim::reg::normalize_dir(erim::reg::make_temp_dir("client-gui"));
                    cfg.is_temp_dir = true;
                }
                else {
                    std::error_code ec;
                    std::filesystem::create_directories(dir_s, ec);
                    cfg.dir = erim::reg::normalize_dir(std::filesystem::path(dir_s));
                }
                cfg.ipc_id = erim::reg::make_ipc_id("client", cfg.dir);

                uint64_t    pid = 0;
                std::string err;
                if (!erim::mms::launch_client_daemon(cfg, pid, err)) {
                    set_status("Erro ao iniciar daemon cliente: " + err, true);
                    return;
                }
                selected_client_ipc = cfg.ipc_id;
                selected_client_dir = cfg.dir;
                set_status("Daemon Cliente iniciado em " + cfg.dir + " (PID " + std::to_string(pid) + ")");
                refresh_all(true);
            }

            void on_stop_selected_client() {
                if (selected_client_ipc.empty()) { set_status("Nenhum cliente selecionado.", true); return; }
                json        resp;
                std::string err;
                if (!erim::mms::ipc_call(selected_client_ipc, {{"op", "stop"}}, resp, err)) {
                    set_status("Erro ao parar cliente: " + err, true);
                    return;
                }
                set_status("Daemon Cliente encerrado.");
                Sleep(150);
                refresh_all(true);
            }

            void on_client_connect() {
                if (selected_client_ipc.empty()) {
                    on_start_client();
                    if (selected_client_ipc.empty()) return;
                }
                std::string raw = trim_copy(get_ctrl_utf8(cli_target));
                if (raw.empty()) { set_status("Informe o destino (ex: 127.0.0.1:10102:sub_norte).", true); return; }
                bool tls = (SendMessageW(cli_tls, BM_GETCHECK, 0, 0) == BST_CHECKED);

                std::vector<erim::mms::ClientTargetSpec> parsed;
                std::string                              err;
                if (!erim::cli::parse_url_list(raw, tls, parsed, err) || parsed.empty()) {
                    set_status("Destino invalido: " + err, true);
                    return;
                }
                json urls = json::array();
                for (const auto& t : parsed) {
                    urls.push_back({{"host", t.host}, {"port", t.port}, {"tls", t.tls}, {"alias", t.alias}});
                }
                json resp;
                if (!erim::mms::ipc_call(selected_client_ipc, {{"op", "connect"}, {"urls", std::move(urls)}}, resp, err)) {
                    set_status("Falha ao conectar: " + err, true);
                    return;
                }
                set_status("Conectado a " + raw);
                refresh_client_conns();
            }

            void on_client_disconnect() {
                if (selected_client_ipc.empty()) return;
                std::string sel = selected_conn_selector();
                if (sel.empty()) { set_status("Selecione uma conexao na tabela para desconectar.", true); return; }
                json        resp;
                std::string err;
                if (!erim::mms::ipc_call(selected_client_ipc, {{"op", "disconnect"}, {"ref", sel}}, resp, err)) {
                    set_status("Erro ao desconectar: " + err, true);
                    return;
                }
                set_status("Desconectado de " + sel);
                refresh_client_conns();
            }

            void on_client_identify() {
                if (selected_client_ipc.empty()) return;
                std::string sel = selected_conn_selector();
                json        req = {{"op", "identify"}, {"ref", sel}};
                json        resp;
                std::string err;
                if (!erim::mms::ipc_call(selected_client_ipc, req, resp, err)) {
                    set_status("Identify falhou: " + err, true);
                    return;
                }
                std::string al  = resp.value("alias", std::string{});
                std::string msg = "Identify [#" + std::to_string(resp.value("id", 0))
                                + (al.empty() ? "" : (":" + al)) + "] "
                                + resp.value("vendor", std::string{}) + " / "
                                + resp.value("model", std::string{}) + " v"
                                + resp.value("revision", std::string{});
                set_status(msg);
            }

            void on_client_list_vars() {
                ListView_DeleteAllItems(cli_list_vars);
                if (selected_client_ipc.empty()) { set_status("Nenhum cliente selecionado.", true); return; }
                std::string sel = selected_conn_selector();
                json        req = {{"op", "list"}, {"ref", sel}};
                json        resp;
                std::string err;
                if (!erim::mms::ipc_call(selected_client_ipc, req, resp, err)) {
                    set_status("Erro ao listar variaveis remotas: " + err, true);
                    return;
                }
                auto names = resp.value("names", std::vector<std::string>{});
                std::vector<std::string> qpaths;
                for (const auto& n : names) qpaths.push_back(sel.empty() ? n : (sel + "." + n));
                json values = json::object();
                if (!qpaths.empty()) {
                    json        gr;
                    std::string gerr;
                    if (erim::mms::ipc_call(selected_client_ipc, {{"op", "get"}, {"paths", qpaths}}, gr, gerr)) {
                        values = gr.value("values", json::object());
                    }
                }
                int row = 0;
                for (const auto& p : qpaths) {
                    std::wstring wp = utf8_to_wide(p);
                    std::string  vs;
                    if (values.contains(p)) {
                        vs = values[p].is_string() ? values[p].get<std::string>() : values[p].dump();
                    }
                    std::wstring wv = utf8_to_wide(vs);
                    LVITEMW lvi{};
                    lvi.mask    = LVIF_TEXT;
                    lvi.iItem   = row;
                    lvi.pszText = wp.data();
                    ListView_InsertItem(cli_list_vars, &lvi);
                    ListView_SetItemText(cli_list_vars, row, 1, wv.data());
                    ++row;
                }
                set_status("Listadas " + std::to_string(qpaths.size()) + " variaveis remotas.");
            }

            void on_client_upload_file() {
                if (selected_client_ipc.empty()) { set_status("Nenhum cliente selecionado.", true); return; }
                IFileOpenDialog* dlg = nullptr;
                if (FAILED(CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_ALL, IID_IFileOpenDialog, reinterpret_cast<void**>(&dlg)))) {
                    return;
                }
                dlg->SetTitle(L"Enviar ficheiro via MMS File Transfer (ObtainFile [46])");
                std::string local_path;
                if (SUCCEEDED(dlg->Show(hwnd))) {
                    IShellItem* item = nullptr;
                    if (SUCCEEDED(dlg->GetResult(&item)) && item) {
                        PWSTR p = nullptr;
                        if (SUCCEEDED(item->GetDisplayName(SIGDN_FILESYSPATH, &p)) && p) {
                            local_path = wide_to_utf8(p);
                            CoTaskMemFree(p);
                        }
                        item->Release();
                    }
                }
                dlg->Release();
                if (local_path.empty()) return;

                std::string sel = selected_conn_selector();
                json        resp;
                std::string err;
                if (!erim::mms::ipc_call(selected_client_ipc, {{"op", "upload"}, {"ref", sel}, {"local", local_path}}, resp, err)) {
                    set_status("Upload falhou: " + err, true);
                    return;
                }
                set_status("Upload MMS OK: " + resp.value("remote", std::string{}) + " ("
                           + std::to_string(resp.value("bytes", uint64_t{0})) + " bytes)");
            }

            void on_client_download_file() {
                if (selected_client_ipc.empty()) { set_status("Nenhum cliente selecionado.", true); return; }
                std::string sel = selected_conn_selector();
                json        fl_resp;
                std::string err;
                if (!erim::mms::ipc_call(selected_client_ipc, {{"op", "files"}, {"ref", sel}}, fl_resp, err)) {
                    set_status("FileDirectory falhou: " + err, true);
                    return;
                }
                const auto& files = fl_resp["files"];
                if (!files.is_array() || files.empty()) {
                    set_status("Nenhum ficheiro disponivel no servidor remoto.", true);
                    return;
                }
                std::string remote = trim_copy(get_ctrl_utf8(cli_path));
                bool        found  = false;
                for (const auto& f : files) {
                    if (f.value("name", std::string{}) == remote) { found = true; break; }
                }
                if (!found) remote = files[0].value("name", std::string{});

                json resp;
                if (!erim::mms::ipc_call(selected_client_ipc, {{"op", "download"}, {"ref", sel}, {"remote", remote}}, resp, err)) {
                    set_status("Download falhou: " + err, true);
                    return;
                }
                set_status("Download MMS OK: " + remote + " -> " + resp.value("local", std::string{})
                           + " (" + std::to_string(resp.value("bytes", uint64_t{0})) + " bytes)");
            }

            void on_client_get() {
                if (selected_client_ipc.empty()) return;
                std::string p = trim_copy(get_ctrl_utf8(cli_path));
                if (p.empty()) { set_status("Informe a variavel (ex: #sub_norte.SE.Meter.V).", true); return; }
                json        resp;
                std::string err;
                if (!erim::mms::ipc_call(selected_client_ipc, {{"op", "get"}, {"paths", {p}}}, resp, err)) {
                    set_status("GET remoto falhou: " + err, true);
                    return;
                }
                const auto& vals = resp["values"];
                std::string out  = vals.size() == 1
                                       ? (vals.begin().value().is_string() ? vals.begin().value().get<std::string>()
                                                                           : vals.begin().value().dump())
                                       : vals.dump();
                set_ctrl_utf8(cli_val, out);
                set_status("GET remoto " + p + " = " + out);
            }

            void on_client_set() {
                if (selected_client_ipc.empty()) return;
                std::string p = trim_copy(get_ctrl_utf8(cli_path));
                std::string v = trim_copy(get_ctrl_utf8(cli_val));
                if (p.empty()) { set_status("Informe a variavel remota para escrever.", true); return; }
                json        req = {{"op", "set"}, {"items", json::array({{{"path", p}, {"value", v}}})}};
                json        resp;
                std::string err;
                if (!erim::mms::ipc_call(selected_client_ipc, req, resp, err)) {
                    set_status("SET remoto falhou: " + err, true);
                    return;
                }
                set_status("SET remoto OK: " + p + " = " + v);
                on_client_list_vars();
            }

            void on_client_report(bool stop_rep) {
                if (selected_client_ipc.empty()) return;
                std::string p   = trim_copy(get_ctrl_utf8(cli_path));
                std::string bms = trim_copy(get_ctrl_utf8(cli_buftm));
                if (p.empty()) { set_status("Informe a variavel para subscrever/parar report.", true); return; }
                uint32_t    ms = 0;
                std::string err;
                if (!stop_rep && !bms.empty() && bms != "0") {
                    if (!erim::mms::parse_report_interval(bms, ms, err)) {
                        set_status(err, true);
                        return;
                    }
                }
                json req = {
                    {"op", "report"},
                    {"items", json::array({{{"path", p}, {"stop", stop_rep}, {"buf_tm_ms", ms}}})}
                };
                json resp;
                if (!erim::mms::ipc_call(selected_client_ipc, req, resp, err)) {
                    set_status("Report falhou: " + err, true);
                    return;
                }
                set_status(stop_rep ? ("Report parado em " + p)
                                    : ("Report subscrito em " + p + (ms > 0 ? (" (BufTm=" + std::to_string(ms) + "ms)") : "")));
            }

            void on_stop_all() {
                auto   all = erim::reg::load_active_records();
                size_t n   = 0;
                for (const auto& inst : all) {
                    json        r;
                    std::string e;
                    if (erim::mms::ipc_call(inst.ipc_id, {{"op", "stop"}}, r, e)) ++n;
                }
                set_status("Encerrados " + std::to_string(n) + " daemon(s) ativo(s).");
                Sleep(180);
                refresh_all(true);
            }

            void ensure_tray_icon() {
                if (tray_added) return;
                NOTIFYICONDATAW nid{};
                nid.cbSize           = sizeof(nid);
                nid.hWnd             = hwnd;
                nid.uID              = 1;
                nid.uFlags           = NIF_ICON | NIF_MESSAGE | NIF_TIP;
                nid.uCallbackMessage = kMsgTrayIcon;
                nid.hIcon            = icon_small ? icon_small : LoadIconW(nullptr, IDI_APPLICATION);
                wcscpy_s(nid.szTip, L"erim-mms (ISO 9506 / IEC 61850-8-1)");
                if (Shell_NotifyIconW(NIM_ADD, &nid)) tray_added = true;
            }

            void remove_tray_icon() {
                if (!tray_added) return;
                NOTIFYICONDATAW nid{};
                nid.cbSize = sizeof(nid);
                nid.hWnd   = hwnd;
                nid.uID    = 1;
                Shell_NotifyIconW(NIM_DELETE, &nid);
                tray_added = false;
            }
        };

        void draw_owner_button(const DRAWITEMSTRUCT* dis, const GuiState& st) {
            auto it = st.btn_meta.find(static_cast<int>(dis->CtlID));
            BtnMeta meta = (it != st.btn_meta.end()) ? it->second : BtnMeta{};
            bool pressed = (dis->itemState & ODS_SELECTED) != 0;

            RECT rc = dis->rcItem;
            int  w  = rc.right - rc.left;
            int  h  = rc.bottom - rc.top;

            Gdiplus::Graphics g(dis->hDC);
            g.SetSmoothingMode(Gdiplus::SmoothingModeAntiAlias);
            g.SetTextRenderingHint(Gdiplus::TextRenderingHintClearTypeGridFit);

            Gdiplus::SolidBrush parent_bg(Gdiplus::Color(
                255, GetRValue(kColCard), GetGValue(kColCard), GetBValue(kColCard)
            ));
            if (dis->CtlID >= kIdTabServer && dis->CtlID <= kIdBtnTray) {
                parent_bg.SetColor(Gdiplus::Color(255, GetRValue(kColBg), GetGValue(kColBg), GetBValue(kColBg)));
            }
            g.FillRectangle(&parent_bg, rc.left, rc.top, w, h);

            Gdiplus::GraphicsPath path;
            add_rounded_rect(path, static_cast<float>(rc.left) + 0.5f, static_cast<float>(rc.top) + 0.5f,
                             static_cast<float>(w) - 1.0f, static_cast<float>(h) - 1.0f, 7.0f);

            Gdiplus::Color c1, c2, border, txt;
            switch (meta.style) {
                case BtnStyle::Primary:
                    c1 = pressed ? Gdiplus::Color(255, 2, 132, 199) : (meta.hovered ? Gdiplus::Color(255, 56, 189, 248) : Gdiplus::Color(255, 14, 165, 233));
                    c2 = pressed ? Gdiplus::Color(255, 3, 105, 161) : Gdiplus::Color(255, 2, 132, 199);
                    border = Gdiplus::Color(255, 125, 211, 252);
                    txt    = Gdiplus::Color(255, 10, 16, 28);
                    break;
                case BtnStyle::Emerald:
                    c1 = pressed ? Gdiplus::Color(255, 5, 150, 105) : (meta.hovered ? Gdiplus::Color(255, 52, 211, 153) : Gdiplus::Color(255, 16, 185, 129));
                    c2 = Gdiplus::Color(255, 5, 150, 105);
                    border = Gdiplus::Color(255, 110, 231, 183);
                    txt    = Gdiplus::Color(255, 10, 16, 28);
                    break;
                case BtnStyle::Danger:
                    c1 = pressed ? Gdiplus::Color(255, 159, 18, 57) : (meta.hovered ? Gdiplus::Color(255, 225, 29, 72) : Gdiplus::Color(255, 190, 18, 60));
                    c2 = Gdiplus::Color(255, 136, 19, 55);
                    border = Gdiplus::Color(255, 251, 113, 133);
                    txt    = Gdiplus::Color(255, 255, 255, 255);
                    break;
                case BtnStyle::TabActive:
                    c1 = Gdiplus::Color(255, 14, 165, 233);
                    c2 = Gdiplus::Color(255, 2, 132, 199);
                    border = Gdiplus::Color(255, 125, 211, 252);
                    txt    = Gdiplus::Color(255, 10, 16, 28);
                    break;
                case BtnStyle::TabInactive:
                    c1 = meta.hovered ? Gdiplus::Color(255, 38, 52, 74) : Gdiplus::Color(255, 26, 38, 58);
                    c2 = c1;
                    border = Gdiplus::Color(255, 51, 65, 85);
                    txt    = Gdiplus::Color(255, 203, 213, 225);
                    break;
                case BtnStyle::Neutral:
                default:
                    c1 = pressed ? Gdiplus::Color(255, 30, 41, 59) : (meta.hovered ? Gdiplus::Color(255, 51, 65, 85) : Gdiplus::Color(255, 36, 49, 69));
                    c2 = Gdiplus::Color(255, 28, 39, 58);
                    border = Gdiplus::Color(255, 71, 85, 105);
                    txt    = Gdiplus::Color(255, 241, 245, 249);
                    break;
            }

            Gdiplus::LinearGradientBrush br(
                Gdiplus::PointF(0.0f, static_cast<float>(rc.top)),
                Gdiplus::PointF(0.0f, static_cast<float>(rc.bottom)), c1, c2
            );
            g.FillPath(&br, &path);
            Gdiplus::Pen pen(border, 1.0f);
            g.DrawPath(&pen, &path);

            wchar_t label[128]{};
            GetWindowTextW(dis->hwndItem, label, 127);
            SetBkMode(dis->hDC, TRANSPARENT);
            SetTextColor(dis->hDC, RGB(txt.GetR(), txt.GetG(), txt.GetB()));
            auto oldf = SelectObject(dis->hDC, st.font_bold);
            RECT tr   = rc;
            DrawTextW(dis->hDC, label, -1, &tr, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
            SelectObject(dis->hDC, oldf);
        }

        void paint_window(HWND hwnd, const GuiState& st) {
            PAINTSTRUCT ps{};
            HDC         hdc = BeginPaint(hwnd, &ps);
            RECT        rc{};
            GetClientRect(hwnd, &rc);
            int W = rc.right - rc.left;
            int H = rc.bottom - rc.top;

            // Background
            FillRect(hdc, &rc, st.br_bg);

            Gdiplus::Graphics g(hdc);
            g.SetSmoothingMode(Gdiplus::SmoothingModeAntiAlias);

            // Emblem + Title
            draw_app_emblem(g, 16.0f, 12.0f, 44.0f);

            SetBkMode(hdc, TRANSPARENT);
            auto oldf = SelectObject(hdc, st.font_title);
            SetTextColor(hdc, kColText);
            RECT tr{70, 12, 264, 38};
            DrawTextW(hdc, L"erim-mms", -1, &tr, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

            SelectObject(hdc, st.font_ui);
            SetTextColor(hdc, kColMuted);
            RECT sr{70, 38, 264, 56};
            DrawTextW(hdc, L"ISO 9506 / IEC 61850-8-1", -1, &sr, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

            // Helper to draw a rounded slate card + header title
            auto draw_card = [&](int x, int y, int cw, int ch, const wchar_t* title) {
                Gdiplus::GraphicsPath p;
                add_rounded_rect(p, static_cast<float>(x), static_cast<float>(y),
                                 static_cast<float>(cw), static_cast<float>(ch), 10.0f);
                Gdiplus::SolidBrush cb(Gdiplus::Color(255, 22, 32, 50));
                Gdiplus::Pen        cp(Gdiplus::Color(255, 44, 59, 82), 1.0f);
                g.FillPath(&cb, &p);
                g.DrawPath(&cp, &p);

                SelectObject(hdc, st.font_bold);
                SetTextColor(hdc, kColCyan);
                RECT hr{x + 14, y + 8, x + cw - 14, y + 30};
                DrawTextW(hdc, title, -1, &hr, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
            };

            auto draw_lbl = [&](int x, int y, int cw, const wchar_t* txt) {
                SelectObject(hdc, st.font_ui);
                SetTextColor(hdc, kColMuted);
                RECT lr{x, y, x + cw, y + 24};
                DrawTextW(hdc, txt, -1, &lr, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
            };

            int pad   = 16;
            int cardW = max(888, W - 2 * pad);
            int inL   = pad + 14;
            int inW   = cardW - 28;

            if (st.active_tab == 0) {
                draw_card(pad, 80, cardW, 106, L"Daemon Servidor MMS (1 instancia por diretorio)");
                int dirW = max(180, inW - 430);
                draw_lbl(inL, 114, 56, L"Pasta:");
                draw_lbl(inL + 158 + dirW, 114, 40, L"Porta:");
                draw_lbl(inL, 148, 100, L"Servidor Ativo:");

                int logH = 136;
                int c2H  = max(260, (H - 36 - logH - 12) - 198);
                draw_card(pad, 198, cardW, c2H, L"Explorador VMD / AST  (SEQUENCE, ARRAY [1] & Escalares)");

                int lvY    = 198 + 42;
                int lvH    = max(110, c2H - 120);
                int rowAdd = lvY + lvH + 10;
                int pathW  = max(170, inW - 470);
                draw_lbl(inL, rowAdd, 60, L"Caminho:");
                draw_lbl(inL + 68 + pathW, rowAdd, 36, L"Tipo:");
                draw_lbl(inL + 244 + pathW, rowAdd, 44, L"BufTm:");
                draw_lbl(inL, rowAdd + 34, 60, L"Valor:");

                int c3Y = 198 + c2H + 12;
                draw_card(pad, c3Y, cardW, logH, L"Log de Atividade (MMS / VMD / IPC)");
            }
            else {
                draw_card(pad, 80, cardW, 214, L"Daemon Cliente Multi-Servidor & Pool de Conexoes (--connections)");
                draw_lbl(inL, 114, 56, L"Pasta:");
                draw_lbl(inL, 150, 56, L"Alvo:");

                int repH = 128;
                int cc2H = max(180, (H - 36 - repH - 12) - 306);
                draw_card(pad, 306, cardW, cc2H, L"Variaveis Remotas MMS & Escrita Composta (BER 0xA2 / 0xA1)");

                int clvH = max(72, cc2H - 114);
                int cop1 = 306 + 40 + clvH + 8;
                int cpW  = max(180, (inW - 220) / 2);
                draw_lbl(inL, cop1, 62, L"Variavel:");
                draw_lbl(inL + 70 + cpW, cop1, 44, L"Valor:");
                draw_lbl(inL + inW - 120, cop1, 46, L"BufTm:");

                int cc3Y = 306 + cc2H + 12;
                draw_card(pad, cc3Y, cardW, repH, L"Feed InformationReport On-Change em Tempo Real (<dir>/reports.log)");
            }

            // Bottom status bar
            RECT sbar{0, H - 30, W, H};
            HBRUSH sb_br = CreateSolidBrush(kColInput);
            FillRect(hdc, &sbar, sb_br);
            DeleteObject(sb_br);

            SelectObject(hdc, st.font_bold);
            SetTextColor(hdc, st.status_color);
            RECT stxt{16, H - 28, W - 16, H - 2};
            DrawTextW(hdc, utf8_to_wide(st.status_text).c_str(), -1, &stxt, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);

            SelectObject(hdc, oldf);
            EndPaint(hwnd, &ps);
        }

        LRESULT CALLBACK wnd_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
            auto* st = reinterpret_cast<GuiState*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));

            if (msg == WM_NCCREATE) {
                auto* cs = reinterpret_cast<CREATESTRUCTW*>(lp);
                st       = reinterpret_cast<GuiState*>(cs->lpCreateParams);
                st->hwnd = hwnd;
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(st));
                return DefWindowProcW(hwnd, msg, wp, lp);
            }
            if (!st) return DefWindowProcW(hwnd, msg, wp, lp);

            switch (msg) {
                case WM_CREATE: {
                    BOOL dark = TRUE;
                    DwmSetWindowAttribute(hwnd, 20 /* DWMWA_USE_IMMERSIVE_DARK_MODE */, &dark, sizeof(dark));

                    st->font_ui    = CreateFontW(-14, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");
                    st->font_bold  = CreateFontW(-14, 0, 0, 0, FW_SEMIBOLD, 0, 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");
                    st->font_title = CreateFontW(-22, 0, 0, 0, FW_BOLD, 0, 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");
                    st->font_mono  = CreateFontW(-13, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Consolas");
                    st->br_bg      = CreateSolidBrush(kColBg);
                    st->br_card    = CreateSolidBrush(kColCard);
                    st->br_input   = CreateSolidBrush(kColInput);

                    // Header buttons
                    st->btn_tab_srv  = st->make_btn(kIdTabServer,  L"Servidor (VMD / AST)", BtnStyle::TabActive, -1);
                    st->btn_tab_cli  = st->make_btn(kIdTabClient,  L"Cliente (Multi-Servidor)", BtnStyle::TabInactive, -1);
                    st->btn_refresh  = st->make_btn(kIdBtnRefresh, L"Atualizar", BtnStyle::Neutral, -1);
                    st->btn_stop_all = st->make_btn(kIdBtnStopAll, L"Parar Todos", BtnStyle::Danger, -1);
                    st->btn_tray     = st->make_btn(kIdBtnTray,    L"Bandeja", BtnStyle::Neutral, -1);

                    // Server controls (tab 0)
                    st->srv_dir    = st->make_edit(kIdSrvEditDir, L"", 0, 0);
                    st->srv_browse = st->make_btn(kIdSrvBtnBrowse, L"Procurar...", BtnStyle::Neutral, 0);
                    st->srv_port   = st->make_edit(kIdSrvEditPort, L"10102", ES_NUMBER, 0);
                    st->srv_tls    = st->make_check(kIdSrvChkTls, L"TLS", 0);
                    st->srv_start  = st->make_btn(kIdSrvBtnStart, L"+ Iniciar Servidor", BtnStyle::Primary, 0);

                    st->srv_combo  = st->make_combo(kIdSrvComboInst, CBS_DROPDOWNLIST, 0);
                    st->srv_stop   = st->make_btn(kIdSrvBtnStop, L"Parar Servidor", BtnStyle::Danger, 0);
                    st->srv_open   = st->make_btn(kIdSrvBtnOpenDir, L"Abrir Pasta", BtnStyle::Neutral, 0);

                    st->srv_load   = st->make_btn(kIdSrvBtnLoad,   L"Carregar .asn1", BtnStyle::Neutral, 0);
                    st->srv_unload = st->make_btn(kIdSrvBtnUnload, L"Descarregar .asn1", BtnStyle::Neutral, 0);
                    st->srv_export = st->make_btn(kIdSrvBtnExport, L"Exportar .asn1", BtnStyle::Emerald, 0);

                    st->srv_list   = st->make_listview(kIdSrvListVars, 0, {
                        {L"Caminho VMD", 340}, {L"Tipo ASN.1 / MMS", 160}, {L"BufTm", 90}, {L"Valor Atual", 360}
                    });

                    st->srv_path   = st->make_edit(kIdSrvEditPath, L"SE.Meter.V", 0, 0);
                    st->srv_type   = st->make_combo(kIdSrvComboType, CBS_DROPDOWN, 0);
                    for (const wchar_t* t : {L"float", L"double", L"int32", L"uint32", L"bool", L"utf8string",
                                             L"bitstring", L"octetstring", L"node", L"array<float,4>", L"array<int32,4>"})
                    {
                        SendMessageW(st->srv_type, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(t));
                    }
                    SendMessageW(st->srv_type, CB_SETCURSEL, 0, 0);
                    st->srv_buftm  = st->make_edit(kIdSrvEditBufTm, L"150", ES_NUMBER, 0);
                    st->srv_add    = st->make_btn(kIdSrvBtnAddVar, L"+ Adicionar", BtnStyle::Emerald, 0);
                    st->srv_rem    = st->make_btn(kIdSrvBtnRemVar, L"Remover", BtnStyle::Danger, 0);

                    st->srv_val    = st->make_edit(kIdSrvEditValue, L"220.5", 0, 0, true);
                    st->srv_set    = st->make_btn(kIdSrvBtnSetVal, L"Definir Valor", BtnStyle::Primary, 0);
                    st->srv_get    = st->make_btn(kIdSrvBtnGetVal, L"Ler Valor", BtnStyle::Neutral, 0);

                    st->srv_logs     = st->make_edit(kIdSrvEditLogs, L"", ES_MULTILINE | ES_READONLY | WS_VSCROLL | ES_AUTOVSCROLL, 0, true);
                    st->srv_clr_logs = st->make_btn(kIdSrvBtnClrLogs, L"Limpar", BtnStyle::Neutral, 0);

                    // Client controls (tab 1)
                    st->cli_dir    = st->make_edit(kIdCliEditDir, L"", 0, 1);
                    st->cli_browse = st->make_btn(kIdCliBtnBrowse, L"Procurar...", BtnStyle::Neutral, 1);
                    st->cli_start  = st->make_btn(kIdCliBtnStart, L"+ Iniciar Cliente", BtnStyle::Primary, 1);
                    st->cli_combo  = st->make_combo(kIdCliComboInst, CBS_DROPDOWNLIST, 1);
                    st->cli_stop   = st->make_btn(kIdCliBtnStop, L"Parar Cliente", BtnStyle::Danger, 1);
                    st->cli_open   = st->make_btn(kIdCliBtnOpenDir, L"Abrir Pasta", BtnStyle::Neutral, 1);

                    st->cli_target  = st->make_edit(kIdCliEditTarget, L"127.0.0.1:10102:sub_norte", 0, 1);
                    st->cli_tls     = st->make_check(kIdCliChkTls, L"TLS", 1);
                    st->cli_conn    = st->make_btn(kIdCliBtnConnect, L"+ Conectar", BtnStyle::Emerald, 1);
                    st->cli_disconn = st->make_btn(kIdCliBtnDisconn, L"Desconectar", BtnStyle::Danger, 1);

                    st->cli_list_conns = st->make_listview(kIdCliListConns, 1, {
                        {L"#ID", 70}, {L"URL / Host", 320}, {L"Porta", 90}, {L"TLS", 80}, {L"Alias", 240}
                    });

                    st->cli_upload   = st->make_btn(kIdCliBtnUpload,   L"Enviar Ficheiro", BtnStyle::Emerald, 1);
                    st->cli_download = st->make_btn(kIdCliBtnDownload, L"Baixar Ficheiro", BtnStyle::Neutral, 1);
                    st->cli_identify = st->make_btn(kIdCliBtnIdentify, L"Identify IED", BtnStyle::Neutral, 1);
                    st->cli_list_btn = st->make_btn(kIdCliBtnListVars, L"Listar Variaveis", BtnStyle::Primary, 1);
                    st->cli_list_vars = st->make_listview(kIdCliListVars, 1, {
                        {L"Variavel Remota (#id/#alias.path)", 480}, {L"Valor Atual", 460}
                    });

                    st->cli_path  = st->make_edit(kIdCliEditPath, L"#sub_norte.SE.Meter.V", 0, 1, true);
                    st->cli_val   = st->make_edit(kIdCliEditValue, L"230.0", 0, 1, true);
                    st->cli_buftm = st->make_edit(kIdCliEditBufTm, L"150", ES_NUMBER, 1);
                    st->cli_get   = st->make_btn(kIdCliBtnGet,   L"Ler (GET)", BtnStyle::Neutral, 1);
                    st->cli_set   = st->make_btn(kIdCliBtnSet,   L"Escrever (SET)", BtnStyle::Primary, 1);
                    st->cli_sub   = st->make_btn(kIdCliBtnSub,   L"Subscrever Report", BtnStyle::Emerald, 1);
                    st->cli_unsub = st->make_btn(kIdCliBtnUnsub, L"Parar Report", BtnStyle::Danger, 1);

                    st->cli_reports = st->make_edit(kIdCliEditReports, L"", ES_MULTILINE | ES_READONLY | WS_VSCROLL | ES_AUTOVSCROLL, 1, true);

                    st->switch_tab(0);
                    st->layout();
                    SetTimer(hwnd, kTimerRefresh, 1500, nullptr);
                    return 0;
                }

                case WM_SIZE:
                    st->layout();
                    return 0;

                case WM_GETMINMAXINFO: {
                    auto* mmi = reinterpret_cast<MINMAXINFO*>(lp);
                    mmi->ptMinTrackSize.x = 940;
                    mmi->ptMinTrackSize.y = 680;
                    return 0;
                }

                case WM_ERASEBKGND:
                    return 1;

                case WM_PAINT:
                    paint_window(hwnd, *st);
                    return 0;

                case WM_DRAWITEM:
                    draw_owner_button(reinterpret_cast<const DRAWITEMSTRUCT*>(lp), *st);
                    return TRUE;

                case WM_CTLCOLOREDIT:
                case WM_CTLCOLORLISTBOX: {
                    HDC hdc = reinterpret_cast<HDC>(wp);
                    SetTextColor(hdc, kColText);
                    SetBkColor(hdc, kColInput);
                    return reinterpret_cast<LRESULT>(st->br_input);
                }

                case WM_CTLCOLORSTATIC:
                case WM_CTLCOLORBTN: {
                    HDC hdc = reinterpret_cast<HDC>(wp);
                    SetTextColor(hdc, kColText);
                    SetBkColor(hdc, kColCard);
                    return reinterpret_cast<LRESULT>(st->br_card);
                }

                case WM_TIMER:
                    if (wp == kTimerRefresh && IsWindowVisible(hwnd)) {
                        st->refresh_all(false);
                    }
                    return 0;

                case WM_NOTIFY: {
                    auto* hdr = reinterpret_cast<NMHDR*>(lp);
                    if (!hdr) break;
                    if (hdr->code == NM_CUSTOMDRAW && (hdr->idFrom == kIdSrvListVars || hdr->idFrom == kIdCliListConns || hdr->idFrom == kIdCliListVars)) {
                        auto* lv = reinterpret_cast<NMLVCUSTOMDRAW*>(lp);
                        if (lv->nmcd.dwDrawStage == CDDS_PREPAINT) return CDRF_NOTIFYITEMDRAW;
                        if (lv->nmcd.dwDrawStage == CDDS_ITEMPREPAINT) {
                            lv->clrTextBk = (lv->nmcd.dwItemSpec % 2 == 0) ? kColRowA : kColRowB;
                            lv->clrText   = kColText;
                            return CDRF_NEWFONT;
                        }
                    }
                    if (hdr->code == LVN_ITEMCHANGED) {
                        auto* nm = reinterpret_cast<NMLISTVIEW*>(lp);
                        if ((nm->uNewState & LVIS_SELECTED) != 0) {
                            if (hdr->idFrom == kIdSrvListVars) {
                                wchar_t pbuf[256]{}, vbuf[512]{};
                                ListView_GetItemText(st->srv_list, nm->iItem, 0, pbuf, 255);
                                ListView_GetItemText(st->srv_list, nm->iItem, 3, vbuf, 511);
                                SetWindowTextW(st->srv_path, pbuf);
                                SetWindowTextW(st->srv_val, vbuf);
                            }
                            else if (hdr->idFrom == kIdCliListConns) {
                                std::string sel = st->selected_conn_selector();
                                if (!sel.empty()) {
                                    std::string cur = trim_copy(get_ctrl_utf8(st->cli_path));
                                    auto        dot = cur.find('.');
                                    if (!cur.empty() && cur[0] == '#' && dot != std::string::npos) {
                                        set_ctrl_utf8(st->cli_path, sel + cur.substr(dot));
                                    }
                                    else if (cur.empty()) {
                                        set_ctrl_utf8(st->cli_path, sel + ".");
                                    }
                                }
                            }
                            else if (hdr->idFrom == kIdCliListVars) {
                                wchar_t pbuf[256]{}, vbuf[512]{};
                                ListView_GetItemText(st->cli_list_vars, nm->iItem, 0, pbuf, 255);
                                ListView_GetItemText(st->cli_list_vars, nm->iItem, 1, vbuf, 511);
                                std::string p   = wide_to_utf8(pbuf);
                                std::string sel = st->selected_conn_selector();
                                if (!sel.empty() && p.rfind("#", 0) != 0) p = sel + "." + p;
                                set_ctrl_utf8(st->cli_path, p);
                                SetWindowTextW(st->cli_val, vbuf);
                            }
                        }
                    }
                    break;
                }

                case WM_COMMAND: {
                    int id   = LOWORD(wp);
                    int code = HIWORD(wp);

                    if (id == kIdSrvComboInst && code == CBN_SELCHANGE) {
                        int idx = static_cast<int>(SendMessageW(st->srv_combo, CB_GETCURSEL, 0, 0));
                        if (idx >= 0 && static_cast<size_t>(idx) < st->servers.size()) {
                            st->selected_server_ipc = st->servers[static_cast<size_t>(idx)].ipc_id;
                            st->refresh_server_vars();
                        }
                        return 0;
                    }
                    if (id == kIdCliComboInst && code == CBN_SELCHANGE) {
                        int idx = static_cast<int>(SendMessageW(st->cli_combo, CB_GETCURSEL, 0, 0));
                        if (idx >= 0 && static_cast<size_t>(idx) < st->clients.size()) {
                            st->selected_client_ipc = st->clients[static_cast<size_t>(idx)].ipc_id;
                            st->selected_client_dir = st->clients[static_cast<size_t>(idx)].dir;
                            st->refresh_client_conns();
                            st->refresh_client_reports();
                        }
                        return 0;
                    }

                    switch (id) {
                        case kIdTabServer:  st->switch_tab(0); break;
                        case kIdTabClient:  st->switch_tab(1); break;
                        case kIdBtnRefresh: st->refresh_all(true); st->set_status("Atualizado."); break;
                        case kIdBtnStopAll: st->on_stop_all(); break;
                        case kIdBtnTray:
                            st->ensure_tray_icon();
                            ShowWindow(hwnd, SW_HIDE);
                            break;

                        case kIdSrvBtnBrowse:
                            if (auto p = browse_folder_dialog(hwnd, L"Pasta da Instancia do Servidor MMS")) {
                                set_ctrl_utf8(st->srv_dir, *p);
                            }
                            break;
                        case kIdSrvBtnStart:  st->on_start_server(); break;
                        case kIdSrvBtnStop:   st->on_stop_selected_server(); break;
                        case kIdSrvBtnOpenDir: {
                            int idx = static_cast<int>(SendMessageW(st->srv_combo, CB_GETCURSEL, 0, 0));
                            if (idx >= 0 && static_cast<size_t>(idx) < st->servers.size()) {
                                ShellExecuteW(hwnd, L"open", utf8_to_wide(st->servers[static_cast<size_t>(idx)].dir).c_str(), nullptr, nullptr, SW_SHOWNORMAL);
                            }
                            break;
                        }
                        case kIdSrvBtnLoad:   st->on_server_load_asn1(); break;
                        case kIdSrvBtnUnload: st->on_server_unload_asn1(); break;
                        case kIdSrvBtnExport: st->on_server_export_asn1(); break;
                        case kIdSrvBtnAddVar: st->on_server_add_var(); break;
                        case kIdSrvBtnRemVar: st->on_server_rem_var(); break;
                        case kIdSrvBtnSetVal: st->on_server_set_val(); break;
                        case kIdSrvBtnGetVal: st->on_server_get_val(); break;
                        case kIdSrvBtnClrLogs:
                            erim::log::clear_log();
                            set_ctrl_utf8(st->srv_logs, "");
                            st->set_status("Logs limpos.");
                            break;

                        case kIdCliBtnBrowse:
                            if (auto p = browse_folder_dialog(hwnd, L"Pasta da Instancia do Cliente MMS")) {
                                set_ctrl_utf8(st->cli_dir, *p);
                            }
                            break;
                        case kIdCliBtnStart:    st->on_start_client(); break;
                        case kIdCliBtnStop:     st->on_stop_selected_client(); break;
                        case kIdCliBtnOpenDir:
                            if (!st->selected_client_dir.empty()) {
                                ShellExecuteW(hwnd, L"open", utf8_to_wide(st->selected_client_dir).c_str(), nullptr, nullptr, SW_SHOWNORMAL);
                            }
                            break;
                        case kIdCliBtnConnect:  st->on_client_connect(); break;
                        case kIdCliBtnDisconn:  st->on_client_disconnect(); break;
                        case kIdCliBtnUpload:   st->on_client_upload_file(); break;
                        case kIdCliBtnDownload: st->on_client_download_file(); break;
                        case kIdCliBtnIdentify: st->on_client_identify(); break;
                        case kIdCliBtnListVars: st->on_client_list_vars(); break;
                        case kIdCliBtnGet:      st->on_client_get(); break;
                        case kIdCliBtnSet:      st->on_client_set(); break;
                        case kIdCliBtnSub:      st->on_client_report(false); break;
                        case kIdCliBtnUnsub:    st->on_client_report(true); break;

                        case kMenuTrayToggle:
                            if (IsWindowVisible(hwnd)) ShowWindow(hwnd, SW_HIDE);
                            else { ShowWindow(hwnd, SW_SHOW); SetForegroundWindow(hwnd); }
                            break;
                        case kMenuTrayStopAll: st->on_stop_all(); break;
                        case kMenuTrayExit:    DestroyWindow(hwnd); break;
                        default: break;
                    }
                    return 0;
                }

                case kMsgTrayIcon:
                    if (lp == WM_LBUTTONDBLCLK || lp == WM_LBUTTONUP) {
                        ShowWindow(hwnd, SW_SHOW);
                        SetForegroundWindow(hwnd);
                    }
                    else if (lp == WM_RBUTTONUP) {
                        POINT pt{};
                        GetCursorPos(&pt);
                        HMENU menu = CreatePopupMenu();
                        AppendMenuW(menu, MF_STRING, kMenuTrayToggle, IsWindowVisible(hwnd) ? L"Ocultar Janela" : L"Abrir erim-mms");
                        AppendMenuW(menu, MF_STRING, kMenuTrayStopAll, L"Parar Todos os Daemons");
                        AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
                        AppendMenuW(menu, MF_STRING, kMenuTrayExit, L"Sair");
                        SetForegroundWindow(hwnd);
                        TrackPopupMenu(menu, TPM_RIGHTBUTTON, pt.x, pt.y, 0, hwnd, nullptr);
                        DestroyMenu(menu);
                    }
                    return 0;

                case WM_CLOSE:
                    DestroyWindow(hwnd);
                    return 0;

                case WM_DESTROY:
                    KillTimer(hwnd, kTimerRefresh);
                    st->remove_tray_icon();
                    if (st->font_ui) DeleteObject(st->font_ui);
                    if (st->font_bold) DeleteObject(st->font_bold);
                    if (st->font_title) DeleteObject(st->font_title);
                    if (st->font_mono) DeleteObject(st->font_mono);
                    if (st->br_bg) DeleteObject(st->br_bg);
                    if (st->br_card) DeleteObject(st->br_card);
                    if (st->br_input) DeleteObject(st->br_input);
                    PostQuitMessage(0);
                    return 0;

                default:
                    break;
            }
            return DefWindowProcW(hwnd, msg, wp, lp);
        }
    } // namespace

    int run_gui_app() {
        SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);

        INITCOMMONCONTROLSEX icc{sizeof(icc), ICC_LISTVIEW_CLASSES | ICC_STANDARD_CLASSES};
        InitCommonControlsEx(&icc);

        ULONG_PTR                 gdip_token = 0;
        Gdiplus::GdiplusStartupInput gdip_in{};
        Gdiplus::GdiplusStartup(&gdip_token, &gdip_in, nullptr);

        GuiState state;
        state.hinst      = GetModuleHandleW(nullptr);
        state.icon_big   = static_cast<HICON>(LoadImageW(state.hinst, MAKEINTRESOURCEW(IDI_ERIM_APP_ICON), IMAGE_ICON, 48, 48, LR_DEFAULTCOLOR));
        state.icon_small = static_cast<HICON>(LoadImageW(state.hinst, MAKEINTRESOURCEW(IDI_ERIM_APP_ICON), IMAGE_ICON, 16, 16, LR_DEFAULTCOLOR));

        WNDCLASSEXW wc{};
        wc.cbSize        = sizeof(wc);
        wc.style         = CS_HREDRAW | CS_VREDRAW;
        wc.lpfnWndProc   = wnd_proc;
        wc.hInstance     = state.hinst;
        wc.hIcon         = state.icon_big ? state.icon_big : LoadIconW(nullptr, IDI_APPLICATION);
        wc.hIconSm       = state.icon_small ? state.icon_small : LoadIconW(nullptr, IDI_APPLICATION);
        wc.hCursor       = LoadCursorW(nullptr, IDC_ARROW);
        wc.hbrBackground = nullptr;
        wc.lpszClassName = kWindowClassName;
        RegisterClassExW(&wc);

        HWND hwnd = CreateWindowExW(
            0, kWindowClassName, kWindowTitle, WS_OVERLAPPEDWINDOW,
            CW_USEDEFAULT, CW_USEDEFAULT, 1140, 780,
            nullptr, nullptr, state.hinst, &state
        );
        if (!hwnd) {
            Gdiplus::GdiplusShutdown(gdip_token);
            CoUninitialize();
            return 1;
        }

        ShowWindow(hwnd, SW_SHOW);
        UpdateWindow(hwnd);

        MSG msg{};
        while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
            if (!IsDialogMessageW(hwnd, &msg)) {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }

        Gdiplus::GdiplusShutdown(gdip_token);
        CoUninitialize();
        return static_cast<int>(msg.wParam);
    }
} // namespace erim::gui
