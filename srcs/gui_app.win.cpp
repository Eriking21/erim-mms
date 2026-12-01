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
#include <iomanip>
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
            // Sidebar navigation (always visible)
            kIdNavServer      = 101,
            kIdNavClient      = 102,
            kIdNavFiles       = 103,
            kIdNavLogs        = 104,
            kIdBtnRefresh     = 105,
            kIdBtnTray        = 106,
            kIdBtnStopAll     = 107,

            // Page 0: Server VMD
            kIdSrvComboInst   = 201,
            kIdSrvBtnStop     = 202,
            kIdSrvBtnOpenDir  = 203,
            kIdSrvEditDir     = 204,
            kIdSrvBtnBrowse   = 205,
            kIdSrvEditPort    = 206,
            kIdSrvToggleTls   = 207,
            kIdSrvBtnStart    = 208,
            kIdSrvBtnLoad     = 209,
            kIdSrvBtnUnload   = 210,
            kIdSrvBtnExport   = 211,
            kIdSrvTreeAst     = 212,
            kIdSrvInspector   = 221,
            kIdSrvEditPath    = 213,
            kIdSrvComboType   = 214,
            kIdSrvEditBufTm   = 215,
            kIdSrvBtnAddVar   = 216,
            kIdSrvBtnRemVar   = 217,
            kIdSrvEditValue   = 218,
            kIdSrvBtnSetVal   = 219,
            kIdSrvBtnGetVal   = 220,

            // Page 1: Client MMS
            kIdCliComboInst   = 301,
            kIdCliBtnStart    = 302,
            kIdCliBtnStop     = 303,
            kIdCliEditTarget  = 304,
            kIdCliToggleTls   = 305,
            kIdCliBtnConnect  = 306,
            kIdCliBtnDisconn  = 307,
            kIdCliListConns   = 308,
            kIdCliBtnIdentify = 309,
            kIdCliBtnListVars = 310,
            kIdCliListVars    = 311,
            kIdCliEditPath    = 312,
            kIdCliEditValue   = 313,
            kIdCliEditBufTm   = 314,
            kIdCliBtnGet      = 315,
            kIdCliBtnSet      = 316,
            kIdCliBtnSub      = 317,
            kIdCliBtnUnsub    = 318,

            // Page 2: ISO 9506 File Transfer
            kIdFilBtnRefresh  = 401,
            kIdFilBtnUpload   = 402,
            kIdFilList        = 403,
            kIdFilBtnDownload = 404,
            kIdFilBtnDelete   = 405,
            kIdFilBtnOpenDir  = 406,

            // Page 3: Logs & Reports
            kIdLogBtnClear    = 501,
            kIdLogEditReports = 502,
            kIdLogEditAct     = 503
        };

        enum TrayMenuId : UINT {
            kMenuTrayToggle  = 4001,
            kMenuTrayStopAll = 4002,
            kMenuTrayExit    = 4003
        };

        constexpr UINT     kMsgTrayIcon  = WM_APP + 10;
        constexpr UINT_PTR kTimerRefresh = 1;
        constexpr int      kSidebarW     = 224;

        enum class BtnStyle { Primary, Emerald, Neutral, Ghost, Danger, NavItem, Toggle };

        enum class BtnIcon {
            None,
            Server,
            Network,
            Files,
            Pulse,
            Plus,
            Stop,
            Folder,
            Refresh,
            Trash,
            Upload,
            Download,
            Tray,
            Plug,
            Check,
            Search
        };

        struct BtnMeta {
            BtnStyle    style{BtnStyle::Neutral};
            BtnIcon     icon{BtnIcon::None};
            bool        hovered{false};
            bool        active{false}; // Active nav item OR toggle switch ON state
            std::string badge;         // Optional right-aligned pill badge on NavItem
            COLORREF    parent_bg{RGB(22, 29, 42)};
        };

        struct InputFrame {
            HWND        edit{nullptr};
            RECT        box{};
            int         page{-1};
            std::wstring label;
        };

        // FDM 6 / Modern Fluent Deep Graphite Palette
        constexpr COLORREF kColSidebar   = RGB(11, 15, 23);    // #0B0F17
        constexpr COLORREF kColBg        = RGB(17, 22, 31);    // #11161F
        constexpr COLORREF kColCard      = RGB(22, 29, 42);    // #161D2A
        constexpr COLORREF kColInput     = RGB(12, 17, 26);    // #0C111A
        constexpr COLORREF kColHeaderBg  = RGB(24, 32, 46);    // #18202E
        constexpr COLORREF kColRowA      = RGB(19, 26, 38);    // #131A26
        constexpr COLORREF kColRowB      = RGB(22, 30, 44);    // #161E2C
        constexpr COLORREF kColRowSel    = RGB(28, 50, 82);    // #1C3252
        constexpr COLORREF kColText      = RGB(241, 245, 249); // #F1F5F9
        constexpr COLORREF kColSubText   = RGB(148, 163, 184); // #94A3B8
        constexpr COLORREF kColMuted     = RGB(100, 116, 139); // #64748B
        constexpr COLORREF kColSky       = RGB(56, 189, 248);  // #38BDF8
        constexpr COLORREF kColEmerald   = RGB(16, 185, 129);  // #10B981
        constexpr COLORREF kColViolet    = RGB(167, 139, 250); // #A78BFA
        constexpr COLORREF kColRose      = RGB(244, 63, 94);   // #F43F5E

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

        std::string format_bytes(uint64_t bytes) {
            std::ostringstream oss;
            oss << std::fixed << std::setprecision(bytes < 1024 ? 0 : 1);
            if (bytes < 1024ull) oss << bytes << " B";
            else if (bytes < 1024ull * 1024ull) oss << (static_cast<double>(bytes) / 1024.0) << " KB";
            else if (bytes < 1024ull * 1024ull * 1024ull) oss << (static_cast<double>(bytes) / (1024.0 * 1024.0)) << " MB";
            else oss << (static_cast<double>(bytes) / (1024.0 * 1024.0 * 1024.0)) << " GB";
            return oss.str();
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
            if (d <= 0.1f) {
                path.AddRectangle(Gdiplus::RectF(x, y, w, h));
                return;
            }
            path.AddArc(x, y, d, d, 180.0f, 90.0f);
            path.AddArc(x + w - d, y, d, d, 270.0f, 90.0f);
            path.AddArc(x + w - d, y + h - d, d, d, 0.0f, 90.0f);
            path.AddArc(x, y + h - d, d, d, 90.0f, 90.0f);
            path.CloseFigure();
        }

        void draw_app_emblem(Gdiplus::Graphics& g, float x, float y, float sz) {
            float s = sz / 256.0f;
            Gdiplus::GraphicsPath bg;
            add_rounded_rect(bg, x, y, sz, sz, 56.0f * s);
            Gdiplus::LinearGradientBrush bg_br(
                Gdiplus::PointF(x, y), Gdiplus::PointF(x + sz, y + sz),
                Gdiplus::Color(255, 16, 28, 48), Gdiplus::Color(255, 12, 64, 112)
            );
            g.FillPath(&bg_br, &bg);
            Gdiplus::Pen border(Gdiplus::Color(235, 56, 189, 248), max(1.2f, 7.0f * s));
            g.DrawPath(&border, &bg);

            Gdiplus::Pen ring(Gdiplus::Color(150, 52, 211, 153), max(1.0f, 5.5f * s));
            g.DrawEllipse(&ring, x + 54.0f * s, y + 54.0f * s, 148.0f * s, 148.0f * s);

            Gdiplus::SolidBrush dot(Gdiplus::Color(255, 52, 211, 153));
            float nr = max(1.5f, 11.0f * s);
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
                Gdiplus::PointF(x + 90.0f * s, y + 62.0f * s), Gdiplus::PointF(x + 168.0f * s, y + 196.0f * s),
                Gdiplus::Color(255, 56, 189, 248), Gdiplus::Color(255, 52, 211, 153)
            );
            g.FillPolygon(&bolt_br, bolt, 6);
        }

        void draw_vector_icon(Gdiplus::Graphics& g, BtnIcon icon, float x, float y, float sz, Gdiplus::Color col) {
            if (icon == BtnIcon::None) return;
            float st = max(1.4f, sz * 0.11f);
            Gdiplus::Pen pen(col, st);
            pen.SetStartCap(Gdiplus::LineCapRound);
            pen.SetEndCap(Gdiplus::LineCapRound);
            pen.SetLineJoin(Gdiplus::LineJoinRound);
            Gdiplus::SolidBrush br(col);

            switch (icon) {
                case BtnIcon::Server: {
                    Gdiplus::GraphicsPath r1, r2;
                    add_rounded_rect(r1, x + sz * 0.1f, y + sz * 0.14f, sz * 0.8f, sz * 0.30f, sz * 0.08f);
                    add_rounded_rect(r2, x + sz * 0.1f, y + sz * 0.56f, sz * 0.8f, sz * 0.30f, sz * 0.08f);
                    g.DrawPath(&pen, &r1);
                    g.DrawPath(&pen, &r2);
                    g.FillEllipse(&br, x + sz * 0.24f, y + sz * 0.25f, sz * 0.1f, sz * 0.1f);
                    g.FillEllipse(&br, x + sz * 0.24f, y + sz * 0.67f, sz * 0.1f, sz * 0.1f);
                    break;
                }
                case BtnIcon::Network: {
                    float r = sz * 0.14f;
                    g.DrawLine(&pen, x + sz * 0.5f, y + sz * 0.24f, x + sz * 0.22f, y + sz * 0.74f);
                    g.DrawLine(&pen, x + sz * 0.5f, y + sz * 0.24f, x + sz * 0.78f, y + sz * 0.74f);
                    g.DrawLine(&pen, x + sz * 0.22f, y + sz * 0.74f, x + sz * 0.78f, y + sz * 0.74f);
                    g.FillEllipse(&br, x + sz * 0.5f - r, y + sz * 0.20f - r, r * 2, r * 2);
                    g.FillEllipse(&br, x + sz * 0.22f - r, y + sz * 0.76f - r, r * 2, r * 2);
                    g.FillEllipse(&br, x + sz * 0.78f - r, y + sz * 0.76f - r, r * 2, r * 2);
                    break;
                }
                case BtnIcon::Files:
                case BtnIcon::Folder: {
                    Gdiplus::PointF pts[6] = {
                        {x + sz * 0.10f, y + sz * 0.24f},
                        {x + sz * 0.40f, y + sz * 0.24f},
                        {x + sz * 0.48f, y + sz * 0.34f},
                        {x + sz * 0.90f, y + sz * 0.34f},
                        {x + sz * 0.90f, y + sz * 0.82f},
                        {x + sz * 0.10f, y + sz * 0.82f}
                    };
                    g.DrawPolygon(&pen, pts, 6);
                    break;
                }
                case BtnIcon::Pulse: {
                    Gdiplus::PointF pts[6] = {
                        {x + sz * 0.08f, y + sz * 0.55f},
                        {x + sz * 0.28f, y + sz * 0.55f},
                        {x + sz * 0.42f, y + sz * 0.18f},
                        {x + sz * 0.58f, y + sz * 0.82f},
                        {x + sz * 0.72f, y + sz * 0.55f},
                        {x + sz * 0.92f, y + sz * 0.55f}
                    };
                    g.DrawLines(&pen, pts, 6);
                    break;
                }
                case BtnIcon::Plus:
                    g.DrawLine(&pen, x + sz * 0.5f, y + sz * 0.16f, x + sz * 0.5f, y + sz * 0.84f);
                    g.DrawLine(&pen, x + sz * 0.16f, y + sz * 0.5f, x + sz * 0.84f, y + sz * 0.5f);
                    break;
                case BtnIcon::Stop: {
                    Gdiplus::GraphicsPath sq;
                    add_rounded_rect(sq, x + sz * 0.22f, y + sz * 0.22f, sz * 0.56f, sz * 0.56f, sz * 0.12f);
                    g.FillPath(&br, &sq);
                    break;
                }
                case BtnIcon::Refresh:
                    g.DrawArc(&pen, x + sz * 0.16f, y + sz * 0.16f, sz * 0.68f, sz * 0.68f, 35.0f, 290.0f);
                    g.DrawLine(&pen, x + sz * 0.76f, y + sz * 0.16f, x + sz * 0.82f, y + sz * 0.36f);
                    g.DrawLine(&pen, x + sz * 0.62f, y + sz * 0.34f, x + sz * 0.82f, y + sz * 0.36f);
                    break;
                case BtnIcon::Trash:
                    g.DrawLine(&pen, x + sz * 0.18f, y + sz * 0.26f, x + sz * 0.82f, y + sz * 0.26f);
                    g.DrawLine(&pen, x + sz * 0.36f, y + sz * 0.14f, x + sz * 0.64f, y + sz * 0.14f);
                    g.DrawRectangle(&pen, x + sz * 0.26f, y + sz * 0.26f, sz * 0.48f, sz * 0.58f);
                    g.DrawLine(&pen, x + sz * 0.42f, y + sz * 0.40f, x + sz * 0.42f, y + sz * 0.70f);
                    g.DrawLine(&pen, x + sz * 0.58f, y + sz * 0.40f, x + sz * 0.58f, y + sz * 0.70f);
                    break;
                case BtnIcon::Upload:
                    g.DrawLine(&pen, x + sz * 0.5f, y + sz * 0.72f, x + sz * 0.5f, y + sz * 0.18f);
                    g.DrawLine(&pen, x + sz * 0.26f, y + sz * 0.40f, x + sz * 0.5f, y + sz * 0.16f);
                    g.DrawLine(&pen, x + sz * 0.74f, y + sz * 0.40f, x + sz * 0.5f, y + sz * 0.16f);
                    g.DrawLine(&pen, x + sz * 0.18f, y + sz * 0.84f, x + sz * 0.82f, y + sz * 0.84f);
                    break;
                case BtnIcon::Download:
                    g.DrawLine(&pen, x + sz * 0.5f, y + sz * 0.16f, x + sz * 0.5f, y + sz * 0.70f);
                    g.DrawLine(&pen, x + sz * 0.26f, y + sz * 0.48f, x + sz * 0.5f, y + sz * 0.72f);
                    g.DrawLine(&pen, x + sz * 0.74f, y + sz * 0.48f, x + sz * 0.5f, y + sz * 0.72f);
                    g.DrawLine(&pen, x + sz * 0.18f, y + sz * 0.86f, x + sz * 0.82f, y + sz * 0.86f);
                    break;
                case BtnIcon::Tray:
                    g.DrawRectangle(&pen, x + sz * 0.16f, y + sz * 0.20f, sz * 0.68f, sz * 0.60f);
                    g.DrawLine(&pen, x + sz * 0.16f, y + sz * 0.60f, x + sz * 0.84f, y + sz * 0.60f);
                    break;
                case BtnIcon::Plug:
                    g.DrawLine(&pen, x + sz * 0.36f, y + sz * 0.14f, x + sz * 0.36f, y + sz * 0.36f);
                    g.DrawLine(&pen, x + sz * 0.64f, y + sz * 0.14f, x + sz * 0.64f, y + sz * 0.36f);
                    g.DrawRectangle(&pen, x + sz * 0.24f, y + sz * 0.36f, sz * 0.52f, sz * 0.30f);
                    g.DrawLine(&pen, x + sz * 0.50f, y + sz * 0.66f, x + sz * 0.50f, y + sz * 0.88f);
                    break;
                case BtnIcon::Check:
                    g.DrawLine(&pen, x + sz * 0.18f, y + sz * 0.54f, x + sz * 0.42f, y + sz * 0.76f);
                    g.DrawLine(&pen, x + sz * 0.42f, y + sz * 0.76f, x + sz * 0.84f, y + sz * 0.26f);
                    break;
                case BtnIcon::Search:
                    g.DrawEllipse(&pen, x + sz * 0.14f, y + sz * 0.14f, sz * 0.54f, sz * 0.54f);
                    g.DrawLine(&pen, x + sz * 0.62f, y + sz * 0.62f, x + sz * 0.86f, y + sz * 0.86f);
                    break;
                case BtnIcon::None:
                    break;
            }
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

        std::optional<std::string> browse_file_dialog(
            HWND owner, bool save_mode, const wchar_t* title, const wchar_t* filter_label, const wchar_t* filter_ext, const wchar_t* def_name = nullptr
        ) {
            COMDLG_FILTERSPEC filters[2] = {
                {filter_label, filter_ext},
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
                if (def_name) dlg->SetFileName(def_name);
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

        // Subclass ListView to dark-paint its Header control with modern tall spacing
        LRESULT CALLBACK dark_listview_subclass(
            HWND hwnd, UINT msg, WPARAM wp, LPARAM lp, UINT_PTR, DWORD_PTR
        ) {
            if (msg == WM_NOTIFY) {
                auto* hdr = reinterpret_cast<NMHDR*>(lp);
                if (hdr && hdr->code == NM_CUSTOMDRAW && hdr->hwndFrom == ListView_GetHeader(hwnd)) {
                    auto* cd = reinterpret_cast<NMCUSTOMDRAW*>(lp);
                    if (cd->dwDrawStage == CDDS_PREPAINT) return CDRF_NOTIFYITEMDRAW;
                    if (cd->dwDrawStage == CDDS_ITEMPREPAINT) {
                        HBRUSH br = CreateSolidBrush(kColHeaderBg);
                        FillRect(cd->hdc, &cd->rc, br);
                        DeleteObject(br);

                        HPEN pen = CreatePen(PS_SOLID, 1, RGB(36, 47, 66));
                        auto old = SelectObject(cd->hdc, pen);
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
                        tr.left += 12;
                        tr.right -= 6;
                        SetBkMode(cd->hdc, TRANSPARENT);
                        SetTextColor(cd->hdc, kColSubText);
                        DrawTextW(cd->hdc, buf, -1, &tr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
                        return CDRF_SKIPDEFAULT;
                    }
                }
            }
            return DefSubclassProc(hwnd, msg, wp, lp);
        }

        // Subclass dark ComboBox so it renders as a modern flat rounded dark pill (NO Win95 gray arrow!)
        LRESULT CALLBACK dark_combo_subclass(
            HWND hwnd, UINT msg, WPARAM wp, LPARAM lp, UINT_PTR, DWORD_PTR ref_data
        ) {
            if (msg == WM_PAINT) {
                PAINTSTRUCT ps{};
                HDC         hdc = BeginPaint(hwnd, &ps);
                RECT        rc{};
                GetClientRect(hwnd, &rc);

                Gdiplus::Graphics g(hdc);
                g.SetSmoothingMode(Gdiplus::SmoothingModeAntiAlias);

                COLORREF bg_c = static_cast<COLORREF>(ref_data);
                HBRUSH   obr  = CreateSolidBrush(bg_c);
                FillRect(hdc, &rc, obr);
                DeleteObject(obr);

                Gdiplus::GraphicsPath pill;
                add_rounded_rect(pill, 0.5f, 0.5f, static_cast<float>(rc.right - 1), static_cast<float>(rc.bottom - 1), 8.0f);
                Gdiplus::SolidBrush fill(Gdiplus::Color(255, 12, 17, 26));
                bool                focused = (GetFocus() == hwnd);
                Gdiplus::Pen        bpen(focused ? Gdiplus::Color(255, 56, 189, 248) : Gdiplus::Color(255, 42, 55, 78), 1.0f);
                g.FillPath(&fill, &pill);
                g.DrawPath(&bpen, &pill);

                // Draw selected text
                int          idx = static_cast<int>(SendMessageW(hwnd, CB_GETCURSEL, 0, 0));
                std::wstring txt;
                if (idx >= 0) {
                    int len = static_cast<int>(SendMessageW(hwnd, CB_GETLBTEXTLEN, static_cast<WPARAM>(idx), 0));
                    if (len > 0) {
                        txt.resize(static_cast<size_t>(len + 1));
                        SendMessageW(hwnd, CB_GETLBTEXT, static_cast<WPARAM>(idx), reinterpret_cast<LPARAM>(txt.data()));
                        txt.resize(static_cast<size_t>(len));
                    }
                }
                else {
                    txt = L"(Nenhum ativo)";
                }

                HFONT fnt  = reinterpret_cast<HFONT>(SendMessageW(hwnd, WM_GETFONT, 0, 0));
                auto  oldf = fnt ? SelectObject(hdc, fnt) : nullptr;
                SetBkMode(hdc, TRANSPARENT);
                SetTextColor(hdc, idx >= 0 ? kColText : kColMuted);
                RECT tr{12, 0, rc.right - 28, rc.bottom};
                DrawTextW(hdc, txt.c_str(), -1, &tr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
                if (oldf) SelectObject(hdc, oldf);

                // Sleek chevron arrow
                float cx = static_cast<float>(rc.right - 16);
                float cy = static_cast<float>(rc.bottom) * 0.5f;
                Gdiplus::Pen cpen(Gdiplus::Color(255, 148, 163, 184), 1.6f);
                cpen.SetStartCap(Gdiplus::LineCapRound);
                cpen.SetEndCap(Gdiplus::LineCapRound);
                g.DrawLine(&cpen, cx - 4.0f, cy - 2.0f, cx, cy + 2.5f);
                g.DrawLine(&cpen, cx, cy + 2.5f, cx + 4.0f, cy - 2.0f);

                EndPaint(hwnd, &ps);
                return 0;
            }
            if (msg == WM_ERASEBKGND) return 1;
            return DefSubclassProc(hwnd, msg, wp, lp);
        }

        // Subclass Edit so parent repaints glowing focus border when Edit gains/loses focus
        LRESULT CALLBACK focus_edit_subclass(
            HWND hwnd, UINT msg, WPARAM wp, LPARAM lp, UINT_PTR, DWORD_PTR
        ) {
            if (msg == WM_SETFOCUS || msg == WM_KILLFOCUS) {
                HWND parent = GetParent(hwnd);
                if (parent) InvalidateRect(parent, nullptr, FALSE);
            }
            return DefSubclassProc(hwnd, msg, wp, lp);
        }

        LRESULT CALLBACK hover_btn_subclass(
            HWND hwnd, UINT msg, WPARAM wp, LPARAM lp, UINT_PTR, DWORD_PTR ref_data
        ) {
            if (msg == WM_ERASEBKGND) return 1;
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
            HWND       hwnd{nullptr};
            HINSTANCE  hinst{nullptr};
            HICON      icon_big{nullptr};
            HICON      icon_small{nullptr};
            HIMAGELIST row_height_il{nullptr};

            HFONT  font_ui{nullptr};
            HFONT  font_bold{nullptr};
            HFONT  font_small{nullptr};
            HFONT  font_title{nullptr};
            HFONT  font_brand{nullptr};
            HFONT  font_mono{nullptr};
            HBRUSH br_bg{nullptr};
            HBRUSH br_card{nullptr};
            HBRUSH br_input{nullptr};

            int         active_page{0}; // 0=Server, 1=Client, 2=Files, 3=Logs
            std::string status_text{"Pronto — erim-mms v1.2.0"};
            COLORREF    status_color{kColEmerald};
            bool        tray_added{false};

            std::unordered_map<int, BtnMeta> btn_meta;
            std::vector<HWND>                page_ctrls[4];
            std::vector<InputFrame>          input_frames;

            // Sidebar controls
            HWND nav_srv{nullptr}, nav_cli{nullptr}, nav_fil{nullptr}, nav_log{nullptr};
            HWND btn_refresh{nullptr}, btn_tray{nullptr}, btn_stop_all{nullptr};

            // Page 0: Server
            HWND srv_combo{nullptr}, srv_stop{nullptr}, srv_open{nullptr};
            HWND srv_dir{nullptr}, srv_browse{nullptr}, srv_port{nullptr}, srv_tls{nullptr}, srv_start{nullptr};
            HWND srv_load{nullptr}, srv_unload{nullptr}, srv_export{nullptr};
            HWND srv_tree{nullptr}, srv_inspector{nullptr};
            HWND srv_path{nullptr}, srv_type{nullptr}, srv_buftm{nullptr}, srv_add{nullptr}, srv_rem{nullptr};
            HWND srv_val{nullptr}, srv_set{nullptr}, srv_get{nullptr};

            struct TreeNodeInfo {
                std::string path;
                std::string type;
                std::string raw_value;
                std::string pretty_info;
            };
            std::vector<TreeNodeInfo> tree_nodes;

            // Page 1: Client
            HWND cli_combo{nullptr}, cli_start{nullptr}, cli_stop{nullptr};
            HWND cli_target{nullptr}, cli_tls{nullptr}, cli_conn{nullptr}, cli_disconn{nullptr};
            HWND cli_list_conns{nullptr};
            HWND cli_identify{nullptr}, cli_list_btn{nullptr};
            HWND cli_list_vars{nullptr};
            HWND cli_path{nullptr}, cli_val{nullptr}, cli_buftm{nullptr};
            HWND cli_get{nullptr}, cli_set{nullptr}, cli_sub{nullptr}, cli_unsub{nullptr};

            // Page 2: Files
            HWND fil_refresh{nullptr}, fil_upload{nullptr}, fil_list{nullptr};
            HWND fil_download{nullptr}, fil_delete{nullptr}, fil_open_dir{nullptr};

            // Page 3: Logs
            HWND log_clear{nullptr}, log_reports{nullptr}, log_activity{nullptr};

            // Cached daemon state
            std::vector<erim::reg::DaemonRecord> servers;
            std::vector<erim::reg::DaemonRecord> clients;
            std::string                          selected_server_ipc;
            std::string                          selected_client_ipc;
            std::string                          selected_client_dir;
            std::string                          last_loaded_asn1;

            void set_status(std::string_view msg, bool is_err = false) {
                status_text  = std::string(msg);
                status_color = is_err ? kColRose : kColEmerald;
                RECT rc{};
                GetClientRect(hwnd, &rc);
                RECT sb{kSidebarW, rc.bottom - 32, rc.right, rc.bottom};
                InvalidateRect(hwnd, &sb, FALSE);
            }

            HWND make_btn(int id, const wchar_t* text, BtnStyle style, BtnIcon icon, int page, COLORREF pbg) {
                HWND h = CreateWindowExW(
                    0, L"BUTTON", text, WS_CHILD | WS_VISIBLE | BS_OWNERDRAW | WS_TABSTOP,
                    0, 0, 100, 34, hwnd, as_menu(id), hinst, nullptr
                );
                SendMessageW(h, WM_SETFONT, reinterpret_cast<WPARAM>(font_bold), TRUE);
                SetWindowTheme(h, L"", L"");
                btn_meta[id] = BtnMeta{style, icon, false, false, {}, pbg};
                SetWindowSubclass(h, hover_btn_subclass, 1, reinterpret_cast<DWORD_PTR>(&btn_meta[id]));
                if (page >= 0 && page < 4) page_ctrls[page].push_back(h);
                return h;
            }

            HWND make_edit(int id, const wchar_t* text, const wchar_t* cue, DWORD extra, int page, bool mono = false) {
                HWND h = CreateWindowExW(
                    0, L"EDIT", text,
                    WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL | extra,
                    0, 0, 100, 22, hwnd, as_menu(id), hinst, nullptr
                );
                SendMessageW(h, WM_SETFONT, reinterpret_cast<WPARAM>(mono ? font_mono : font_ui), TRUE);
                if ((extra & ES_MULTILINE) != 0) {
                    SetWindowTheme(h, L"DarkMode_Explorer", nullptr);
                }
                if (cue && *cue) {
                    SendMessageW(h, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(cue));
                }
                SetWindowSubclass(h, focus_edit_subclass, 1, 0);
                if (page >= 0 && page < 4) page_ctrls[page].push_back(h);
                return h;
            }

            HWND make_combo(int id, int page, COLORREF pbg) {
                HWND h = CreateWindowExW(
                    0, L"COMBOBOX", L"",
                    WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_VSCROLL | CBS_DROPDOWNLIST | CBS_OWNERDRAWFIXED | CBS_HASSTRINGS,
                    0, 0, 180, 260, hwnd, as_menu(id), hinst, nullptr
                );
                SendMessageW(h, WM_SETFONT, reinterpret_cast<WPARAM>(font_ui), TRUE);
                SendMessageW(h, CB_SETITEMHEIGHT, static_cast<WPARAM>(-1), 28);
                SendMessageW(h, CB_SETITEMHEIGHT, 0, 28);
                SetWindowTheme(h, L"DarkMode_CFD", nullptr);
                SetWindowSubclass(h, dark_combo_subclass, 1, static_cast<DWORD_PTR>(pbg));
                if (page >= 0 && page < 4) page_ctrls[page].push_back(h);
                return h;
            }

            HWND make_listview(int id, int page, const std::vector<std::pair<const wchar_t*, int>>& cols) {
                HWND h = CreateWindowExW(
                    0, WC_LISTVIEWW, L"",
                    WS_CHILD | WS_VISIBLE | LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS,
                    0, 0, 100, 100, hwnd, as_menu(id), hinst, nullptr
                );
                SendMessageW(h, WM_SETFONT, reinterpret_cast<WPARAM>(font_ui), TRUE);
                ListView_SetExtendedListViewStyle(h, LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER);
                ListView_SetImageList(h, row_height_il, LVSIL_SMALL); // Spacious 34px rows!
                ListView_SetBkColor(h, kColRowA);
                ListView_SetTextBkColor(h, kColRowA);
                ListView_SetTextColor(h, kColText);
                SetWindowTheme(h, L"DarkMode_Explorer", nullptr);
                SetWindowSubclass(h, dark_listview_subclass, 1, 0);

                for (size_t i = 0; i < cols.size(); ++i) {
                    LVCOLUMNW col{};
                    col.mask     = LVCF_TEXT | LVCF_WIDTH | LVCF_SUBITEM;
                    col.pszText  = const_cast<wchar_t*>(cols[i].first);
                    col.cx       = cols[i].second;
                    col.iSubItem = static_cast<int>(i);
                    ListView_InsertColumn(h, static_cast<int>(i), &col);
                }
                if (page >= 0 && page < 4) page_ctrls[page].push_back(h);
                return h;
            }

            void place_input(HWND edit, int x, int y, int w, int h, int page, const wchar_t* label = L"") {
                input_frames.push_back(InputFrame{edit, RECT{x, y, x + w, y + h}, page, label ? label : L""});
                bool multiline = (GetWindowLongW(edit, GWL_STYLE) & ES_MULTILINE) != 0;
                int  vpad      = multiline ? 10 : max(4, (h - 18) / 2);
                MoveWindow(edit, x + 10, y + vpad, max(20, w - 20), max(16, h - 2 * vpad), TRUE);
            }

            void switch_page(int p) {
                active_page = p;
                btn_meta[kIdNavServer].active = (p == 0);
                btn_meta[kIdNavClient].active = (p == 1);
                btn_meta[kIdNavFiles].active  = (p == 2);
                btn_meta[kIdNavLogs].active   = (p == 3);
                for (int i = 0; i < 4; ++i) {
                    for (HWND h : page_ctrls[i]) ShowWindow(h, (i == p) ? SW_SHOW : SW_HIDE);
                }
                InvalidateRect(hwnd, nullptr, FALSE);
                refresh_all(true);
            }

            void layout() {
                RECT rc{};
                GetClientRect(hwnd, &rc);
                int W = max(720, static_cast<int>(rc.right - rc.left));
                int H = max(560, static_cast<int>(rc.bottom - rc.top));

                input_frames.clear();

                // ===== LEFT SIDEBAR (224px) =====
                int sx = 14, sw = kSidebarW - 28;
                MoveWindow(nav_srv, sx, 84,  sw, 44, TRUE);
                MoveWindow(nav_cli, sx, 134, sw, 44, TRUE);
                MoveWindow(nav_fil, sx, 184, sw, 44, TRUE);
                MoveWindow(nav_log, sx, 234, sw, 44, TRUE);

                MoveWindow(btn_refresh,  sx, H - 134, sw, 34, TRUE);
                MoveWindow(btn_tray,     sx, H - 92,  sw, 34, TRUE);
                MoveWindow(btn_stop_all, sx, H - 50,  sw, 34, TRUE);

                // ===== MAIN WORKSPACE =====
                int mx    = kSidebarW + 24;
                int mW    = W - kSidebarW - 48;
                int mR    = mx + mW;
                int inL   = mx + 16;
                int inR   = mR - 16;
                int inW   = inR - inL;
                int footY = H - 32;

                // ----- PAGE 0: SERVER VMD -----
                // Top bar active server selector (y: 18..52)
                int srvCmbW = max(210, min(330, mW - 440));
                MoveWindow(srv_combo, mR - srvCmbW - 186, 18, srvCmbW, 240, TRUE);
                MoveWindow(srv_open,  mR - 178, 18, 86, 34, TRUE);
                MoveWindow(srv_stop,  mR - 84,  18, 84, 34, TRUE);

                // Card 1: Launcher Strip (y: 74..142, h: 68)
                int lY   = 91;
                int dirW = max(160, inW - 404);
                place_input(srv_dir, inL, lY, dirW, 34, 0);
                MoveWindow(srv_browse, inL + dirW + 8, lY, 40, 34, TRUE);
                place_input(srv_port, inL + dirW + 56, lY, 82, 34, 0);
                MoveWindow(srv_tls, inL + dirW + 148, lY + 4, 86, 26, TRUE);
                MoveWindow(srv_start, inR - 156, lY, 156, 34, TRUE);

                // Card 2: VMD AST Explorer (y: 156 .. footY - 14)
                int c2Y = 156;
                int c2B = footY - 14;
                MoveWindow(srv_load,   inR - 404, c2Y + 14, 134, 30, TRUE);
                MoveWindow(srv_unload, inR - 262, c2Y + 14, 122, 30, TRUE);
                MoveWindow(srv_export, inR - 132, c2Y + 14, 132, 30, TRUE);

                int lvY  = c2Y + 56;
                int lvH  = max(150, (c2B - 104) - lvY);
                int trW  = max(280, (inW * 56) / 100);
                int insX = inL + trW + 14;
                int insW = max(200, inR - insX);
                MoveWindow(srv_tree, inL + 1, lvY + 1, trW - 2, lvH - 2, TRUE);
                place_input(srv_inspector, insX, lvY, insW, lvH, 0);

                // Bottom Inspector inside Card 2
                int rA    = c2B - 90;
                int pathW = max(170, inW - 472);
                place_input(srv_path, inL, rA, pathW, 34, 0);
                MoveWindow(srv_type, inL + pathW + 8, rA, 146, 260, TRUE);
                place_input(srv_buftm, inL + pathW + 162, rA, 82, 34, 0);
                MoveWindow(srv_add, inR - 218, rA, 112, 34, TRUE);
                MoveWindow(srv_rem, inR - 98,  rA, 98,  34, TRUE);

                int rB   = c2B - 48;
                int valW = max(220, inW - 230);
                place_input(srv_val, inL, rB, valW, 34, 0);
                MoveWindow(srv_set, inR - 218, rB, 130, 34, TRUE);
                MoveWindow(srv_get, inR - 80,  rB, 80,  34, TRUE);

                // ----- PAGE 1: CLIENT MMS -----
                int cliCmbW = max(200, min(320, mW - 460));
                MoveWindow(cli_combo, mR - cliCmbW - 224, 18, cliCmbW, 240, TRUE);
                MoveWindow(cli_start, mR - 216, 18, 124, 34, TRUE);
                MoveWindow(cli_stop,  mR - 84,  18, 84,  34, TRUE);

                // Card 1: Multi-Server Connections (y: 74..274, h: 200)
                int ctY  = 90;
                int tgtW = max(200, inW - 352);
                place_input(cli_target, inL, ctY, tgtW, 34, 1);
                MoveWindow(cli_tls,     inL + tgtW + 12, ctY + 4, 82, 26, TRUE);
                MoveWindow(cli_conn,    inR - 244, ctY, 114, 34, TRUE);
                MoveWindow(cli_disconn, inR - 122, ctY, 122, 34, TRUE);
                MoveWindow(cli_list_conns, inL, 134, inW, 126, TRUE);
                ListView_SetColumnWidth(cli_list_conns, 4, max(120, inW - (70 + 300 + 90 + 110) - 4));

                // Card 2: Remote Variables & Reports (y: 288 .. footY - 14)
                int cc2Y = 288;
                int cc2B = footY - 14;
                MoveWindow(cli_identify, inR - 284, cc2Y + 14, 124, 30, TRUE);
                MoveWindow(cli_list_btn, inR - 152, cc2Y + 14, 152, 30, TRUE);

                int clvY = cc2Y + 56;
                int clvH = max(110, (cc2B - 104) - clvY);
                MoveWindow(cli_list_vars, inL, clvY, inW, clvH, TRUE);
                ListView_SetColumnWidth(cli_list_vars, 0, max(240, (inW - 24) / 2));
                ListView_SetColumnWidth(cli_list_vars, 1, max(200, inW - max(240, (inW - 24) / 2) - 20));

                int crA = cc2B - 90;
                int cpW = max(180, (inW - 110) / 2);
                place_input(cli_path,  inL, crA, cpW, 34, 1);
                place_input(cli_val,   inL + cpW + 8, crA, max(120, inW - cpW - 104), 34, 1);
                place_input(cli_buftm, inR - 88, crA, 88, 34, 1);

                int crB = cc2B - 48;
                int bw  = (inW - 24) / 4;
                MoveWindow(cli_get,   inL, crB, bw, 34, TRUE);
                MoveWindow(cli_set,   inL + bw + 8, crB, bw, 34, TRUE);
                MoveWindow(cli_sub,   inL + 2 * (bw + 8), crB, bw, 34, TRUE);
                MoveWindow(cli_unsub, inL + 3 * (bw + 8), crB, inW - 3 * (bw + 8), 34, TRUE);

                // ----- PAGE 2: ISO 9506 FILE TRANSFER -----
                MoveWindow(fil_refresh, mR - 288, 18, 124, 34, TRUE);
                MoveWindow(fil_upload,  mR - 156, 18, 156, 34, TRUE);

                int fCardY = 74;
                int fCardB = footY - 14;
                MoveWindow(fil_list, inL, fCardY + 54, inW, max(200, (fCardB - 66) - (fCardY + 54)), TRUE);
                ListView_SetColumnWidth(fil_list, 3, max(140, inW - (380 + 130 + 170) - 20));
                int fBtnY = fCardB - 50;
                MoveWindow(fil_download, inL,       fBtnY, 174, 34, TRUE);
                MoveWindow(fil_delete,   inL + 184, fBtnY, 148, 34, TRUE);
                MoveWindow(fil_open_dir, inR - 160, fBtnY, 160, 34, TRUE);

                // ----- PAGE 3: LOGS & REPORTS -----
                MoveWindow(log_clear, mR - 126, 18, 126, 34, TRUE);
                int lHalf = (footY - 14 - 74 - 14) / 2;
                place_input(log_reports,  inL, 74 + 44, inW, max(100, lHalf - 56), 3);
                place_input(log_activity, inL, 74 + lHalf + 14 + 44, inW, max(100, lHalf - 56), 3);
            }

            void refresh_instances() {
                auto all = erim::reg::load_active_records();
                servers.clear();
                clients.clear();
                for (const auto& inst : all) {
                    if (inst.role == "client") clients.push_back(inst);
                    else servers.push_back(inst);
                }

                btn_meta[kIdNavServer].badge = std::to_string(servers.size());
                btn_meta[kIdNavClient].badge = std::to_string(clients.size());
                InvalidateRect(nav_srv, nullptr, FALSE);
                InvalidateRect(nav_cli, nullptr, FALSE);

                int sel_srv_idx = -1;
                SendMessageW(srv_combo, CB_RESETCONTENT, 0, 0);
                for (size_t i = 0; i < servers.size(); ++i) {
                    const auto& s = servers[i];
                    std::string label = ":" + std::to_string(s.port) + (s.tls ? " [TLS]  " : "  ")
                                      + std::filesystem::path(s.dir).filename().string()
                                      + "  (PID " + std::to_string(s.pid) + ")";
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
                InvalidateRect(srv_combo, nullptr, FALSE);

                int sel_cli_idx = -1;
                SendMessageW(cli_combo, CB_RESETCONTENT, 0, 0);
                for (size_t i = 0; i < clients.size(); ++i) {
                    const auto& c = clients[i];
                    std::string label = std::filesystem::path(c.dir).filename().string()
                                      + "  (PID " + std::to_string(c.pid) + ")";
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
                InvalidateRect(cli_combo, nullptr, FALSE);
            }

            HTREEITEM populate_ast_tree_rec(HTREEITEM parent, const json& node, int depth) {
                std::string name  = node.value("name", std::string{"VMD"});
                std::string path  = node.value("path", std::string{});
                std::string type  = node.value("type", std::string{"node"});
                uint32_t    bms   = node.value("report_ms", uint32_t{0});
                std::string label;
                std::string raw_val;

                if (type == "node") {
                    size_t cnt = node.contains("children") ? node["children"].size() : 0;
                    label      = (path.empty() ? "VMD (Root)" : name) + "   { SEQUENCE · " + std::to_string(cnt) + " }";
                    if (node.contains("value")) raw_val = node["value"].dump();
                }
                else if (type == "array") {
                    std::string et = node.value("elem_type", std::string{"?"});
                    size_t      ln = node.value("length", size_t{0});
                    label          = name + "   [ array<" + et + ", " + std::to_string(ln) + "> ]";
                    if (bms > 0) label += "  · " + std::to_string(bms) + "ms";
                    if (node.contains("value")) raw_val = node["value"].dump();
                }
                else {
                    if (node.contains("value")) {
                        raw_val = node["value"].is_string() ? node["value"].get<std::string>() : node["value"].dump();
                    }
                    std::string disp = raw_val.size() > 48 ? (raw_val.substr(0, 48) + "...") : raw_val;
                    label            = name + " : " + type + "  =  " + disp;
                    if (bms > 0) label += "   (" + std::to_string(bms) + "ms)";
                }

                // Pretty inspector block
                std::ostringstream oss;
                oss << "Caminho : " << (path.empty() ? "<VMD Root>" : path) << "\r\n";
                oss << "Tipo    : " << type << " (" << node.value("asn1_type", std::string{}) << ")\r\n";
                if (type == "array") {
                    oss << "Elemento: " << node.value("elem_type", std::string{})
                        << "  |  Tamanho: " << node.value("length", size_t{0}) << "\r\n";
                }
                oss << "Report  : " << (bms > 0 ? (std::to_string(bms) + " ms (on-change)") : "none") << "\r\n";
                oss << "Versao  : v" << node.value("version", uint64_t{0}) << "\r\n";
                if (!raw_val.empty()) {
                    oss << "\r\nValor:\r\n";
                    try {
                        auto pj = json::parse(raw_val);
                        std::string dump = pj.dump(2);
                        for (char c : dump) {
                            if (c == '\n') oss << "\r\n";
                            else oss << c;
                        }
                    }
                    catch (...) {
                        oss << (raw_val.size() > 600 ? (raw_val.substr(0, 600) + "... (truncado)") : raw_val);
                    }
                }

                size_t idx = tree_nodes.size();
                tree_nodes.push_back(TreeNodeInfo{path, type, raw_val, oss.str()});

                std::wstring    wlbl = utf8_to_wide(label);
                TVINSERTSTRUCTW tvis{};
                tvis.hParent             = parent;
                tvis.hInsertAfter        = TVI_LAST;
                tvis.item.mask           = TVIF_TEXT | TVIF_PARAM;
                tvis.item.pszText        = wlbl.data();
                tvis.item.lParam         = static_cast<LPARAM>(idx);
                HTREEITEM hItem          = TreeView_InsertItem(srv_tree, &tvis);

                if (node.contains("children") && node["children"].is_array()) {
                    for (const auto& ch : node["children"]) {
                        populate_ast_tree_rec(hItem, ch, depth + 1);
                    }
                }
                if (depth < 3) {
                    TreeView_Expand(srv_tree, hItem, TVE_EXPAND);
                }
                return hItem;
            }

            void refresh_server_vars() {
                TreeView_DeleteAllItems(srv_tree);
                tree_nodes.clear();
                if (selected_server_ipc.empty()) {
                    set_ctrl_utf8(srv_inspector, "Nenhum servidor MMS ativo.\r\n\r\nClique em '+ Iniciar Servidor' acima para criar uma instancia VMD e explorar a AST interativamente.");
                    return;
                }
                json        resp;
                std::string err;
                if (!erim::mms::ipc_call(selected_server_ipc, {{"op", "tree"}}, resp, err)) return;
                if (!resp.contains("tree")) return;

                HTREEITEM root = populate_ast_tree_rec(TVI_ROOT, resp["tree"], 0);
                if (root) {
                    TreeView_SelectItem(srv_tree, root);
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
                    std::wstring wt  = utf8_to_wide(c.value("tls", false) ? "TLS 1.3" : "TCP");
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

            void refresh_files_list() {
                ListView_DeleteAllItems(fil_list);
                if (selected_client_ipc.empty()) return;

                json        conns_resp;
                std::string err;
                if (!erim::mms::ipc_call(selected_client_ipc, {{"op", "connections"}}, conns_resp, err)) return;

                int row = 0;
                for (const auto& c : conns_resp.value("connections", json::array())) {
                    std::string al  = c.value("alias", std::string{});
                    std::string ref = al.empty() ? ("#" + std::to_string(c.value("id", 0))) : ("#" + al);
                    json        fr;
                    std::string ferr;
                    if (!erim::mms::ipc_call(selected_client_ipc, {{"op", "files"}, {"ref", ref}}, fr, ferr)) continue;
                    for (const auto& f : fr.value("files", json::array())) {
                        std::wstring wn = utf8_to_wide(f.value("name", std::string{}));
                        std::wstring ws = utf8_to_wide(format_bytes(f.value("size", uint64_t{0})));
                        std::wstring wr = utf8_to_wide(ref);
                        std::wstring wp = utf8_to_wide(c.value("tls", false) ? "ISO 9506 + TLS" : "ISO 9506 TCP");

                        LVITEMW lvi{};
                        lvi.mask    = LVIF_TEXT;
                        lvi.iItem   = row;
                        lvi.pszText = wn.data();
                        ListView_InsertItem(fil_list, &lvi);
                        ListView_SetItemText(fil_list, row, 1, ws.data());
                        ListView_SetItemText(fil_list, row, 2, wr.data());
                        ListView_SetItemText(fil_list, row, 3, wp.data());
                        ++row;
                    }
                }
            }

            void refresh_logs_page() {
                // Global activity log
                auto        lines = erim::log::read_recent_lines(80);
                std::string joined;
                for (const auto& l : lines) { joined += l; joined += "\r\n"; }
                if (joined != get_ctrl_utf8(log_activity)) {
                    set_ctrl_utf8(log_activity, joined);
                    int len = GetWindowTextLengthW(log_activity);
                    SendMessageW(log_activity, EM_SETSEL, static_cast<WPARAM>(len), static_cast<LPARAM>(len));
                    SendMessageW(log_activity, EM_SCROLLCARET, 0, 0);
                }

                // Client reports.log
                if (selected_client_dir.empty()) {
                    set_ctrl_utf8(log_reports, "Nenhum daemon cliente ativo. Inicie um cliente na aba 'Cliente MMS'.");
                    return;
                }
                auto          rp = std::filesystem::path(selected_client_dir) / "reports.log";
                std::ifstream fin(rp);
                if (!fin) {
                    set_ctrl_utf8(log_reports, "Aguardando InformationReport on-change em " + rp.string() + " ...");
                    return;
                }
                std::vector<std::string> rlines;
                std::string              rl;
                while (std::getline(fin, rl)) {
                    if (!rl.empty() && rl.back() == '\r') rl.pop_back();
                    rlines.push_back(std::move(rl));
                }
                size_t      st = rlines.size() > 80 ? (rlines.size() - 80) : 0;
                std::string rj;
                for (size_t i = st; i < rlines.size(); ++i) { rj += rlines[i]; rj += "\r\n"; }
                if (rj != get_ctrl_utf8(log_reports)) {
                    set_ctrl_utf8(log_reports, rj);
                    int len = GetWindowTextLengthW(log_reports);
                    SendMessageW(log_reports, EM_SETSEL, static_cast<WPARAM>(len), static_cast<LPARAM>(len));
                    SendMessageW(log_reports, EM_SCROLLCARET, 0, 0);
                }
            }

            void refresh_all(bool refresh_tables) {
                refresh_instances();
                if (active_page == 0 && refresh_tables) refresh_server_vars();
                else if (active_page == 1 && refresh_tables) refresh_client_conns();
                else if (active_page == 2 && refresh_tables) refresh_files_list();
                else if (active_page == 3) refresh_logs_page();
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
                bool        tls    = btn_meta[kIdSrvToggleTls].active;

                uint16_t port = tls ? uint16_t{3782} : uint16_t{10102};
                if (!port_s.empty()) {
                    try {
                        unsigned long v = std::stoul(port_s);
                        if (v == 0 || v > 65535) throw std::out_of_range("port");
                        port = static_cast<uint16_t>(v);
                    }
                    catch (...) { set_status("Porta invalida: " + port_s, true); return; }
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
                set_status("Servidor MMS iniciado na porta " + std::to_string(port) + (tls ? " [TLS]" : "") + " (PID " + std::to_string(pid) + ")");
                refresh_all(true);
            }

            void on_stop_server() {
                if (selected_server_ipc.empty()) { set_status("Nenhum servidor ativo.", true); return; }
                json        resp;
                std::string err;
                if (!erim::mms::ipc_call(selected_server_ipc, {{"op", "stop"}}, resp, err)) {
                    set_status("Erro ao parar servidor: " + err, true);
                    return;
                }
                set_status("Servidor encerrado.");
                Sleep(140);
                refresh_all(true);
            }

            void on_server_add_var() {
                if (selected_server_ipc.empty()) { set_status("Inicie um servidor primeiro.", true); return; }
                std::string p   = trim_copy(get_ctrl_utf8(srv_path));
                int         ti  = static_cast<int>(SendMessageW(srv_type, CB_GETCURSEL, 0, 0));
                std::string t   = "float";
                if (ti >= 0) {
                    wchar_t buf[64]{};
                    SendMessageW(srv_type, CB_GETLBTEXT, static_cast<WPARAM>(ti), reinterpret_cast<LPARAM>(buf));
                    t = wide_to_utf8(buf);
                }
                std::string bms = trim_copy(get_ctrl_utf8(srv_buftm));
                if (p.empty()) { set_status("Informe o caminho da variavel (ex: SE.Meter.V).", true); return; }

                uint32_t    report_ms = 0;
                std::string err;
                if (!bms.empty() && bms != "0") {
                    if (!erim::mms::parse_report_interval(bms, report_ms, err)) { set_status(err, true); return; }
                }
                json resp;
                if (!erim::mms::ipc_call(selected_server_ipc, {{"op", "add"}, {"path", p}, {"type", t}, {"report_ms", report_ms}}, resp, err)) {
                    set_status("Erro: " + err, true);
                    return;
                }
                set_status("Variavel adicionada: " + p + " (" + t + ")");
                refresh_server_vars();
            }

            void on_server_rem_var() {
                if (selected_server_ipc.empty()) return;
                std::string p = trim_copy(get_ctrl_utf8(srv_path));
                if (p.empty()) { set_status("Selecione ou informe o caminho para remover.", true); return; }
                json        resp;
                std::string err;
                if (!erim::mms::ipc_call(selected_server_ipc, {{"op", "remove"}, {"path", p}}, resp, err)) {
                    set_status("Erro: " + err, true);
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
                json        resp;
                std::string err;
                if (!erim::mms::ipc_call(selected_server_ipc, {{"op", "set"}, {"items", json::array({{{"path", p}, {"value", v}}})}}, resp, err)) {
                    set_status("Erro: " + err, true);
                    return;
                }
                set_status("Valor definido em " + p);
                refresh_server_vars();
            }

            void on_server_get_val() {
                if (selected_server_ipc.empty()) return;
                std::string p = trim_copy(get_ctrl_utf8(srv_path));
                if (p.empty()) return;
                json        resp;
                std::string err;
                if (!erim::mms::ipc_call(selected_server_ipc, {{"op", "get"}, {"paths", {p}}}, resp, err)) {
                    set_status("Erro: " + err, true);
                    return;
                }
                const auto& v = resp["values"][p];
                std::string s = v.is_string() ? v.get<std::string>() : v.dump();
                set_ctrl_utf8(srv_val, s);
                set_status("GET " + p + " = " + (s.size() > 80 ? (s.substr(0, 80) + "...") : s));
            }

            void on_server_load_asn1() {
                if (selected_server_ipc.empty()) { set_status("Inicie um servidor primeiro.", true); return; }
                auto path = browse_file_dialog(hwnd, false, L"Carregar definicoes ASN.1", L"ASN.1 (*.asn1;*.asn)", L"*.asn1;*.asn");
                if (!path) return;
                json        resp;
                std::string err;
                if (!erim::mms::ipc_call(selected_server_ipc, {{"op", "load"}, {"file", *path}}, resp, err)) {
                    set_status("Erro --load: " + err, true);
                    return;
                }
                last_loaded_asn1 = *path;
                set_status("ASN.1 carregado (" + std::to_string(resp.value("loaded", 0)) + " definicoes).");
                refresh_server_vars();
            }

            void on_server_unload_asn1() {
                if (selected_server_ipc.empty()) return;
                std::string target = last_loaded_asn1;
                if (target.empty()) {
                    auto path = browse_file_dialog(hwnd, false, L"Selecionar ASN.1 para descarregar", L"ASN.1 (*.asn1;*.asn)", L"*.asn1;*.asn");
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
                set_status("Descarregado (" + std::to_string(resp.value("removed", 0)) + " itens).");
                refresh_server_vars();
            }

            void on_server_export_asn1() {
                if (selected_server_ipc.empty()) return;
                auto path = browse_file_dialog(hwnd, true, L"Exportar AST VMD como .asn1", L"ASN.1 (*.asn1)", L"*.asn1", L"vmd_export.asn1");
                if (!path) return;
                json        resp;
                std::string err;
                if (!erim::mms::ipc_call(selected_server_ipc, {{"op", "export"}}, resp, err)) {
                    set_status("Erro --export: " + err, true);
                    return;
                }
                std::ofstream fout(*path, std::ios::binary);
                if (!fout) { set_status("Falha ao gravar arquivo.", true); return; }
                fout << resp.value("asn1", std::string{});
                set_status("AST exportada para " + std::filesystem::path(*path).filename().string());
            }

            void on_start_client() {
                erim::mms::ClientDaemonConfig cfg;
                cfg.dir         = erim::reg::normalize_dir(erim::reg::make_temp_dir("client-gui"));
                cfg.is_temp_dir = true;
                cfg.ipc_id      = erim::reg::make_ipc_id("client", cfg.dir);

                uint64_t    pid = 0;
                std::string err;
                if (!erim::mms::launch_client_daemon(cfg, pid, err)) {
                    set_status("Erro ao iniciar cliente: " + err, true);
                    return;
                }
                selected_client_ipc = cfg.ipc_id;
                selected_client_dir = cfg.dir;
                set_status("Daemon Cliente iniciado (PID " + std::to_string(pid) + ")");
                refresh_all(true);
            }

            void on_stop_client() {
                if (selected_client_ipc.empty()) { set_status("Nenhum cliente ativo.", true); return; }
                json        resp;
                std::string err;
                if (!erim::mms::ipc_call(selected_client_ipc, {{"op", "stop"}}, resp, err)) {
                    set_status("Erro: " + err, true);
                    return;
                }
                set_status("Daemon Cliente encerrado.");
                Sleep(140);
                refresh_all(true);
            }

            void on_client_connect() {
                if (selected_client_ipc.empty()) {
                    on_start_client();
                    if (selected_client_ipc.empty()) return;
                }
                std::string raw = trim_copy(get_ctrl_utf8(cli_target));
                if (raw.empty()) { set_status("Informe host:port:alias (ex: 127.0.0.1:10102:sub1).", true); return; }
                bool tls = btn_meta[kIdCliToggleTls].active;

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
                set_status("Associado via MMS a " + raw);
                refresh_client_conns();
            }

            void on_client_disconnect() {
                if (selected_client_ipc.empty()) return;
                std::string sel = selected_conn_selector();
                if (sel.empty()) { set_status("Selecione uma conexao na tabela.", true); return; }
                json        resp;
                std::string err;
                if (!erim::mms::ipc_call(selected_client_ipc, {{"op", "disconnect"}, {"ref", sel}}, resp, err)) {
                    set_status("Erro: " + err, true);
                    return;
                }
                set_status("Desconectado de " + sel);
                refresh_client_conns();
            }

            void on_client_identify() {
                if (selected_client_ipc.empty()) return;
                std::string sel = selected_conn_selector();
                json        resp;
                std::string err;
                if (!erim::mms::ipc_call(selected_client_ipc, {{"op", "identify"}, {"ref", sel}}, resp, err)) {
                    set_status("Identify falhou: " + err, true);
                    return;
                }
                std::string al = resp.value("alias", std::string{});
                set_status("Identify [#" + std::to_string(resp.value("id", 0)) + (al.empty() ? "" : (":" + al)) + "] "
                           + resp.value("vendor", std::string{}) + " / " + resp.value("model", std::string{})
                           + " v" + resp.value("revision", std::string{}));
            }

            void on_client_list_vars() {
                ListView_DeleteAllItems(cli_list_vars);
                if (selected_client_ipc.empty()) { set_status("Nenhum cliente ativo.", true); return; }
                std::string sel = selected_conn_selector();
                json        resp;
                std::string err;
                if (!erim::mms::ipc_call(selected_client_ipc, {{"op", "list"}, {"ref", sel}}, resp, err)) {
                    set_status("Erro ao listar variaveis: " + err, true);
                    return;
                }
                auto                     names = resp.value("names", std::vector<std::string>{});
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
                    if (values.contains(p)) vs = values[p].is_string() ? values[p].get<std::string>() : values[p].dump();
                    if (vs.size() > 140) vs = vs.substr(0, 140) + "...";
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

            void on_client_get() {
                if (selected_client_ipc.empty()) return;
                std::string p = trim_copy(get_ctrl_utf8(cli_path));
                if (p.empty()) return;
                json        resp;
                std::string err;
                if (!erim::mms::ipc_call(selected_client_ipc, {{"op", "get"}, {"paths", {p}}}, resp, err)) {
                    set_status("GET falhou: " + err, true);
                    return;
                }
                const auto& vals = resp["values"];
                std::string out  = vals.size() == 1
                                       ? (vals.begin().value().is_string() ? vals.begin().value().get<std::string>() : vals.begin().value().dump())
                                       : vals.dump();
                set_ctrl_utf8(cli_val, out);
                set_status("GET " + p + " = " + (out.size() > 80 ? (out.substr(0, 80) + "...") : out));
            }

            void on_client_set() {
                if (selected_client_ipc.empty()) return;
                std::string p = trim_copy(get_ctrl_utf8(cli_path));
                std::string v = trim_copy(get_ctrl_utf8(cli_val));
                if (p.empty()) return;
                json        resp;
                std::string err;
                if (!erim::mms::ipc_call(selected_client_ipc, {{"op", "set"}, {"items", json::array({{{"path", p}, {"value", v}}})}}, resp, err)) {
                    set_status("SET falhou: " + err, true);
                    return;
                }
                set_status("SET OK em " + p);
                on_client_list_vars();
            }

            void on_client_report(bool stop_rep) {
                if (selected_client_ipc.empty()) return;
                std::string p   = trim_copy(get_ctrl_utf8(cli_path));
                std::string bms = trim_copy(get_ctrl_utf8(cli_buftm));
                if (p.empty()) return;
                uint32_t    ms = 0;
                std::string err;
                if (!stop_rep && !bms.empty() && bms != "0") {
                    if (!erim::mms::parse_report_interval(bms, ms, err)) { set_status(err, true); return; }
                }
                json resp;
                if (!erim::mms::ipc_call(selected_client_ipc, {{"op", "report"}, {"items", json::array({{{"path", p}, {"stop", stop_rep}, {"buf_tm_ms", ms}}})}}, resp, err)) {
                    set_status("Report falhou: " + err, true);
                    return;
                }
                set_status(stop_rep ? ("Report encerrado em " + p) : ("Report subscrito em " + p));
            }

            void on_files_upload() {
                if (selected_client_ipc.empty()) { set_status("Conecte um cliente MMS primeiro.", true); return; }
                auto path = browse_file_dialog(hwnd, false, L"Enviar ficheiro via ISO 9506 ObtainFile [46]", L"Todos os arquivos (*.*)", L"*.*");
                if (!path) return;
                std::string sel = selected_conn_selector();
                json        resp;
                std::string err;
                if (!erim::mms::ipc_call(selected_client_ipc, {{"op", "upload"}, {"ref", sel}, {"local", *path}}, resp, err)) {
                    set_status("Upload falhou: " + err, true);
                    return;
                }
                set_status("Enviado: " + resp.value("remote", std::string{}) + " (" + format_bytes(resp.value("bytes", uint64_t{0})) + ")");
                refresh_files_list();
            }

            void on_files_download() {
                if (selected_client_ipc.empty()) return;
                int idx = ListView_GetNextItem(fil_list, -1, LVNI_SELECTED);
                if (idx < 0) { set_status("Selecione um ficheiro na lista para baixar.", true); return; }
                wchar_t nbuf[256]{}, rbuf[128]{};
                ListView_GetItemText(fil_list, idx, 0, nbuf, 255);
                ListView_GetItemText(fil_list, idx, 2, rbuf, 127);
                std::string remote = wide_to_utf8(nbuf);
                std::string ref    = wide_to_utf8(rbuf);
                auto        dest   = browse_file_dialog(hwnd, true, L"Salvar ficheiro baixado via ISO 9506", L"Todos os arquivos (*.*)", L"*.*",
                                                        utf8_to_wide(std::filesystem::path(remote).filename().string()).c_str());
                if (!dest) return;
                json        resp;
                std::string err;
                if (!erim::mms::ipc_call(selected_client_ipc, {{"op", "download"}, {"ref", ref}, {"remote", remote}, {"local", *dest}}, resp, err)) {
                    set_status("Download falhou: " + err, true);
                    return;
                }
                set_status("Baixado: " + remote + " (" + format_bytes(resp.value("bytes", uint64_t{0})) + ")");
            }

            void on_files_delete() {
                if (selected_client_ipc.empty()) return;
                int idx = ListView_GetNextItem(fil_list, -1, LVNI_SELECTED);
                if (idx < 0) { set_status("Selecione um ficheiro para remover.", true); return; }
                wchar_t nbuf[256]{}, rbuf[128]{};
                ListView_GetItemText(fil_list, idx, 0, nbuf, 255);
                ListView_GetItemText(fil_list, idx, 2, rbuf, 127);
                json        resp;
                std::string err;
                if (!erim::mms::ipc_call(selected_client_ipc, {{"op", "delete_file"}, {"ref", wide_to_utf8(rbuf)}, {"remote", wide_to_utf8(nbuf)}}, resp, err)) {
                    set_status("Falha ao remover: " + err, true);
                    return;
                }
                set_status("Ficheiro removido: " + wide_to_utf8(nbuf));
                refresh_files_list();
            }

            void on_stop_all() {
                auto   all = erim::reg::load_active_records();
                size_t n   = 0;
                for (const auto& inst : all) {
                    json        r;
                    std::string e;
                    if (erim::mms::ipc_call(inst.ipc_id, {{"op", "stop"}}, r, e)) ++n;
                }
                set_status("Encerrados " + std::to_string(n) + " daemon(s).");
                Sleep(150);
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
                wcscpy_s(nid.szTip, L"erim-mms v1.2.0");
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
            auto    it      = st.btn_meta.find(static_cast<int>(dis->CtlID));
            BtnMeta meta    = (it != st.btn_meta.end()) ? it->second : BtnMeta{};
            bool    pressed = (dis->itemState & ODS_SELECTED) != 0;

            RECT rc = dis->rcItem;
            int  w  = rc.right - rc.left;
            int  h  = rc.bottom - rc.top;

            // Pixel-exact GDI fill first so there is zero antialias fringe on edges!
            HBRUSH pbr = CreateSolidBrush(meta.parent_bg);
            FillRect(dis->hDC, &rc, pbr);
            DeleteObject(pbr);

            Gdiplus::Graphics g(dis->hDC);
            g.SetSmoothingMode(Gdiplus::SmoothingModeAntiAlias);
            g.SetTextRenderingHint(Gdiplus::TextRenderingHintClearTypeGridFit);

            wchar_t label[128]{};
            GetWindowTextW(dis->hwndItem, label, 127);

            // Toggle Switch (modern pill switch, zero Win95 checkbox!)
            if (meta.style == BtnStyle::Toggle) {
                float tw = 42.0f, th = 22.0f;
                float tx = 2.0f, ty = (static_cast<float>(h) - th) * 0.5f;
                Gdiplus::GraphicsPath track;
                add_rounded_rect(track, tx, ty, tw, th, th * 0.5f);
                Gdiplus::SolidBrush tbr(meta.active ? Gdiplus::Color(255, 16, 185, 129) : Gdiplus::Color(255, 38, 49, 68));
                g.FillPath(&tbr, &track);
                Gdiplus::Pen tpen(meta.active ? Gdiplus::Color(255, 52, 211, 153) : Gdiplus::Color(255, 64, 79, 104), 1.0f);
                g.DrawPath(&tpen, &track);

                float ks = 16.0f;
                float kx = meta.active ? (tx + tw - ks - 3.0f) : (tx + 3.0f);
                Gdiplus::SolidBrush kbr(Gdiplus::Color(255, 248, 250, 252));
                g.FillEllipse(&kbr, kx, ty + 3.0f, ks, ks);

                SetBkMode(dis->hDC, TRANSPARENT);
                SetTextColor(dis->hDC, meta.active ? kColEmerald : kColSubText);
                auto oldf = SelectObject(dis->hDC, st.font_bold);
                RECT tr{static_cast<int>(tx + tw + 8), 0, w, h};
                DrawTextW(dis->hDC, label, -1, &tr, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
                SelectObject(dis->hDC, oldf);
                return;
            }

            // Sidebar Navigation Item (FDM-style left indicator pill + icon + count badge)
            if (meta.style == BtnStyle::NavItem) {
                Gdiplus::GraphicsPath pill;
                add_rounded_rect(pill, 0.5f, 1.0f, static_cast<float>(w - 1), static_cast<float>(h - 2), 9.0f);
                if (meta.active) {
                    Gdiplus::SolidBrush fill(Gdiplus::Color(255, 23, 34, 52));
                    g.FillPath(&fill, &pill);
                    Gdiplus::GraphicsPath bar;
                    add_rounded_rect(bar, 2.0f, 10.0f, 3.5f, static_cast<float>(h - 20), 2.0f);
                    Gdiplus::SolidBrush bbr(Gdiplus::Color(255, 56, 189, 248));
                    g.FillPath(&bbr, &bar);
                }
                else if (meta.hovered) {
                    Gdiplus::SolidBrush fill(Gdiplus::Color(255, 18, 25, 38));
                    g.FillPath(&fill, &pill);
                }

                Gdiplus::Color ic = meta.active ? Gdiplus::Color(255, 56, 189, 248) : Gdiplus::Color(255, 148, 163, 184);
                draw_vector_icon(g, meta.icon, 16.0f, (static_cast<float>(h) - 18.0f) * 0.5f, 18.0f, ic);

                SetBkMode(dis->hDC, TRANSPARENT);
                SetTextColor(dis->hDC, meta.active ? kColText : kColSubText);
                auto oldf = SelectObject(dis->hDC, meta.active ? st.font_bold : st.font_ui);
                RECT tr{44, 0, w - (meta.badge.empty() ? 10 : 42), h};
                DrawTextW(dis->hDC, label, -1, &tr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);

                if (!meta.badge.empty()) {
                    Gdiplus::GraphicsPath bp;
                    add_rounded_rect(bp, static_cast<float>(w - 34), (static_cast<float>(h) - 20.0f) * 0.5f, 24.0f, 20.0f, 10.0f);
                    Gdiplus::SolidBrush bfill(meta.active ? Gdiplus::Color(255, 14, 165, 233) : Gdiplus::Color(255, 30, 41, 59));
                    g.FillPath(&bfill, &bp);
                    SelectObject(dis->hDC, st.font_small);
                    SetTextColor(dis->hDC, meta.active ? RGB(10, 16, 28) : kColSubText);
                    RECT br{w - 34, 0, w - 10, h};
                    DrawTextW(dis->hDC, utf8_to_wide(meta.badge).c_str(), -1, &br, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
                }
                SelectObject(dis->hDC, oldf);
                return;
            }

            // Standard modern pill button
            Gdiplus::GraphicsPath path;
            add_rounded_rect(path, 0.5f, 0.5f, static_cast<float>(w - 1), static_cast<float>(h - 1), 8.0f);

            Gdiplus::Color c1, c2, border, txt;
            switch (meta.style) {
                case BtnStyle::Primary:
                    c1     = pressed ? Gdiplus::Color(255, 37, 99, 235) : (meta.hovered ? Gdiplus::Color(255, 56, 189, 248) : Gdiplus::Color(255, 59, 130, 246));
                    c2     = pressed ? Gdiplus::Color(255, 29, 78, 216) : Gdiplus::Color(255, 37, 99, 235);
                    border = Gdiplus::Color(180, 125, 211, 252);
                    txt    = Gdiplus::Color(255, 255, 255, 255);
                    break;
                case BtnStyle::Emerald:
                    c1     = pressed ? Gdiplus::Color(255, 5, 150, 105) : (meta.hovered ? Gdiplus::Color(255, 52, 211, 153) : Gdiplus::Color(255, 16, 185, 129));
                    c2     = Gdiplus::Color(255, 5, 150, 105);
                    border = Gdiplus::Color(180, 110, 231, 183);
                    txt    = Gdiplus::Color(255, 9, 15, 24);
                    break;
                case BtnStyle::Danger:
                    c1     = pressed ? Gdiplus::Color(255, 159, 18, 57) : (meta.hovered ? Gdiplus::Color(255, 225, 29, 72) : Gdiplus::Color(255, 48, 22, 34));
                    c2     = meta.hovered ? Gdiplus::Color(255, 190, 18, 60) : Gdiplus::Color(255, 42, 18, 28);
                    border = Gdiplus::Color(220, 244, 63, 94);
                    txt    = meta.hovered ? Gdiplus::Color(255, 255, 255, 255) : Gdiplus::Color(255, 251, 113, 133);
                    break;
                case BtnStyle::Ghost:
                    c1     = meta.hovered ? Gdiplus::Color(255, 30, 41, 59) : Gdiplus::Color(255, 22, 29, 42);
                    c2     = c1;
                    border = meta.hovered ? Gdiplus::Color(255, 71, 85, 105) : Gdiplus::Color(255, 44, 57, 79);
                    txt    = Gdiplus::Color(255, 203, 213, 225);
                    break;
                case BtnStyle::Neutral:
                default:
                    c1     = pressed ? Gdiplus::Color(255, 26, 35, 50) : (meta.hovered ? Gdiplus::Color(255, 41, 54, 76) : Gdiplus::Color(255, 30, 41, 59));
                    c2     = Gdiplus::Color(255, 25, 34, 49);
                    border = Gdiplus::Color(255, 58, 72, 96);
                    txt    = Gdiplus::Color(255, 241, 245, 249);
                    break;
            }

            Gdiplus::LinearGradientBrush br(Gdiplus::PointF(0.0f, 0.0f), Gdiplus::PointF(0.0f, static_cast<float>(h)), c1, c2);
            g.FillPath(&br, &path);
            Gdiplus::Pen pen(border, 1.0f);
            g.DrawPath(&pen, &path);

            bool has_text = (label[0] != L'\0');
            bool has_icon = (meta.icon != BtnIcon::None);
            auto oldf     = SelectObject(dis->hDC, st.font_bold);
            SIZE tsz{};
            if (has_text) GetTextExtentPoint32W(dis->hDC, label, static_cast<int>(wcslen(label)), &tsz);

            float isz   = 14.0f;
            float gap   = (has_icon && has_text) ? 7.0f : 0.0f;
            float tot_w = (has_icon ? isz : 0.0f) + gap + static_cast<float>(tsz.cx);
            float sx    = (static_cast<float>(w) - tot_w) * 0.5f;

            if (has_icon) {
                draw_vector_icon(g, meta.icon, sx, (static_cast<float>(h) - isz) * 0.5f, isz, txt);
                sx += isz + gap;
            }
            if (has_text) {
                SetBkMode(dis->hDC, TRANSPARENT);
                SetTextColor(dis->hDC, RGB(txt.GetR(), txt.GetG(), txt.GetB()));
                RECT tr{static_cast<int>(sx), 0, w - 4, h};
                DrawTextW(dis->hDC, label, -1, &tr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
            }
            SelectObject(dis->hDC, oldf);
        }

        void paint_window(HWND hwnd, const GuiState& st) {
            PAINTSTRUCT ps{};
            HDC         screen_dc = BeginPaint(hwnd, &ps);
            RECT        rc{};
            GetClientRect(hwnd, &rc);
            int W = rc.right - rc.left;
            int H = rc.bottom - rc.top;

            // Double-buffered offscreen paint for zero flicker
            HDC     hdc = CreateCompatibleDC(screen_dc);
            HBITMAP bmp = CreateCompatibleBitmap(screen_dc, W, H);
            auto    old_bmp = SelectObject(hdc, bmp);

            // 1. Main canvas & Sidebar backgrounds
            RECT main_rc{kSidebarW, 0, W, H};
            FillRect(hdc, &main_rc, st.br_bg);

            RECT side_rc{0, 0, kSidebarW, H};
            HBRUSH side_br = CreateSolidBrush(kColSidebar);
            FillRect(hdc, &side_rc, side_br);
            DeleteObject(side_br);

            Gdiplus::Graphics g(hdc);
            g.SetSmoothingMode(Gdiplus::SmoothingModeAntiAlias);
            g.SetTextRenderingHint(Gdiplus::TextRenderingHintClearTypeGridFit);

            // Sidebar right divider hairline
            Gdiplus::Pen div_pen(Gdiplus::Color(255, 30, 38, 51), 1.0f);
            g.DrawLine(&div_pen, static_cast<float>(kSidebarW - 1), 0.0f, static_cast<float>(kSidebarW - 1), static_cast<float>(H));

            // Brand area in Sidebar
            draw_app_emblem(g, 18.0f, 20.0f, 36.0f);
            SetBkMode(hdc, TRANSPARENT);
            auto oldf = SelectObject(hdc, st.font_brand);
            SetTextColor(hdc, kColText);
            RECT br_rc{64, 18, kSidebarW - 12, 42};
            DrawTextW(hdc, L"erim-mms", -1, &br_rc, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

            // Version pill
            Gdiplus::GraphicsPath vp;
            add_rounded_rect(vp, 64.0f, 43.0f, 46.0f, 16.0f, 8.0f);
            Gdiplus::SolidBrush vbr(Gdiplus::Color(255, 22, 34, 53));
            g.FillPath(&vbr, &vp);
            SelectObject(hdc, st.font_small);
            SetTextColor(hdc, kColSky);
            RECT vrc{64, 43, 110, 59};
            DrawTextW(hdc, L"v1.2.0", -1, &vrc, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

            // Sidebar bottom summary card
            int sumY = H - 208;
            Gdiplus::GraphicsPath sp;
            add_rounded_rect(sp, 14.0f, static_cast<float>(sumY), static_cast<float>(kSidebarW - 28), 62.0f, 10.0f);
            Gdiplus::SolidBrush sfill(Gdiplus::Color(255, 17, 23, 35));
            Gdiplus::Pen        spen(Gdiplus::Color(255, 32, 43, 62), 1.0f);
            g.FillPath(&sfill, &sp);
            g.DrawPath(&spen, &sp);

            Gdiplus::SolidBrush dot_br((!st.servers.empty() || !st.clients.empty())
                                           ? Gdiplus::Color(255, 16, 185, 129)
                                           : Gdiplus::Color(255, 100, 116, 139));
            g.FillEllipse(&dot_br, 26.0f, static_cast<float>(sumY + 14), 8.0f, 8.0f);
            SelectObject(hdc, st.font_bold);
            SetTextColor(hdc, kColText);
            RECT sl1{40, sumY + 8, kSidebarW - 18, sumY + 28};
            std::wstring act_txt = utf8_to_wide(std::to_string(st.servers.size()) + " srv · " + std::to_string(st.clients.size()) + " cli");
            DrawTextW(hdc, act_txt.c_str(), -1, &sl1, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
            SelectObject(hdc, st.font_small);
            SetTextColor(hdc, kColMuted);
            RECT sl2{26, sumY + 32, kSidebarW - 18, sumY + 52};
            DrawTextW(hdc, L"ISO 9506 · IEC 61850-8-1", -1, &sl2, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

            // 2. Main workspace page header
            int mx    = kSidebarW + 24;
            int mW    = W - kSidebarW - 48;
            int footY = H - 32;

            const wchar_t* titles[4] = {
                L"Servidor VMD", L"Cliente MMS", L"Ficheiros ISO 9506", L"Logs & Reports"
            };
            const wchar_t* subs[4] = {
                L"AST Dinamica · SEQUENCE (0xA2), ARRAY (0xA1) & Escalares",
                L"Pool Multi-Servidor (--connections) · Leitura/Escrita & Reports",
                L"Transferencia binaria em blocos 64 KB (ObtainFile / FileOpen / FileRead)",
                L"Monitor em tempo real · InformationReport & Atividade MMS"
            };

            SelectObject(hdc, st.font_title);
            SetTextColor(hdc, kColText);
            RECT pt_rc{mx, 14, mx + 420, 40};
            DrawTextW(hdc, titles[st.active_page], -1, &pt_rc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);

            SelectObject(hdc, st.font_small);
            SetTextColor(hdc, kColSubText);
            RECT ps_rc{mx, 42, mx + 520, 60};
            DrawTextW(hdc, subs[st.active_page], -1, &ps_rc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);

            // Helper to draw clean elevated cards
            auto draw_card = [&](int x, int y, int cw, int ch, const wchar_t* title = nullptr) {
                Gdiplus::GraphicsPath cp;
                add_rounded_rect(cp, static_cast<float>(x), static_cast<float>(y),
                                 static_cast<float>(cw), static_cast<float>(ch), 12.0f);
                Gdiplus::SolidBrush cfill(Gdiplus::Color(255, 22, 29, 42));
                Gdiplus::Pen        cpen(Gdiplus::Color(255, 36, 47, 66), 1.0f);
                g.FillPath(&cfill, &cp);
                g.DrawPath(&cpen, &cp);
                if (title && *title) {
                    SelectObject(hdc, st.font_bold);
                    SetTextColor(hdc, kColText);
                    RECT hr{x + 16, y + 14, x + cw - 16, y + 40};
                    DrawTextW(hdc, title, -1, &hr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
                }
            };

            if (st.active_page == 0) {
                draw_card(mx, 74, mW, 68);
                draw_card(mx, 156, mW, (footY - 14) - 156, L"Explorador VMD / AST");
            }
            else if (st.active_page == 1) {
                draw_card(mx, 74, mW, 200);
                draw_card(mx, 288, mW, (footY - 14) - 288, L"Variaveis Remotas & Escrita Composta");
            }
            else if (st.active_page == 2) {
                draw_card(mx, 74, mW, (footY - 14) - 74, L"Ficheiros no Servidor Remoto (<dir>/files/)");
            }
            else if (st.active_page == 3) {
                int lHalf = (footY - 14 - 74 - 14) / 2;
                draw_card(mx, 74, mW, lHalf, L"InformationReport On-Change (<client_dir>/reports.log)");
                draw_card(mx, 74 + lHalf + 14, mW, lHalf, L"Log Global de Atividade (MMS / VMD / FILE / TLS)");
            }

            // 3. Draw sleek rounded input containers for active page's EDIT controls
            HWND focused = GetFocus();
            for (const auto& f : st.input_frames) {
                if (f.page != st.active_page) continue;
                bool is_foc = (f.edit == focused);
                Gdiplus::GraphicsPath ip;
                add_rounded_rect(ip, static_cast<float>(f.box.left), static_cast<float>(f.box.top),
                                 static_cast<float>(f.box.right - f.box.left), static_cast<float>(f.box.bottom - f.box.top), 8.0f);
                Gdiplus::SolidBrush ifill(Gdiplus::Color(255, 12, 17, 26));
                Gdiplus::Pen        ipen(is_foc ? Gdiplus::Color(255, 56, 189, 248) : Gdiplus::Color(255, 42, 55, 78),
                                         is_foc ? 1.5f : 1.0f);
                g.FillPath(&ifill, &ip);
                g.DrawPath(&ipen, &ip);
            }

            // 4. Bottom subtle status bar
            RECT sb_rc{kSidebarW, footY, W, H};
            HBRUSH sb_br = CreateSolidBrush(RGB(13, 18, 27));
            FillRect(hdc, &sb_rc, sb_br);
            DeleteObject(sb_br);
            g.DrawLine(&div_pen, static_cast<float>(kSidebarW), static_cast<float>(footY), static_cast<float>(W), static_cast<float>(footY));

            Gdiplus::SolidBrush sdot(Gdiplus::Color(255, GetRValue(st.status_color), GetGValue(st.status_color), GetBValue(st.status_color)));
            g.FillEllipse(&sdot, static_cast<float>(mx), static_cast<float>(footY + 12), 8.0f, 8.0f);

            SelectObject(hdc, st.font_small);
            SetTextColor(hdc, kColSubText);
            RECT st_rc{mx + 16, footY + 2, W - 20, H - 2};
            DrawTextW(hdc, utf8_to_wide(st.status_text).c_str(), -1, &st_rc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);

            SelectObject(hdc, oldf);
            BitBlt(screen_dc, 0, 0, W, H, hdc, 0, 0, SRCCOPY);
            SelectObject(hdc, old_bmp);
            DeleteObject(bmp);
            DeleteDC(hdc);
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
                    DwmSetWindowAttribute(hwnd, 20, &dark, sizeof(dark));
                    COLORREF cap_col = kColBg;
                    DwmSetWindowAttribute(hwnd, 35 /* DWMWA_CAPTION_COLOR */, &cap_col, sizeof(cap_col));

                    st->font_ui    = CreateFontW(-14, 0, 0, 0, FW_NORMAL,   0, 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");
                    st->font_bold  = CreateFontW(-14, 0, 0, 0, FW_SEMIBOLD, 0, 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");
                    st->font_small = CreateFontW(-12, 0, 0, 0, FW_NORMAL,   0, 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");
                    st->font_title = CreateFontW(-20, 0, 0, 0, FW_SEMIBOLD, 0, 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");
                    st->font_brand = CreateFontW(-19, 0, 0, 0, FW_BOLD,     0, 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");
                    st->font_mono  = CreateFontW(-13, 0, 0, 0, FW_NORMAL,   0, 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Consolas");
                    st->br_bg      = CreateSolidBrush(kColBg);
                    st->br_card    = CreateSolidBrush(kColCard);
                    st->br_input   = CreateSolidBrush(kColInput);
                    st->row_height_il = ImageList_Create(1, 34, ILC_COLOR32, 1, 1);

                    // Sidebar nav
                    st->nav_srv      = st->make_btn(kIdNavServer,  L"Servidor VMD",     BtnStyle::NavItem, BtnIcon::Server,  -1, kColSidebar);
                    st->nav_cli      = st->make_btn(kIdNavClient,  L"Cliente MMS",      BtnStyle::NavItem, BtnIcon::Network, -1, kColSidebar);
                    st->nav_fil      = st->make_btn(kIdNavFiles,   L"Ficheiros ISO",    BtnStyle::NavItem, BtnIcon::Files,   -1, kColSidebar);
                    st->nav_log      = st->make_btn(kIdNavLogs,    L"Logs & Reports",   BtnStyle::NavItem, BtnIcon::Pulse,   -1, kColSidebar);
                    st->btn_refresh  = st->make_btn(kIdBtnRefresh, L"Atualizar",        BtnStyle::Neutral, BtnIcon::Refresh, -1, kColSidebar);
                    st->btn_tray     = st->make_btn(kIdBtnTray,    L"Minimizar Bandeja",BtnStyle::Ghost,   BtnIcon::Tray,    -1, kColSidebar);
                    st->btn_stop_all = st->make_btn(kIdBtnStopAll, L"Parar Todos",      BtnStyle::Danger,  BtnIcon::Stop,    -1, kColSidebar);

                    // Page 0: Server
                    st->srv_combo  = st->make_combo(kIdSrvComboInst, 0, kColBg);
                    st->srv_open   = st->make_btn(kIdSrvBtnOpenDir, L"Pasta",     BtnStyle::Ghost,   BtnIcon::Folder, 0, kColBg);
                    st->srv_stop   = st->make_btn(kIdSrvBtnStop,    L"Parar",     BtnStyle::Danger,  BtnIcon::Stop,   0, kColBg);

                    st->srv_dir    = st->make_edit(kIdSrvEditDir,  L"", L"Pasta da instancia (vazio = temporaria)", 0, 0);
                    st->srv_browse = st->make_btn(kIdSrvBtnBrowse, L"", BtnStyle::Neutral, BtnIcon::Folder, 0, kColCard);
                    st->srv_port   = st->make_edit(kIdSrvEditPort, L"10102", L"Porta", ES_NUMBER, 0);
                    st->srv_tls    = st->make_btn(kIdSrvToggleTls, L"TLS", BtnStyle::Toggle, BtnIcon::None, 0, kColCard);
                    st->srv_start  = st->make_btn(kIdSrvBtnStart,  L"Iniciar Servidor", BtnStyle::Primary, BtnIcon::Plus, 0, kColCard);

                    st->srv_load   = st->make_btn(kIdSrvBtnLoad,   L"Carregar .asn1", BtnStyle::Ghost,   BtnIcon::Upload,   0, kColCard);
                    st->srv_unload = st->make_btn(kIdSrvBtnUnload, L"Descarregar",    BtnStyle::Ghost,   BtnIcon::Trash,    0, kColCard);
                    st->srv_export = st->make_btn(kIdSrvBtnExport, L"Exportar .asn1", BtnStyle::Neutral, BtnIcon::Download, 0, kColCard);

                    st->srv_tree = CreateWindowExW(
                        0, WC_TREEVIEWW, L"",
                        WS_CHILD | WS_VISIBLE | TVS_HASBUTTONS | TVS_HASLINES | TVS_LINESATROOT | TVS_SHOWSELALWAYS | TVS_FULLROWSELECT,
                        0, 0, 100, 100, hwnd, as_menu(kIdSrvTreeAst), st->hinst, nullptr
                    );
                    SendMessageW(st->srv_tree, WM_SETFONT, reinterpret_cast<WPARAM>(st->font_ui), TRUE);
                    TreeView_SetBkColor(st->srv_tree, kColRowA);
                    TreeView_SetTextColor(st->srv_tree, kColText);
                    TreeView_SetLineColor(st->srv_tree, RGB(51, 65, 85));
                    TreeView_SetItemHeight(st->srv_tree, 30);
                    SetWindowTheme(st->srv_tree, L"DarkMode_Explorer", nullptr);
                    st->page_ctrls[0].push_back(st->srv_tree);

                    st->srv_inspector = st->make_edit(
                        kIdSrvInspector, L"", nullptr,
                        ES_MULTILINE | ES_READONLY | WS_VSCROLL | ES_AUTOVSCROLL, 0, true
                    );

                    st->srv_path   = st->make_edit(kIdSrvEditPath,  L"SE.Meter.V", L"Caminho (ex: SE.Meter.V ou SE.Harmonics)", 0, 0, true);
                    st->srv_type   = st->make_combo(kIdSrvComboType, 0, kColCard);
                    for (const wchar_t* t : {L"float", L"double", L"int32", L"uint32", L"bool", L"utf8string",
                                             L"bitstring", L"octetstring", L"node", L"array<float,4>", L"array<int32,4>"})
                    {
                        SendMessageW(st->srv_type, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(t));
                    }
                    SendMessageW(st->srv_type, CB_SETCURSEL, 0, 0);
                    st->srv_buftm  = st->make_edit(kIdSrvEditBufTm, L"150", L"BufTm ms", ES_NUMBER, 0);
                    st->srv_add    = st->make_btn(kIdSrvBtnAddVar,  L"Adicionar", BtnStyle::Emerald, BtnIcon::Plus,  0, kColCard);
                    st->srv_rem    = st->make_btn(kIdSrvBtnRemVar,  L"Remover",   BtnStyle::Danger,  BtnIcon::Trash, 0, kColCard);

                    st->srv_val    = st->make_edit(kIdSrvEditValue, L"220.5", L"Valor (escalar, JSON {...} / [...], ou @arquivo)", 0, 0, true);
                    st->srv_set    = st->make_btn(kIdSrvBtnSetVal,  L"Definir Valor", BtnStyle::Primary, BtnIcon::Check,  0, kColCard);
                    st->srv_get    = st->make_btn(kIdSrvBtnGetVal,  L"Ler",           BtnStyle::Neutral, BtnIcon::Search, 0, kColCard);

                    // Page 1: Client
                    st->cli_combo   = st->make_combo(kIdCliComboInst, 1, kColBg);
                    st->cli_start   = st->make_btn(kIdCliBtnStart,   L"Novo Cliente", BtnStyle::Primary, BtnIcon::Plus, 1, kColBg);
                    st->cli_stop    = st->make_btn(kIdCliBtnStop,    L"Parar",        BtnStyle::Danger,  BtnIcon::Stop, 1, kColBg);

                    st->cli_target  = st->make_edit(kIdCliEditTarget, L"127.0.0.1:10102:sub_norte", L"Destino (host:port:alias)", 0, 1, true);
                    st->cli_tls     = st->make_btn(kIdCliToggleTls,   L"TLS",         BtnStyle::Toggle,  BtnIcon::None, 1, kColCard);
                    st->cli_conn    = st->make_btn(kIdCliBtnConnect,  L"Conectar",    BtnStyle::Emerald, BtnIcon::Plug, 1, kColCard);
                    st->cli_disconn = st->make_btn(kIdCliBtnDisconn,  L"Desconectar", BtnStyle::Danger,  BtnIcon::Stop, 1, kColCard);

                    st->cli_list_conns = st->make_listview(kIdCliListConns, 1, {
                        {L"#ID", 70}, {L"HOST / URL", 300}, {L"PORTA", 90}, {L"TRANSPORTE", 110}, {L"ALIAS", 220}
                    });

                    st->cli_identify = st->make_btn(kIdCliBtnIdentify, L"Identify IED",     BtnStyle::Ghost,   BtnIcon::Search,  1, kColCard);
                    st->cli_list_btn = st->make_btn(kIdCliBtnListVars, L"Listar Variaveis", BtnStyle::Primary, BtnIcon::Refresh, 1, kColCard);
                    st->cli_list_vars = st->make_listview(kIdCliListVars, 1, {
                        {L"VARIAVEL REMOTA (#ALIAS.PATH)", 440}, {L"VALOR ATUAL", 440}
                    });

                    st->cli_path  = st->make_edit(kIdCliEditPath,  L"#sub_norte.SE.Meter.V", L"#alias.Caminho", 0, 1, true);
                    st->cli_val   = st->make_edit(kIdCliEditValue, L"230.0", L"Valor (escalar / JSON / @arquivo)", 0, 1, true);
                    st->cli_buftm = st->make_edit(kIdCliEditBufTm, L"150", L"BufTm ms", ES_NUMBER, 1);
                    st->cli_get   = st->make_btn(kIdCliBtnGet,     L"Ler (GET)",         BtnStyle::Neutral, BtnIcon::Search, 1, kColCard);
                    st->cli_set   = st->make_btn(kIdCliBtnSet,     L"Escrever (SET)",    BtnStyle::Primary, BtnIcon::Check,  1, kColCard);
                    st->cli_sub   = st->make_btn(kIdCliBtnSub,     L"Subscrever Report", BtnStyle::Emerald, BtnIcon::Pulse,  1, kColCard);
                    st->cli_unsub = st->make_btn(kIdCliBtnUnsub,   L"Parar Report",      BtnStyle::Danger,  BtnIcon::Stop,   1, kColCard);

                    // Page 2: Files
                    st->fil_refresh  = st->make_btn(kIdFilBtnRefresh,  L"Atualizar",        BtnStyle::Ghost,   BtnIcon::Refresh,  2, kColBg);
                    st->fil_upload   = st->make_btn(kIdFilBtnUpload,   L"Enviar Ficheiro",  BtnStyle::Primary, BtnIcon::Upload,   2, kColBg);
                    st->fil_list     = st->make_listview(kIdFilList, 2, {
                        {L"FICHEIRO REMOTO", 380}, {L"TAMANHO", 130}, {L"SERVIDOR", 170}, {L"PROTOCOLO", 180}
                    });
                    st->fil_download = st->make_btn(kIdFilBtnDownload, L"Baixar Selecionado", BtnStyle::Emerald, BtnIcon::Download, 2, kColCard);
                    st->fil_delete   = st->make_btn(kIdFilBtnDelete,   L"Apagar Remoto",      BtnStyle::Danger,  BtnIcon::Trash,    2, kColCard);
                    st->fil_open_dir = st->make_btn(kIdFilBtnOpenDir,  L"Abrir Pasta Local",  BtnStyle::Neutral, BtnIcon::Folder,   2, kColCard);

                    // Page 3: Logs
                    st->log_clear    = st->make_btn(kIdLogBtnClear, L"Limpar Logs", BtnStyle::Danger, BtnIcon::Trash, 3, kColBg);
                    st->log_reports  = st->make_edit(kIdLogEditReports, L"", nullptr, ES_MULTILINE | ES_READONLY | WS_VSCROLL | ES_AUTOVSCROLL, 3, true);
                    st->log_activity = st->make_edit(kIdLogEditAct,     L"", nullptr, ES_MULTILINE | ES_READONLY | WS_VSCROLL | ES_AUTOVSCROLL, 3, true);

                    st->switch_page(0);
                    st->layout();
                    SetTimer(hwnd, kTimerRefresh, 1500, nullptr);
                    return 0;
                }

                case WM_SIZE:
                    st->layout();
                    InvalidateRect(hwnd, nullptr, FALSE);
                    return 0;

                case WM_GETMINMAXINFO: {
                    auto* mmi = reinterpret_cast<MINMAXINFO*>(lp);
                    mmi->ptMinTrackSize.x = 1020;
                    mmi->ptMinTrackSize.y = 700;
                    return 0;
                }

                case WM_ERASEBKGND:
                    return 1;

                case WM_PAINT:
                    paint_window(hwnd, *st);
                    return 0;

                case WM_DRAWITEM: {
                    auto* dis = reinterpret_cast<const DRAWITEMSTRUCT*>(lp);
                    if (dis->CtlType == ODT_COMBOBOX) {
                        bool   sel = (dis->itemState & ODS_SELECTED) != 0;
                        HBRUSH br  = CreateSolidBrush(sel ? kColRowSel : kColInput);
                        FillRect(dis->hDC, &dis->rcItem, br);
                        DeleteObject(br);
                        if (dis->itemID != static_cast<UINT>(-1)) {
                            int len = static_cast<int>(SendMessageW(dis->hwndItem, CB_GETLBTEXTLEN, dis->itemID, 0));
                            if (len > 0) {
                                std::wstring txt(static_cast<size_t>(len + 1), L'\0');
                                SendMessageW(dis->hwndItem, CB_GETLBTEXT, dis->itemID, reinterpret_cast<LPARAM>(txt.data()));
                                txt.resize(static_cast<size_t>(len));
                                SetBkMode(dis->hDC, TRANSPARENT);
                                SetTextColor(dis->hDC, sel ? kColSky : kColText);
                                RECT tr = dis->rcItem;
                                tr.left += 10;
                                DrawTextW(dis->hDC, txt.c_str(), -1, &tr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
                            }
                        }
                        return TRUE;
                    }
                    draw_owner_button(dis, *st);
                    return TRUE;
                }

                case WM_CTLCOLOREDIT:
                case WM_CTLCOLORLISTBOX: {
                    HDC  hdc  = reinterpret_cast<HDC>(wp);
                    HWND ctrl = reinterpret_cast<HWND>(lp);
                    SetTextColor(hdc, (ctrl == st->log_reports) ? kColEmerald : kColText);
                    SetBkColor(hdc, kColInput);
                    return reinterpret_cast<LRESULT>(st->br_input);
                }

                case WM_CTLCOLORSTATIC: {
                    HDC  hdc  = reinterpret_cast<HDC>(wp);
                    HWND ctrl = reinterpret_cast<HWND>(lp);
                    SetTextColor(hdc, (ctrl == st->log_reports) ? kColEmerald : kColText);
                    SetBkColor(hdc, kColInput);
                    return reinterpret_cast<LRESULT>(st->br_input);
                }

                case WM_TIMER:
                    if (wp == kTimerRefresh && IsWindowVisible(hwnd)) {
                        st->refresh_all(false);
                    }
                    return 0;

                case WM_NOTIFY: {
                    auto* hdr = reinterpret_cast<NMHDR*>(lp);
                    if (!hdr) break;
                    if (hdr->code == NM_CUSTOMDRAW && hdr->idFrom == kIdSrvTreeAst) {
                        auto* tv = reinterpret_cast<NMTVCUSTOMDRAW*>(lp);
                        if (tv->nmcd.dwDrawStage == CDDS_PREPAINT) return CDRF_NOTIFYITEMDRAW;
                        if (tv->nmcd.dwDrawStage == CDDS_ITEMPREPAINT) {
                            bool sel = (tv->nmcd.uItemState & CDIS_SELECTED) != 0;
                            tv->clrTextBk = sel ? kColRowSel : kColRowA;
                            size_t idx = static_cast<size_t>(tv->nmcd.lItemlParam);
                            if (idx < st->tree_nodes.size()) {
                                const auto& t = st->tree_nodes[idx].type;
                                if (t == "node") tv->clrText = kColSky;
                                else if (t == "array") tv->clrText = kColViolet;
                                else tv->clrText = sel ? kColText : RGB(226, 232, 240);
                            }
                            else {
                                tv->clrText = kColText;
                            }
                            return CDRF_NEWFONT;
                        }
                    }
                    if (hdr->code == TVN_SELCHANGEDW && hdr->idFrom == kIdSrvTreeAst) {
                        auto* nmtv = reinterpret_cast<NMTREEVIEWW*>(lp);
                        size_t idx = static_cast<size_t>(nmtv->itemNew.lParam);
                        if (idx < st->tree_nodes.size()) {
                            const auto& info = st->tree_nodes[idx];
                            if (!info.path.empty()) set_ctrl_utf8(st->srv_path, info.path);
                            if (!info.raw_value.empty()) set_ctrl_utf8(st->srv_val, info.raw_value);
                            set_ctrl_utf8(st->srv_inspector, info.pretty_info);
                        }
                        return 0;
                    }
                    if (hdr->code == NM_CUSTOMDRAW && (hdr->idFrom == kIdCliListConns || hdr->idFrom == kIdCliListVars || hdr->idFrom == kIdFilList)) {
                        auto* lv = reinterpret_cast<NMLVCUSTOMDRAW*>(lp);
                        if (lv->nmcd.dwDrawStage == CDDS_PREPAINT) return CDRF_NOTIFYITEMDRAW;
                        if (lv->nmcd.dwDrawStage == CDDS_ITEMPREPAINT) return CDRF_NOTIFYSUBITEMDRAW;
                        if (lv->nmcd.dwDrawStage == (CDDS_ITEMPREPAINT | CDDS_SUBITEM)) {
                            bool sel = (ListView_GetItemState(hdr->hwndFrom, static_cast<int>(lv->nmcd.dwItemSpec), LVIS_SELECTED) & LVIS_SELECTED) != 0;
                            lv->clrTextBk = sel ? kColRowSel : ((lv->nmcd.dwItemSpec % 2 == 0) ? kColRowA : kColRowB);
                            lv->clrText   = kColText;
                            if (hdr->idFrom == kIdCliListConns && lv->iSubItem == 0) lv->clrText = kColSky;
                            if (hdr->idFrom == kIdCliListConns && lv->iSubItem == 3) lv->clrText = kColEmerald;
                            if (hdr->idFrom == kIdCliListConns && lv->iSubItem == 4) lv->clrText = kColViolet;
                            if (hdr->idFrom == kIdFilList && lv->iSubItem == 1) lv->clrText = kColSky;
                            if (hdr->idFrom == kIdFilList && lv->iSubItem == 3) lv->clrText = kColEmerald;
                            return CDRF_NEWFONT;
                        }
                    }
                    if (hdr->code == LVN_ITEMCHANGED) {
                        auto* nm = reinterpret_cast<NMLISTVIEW*>(lp);
                        if ((nm->uNewState & LVIS_SELECTED) != 0) {
                            if (hdr->idFrom == kIdCliListConns) {
                                std::string sel = st->selected_conn_selector();
                                if (!sel.empty()) {
                                    std::string cur = trim_copy(get_ctrl_utf8(st->cli_path));
                                    auto        dot = cur.find('.');
                                    if (!cur.empty() && cur[0] == '#' && dot != std::string::npos) set_ctrl_utf8(st->cli_path, sel + cur.substr(dot));
                                    else if (cur.empty()) set_ctrl_utf8(st->cli_path, sel + ".");
                                }
                            }
                            else if (hdr->idFrom == kIdCliListVars) {
                                wchar_t pbuf[256]{}, vbuf[512]{};
                                ListView_GetItemText(st->cli_list_vars, nm->iItem, 0, pbuf, 255);
                                ListView_GetItemText(st->cli_list_vars, nm->iItem, 1, vbuf, 511);
                                SetWindowTextW(st->cli_path, pbuf);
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
                        InvalidateRect(st->srv_combo, nullptr, FALSE);
                        return 0;
                    }
                    if (id == kIdCliComboInst && code == CBN_SELCHANGE) {
                        int idx = static_cast<int>(SendMessageW(st->cli_combo, CB_GETCURSEL, 0, 0));
                        if (idx >= 0 && static_cast<size_t>(idx) < st->clients.size()) {
                            st->selected_client_ipc = st->clients[static_cast<size_t>(idx)].ipc_id;
                            st->selected_client_dir = st->clients[static_cast<size_t>(idx)].dir;
                            st->refresh_client_conns();
                        }
                        InvalidateRect(st->cli_combo, nullptr, FALSE);
                        return 0;
                    }
                    if (id == kIdSrvComboType && code == CBN_SELCHANGE) {
                        InvalidateRect(st->srv_type, nullptr, FALSE);
                        return 0;
                    }

                    switch (id) {
                        case kIdNavServer:  st->switch_page(0); break;
                        case kIdNavClient:  st->switch_page(1); break;
                        case kIdNavFiles:   st->switch_page(2); break;
                        case kIdNavLogs:    st->switch_page(3); break;
                        case kIdBtnRefresh: st->refresh_all(true); st->set_status("Atualizado."); break;
                        case kIdBtnStopAll: st->on_stop_all(); break;
                        case kIdBtnTray:    st->ensure_tray_icon(); ShowWindow(hwnd, SW_HIDE); break;

                        case kIdSrvToggleTls:
                            st->btn_meta[kIdSrvToggleTls].active = !st->btn_meta[kIdSrvToggleTls].active;
                            InvalidateRect(st->srv_tls, nullptr, FALSE);
                            break;
                        case kIdCliToggleTls:
                            st->btn_meta[kIdCliToggleTls].active = !st->btn_meta[kIdCliToggleTls].active;
                            InvalidateRect(st->cli_tls, nullptr, FALSE);
                            break;

                        case kIdSrvBtnBrowse:
                            if (auto p = browse_folder_dialog(hwnd, L"Pasta da Instancia do Servidor MMS")) set_ctrl_utf8(st->srv_dir, *p);
                            break;
                        case kIdSrvBtnStart:  st->on_start_server(); break;
                        case kIdSrvBtnStop:   st->on_stop_server(); break;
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

                        case kIdCliBtnStart:    st->on_start_client(); break;
                        case kIdCliBtnStop:     st->on_stop_client(); break;
                        case kIdCliBtnConnect:  st->on_client_connect(); break;
                        case kIdCliBtnDisconn:  st->on_client_disconnect(); break;
                        case kIdCliBtnIdentify: st->on_client_identify(); break;
                        case kIdCliBtnListVars: st->on_client_list_vars(); break;
                        case kIdCliBtnGet:      st->on_client_get(); break;
                        case kIdCliBtnSet:      st->on_client_set(); break;
                        case kIdCliBtnSub:      st->on_client_report(false); break;
                        case kIdCliBtnUnsub:    st->on_client_report(true); break;

                        case kIdFilBtnRefresh:  st->refresh_files_list(); st->set_status("Lista de ficheiros atualizada."); break;
                        case kIdFilBtnUpload:   st->on_files_upload(); break;
                        case kIdFilBtnDownload: st->on_files_download(); break;
                        case kIdFilBtnDelete:   st->on_files_delete(); break;
                        case kIdFilBtnOpenDir:
                            if (!st->selected_client_dir.empty()) {
                                ShellExecuteW(hwnd, L"open", utf8_to_wide(st->selected_client_dir).c_str(), nullptr, nullptr, SW_SHOWNORMAL);
                            }
                            break;

                        case kIdLogBtnClear:
                            erim::log::clear_log();
                            set_ctrl_utf8(st->log_activity, "");
                            st->set_status("Logs limpos.");
                            break;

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
                    if (st->row_height_il) ImageList_Destroy(st->row_height_il);
                    if (st->font_ui) DeleteObject(st->font_ui);
                    if (st->font_bold) DeleteObject(st->font_bold);
                    if (st->font_small) DeleteObject(st->font_small);
                    if (st->font_title) DeleteObject(st->font_title);
                    if (st->font_brand) DeleteObject(st->font_brand);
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

        INITCOMMONCONTROLSEX icc{sizeof(icc), ICC_LISTVIEW_CLASSES | ICC_TREEVIEW_CLASSES | ICC_STANDARD_CLASSES};
        InitCommonControlsEx(&icc);

        ULONG_PTR                    gdip_token = 0;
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
            0, kWindowClassName, kWindowTitle, WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
            CW_USEDEFAULT, CW_USEDEFAULT, 1180, 760,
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
