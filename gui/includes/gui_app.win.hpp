#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

namespace erim::gui
{
    constexpr wchar_t kWindowClassName[] = L"ErimMmsGuiWindowClass";
    constexpr wchar_t kWindowTitle[]     = L"erim-mms — Servidor VMD & Cliente MMS (ISO 9506 / IEC 61850-8-1)";
}
