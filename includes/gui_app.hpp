#pragma once

#if defined(_WIN32)
#include "gui_app.win.hpp"
#else
#include "gui_app.unix.hpp"
#endif

namespace erim::gui
{
    int run_gui_app();
}
