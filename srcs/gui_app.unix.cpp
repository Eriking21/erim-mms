#include "gui_app.hpp"

#include <iostream>

namespace erim::gui
{
    int run_gui_app() {
        std::cerr << kWindowTitle << "\n"
                  << "A interface grafica nativa esta implementada para Windows (Win32).\n"
                  << "No Linux/macOS, utilize o binario 'erim-mms-cli'.\n";
        return 1;
    }
}
