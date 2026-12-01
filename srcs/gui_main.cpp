#include "gui_app.hpp"

#if defined(_WIN32)
int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR, int) {
    return erim::gui::run_gui_app();
}
#else
int main() {
    return erim::gui::run_gui_app();
}
#endif
