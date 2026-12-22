#include "gui_app.hpp"
#include "tickets.hxx"

#if defined(_WIN32)
int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR, int) {
    erim::tickets::RuntimeGuard tickets_guard(1u);
    return erim::gui::run_gui_app();
}
#else
int main() {
    erim::tickets::RuntimeGuard tickets_guard(1u);
    return erim::gui::run_gui_app();
}
#endif
