#include "gui_app.hpp"
#include "unified.hxx"

#if defined(_WIN32)
int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR, int) {
    erim::unified::RuntimeGuard tickets_guard(1u);
    return erim::gui::run_gui_app();
}
#else
int main() {
    erim::unified::RuntimeGuard tickets_guard(1u);
    return erim::gui::run_gui_app();
}
#endif
