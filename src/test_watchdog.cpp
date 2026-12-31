#include "test_watchdog.h"

#if defined(DAFFY_TEST_WATCHDOG) && DAFFY_TEST_WATCHDOG
#include "local_ini.h"

#include <string>
#include <windows.h>

namespace fc::test_watchdog {
namespace {

constexpr DWORD timeout_ms = 2 * 60 * 1000;

// A forced exit skips HomeProxy's TUN teardown. Clear the persisted TUN
// request first so the next launch can never restore TUN/global routing.
void clear_saved_tun_target() {
    auto fields = ini::read(ini::File::preview);
    if (!fields || fields->empty()) return;
    auto tun = fields->find("tun");
    if (tun == fields->end() || tun->second != "true") return;
    tun->second = "false";

    std::string text = "[preview]\n";
    for (const auto& [key, value] : *fields) {
        text += key;
        text += '=';
        text += value;
        text += '\n';
    }
    ini::write(ini::File::preview, text);
}

unsigned long __stdcall watchdog_thread(void*) {
    Sleep(timeout_ms);
    clear_saved_tun_target();
    TerminateProcess(GetCurrentProcess(), 0);
    return 0;
}

} // namespace

void start() {
    HANDLE thread = CreateThread(nullptr, 0, watchdog_thread, nullptr, 0, nullptr);
    if (!thread) return;
    CloseHandle(thread);
}

} // namespace fc::test_watchdog
#endif
