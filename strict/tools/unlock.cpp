#include <fc/network_lock.h>
#include "../src/windows_store.h"
#include <cstdio>
#include <string_view>

// Recovery has no activation, configuration or network client path. It must
// be run explicitly and locally with permission to remove this product's rules.
int main(int argc, char** argv) {
    if (argc == 2 && std::string_view(argv[1]) == "--check-fc-strict") {
        // Uninstall must never remove or repair a user's protection rules.
        // Only a verified empty store permits removing this recovery tool.
        const auto result = fc::strict::win::check_base();
        if (!result.ok()) return 1;
        return result.value ? 3 : 0;
    }
    if (argc != 2 || std::string_view(argv[1]) != "--unlock-fc-strict") {
        std::fputs("Usage: fc-strict-unlock.exe --check-fc-strict | --unlock-fc-strict\n", stderr);
        return 2;
    }
    try {
        fc::strict::NetworkLock control(fc::strict::make_windows_firewall());
        const auto result = control.disable();
        if (result.phase == fc::strict::Phase::off && result.enforcement.ok()) {
            std::puts("FC Strict lock absent. Other policies were left intact.");
            return 0;
        }
        std::fprintf(stderr, "Unlock unconfirmed. FC error %u, system code 0x%08lX.\n",
                     static_cast<unsigned>(result.enforcement.error),
                     static_cast<unsigned long>(result.enforcement.native_code));
    } catch (...) {
        std::fputs("Unlock unconfirmed. Check the local controller and permissions.\n", stderr);
    }
    return 1;
}
