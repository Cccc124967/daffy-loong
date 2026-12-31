#include <fc/core_host.h>

// Link the complete Windows adapter without constructing any runtime object.
int main() {
    auto* volatile factory = &fc::core::make_windows_host;
    auto* volatile updater = &fc::core::update::make_windows_updater;
    return factory && updater ? 0 : 1;
}
