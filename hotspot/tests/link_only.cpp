#include <fc/hotspot_service.h>

// Force symbol resolution, without constructing or calling the native backend.
int main() {
    auto* volatile factory = &fc::hotspot::make_windows_service;
    return factory ? 0 : 1;
}
