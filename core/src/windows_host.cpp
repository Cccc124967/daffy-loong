#include <fc/core_host.h>
#include <utility>

namespace fc::core {

std::unique_ptr<Host> make_windows_host(Options options) {
    return std::make_unique<Host>(std::move(options), strict::make_windows_firewall(),
                                  make_windows_platform(), hotspot::make_windows_service);
}

} // namespace fc::core
