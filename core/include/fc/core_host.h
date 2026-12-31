#pragma once

#include <fc/core_manager.h>

namespace fc::core {

// One owner keeps the controller and its runtime on the same lock. Destroy
// Controller first, after an explicit, confirmed stop. Never auto-unlock.
class Host final {
    std::shared_ptr<Manager> manager_;
    network::Controller controller_;
public:
    Host(Options, std::unique_ptr<strict::Firewall>, std::unique_ptr<Platform>, network::HotspotFactory);
    Status stage(Settings settings);
    Snapshot snapshot() const;
    network::Controller& network() noexcept { return controller_; }
private:
    Host(Options, std::shared_ptr<strict::NetworkLock>, std::unique_ptr<Platform>, network::HotspotFactory);
};

#ifdef _WIN32
// Construction is inert. Only an authorized host may request real operations.
std::unique_ptr<Host> make_windows_host(Options);
#endif

} // namespace fc::core
