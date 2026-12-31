#include <fc/core_host.h>
#include <utility>

namespace fc::core {

Host::Host(Options options, std::unique_ptr<strict::Firewall> firewall,
           std::unique_ptr<Platform> platform, network::HotspotFactory hotspot)
    : Host(std::move(options), std::make_shared<strict::NetworkLock>(std::move(firewall)),
           std::move(platform), std::move(hotspot)) {}

Host::Host(Options options, std::shared_ptr<strict::NetworkLock> lock,
           std::unique_ptr<Platform> platform, network::HotspotFactory hotspot)
    : manager_(std::make_shared<Manager>(std::move(options), lock, std::move(platform))),
      controller_(std::move(lock), manager_, std::move(hotspot)) {}

Status Host::stage(Settings settings) { return manager_->stage(std::move(settings)); }
Snapshot Host::snapshot() const { return manager_->snapshot(); }

} // namespace fc::core
