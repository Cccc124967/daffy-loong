#pragma once

#include <fc/hotspot_service.h>
#include <atomic>

namespace fc::hotspot::preview {

// Entirely synthetic. These controls cannot enumerate or operate real devices.
inline constexpr char tunnel[] = "10000000-0000-4000-8000-000000000001";
struct Controls {
    std::atomic<bool> tunnel_ready{true};
    std::atomic<bool> sharing_busy{false};
    std::atomic<Capability> capability{Capability::enabled};
    std::atomic<unsigned> clients{3};
};

// Supplying a runtime guard adds an ownership check to simulated readiness.
std::unique_ptr<Service> make_service(std::shared_ptr<Controls> controls,
                                      std::shared_ptr<ForwardGuard> forward = {},
                                      TunGuard guard = {});

} // namespace fc::hotspot::preview
