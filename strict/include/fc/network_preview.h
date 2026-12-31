#pragma once

#include <fc/hotspot_preview.h>
#include <fc/network_control.h>

#include <atomic>
#include <memory>

namespace fc::network::preview {

// Synthetic inputs only. Change these atomics from the UI to inject failures
// or edit the preview client count. No state is read from or written to disk.
struct Controls {
    std::atomic<bool> proxy_available{true};
    std::atomic<bool> fail_tun_switch{false};
    std::atomic<bool> send_heartbeats{true}; // false simulates a silent runtime
    const std::shared_ptr<hotspot::preview::Controls> hotspot =
        std::make_shared<hotspot::preview::Controls>();
};

// Starts with the tunnel and protection off. Use the regular Controller API
// for all transitions. The simulated firewall cannot protect the host machine.
std::unique_ptr<Controller> make_controller(std::shared_ptr<Controls> controls = {});

} // namespace fc::network::preview
