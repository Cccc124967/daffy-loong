#ifdef _WIN32
#include <winsock2.h>
#include <iphlpapi.h>
#endif
#include "desktop_hooks.h"
#include "disconnect_watch.h"
#include "home_proxy.h"
#include "hook_settings.h"

namespace fc {
namespace hook_detail {
#ifdef _WIN32
// No outgoing probe. Ignore unavailable/indeterminate readings, including
// captive portals, instead of turning them into false offline transitions.
static std::optional<bool> path_status() noexcept {
    NL_NETWORK_CONNECTIVITY_HINT hint{};
    if (GetNetworkConnectivityHint(&hint) != NO_ERROR) return {};
    switch (hint.ConnectivityLevel) {
    case NetworkConnectivityLevelHintInternetAccess: return true;
    case NetworkConnectivityLevelHintNone:
    case NetworkConnectivityLevelHintLocalAccess: return false;
    default: return {};
    }
}
static void monitor_path(bool) noexcept {}
#else
std::optional<bool> path_status() noexcept;
void monitor_path(bool enabled) noexcept;
#endif
}

namespace {
using namespace hook_detail;
using Clock = RouteWatch::Clock;
DisconnectWatch watch;
Clock::time_point next_sample{};
bool started = false, proxy_on = false, enabled = false, probe_route = false;
bool monitoring = false;

void set_monitor(bool active) noexcept {
    if (active == monitoring) return;
    monitoring = active;
    next_sample = {};
    monitor_path(active);
}

DisconnectNotice dispatch_loss(Loss event) noexcept {
    const char* key;
    switch (event) {
    case Loss::network: key = "event.loss_network"; break;
    case Loss::core: key = "event.loss_core"; break;
    case Loss::tunnel: key = "event.loss_tunnel"; break;
    case Loss::protection_probe: key = "event.loss_probe"; break;
    case Loss::route: key = "event.loss_route"; break;
    default: return {};
    }
    return {key, trigger_hook(HookEvent::disconnected)};
}
} // namespace

// Both the dashboard and the native tray invoke poll_core on the UI thread.
// Observe after Home has settled its asynchronous job so a new session is
// armed in the same frame. The manager retains faults across cleanup.
DisconnectNotice poll_disconnect_hook(const Home& home) noexcept try {
    if (!enabled) return {};
    auto& core = desktop_core();
    auto& proxy = home_proxy();
    const auto fault = watch.observe(core, proxy);
    set_monitor(watch.armed());
    if (!monitoring) return dispatch_loss(fault);
    const auto now = Clock::now();
    if (now < next_sample) return {};
    next_sample = now + std::chrono::seconds(2);
    std::optional<ServiceRoute> route;
    if (probe_route && !proxy.activity().mismatch && home.mode != ProxyMode::direct)
        route = proxy.service_route(home, endpoints());
    return dispatch_loss(watch.sample(path_status(), route ? &*route : nullptr, now, submit_speed));
} catch (...) {
    // A local observation failure must not dispatch a user file.
    watch.reset();
    set_monitor(false);
    return {};
}

void refresh_disconnect_hook() noexcept {
    watch.reset();
    set_monitor(false);
    enabled = probe_route = false;
    if (!started) return;
    const auto config = load_hooks();
    enabled = config.readable && config.items[int(HookEvent::disconnected)].enabled;
    probe_route = enabled && config.probe_route;
}

bool start_desktop_hooks(bool system) noexcept {
    if (started) return true;
    started = true;
    proxy_on = system;
    refresh_disconnect_hook();
    return trigger_hook(HookEvent::startup);
}

bool update_proxy_hooks(bool system) noexcept {
    if (!started || proxy_on == system) return true;
    proxy_on = system;
    return !system || trigger_hook(HookEvent::proxy_on);
}

void reload_desktop_hooks(bool system) noexcept {
    proxy_on = system;
    refresh_disconnect_hook();
}

void stop_desktop_hooks() noexcept {
    if (!started) return;
    started = proxy_on = false;
    refresh_disconnect_hook();
    trigger_hook(HookEvent::shutdown);
}
} // namespace fc
