#pragma once

namespace fc {

// The initial offline reading is not a loss. A new session starts with
// no baseline, including when the previous one ended during an outage.
struct ProxyHookState {
    bool enabled = false;
    bool online = false;

    bool set_enabled(bool next) noexcept {
        const bool started = !enabled && next;
        enabled = next;
        if (!enabled) online = false;
        return started;
    }
    bool disconnected(bool has_internet) noexcept {
        const bool lost = enabled && online && !has_internet;
        online = enabled && has_internet;
        return lost;
    }
};

struct Home;
struct DisconnectNotice {
    const char* reason = nullptr;
    bool launched = false;
};

bool start_desktop_hooks(bool proxy_enabled) noexcept;
bool update_proxy_hooks(bool proxy_enabled) noexcept;
DisconnectNotice poll_disconnect_hook(const Home&) noexcept;
void refresh_disconnect_hook() noexcept;
void reload_desktop_hooks(bool proxy_enabled) noexcept;
void stop_desktop_hooks() noexcept;

} // namespace fc
