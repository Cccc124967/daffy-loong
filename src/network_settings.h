#pragma once
#include "i18n.h"
#include "protection_mode.h"

#include <fc/hotspot_platform.h>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace fc {
namespace network { class Controller; struct Snapshot; }
using NetworkControllerSource = network::Controller* (*)();
// Production installs the desktop host's controller here. Tests that do not
// install a source keep their isolated preview controller.
void set_network_controller_source(NetworkControllerSource source);

// JMN copies the observed values. All copies refer to the same controller.
struct NetworkMaintenance {
    bool (*administrator)() = nullptr;
    bool (*clear_dns)() = nullptr;
    bool (*release_orphan)() = nullptr; // No desktop core or controller exists.
};
void set_network_maintenance(NetworkMaintenance);
#ifdef _WIN32
NetworkMaintenance windows_network_maintenance();
#endif

enum class GuardStatus { unsupported, unknown, pending, disabled, blocked, smart, strict_mode };

struct NetworkSettings {
#ifdef _WIN32
    static constexpr bool hotspot_supported = true;
#else
    static constexpr bool hotspot_supported = false;
#endif
    static constexpr bool protection_supported = hotspot_supported;
    ProtectionMode active_mode = ProtectionMode::smart;
    bool uncertain = false;
    bool busy = false, protection = false, tun = false, sharing = false;
    bool cleanup_pending = false;
    bool blocked = false, online = false;
    unsigned clients = 0, max_clients = 0;
    bool devices_available = false;
    std::vector<hotspot::Client> devices;
    std::string issue, issue_key, success_key;
    void set_protection(bool enabled, ProtectionMode);
    void repair_network();
    void repair_dns();
    bool operator==(const NetworkSettings&) const = default;
    void poll(bool protect, bool use_tun);
    void observe_hotspot(const network::Snapshot&);
    void toggle_hotspot();
    std::string protection_note(Language lang = current_language()) const;
    std::string hotspot_note(Language lang = current_language()) const;

    // Report only what the controller confirmed for this session. An idle
    // controller or a saved preference cannot tell us whether traffic flows.
    GuardStatus guard_status() const noexcept {
        if (!protection_supported) return GuardStatus::unsupported;
        if (busy) return GuardStatus::pending;
        if (!controller || uncertain) return GuardStatus::unknown;
        if (blocked) return GuardStatus::blocked;
        if (protection && online)
            return active_mode == ProtectionMode::smart ? GuardStatus::smart : GuardStatus::strict_mode;
        if (!protection && !online && confirmed_off) return GuardStatus::disabled;
        return GuardStatus::unknown;
    }

private:
    enum class Task { none, smart, strict, disable, unlock, flush };
    Task task = Task::none;
    struct Job;
    std::shared_ptr<Job> job;
    void submit(Task);
    void finish(bool ok);
    void set_issue(std::string_view key);
    std::shared_ptr<network::Controller> controller;
    bool confirmed_off = false;
    std::uint64_t observed = 0;
    bool target_protection = false, target_tun = false;
};
} // namespace fc
