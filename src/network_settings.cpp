#include "network_settings.h"
#include "hotspot_settings.h"
#include <fc/network_preview.h>
#include <optional>
#include <future>
#include <utility>

namespace fc {
using network::Error;

namespace {
NetworkControllerSource controller_source = nullptr;
NetworkMaintenance maintenance;
const char* hotspot_error_key(hotspot::Error error) {
    using enum hotspot::Error;
    switch (error) {
    case none: return "";
    case access_denied: return "settings.hotspot.denied";
    case no_profile: return "settings.hotspot.noProfile";
    case unsupported: case unavailable: case radio_failed: return "settings.hotspot.unsupported";
    case sharing_busy: case hotspot_busy: case busy: return "settings.hotspot.occupied";
    case tun_missing: case tun_untrusted: case lost_uplink: return "settings.hotspot.uplinkLost";
    case ownership_lost: case restore_conflict: return "settings.hotspot.changed";
    case adapter_query: case sharing_query: case unstable: case topology_mismatch:
        return "settings.hotspot.topology";
    case configure_failed: case invalid_input: return "settings.hotspot.configure";
    case timeout: return "settings.hotspot.timeout";
    case forwarding_denied: return "settings.hotspot.denied";
    default: return "settings.net.hotspot_failed";
    }
}
const char* network_error_key(Error error) {
    switch (error) {
    case Error::none: return "settings.net.none";
    case Error::busy: return "settings.net.busy";
    case Error::invalid_request: return "settings.net.invalid_request";
    case Error::tun_required: return "settings.net.tun_required";
    case Error::tun_unknown: return "settings.net.tun_unknown";
    case Error::tun_changed: return "settings.net.tun_changed";
    case Error::runtime_failed: return "settings.net.runtime_failed";
    case Error::protection_required: return "settings.net.protection_required";
    case Error::protection_failed: return "settings.net.protection_failed";
    case Error::stop_hotspot_first: return "settings.net.stop_hotspot_first";
    case Error::hotspot_failed: return "settings.net.hotspot_failed";
    case Error::cleanup_failed: return "settings.net.cleanup_failed";
    case Error::internal: return "settings.net.internal";
    }
    return "settings.net.unknown";
}
} // namespace

// Keep the original report for change detection. Both the journal and the
// settings page can render the same issue again after a language switch.
void NetworkSettings::set_issue(std::string_view key) {
    issue_key = key;
    issue = key.empty() ? std::string{} : tr(key);
}

void NetworkSettings::observe_hotspot(const network::Snapshot& state) {
    const auto& ap = state.hotspot;
    const auto& session = ap.session;
    const bool retry = cleanup_pending;
    sharing = state.sharing();
    cleanup_pending = !sharing && (session.phase == hotspot::Phase::cleanup_required ||
        !session.stopped_confirmed || (!ap.worker.ok() && ap.start_dispatched));
    clients = sharing ? session.client_count : 0;
    max_clients = sharing ? session.max_clients : 0;
    devices_available = sharing && session.clients_available;
    if (devices_available) devices = session.clients;
    else devices.clear();

    // A successful queue result is not proof of sharing or of cleanup.
    // On a failed start the service can retain the original error after stop.
    if (cleanup_pending) set_issue("settings.hotspot.cleanup");
    else if (!session.cleanup.ok()) set_issue(hotspot_error_key(session.cleanup.error));
    else if (!ap.worker.ok()) set_issue(hotspot_error_key(ap.worker.error));
    else if (!session.status.ok() && (state.hotspot_owner || state.result == Error::hotspot_failed))
        set_issue(hotspot_error_key(session.status.error));
    else if (retry && issue_key == "settings.hotspot.cleanup") set_issue({});
}

struct NetworkSettings::Job {
    std::future<bool> result;
};

void set_network_maintenance(NetworkMaintenance api) { maintenance = api; }

void NetworkSettings::finish(bool ok) {
    busy = false;
    const auto action = std::exchange(task, Task::none);
    if (ok) {
        set_issue({});
        switch (action) {
        case Task::smart: success_key = "settings.guard.enabledSmart"; break;
        case Task::strict: success_key = "settings.guard.enabledStrict"; break;
        case Task::disable: success_key = "settings.guard.disabled"; break;
        case Task::unlock: success_key = "settings.guard.unlocked"; break;
        case Task::flush: success_key = "settings.guard.flushed"; break;
        default: break;
        }
    } else {
        set_issue(action == Task::flush ? "settings.guard.flushFailed" :
                  action == Task::unlock ? "settings.guard.unlockFailed" :
                  action == Task::disable ? "settings.guard.disableFailed" : "settings.guard.protectionFailed");
    }
}

void NetworkSettings::submit(Task action) {
    if (busy) return;
    success_key.clear();
    set_issue({});
    if (!protection_supported || !controller_source) return set_issue("settings.guard.unavailable");
    if (action != Task::flush && (!maintenance.administrator || !maintenance.administrator()))
        return set_issue("settings.guard.admin");
    if (action != Task::flush && !controller) {
        if (auto* live = controller_source())
            controller = std::shared_ptr<network::Controller>(live, [](auto*) {});
    }
    if (action == Task::flush || (action == Task::unlock && !controller)) {
        const auto run = action == Task::flush ? maintenance.clear_dns : maintenance.release_orphan;
        if (!run) return set_issue("settings.guard.unavailable");
        task = action;
        try {
            auto next = std::make_shared<Job>();
            next->result = std::async(std::launch::async, run);
            job = std::move(next);
            busy = true;
        } catch (...) { finish(false); }
        return;
    }
    if (!controller) return set_issue("settings.guard.needCore");
    const auto seen = controller->snapshot();
    if (!seen.ready()) return set_issue("settings.guard.busy");
    if (seen.sharing() || seen.lock.hotspot_reserved || cleanup_pending)
        return set_issue("settings.net.stop_hotspot_first");
    const bool enable = action == Task::smart || action == Task::strict;
    if (enable && (seen.protection || seen.lock.phase != strict::Phase::off))
        return set_issue("settings.guard.needStop");
    if (enable && !seen.core_running.value_or(false)) return set_issue("settings.guard.needCore");
    const auto result = action == Task::unlock ? controller->request_repair() :
        controller->request_protection(enable, 0, action == Task::smart);
    if (result != Error::none) return set_issue(network_error_key(result));
    task = action;
    busy = true;
}

void NetworkSettings::set_protection(bool enabled, ProtectionMode mode) {
    submit(!enabled ? Task::disable : mode == ProtectionMode::smart ? Task::smart : Task::strict);
}
void NetworkSettings::repair_network() { submit(Task::unlock); }
void NetworkSettings::repair_dns() { submit(Task::flush); }

void NetworkSettings::poll(bool protect, bool use_tun) {
    if (job) {
        if (job->result.wait_for(std::chrono::seconds(0)) != std::future_status::ready) return;
        bool ok = false;
        try { ok = job->result.get(); } catch (...) {}
        job.reset();
        if (task == Task::unlock && ok) protection = blocked = online = uncertain = false;
        finish(ok);
        return;
    }
    const bool changed = target_protection != protect || target_tun != use_tun;
    target_protection = protect;
    target_tun = use_tun;
    if (changed) set_issue({});
    if (!controller) {
        if (controller_source) {
            auto* native = controller_source();
            if (!native) {
                busy = false;
                if (protect || use_tun) set_issue("settings.network.needTun");
                return;
            }
            controller = std::shared_ptr<network::Controller>(native, [](network::Controller*) {});
            set_issue({});
        } else {
            if (!protect && !use_tun) return;
            controller = network::preview::make_controller();
            busy = controller->request_refresh() == Error::none;
            if (!busy) set_issue("settings.network.read");
            return;
        }
    }
    auto state = controller->snapshot();
    busy = !state.ready() || state.hotspot.pending != hotspot::Operation::none;
    if (busy) {
        // TUN shutdown can cancel a hotspot start in progress.
        if (!use_tun && state.pending == network::Operation::hotspot_on)
            controller->request_tun(false);
        return;
    }

    tun = state.tun_known && state.tun.has_value();
    protection = state.protection;
    online = state.lock.online();
    blocked = state.lock.blocked();
    uncertain = state.lock.phase == strict::Phase::unconfirmed;
    confirmed_off = state.lock.phase == strict::Phase::off && state.lock.enforcement.ok();
    if (protection) active_mode = state.smart ? ProtectionMode::smart : ProtectionMode::strict;
    if (task != Task::none) {
        const auto action = task;
        const bool enable = action == Task::smart || action == Task::strict;
        const bool applied = enable ? protection && online && state.smart == (action == Task::smart) :
            !protection && state.lock.phase == strict::Phase::off && state.lock.enforcement.ok();
        finish(state.result == Error::none && applied);
        if (enable && state.result == Error::invalid_request) set_issue("settings.guard.unsupported");
        else if (blocked && !applied) set_issue("settings.guard.blocked");
        else if (uncertain) set_issue("settings.guard.uncertain");
    } else if (!changed && observed != state.revision && state.result != Error::none)
        set_issue(network_error_key(state.result));
    observe_hotspot(state);
    observed = state.revision;
    // Reconcile the latest targets only after a confirmed transition. Do not
    // retry a rejected action or automatically restart a stopped hotspot.
    if (!issue.empty()) return;
    Error result;
    if (!state.tun_known) {
        set_issue(network_error_key(Error::tun_unknown));
        return;
    }
    // HomeProxy serializes the selected route and tunnel transition. Polling
    // the settings sheet must not race that operation with another request.
    if (controller_source) return;
    if (tun && !use_tun) result = controller->request_tun(false);
    else if (protection != protect) result = controller->request_protection(protect);
    else if (!tun && use_tun) result = controller->request_tun(true);
    else return;
    busy = result == Error::none || result == Error::busy;
    if (!busy) set_issue(network_error_key(result));
}

void set_network_controller_source(NetworkControllerSource source) { controller_source = source; }

void NetworkSettings::toggle_hotspot() {
    success_key.clear();
    if (!hotspot_supported) {
        set_issue("settings.hotspot.unavailable");
        return;
    }
    if (busy) return;
    const bool start = !sharing && !cleanup_pending;
    if (controller_source && start && controller) {
        const auto seen = controller->snapshot();
        if (!seen.ready() || seen.protection || seen.lock.phase != strict::Phase::off)
            return set_issue("settings.guard.needStop");
    }
    if (!controller || (start && !tun)) {
        set_issue("settings.network.needTun");
        return;
    }
    // Only read the override on start. Editing a live hotspot must not drop
    // clients, and even a damaged profile must never prevent stopping it.
    std::optional<hotspot::AccessPoint> settings;
    if (start) {
        auto draft = load_hotspot();
        if (!draft.readable) {
            set_issue("settings.network.settings");
            return;
        }
        if (draft.configured)
            settings = hotspot::AccessPoint{std::move(draft.ssid), std::move(draft.passphrase)};
    }
    const auto result = controller->request_hotspot(start, std::move(settings));
    busy = result == Error::none;
    set_issue(busy ? "" : network_error_key(result));
}

std::string NetworkSettings::protection_note(Language lang) const {
    if (busy) return tr(lang, "settings.network.checking");
    if (uncertain) return tr(lang, "settings.guard.uncertain");
    if (blocked) return tr(lang, "settings.network.blocked");
    if (protection && !online) return tr(lang, "settings.network.unknown");
    if (sharing) return controller_source || protection ? tr(lang, "settings.network.stop") : tr(lang, "settings.network.willStop");
    if (protection) return tun ? tr(lang, "settings.network.tun") : tr(lang, "settings.network.local");
    return tr(lang, "settings.network.block");
}

std::string NetworkSettings::hotspot_note(Language lang) const {
    if (!hotspot_supported) return tr(lang, "settings.hotspot.unavailable");
    if (busy) return tr(lang, "settings.network.switching");
    if (cleanup_pending) return tr(lang, "settings.hotspot.cleanup");
    if (!issue_key.empty() && !issue_key.starts_with("settings.guard.")) return tr(lang, issue_key);
    if (sharing && !devices_available) return tr(lang, "settings.hotspot.on");
    if (sharing) return tf(lang, "settings.network.clients", clients);
    return tun ? tr(lang, "settings.network.share") : tr(lang, "settings.network.require");
}
} // namespace fc
