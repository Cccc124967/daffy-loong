#include "network_settings.h"
#include "hotspot_settings.h"
#include "local_ini.h"
#include <fc/network_preview.h>
#include <chrono>
#include <iostream>
#include <stdexcept>
#include <string>
#include <thread>

namespace {
using namespace std::chrono_literals;

#define CHECK(expr) do { if (!(expr)) throw std::runtime_error( \
    "network_settings.cpp " + std::to_string(__LINE__) + ": " #expr); } while (false)

// Drive the same polling loop as the desktop. Even an idle controller needs
// one poll to receive the requested switches or report a rejected operation.
void settle(fc::NetworkSettings& state, bool protect, bool tun) {
    const auto deadline = std::chrono::steady_clock::now() + 5s;
    do {
        state.poll(protect, tun);
        if (!state.busy) return;
        std::this_thread::sleep_for(5ms);
    } while (std::chrono::steady_clock::now() < deadline);
    throw std::runtime_error("Network preview timed out. " + state.issue);
}

// Only the in-memory transport and callbacks exist in this binary. Neither
// elevation, a real DNS flush nor installing Windows filters is reachable.
fc::network::Controller* fake_host = nullptr;
bool may_admin = false, repairs_succeed = true;
unsigned orphan_calls = 0, flush_calls = 0;
void manual_actions() {
    using namespace fc;
    set_network_controller_source([] { return fake_host; });
    set_network_maintenance({[] { return may_admin; },
        [] { ++flush_calls; return repairs_succeed; },
        [] { ++orphan_calls; return repairs_succeed; }});
    NetworkSettings orphan;
    CHECK(orphan.guard_status() == (NetworkSettings::protection_supported ?
          GuardStatus::unknown : GuardStatus::unsupported));
    orphan.set_protection(true, ProtectionMode::strict);
    CHECK(!orphan.busy && orphan.issue_key == "settings.guard.admin");
    orphan.repair_network();
    CHECK(!orphan.busy && orphan_calls == 0 && orphan.issue_key == "settings.guard.admin");
    orphan.repair_dns();
    CHECK(orphan.busy);
    orphan.repair_network();
    settle(orphan, false, false);
    CHECK(flush_calls == 1 && orphan_calls == 0 && orphan.success_key == "settings.guard.flushed");
    repairs_succeed = false;
    orphan.repair_dns();
    settle(orphan, false, false);
    CHECK(flush_calls == 2 && orphan.success_key.empty() && orphan.issue_key == "settings.guard.flushFailed");
    may_admin = true;
    orphan.set_protection(true, ProtectionMode::smart);
    CHECK(!orphan.busy && orphan.issue_key == "settings.guard.needCore");
    orphan.repair_network();
    settle(orphan, false, false);
    CHECK(orphan_calls == 1 && orphan.issue_key == "settings.guard.unlockFailed");
    repairs_succeed = true;
    orphan.repair_network();
    settle(orphan, false, false);
    CHECK(orphan_calls == 2 && orphan.success_key == "settings.guard.unlocked");

    auto mock = network::preview::make_controller();
    fake_host = mock.get();
    CHECK(mock->request_refresh() == network::Error::none);
    NetworkSettings live;
    settle(live, true, false); // Old preview intent is never an activation.
    CHECK(!live.protection && !live.online && mock->snapshot().lock.phase == strict::Phase::off);
    CHECK(live.guard_status() == GuardStatus::disabled);
    live.set_protection(true, ProtectionMode::strict);
    CHECK(live.guard_status() == GuardStatus::pending);
    settle(live, false, false);
    CHECK(live.protection && live.online && live.active_mode == ProtectionMode::strict);
    CHECK(live.guard_status() == GuardStatus::strict_mode);
    auto reading = live;
    reading.active_mode = ProtectionMode::smart;
    CHECK(reading.guard_status() == GuardStatus::smart);
    reading.online = false;
    CHECK(reading.guard_status() == GuardStatus::unknown);
    reading.blocked = true;
    CHECK(reading.guard_status() == GuardStatus::blocked);
    reading.uncertain = true;
    CHECK(reading.guard_status() == GuardStatus::unknown);
    CHECK(live.success_key == "settings.guard.enabledStrict");
    live.set_protection(true, ProtectionMode::smart);
    CHECK(!live.busy && live.issue_key == "settings.guard.needStop");
    live.repair_dns();
    settle(live, false, false);
    CHECK(live.online && live.success_key == "settings.guard.flushed" && flush_calls == 3);
    live.set_protection(false, ProtectionMode::smart);
    settle(live, true, false);
    CHECK(!live.protection && live.success_key == "settings.guard.disabled");
    CHECK(live.guard_status() == GuardStatus::disabled);
    live.set_protection(true, ProtectionMode::smart); // Preview runtime is strict-only.
    settle(live, false, false);
    CHECK(!live.protection && live.issue_key == "settings.guard.unsupported");
    live.set_protection(true, ProtectionMode::strict);
    settle(live, false, false);
    CHECK(live.online);
    live.repair_network();
    settle(live, false, false);
    CHECK(!live.protection && !live.blocked && !live.uncertain && live.success_key == "settings.guard.unlocked");
    CHECK(orphan_calls == 2 && !mock->snapshot().core_running.value_or(true));
    fake_host = nullptr;
    set_network_controller_source(nullptr);
    set_network_maintenance({});
}

void switches() {
    fc::NetworkSettings state;
    settle(state, false, false);
    CHECK(!state.tun && !state.protection && !state.sharing && !state.blocked);

    state.toggle_hotspot();
    settle(state, false, false);
    CHECK(!state.tun && !state.sharing && !state.issue.empty());

    // Protection also works without a TUN. An online lock is not a block.
    settle(state, true, false);
    CHECK(state.protection && !state.blocked && !state.tun && !state.sharing);
    settle(state, false, false);
    CHECK(!state.protection && !state.blocked);

    settle(state, false, true);
    CHECK(state.tun && !state.sharing && !state.protection);
    state.toggle_hotspot();
    settle(state, false, true);
    CHECK(state.tun && state.sharing && !state.protection);
    CHECK(state.devices_available && state.clients == 3 && state.max_clients == 8);
    CHECK(state.devices.size() == state.clients && state.devices[0].mac == "02:00:00:00:00:01");
    CHECK(state.devices[0].addresses.size() == 1 && state.devices[0].addresses[0] == "192.168.42.10");
    state.toggle_hotspot();
    settle(state, false, true);
    CHECK(state.tun && !state.sharing && !state.protection);
    CHECK(!state.devices_available && !state.clients && !state.max_clients && state.devices.empty());

    state.toggle_hotspot();
    settle(state, false, true);
    CHECK(state.sharing);
    settle(state, true, true);
    CHECK(state.tun && state.protection && !state.sharing && !state.blocked);
    state.toggle_hotspot();
    settle(state, true, true);
    CHECK(state.sharing && state.tun && state.protection);

    // Restore the refused switch before making the next request.
    settle(state, false, true);
    CHECK(state.protection && state.sharing && state.tun && !state.issue.empty());
    settle(state, true, true);
    CHECK(state.protection && state.sharing && state.tun);
    settle(state, true, false);
    CHECK(!state.tun && !state.sharing && state.protection && !state.blocked);
    CHECK(!state.devices_available && state.devices.empty());
    settle(state, true, true);
    CHECK(state.tun && !state.sharing && state.protection);
    settle(state, false, true);
    CHECK(state.tun && !state.protection && !state.sharing && !state.blocked);
    settle(state, false, false);
    CHECK(!state.tun && !state.sharing && !state.protection);
}

void rapid_changes() {
    fc::NetworkSettings state;
    settle(state, false, false);
    // Reverse the switches before the worker can be assumed to have finished.
    state.poll(true, false);
    state.poll(false, true);
    state.poll(true, true);
    state.poll(true, false);
    settle(state, true, true);
    CHECK(state.protection && state.tun && !state.sharing && !state.blocked);

    state.toggle_hotspot();
    state.poll(true, false);
    settle(state, true, false);
    CHECK(state.protection && !state.tun && !state.sharing && !state.blocked);
    settle(state, false, false);
    CHECK(!state.protection && !state.tun && !state.sharing && !state.blocked);
}
void service_reports() {
    using namespace fc;
    NetworkSettings ui;
    network::Snapshot report;
    report.tun_known = true;
    report.tun = network::Tunnel{hotspot::preview::tunnel, 41, 27};
    report.hotspot_owner = report.tun;
    report.lock.phase = strict::Phase::off;
    auto& ap = report.hotspot;
    auto& session = ap.session;
    session.tun_id = report.tun->id;
    session.phase = hotspot::Phase::sharing;
    session.stopped_confirmed = false;
    session.client_count = 1;
    ui.observe_hotspot(report);
    CHECK(ui.sharing && !ui.cleanup_pending && !ui.devices_available && ui.devices.empty());
    CHECK(ui.hotspot_note() == tr("settings.hotspot.on"));
    session.clients_available = true;
    session.clients.push_back({"02:00:00:00:00:01", {"192.168.42.11"}});
    ui.observe_hotspot(report);
    CHECK(ui.devices_available && ui.clients == 1 && ui.devices == session.clients);
    report.tun.reset();
    session.phase = hotspot::Phase::cleanup_required;
    session.cleanup.error = hotspot::Error::stop_failed;
    ui.observe_hotspot(report);
    CHECK(ui.cleanup_pending && !ui.sharing && ui.devices.empty() && !ui.devices_available);
    CHECK(ui.issue_key == "settings.hotspot.cleanup");
    session = {};
    ui.observe_hotspot(report);
    CHECK(!ui.cleanup_pending && ui.issue.empty());
    session.cleanup.error = hotspot::Error::restore_conflict;
    ui.observe_hotspot(report);
    CHECK(!ui.cleanup_pending && ui.issue_key == "settings.hotspot.changed");
    session = {};
    ap.worker.error = hotspot::Error::access_denied;
    ui.observe_hotspot(report);
    CHECK(ui.issue_key == "settings.hotspot.denied");
    ap.worker = {};
    session.status.error = hotspot::Error::no_profile;
    ui.observe_hotspot(report);
    CHECK(ui.issue_key == "settings.hotspot.noProfile");
}

void profiles() {
    fc::NetworkSettings state;
    settle(state, false, true);
    CHECK(fc::save_hotspot({"热点测试", "preview-123"}).empty());
    state.toggle_hotspot();
    settle(state, false, true);
    CHECK(state.sharing && state.issue.empty() && state.devices.size() == 3);
    const auto devices = state.devices;
    CHECK(fc::save_hotspot({"New AP", "new-1234"}).empty());
    settle(state, false, true);
    CHECK(state.sharing && state.devices == devices && !state.busy);
    CHECK(fc::ini::write(fc::ini::File::hotspot, "[hotspot]\nprofile=broken\n"));
    // If shutdown cannot be confirmed, a retry must enqueue only a stop
    // even after losing the TUN and even with an unreadable saved password.
    state.sharing = false;
    state.tun = false;
    state.cleanup_pending = true;
    state.toggle_hotspot();
    CHECK(state.busy && state.issue.empty());
    settle(state, false, true);
    CHECK(!state.sharing && state.devices.empty() && state.issue.empty());
    state.toggle_hotspot();
    settle(state, false, true);
    CHECK(!state.sharing && !state.issue.empty() && !state.busy);
}
} // namespace

int main() try {
    namespace fs = std::filesystem;
    const auto root = fs::temp_directory_path() /
        (L"fc-network-" + std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64()));
    CHECK(fs::create_directory(root));
    struct Cleanup {
        fs::path root;
        ~Cleanup() {
            std::error_code ec;
            fs::remove_all(root, ec);
        }
    } cleanup{root};
    CHECK(SetEnvironmentVariableW(L"LOCALAPPDATA", root.c_str()));
    switches();
    rapid_changes();
    service_reports();
    profiles();
    manual_actions();
    std::cout << "PASS network settings, hotspot devices, profiles, interlocks and rapid changes\n";
    return 0;
} catch (const std::exception& error) {
    std::cerr << error.what() << '\n';
    return 1;
}
