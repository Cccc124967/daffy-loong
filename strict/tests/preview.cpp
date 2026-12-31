#include <fc/network_preview.h>

#include <chrono>
#include <iostream>
#include <stdexcept>
#include <thread>

namespace {
namespace hs = fc::hotspot;
namespace preview = fc::network::preview;
using fc::network::Controller;
using fc::network::Error;
using fc::network::Snapshot;
using fc::strict::Phase;
using namespace std::chrono_literals;

int checks = 0;
#define CHECK(expr) do { ++checks; if (!(expr)) throw std::runtime_error(#expr); } while (false)

template<class Owner, class Predicate>
auto wait_for(const Owner& owner, Predicate done) {
    const auto deadline = std::chrono::steady_clock::now() + 6s;
    do {
        auto state = owner.snapshot();
        if (done(state)) return state;
        std::this_thread::sleep_for(5ms);
    } while (std::chrono::steady_clock::now() < deadline);
    throw std::runtime_error("Preview state did not settle");
}

Snapshot finish(Controller& controller, Error accepted, Error expected = Error::none) {
    CHECK(accepted == Error::none);
    auto state = wait_for(controller, [](const auto& value) { return value.ready(); });
    CHECK(state.result == expected);
    return state;
}

void hotspot_guard() {
    auto inputs = std::make_shared<hs::preview::Controls>();
    std::atomic<bool> allow{false};
    auto service = hs::preview::make_service(inputs, {}, [&](std::string_view id) {
        return id == hs::preview::tunnel && allow;
    });
    const auto start = [&] {
        CHECK(service->request_start({hs::preview::tunnel, {}}).ok());
        return wait_for(*service, [](const auto& value) { return value.pending == hs::Operation::none; });
    };
    CHECK(start().session.status.error == hs::Error::tun_untrusted);
    allow = true;
    inputs->tunnel_ready = false;
    CHECK(start().session.status.error == hs::Error::tun_untrusted);
    inputs->tunnel_ready = true;
    CHECK(start().session.active());
    allow = false;
    auto lost = wait_for(*service, [](const auto& s) { return s.session.phase == hs::Phase::idle; });
    CHECK(lost.session.stopped_confirmed && lost.session.status.error == hs::Error::lost_uplink);
}

void independent_controls() {
    auto inputs = std::make_shared<preview::Controls>();
    auto owner = preview::make_controller(inputs);
    auto& c = *owner;
    const auto initial = c.snapshot();
    CHECK(!initial.tun_known && initial.revision == 0 && initial.lock.phase == Phase::unchecked);
    const auto off = finish(c, c.request_refresh());
    CHECK(off.tun_known && !off.tun && !off.protection && off.lock.phase == Phase::off);
    finish(c, c.request_hotspot(true), Error::tun_required);
    inputs->fail_tun_switch = true;
    auto fail = finish(c, c.request_tun(true), Error::runtime_failed);
    CHECK(!fail.tun && fail.lock.phase == Phase::off);
    inputs->fail_tun_switch = false;
    const auto up = finish(c, c.request_tun(true));
    CHECK(up.tun && up.tun->id == hs::preview::tunnel && up.tun->luid == 1002 && up.tun->instance);
    inputs->fail_tun_switch = true;
    fail = finish(c, c.request_tun(false), Error::runtime_failed);
    CHECK(fail.tun == up.tun && !fail.protection);
    inputs->fail_tun_switch = false;
    inputs->hotspot->sharing_busy = true;
    const auto conflict = finish(c, c.request_hotspot(true), Error::hotspot_failed);
    CHECK(!conflict.sharing() && conflict.hotspot.session.status.error == hs::Error::sharing_busy);
    inputs->hotspot->sharing_busy = false;
    inputs->hotspot->capability = hs::Capability::hardware;
    const auto unsupported = finish(c, c.request_hotspot(true), Error::hotspot_failed);
    CHECK(unsupported.hotspot.session.status.error == hs::Error::unsupported);
    inputs->hotspot->capability = hs::Capability::enabled;
    inputs->hotspot->clients = 4;
    const auto unprotected = finish(c, c.request_hotspot(true));
    CHECK(unprotected.sharing() && !unprotected.protection && unprotected.hotspot.session.client_count == 4);
    CHECK(finish(c, c.request_refresh()).sharing());
    inputs->hotspot->clients = 6;
    const auto polled = wait_for(c, [](const auto& s) { return s.hotspot.session.client_count == 6; });
    CHECK(polled.sharing() && polled.tun == up.tun);

    const auto protected_tun = finish(c, c.request_protection(true));
    CHECK(protected_tun.lock.online() && protected_tun.protection && protected_tun.tun);
    CHECK(!protected_tun.sharing() && protected_tun.hotspot.session.stopped_confirmed);
    const auto shared = finish(c, c.request_hotspot(true));
    CHECK(shared.sharing() && shared.lock.hotspot_reserved && shared.lock.hotspot_allowed);
    auto refused = finish(c, c.request_protection(false), Error::stop_hotspot_first);
    CHECK(refused.sharing() && refused.protection && refused.lock.online());
    const auto local = finish(c, c.request_tun(false));
    CHECK(!local.tun && !local.sharing() && local.hotspot.session.stopped_confirmed);
    CHECK(local.lock.online() && !local.lock.tun_luid && !local.lock.hotspot_reserved && !local.lock.hotspot_allowed);
    const auto replacement = finish(c, c.request_tun(true));
    CHECK(replacement.tun && replacement.tun->instance != up.tun->instance);
    CHECK(replacement.lock.online() && !replacement.sharing());
    const auto normal = finish(c, c.request_protection(false));
    CHECK(!normal.protection && normal.lock.phase == Phase::off && normal.tun == replacement.tun);
    inputs->hotspot->tunnel_ready = false;
    wait_for(c, [](const auto& s) { return s.tun_known && !s.tun; });
    inputs->hotspot->tunnel_ready = true;
    const auto rebound = finish(c, c.request_tun(true));
    CHECK(rebound.tun && rebound.tun->instance != replacement.tun->instance);
}

void lose_proxy() {
    auto inputs = std::make_shared<preview::Controls>();
    auto owner = preview::make_controller(inputs);
    auto& c = *owner;
    auto local = finish(c, c.request_protection(true));
    CHECK(!local.tun && local.lock.online() && local.protection);
    finish(c, c.request_tun(true));
    CHECK(finish(c, c.request_hotspot(true)).sharing());
    inputs->proxy_available = false;
    const auto down = wait_for(c, [](const auto& s) {
        return s.lock.blocked() && !s.lock.hotspot_reserved && s.hotspot.session.stopped_confirmed;
    });
    CHECK(down.tun && !down.sharing() && down.protection && !down.lock.hotspot_allowed);
    inputs->proxy_available = true;
    auto result = finish(c, c.request_tun(false));
    CHECK(result.lock.blocked() && result.protection && !result.tun); // No implicit reconnect.
    inputs->proxy_available = false;
    result = finish(c, c.request_tun(true), Error::runtime_failed);
    CHECK(!result.tun && result.lock.blocked());
    result = finish(c, c.request_protection(false));
    CHECK(!result.protection && result.lock.phase == Phase::off);
}

void offline_shutdown() {
    for (bool leave_tun : {false, true}) {
        auto inputs = std::make_shared<preview::Controls>();
        auto owner = preview::make_controller(inputs);
        auto& c = *owner;
        finish(c, c.request_tun(true));
        inputs->proxy_available = false;
        const auto blocked = finish(c, c.request_protection(true));
        CHECK(blocked.protection && blocked.lock.blocked() && blocked.tun);
        if (!leave_tun) {
            const auto stopped = finish(c, c.request_tun(false));
            CHECK(!stopped.tun && stopped.lock.blocked());
        }
        const auto normal = finish(c, c.request_protection(false));
        CHECK(!normal.protection && normal.lock.phase == Phase::off);
        CHECK(normal.tun.has_value() == leave_tun);
    }
}

void lifecycle() {
    auto owner = preview::make_controller();
    auto& c = *owner;
    CHECK(finish(c, c.request_refresh()).core_running == true);
    const auto off = finish(c, c.request_core(false));
    CHECK(off.core_running == false && !off.tun);
    CHECK(finish(c, c.request_protection(true)).lock.blocked());
    CHECK(finish(c, c.request_core(true)).lock.online());
    const auto on = finish(c, c.request_tun(true));
    CHECK(on.core_running == true && on.tun);
    CHECK(finish(c, c.request_hotspot(true)).sharing());
    const auto next = finish(c, c.request_restart_core());
    CHECK(next.tun && next.tun != on.tun && next.lock.online() && !next.sharing());
    const auto stopped = finish(c, c.request_core(false));
    CHECK(stopped.core_running == false && !stopped.tun && stopped.lock.blocked());
}

void silent_runtime() {
    auto inputs = std::make_shared<preview::Controls>();
    auto owner = preview::make_controller(inputs);
    auto& c = *owner;
    const auto active = finish(c, c.request_protection(true));
    CHECK(active.lock.online());
    std::this_thread::sleep_for(3200ms); // Longer than the preview's unrenewed lease.
    const auto renewed = finish(c, c.request_refresh());
    CHECK(renewed.lock.online() && renewed.lock.generation == active.lock.generation);
    inputs->send_heartbeats = false;
    const auto lost = wait_for(c, [](const auto& s) { return s.lock.blocked(); });
    CHECK(lost.protection && lost.lock.reason.error == fc::strict::Error::stale);
    inputs->send_heartbeats = true;
    const auto still = finish(c, c.request_refresh());
    CHECK(still.lock.blocked() && still.lock.generation == lost.lock.generation);
}
} // namespace

int main() {
    try {
        hotspot_guard();
        independent_controls();
        lose_proxy();
        offline_shutdown();
        lifecycle();
        silent_runtime();
        std::cout << checks << " offline network preview checks passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Network preview check failed at " << error.what() << '\n';
        return 1;
    }
}
