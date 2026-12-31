#include <fc/network_control.h>
#include "fake_lock.h"

namespace {
namespace hs = fc::hotspot;
namespace net = fc::network;

constexpr char tun_id[] = "10000000-0000-4000-8000-000000000001";
constexpr char ap_id[] = "10000000-0000-4000-8000-000000000002";

template<class F> void until(F predicate) {
    const auto stop = std::chrono::steady_clock::now() + 4s;
    while (!predicate()) {
        CHECK(std::chrono::steady_clock::now() < stop);
        std::this_thread::sleep_for(2ms);
    }
}
void pause_while(const std::atomic<bool>& hold) {
    const auto stop = std::chrono::steady_clock::now() + 4s;
    while (hold && std::chrono::steady_clock::now() < stop) std::this_thread::sleep_for(2ms);
}

struct Trace {
    std::atomic<int> starts{}, stops{}, core_calls{}, violations{}, factories{};
    std::atomic<bool> on{}, shared{}, hold_start{}, hold_stop{}, stop_error{}, query_error{},
                      throw_core{}, false_success{}, fail_core{}, unreadable{};
    std::atomic<std::uint64_t> instance = 1;
    Memory memory;
    std::shared_ptr<NetworkLock> lock = std::make_shared<NetworkLock>(std::make_unique<Simulated>(memory));
};

struct FakeCore final : net::Runtime {
    Trace& t;
    explicit FakeCore(Trace& trace) : t(trace) {}
    std::optional<net::Tunnel> tunnel() const override {
        if (t.unreadable) throw std::runtime_error("observation unavailable");
        const auto id = t.instance.load();
        if (!id) return {};
        return net::Tunnel{tun_id, 28, id};
    }
    bool apply(const net::Transition& command) override {
        ++t.core_calls;
        auto lock = t.lock->snapshot();
        if (t.on || t.shared || lock.hotspot_reserved || lock.hotspot_allowed ||
            (command.protection && !lock.blocked()) || command.expected != tunnel())
            ++t.violations;
        if (t.throw_core) throw std::runtime_error("failed");
        if (t.fail_core) return false;
        if (t.false_success) return true;
        if (command.protection && !command.keep_blocked) {
            auto policy = binding;
            if (!command.tun) policy.tun_luid = 0;
            auto hand = t.lock->begin(lock.generation, policy);
            if (!t.lock->heartbeat(hand.generation, good).online()) return false;
        }
        if (!command.tun) t.instance = 0;
        else if (!t.instance) t.instance = 2;
        return true;
    }
};

struct FakePlatform final : hs::Platform, hs::Sharing, hs::Radio {
    Trace& t;
    explicit FakePlatform(Trace& trace) : t(trace) {}
    hs::Radio& radio() override { return *this; }
    hs::Sharing& sharing() override { return *this; }
    hs::Result<hs::Network> snapshot() override {
        if (t.query_error) return {{hs::Error::sharing_query}};
        hs::Network n{{{tun_id, "TUN", 5, 53, true, false, true, false, {"198.18.0.1"}, 28, {30}},
                       {ap_id, "AP", 6, 71, t.on.load(), false, false, true, {"192.168.42.1"}, 29, {24}}}, {}, {}};
        if (t.shared) {
            n.shared_private = {ap_id};
            n.shared_public = {tun_id};
        }
        return {{}, std::move(n)};
    }
    hs::Result<hs::RadioInfo> inspect(std::string_view id) override {
        hs::RadioInfo info;
        info.uplink = id;
        info.power = t.on ? hs::Power::on : hs::Power::off;
        info.capability = hs::Capability::enabled;
        return {{}, info};
    }
    hs::Result<hs::AccessPoint> read_ap(std::string_view) override { ++t.violations; return {}; }
    hs::Status configure(std::string_view, const hs::AccessPoint&) override { ++t.violations; return {}; }
    hs::Status start(std::string_view id) override {
        ++t.starts;
        if (id != tun_id || !t.instance) ++t.violations;
        pause_while(t.hold_start);
        t.on = t.shared = true;
        return {};
    }
    hs::Status stop(std::string_view id) override {
        ++t.stops;
        if (!t.on || id != tun_id || !t.instance || t.lock->snapshot().hotspot_allowed) ++t.violations;
        pause_while(t.hold_stop);
        if (t.stop_error) return {hs::Error::stop_failed};
        t.on = t.shared = false;
        return {};
    }
};

struct Rig {
    Trace t;
    net::Controller c{t.lock, std::make_shared<FakeCore>(t),
        [this](hs::TunGuard owner, std::shared_ptr<hs::ForwardGuard> forward) {
            ++t.factories;
            return std::make_unique<hs::Service>([this] { return std::make_unique<FakePlatform>(t); },
                                                 std::move(owner), std::move(forward));
        }};
    net::Snapshot finish(net::Error expected = net::Error::none) {
        until([&] { return c.snapshot().ready(); });
        auto s = c.snapshot();
        CHECK(s.result == expected && !t.violations);
        return s;
    }
    void launch() {
        CHECK(c.request_hotspot(true) == net::Error::none);
        CHECK(finish().sharing());
    }
};

void stop_order(bool protect) {
    Rig r;
    if (protect) {
        CHECK(r.c.request_protection(true) == net::Error::none);
        CHECK(r.finish().lock.online());
    }
    r.launch();
    auto calls = r.t.core_calls.load();
    r.t.hold_stop = true;
    CHECK(r.c.request_tun(false) == net::Error::none);
    until([&] { return r.t.stops == 1; });
    CHECK(r.c.snapshot().pending == net::Operation::tun_off);
    CHECK(r.t.core_calls == calls && r.t.instance == 1 && r.t.on);
    CHECK(r.c.request_tun(false) == net::Error::none);
    CHECK(r.c.request_hotspot(true) == net::Error::busy);
    CHECK(r.c.request_tun(true) == net::Error::busy);
    CHECK(r.c.request_protection(!protect) == net::Error::busy);
    r.t.hold_stop = false;
    auto stopped = r.finish();
    CHECK(!stopped.tun && stopped.tun_known && stopped.hotspot.session.stopped_confirmed);
    CHECK(stopped.protection == protect && r.t.memory.base == protect && !r.t.memory.removals);
    CHECK(!stopped.lock.hotspot_reserved && !stopped.lock.hotspot_allowed && !stopped.lock.tun_luid);
    CHECK(protect ? stopped.lock.online() : stopped.lock.phase == Phase::off);
    CHECK(r.t.stops == 1 && r.t.core_calls == calls + 1);
    CHECK(r.c.request_tun(false) == net::Error::none);
    r.finish();
    CHECK(r.t.core_calls == calls + 1);
    CHECK(r.c.request_hotspot(true) == net::Error::none);
    r.finish(net::Error::tun_required);
    CHECK(r.t.factories == 1);
}

void delayed_start() {
    Rig r;
    r.t.hold_start = true;
    CHECK(r.c.request_hotspot(true) == net::Error::none);
    until([&] { return r.t.starts == 1; });
    CHECK(r.c.request_tun(false) == net::Error::none);
    CHECK(r.c.request_hotspot(true) == net::Error::busy);
    CHECK(!r.t.core_calls);
    r.t.hold_start = false;
    CHECK(!r.finish().tun && !r.t.on && !r.t.shared);
    CHECK(r.t.stops == 1 && r.t.core_calls == 1 && !r.t.memory.base);
}

void failed_stop(bool sharing_error) {
    Rig r;
    CHECK(r.c.request_protection(true) == net::Error::none);
    r.finish();
    r.launch();
    if (sharing_error) r.t.query_error = true;
    else r.t.stop_error = true;
    CHECK(r.c.request_tun(false) == net::Error::none);
    auto failed = r.finish(net::Error::cleanup_failed);
    CHECK(!failed.hotspot.session.stopped_confirmed && failed.lock.hotspot_reserved);
    CHECK(!failed.lock.hotspot_allowed && failed.protection && r.t.memory.base);
    CHECK(r.t.core_calls == 1 && failed.tun && r.t.instance);
    CHECK(r.c.request_protection(false) == net::Error::none);
    r.finish(net::Error::stop_hotspot_first);
    CHECK(!r.t.memory.removals);
    r.t.stop_error = r.t.query_error = false;
    CHECK(r.c.request_tun(false) == net::Error::none);
    auto clean = r.finish();
    CHECK(!clean.tun && clean.protection && clean.hotspot.session.stopped_confirmed);
    CHECK(!r.t.on && !r.t.shared && r.t.core_calls == 2 && r.t.factories == 1);
    CHECK(r.t.stops == (sharing_error ? 1 : 2));
}

void changed_identity() {
    Rig r;
    r.launch();
    r.t.hold_stop = true;
    CHECK(r.c.request_hotspot(false) == net::Error::none);
    until([&] { return r.t.stops == 1; });
    CHECK(r.c.request_tun(false) == net::Error::none);
    r.t.instance = 3; // replacement reuses both GUID and LUID
    r.t.hold_stop = false;
    auto s = r.finish(net::Error::tun_changed);
    CHECK(s.tun && s.tun->instance == 3 && !r.t.core_calls && !s.sharing());
}

void runtime_failures() {
    Rig r;
    r.t.unreadable = true;
    CHECK(r.c.request_hotspot(true) == net::Error::none);
    CHECK(!r.finish(net::Error::tun_unknown).tun_known && !r.t.factories);
    r.t.unreadable = false;
    CHECK(r.c.request_protection(true) == net::Error::none);
    CHECK(r.finish().lock.online());
    r.launch();
    r.t.false_success = true;
    CHECK(r.c.request_tun(false) == net::Error::none);
    auto s = r.finish(net::Error::runtime_failed);
    CHECK(s.tun && !s.sharing() && s.protection && s.lock.blocked() && r.t.memory.base);
    r.t.false_success = false;
    r.t.throw_core = true;
    CHECK(r.c.request_tun(false) == net::Error::none);
    CHECK(r.finish(net::Error::internal).lock.blocked());
    r.t.throw_core = false;
    CHECK(r.c.request_tun(false) == net::Error::none);
    s = r.finish();
    CHECK(!s.tun && s.lock.blocked() && s.protection);
    r.t.fail_core = true;
    CHECK(r.c.request_protection(false) == net::Error::none);
    CHECK(r.finish(net::Error::runtime_failed).lock.blocked() && r.t.memory.base);
    r.t.fail_core = false;
    CHECK(r.c.request_protection(false) == net::Error::none);
    CHECK(!r.finish().protection && !r.t.memory.base && r.t.memory.removals == 1);
}

void detect_external_changes() {
    Rig r;
    r.t.memory.deny = true;
    CHECK(r.c.request_protection(true) == net::Error::none);
    CHECK(r.finish(net::Error::protection_failed).lock.phase == Phase::unconfirmed);
    CHECK(!r.t.memory.base && !r.t.core_calls);
    CHECK(r.c.request_protection(false) == net::Error::none);
    CHECK(!r.finish().protection && !r.t.memory.removals);
    r.t.memory.deny = false;
    CHECK(r.c.request_protection(true) == net::Error::none);
    const auto online = r.finish();
    CHECK(online.lock.online());
    r.launch();
    r.t.instance = 7;
    until([&] {
        auto s = r.c.snapshot();
        return s.lock.blocked() && !s.lock.hotspot_reserved && s.hotspot.session.stopped_confirmed;
    });
    auto lost = r.c.snapshot();
    CHECK(lost.tun && lost.tun->instance == 7 && !lost.sharing());
    CHECK(r.t.core_calls == 1 && !r.t.on && r.t.memory.base && !r.t.memory.removals);
    CHECK(r.t.lock->heartbeat(online.lock.generation, good).blocked());
    CHECK(r.c.request_hotspot(true) == net::Error::none);
    r.finish(net::Error::protection_required);
    CHECK(r.t.factories == 1);
}

void explicit_repair() {
    Rig r;
    CHECK(r.c.request_refresh() == net::Error::none);
    const auto before = r.finish();
    CHECK(!before.protection && before.lock.phase == Phase::off);
    r.t.memory.base = true; // Stale OFF must not be reported as successful recovery.
    CHECK(r.c.request_repair() == net::Error::none);
    const auto after = r.finish();
    CHECK(!after.protection && !r.t.memory.base && r.t.memory.removals == 1);
    CHECK(after.tun == before.tun && !r.t.core_calls);
    r.t.memory.fake_remove = true;
    r.t.memory.base = true;
    CHECK(r.c.request_repair() == net::Error::none);
    CHECK(r.finish(net::Error::protection_failed).lock.phase == Phase::unconfirmed);
}

void previously_armed() {
    Rig r;
    auto old = start(*r.t.lock);
    CHECK(r.t.lock->heartbeat(old.generation, good).online());
    CHECK(r.c.request_refresh() == net::Error::none);
    CHECK(r.finish().protection);
    r.launch();
    r.t.hold_stop = true;
    CHECK(r.c.request_tun(false) == net::Error::none);
    until([&] { return r.t.stops == 1; });
    r.t.lock->trip();
    CHECK(wait_blocked(*r.t.lock).blocked());
    r.t.hold_stop = false;
    auto s = r.finish();
    CHECK(!s.tun && s.protection && s.lock.blocked() && !r.t.memory.removals);
    CHECK(r.t.lock->heartbeat(old.generation, good).blocked());
}
} // namespace

int main() {
    try {
        stop_order(false);
        stop_order(true);
        delayed_start();
        failed_stop(false);
        failed_stop(true);
        changed_identity();
        runtime_failures();
        detect_external_changes();
        explicit_repair();
        previously_armed();
        std::cout << "Offline TUN, hotspot and network lock ordering passed\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "Controller test failed: " << e.what() << '\n';
        return 1;
    }
}
