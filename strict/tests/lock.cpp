#include <fc/strict_profile.h>

#include "fake_lock.h"

namespace {

void policy() {
    for (const auto* bad : {"", "*", "proxy.invalid", "0.0.0.0", "127.0.0.2", "169.254.1.2",
                            "224.0.0.8", "255.255.255.255", "1.2.3.4/24", "::", "::1", "fe80::1",
                            "fe80::1%1", "ff01::1", "::ffff:192.0.2.8", "2001:db8::1/128"}) {
        auto invalid = binding;
        invalid.first_hops.push_back({bad, 1080});
        CHECK(!compile(invalid).ok());
    }
    CHECK(!valid_peer({"192.0.2.8", 0}));
    CHECK(!valid_peer({std::string("192.0.2.8\0xyz", 13), 80}));
    for (const auto* bad : {L"", L"core.exe", LR"(C:\..\core.exe)", LR"(\\share\core.exe)",
                            LR"(C:\core.bin)", LR"(C:\core.exe:a.exe)", LR"(C:\*\core.exe)"}) {
        auto invalid = binding;
        invalid.core_path = bad;
        CHECK(!compile(invalid).ok());
    }
    auto invalid = binding;
    invalid.uplink_luid = 0;
    CHECK(!compile(invalid).ok());
    invalid.uplink_luid = invalid.tun_luid;
    CHECK(!compile(invalid).ok());
    invalid = binding;
    invalid.first_hops.resize(257, invalid.first_hops.front());
    CHECK(!compile(invalid).ok());
    invalid.first_hops.clear();
    CHECK(!compile(invalid).ok());

    auto p = binding;
    p.first_hops = {{"32.1.13.184", 80}, {"2001:db8::", 80}, {"2001:db8::0", 80}, {"32.1.13.184", 443}};
    const auto dual = compile(p);
    CHECK(dual.ok() && dual.value.permits.size() == 8 + 6 + 8);
    CHECK(std::ranges::count(dual.value.permits, Layer::packet, &Permit::layer) == 6);
    p.tun_luid = 0;
    const auto local = compile(p);
    CHECK(local.ok() && local.value.permits.size() == 8 + 8);
    CHECK(std::ranges::none_of(local.value.permits, [](auto r) { return r.match == Match::tunnel; }));
}

// Evaluate the policy intersections entirely in memory. Addresses include
// a sibling peer, a resolver and a non-peer sharing the same destination port.
void matrix(const Plan& plan, bool online) {
    using Address = std::array<std::uint8_t, 16>;
    const Address v4{192, 0, 2, 8}, v6{0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    CHECK(plan.core_path == binding.core_path);
    CHECK(std::ranges::none_of(plan.permits, [](auto r) {
        return r.layer == Layer::forward || (r.layer == Layer::accept && r.match != Match::loopback);
    }));
    CHECK(std::ranges::count(plan.permits, Match::loopback, &Permit::match) == (online ? 8 : 0));
    for (auto family : {Family::ipv4, Family::ipv6})
    for (auto luid : {24, 28, 99})
    for (bool core : {false, true})
    for (bool tcp : {false, true})
    for (auto address : {v4, v6, Address{203,0,113,53}, Address{192,0,2,9}})
    for (auto port : {53, 443, 1080, 8443}) {
        auto accepts = [&](Layer layer) {
            return std::ranges::any_of(plan.permits, [&](const auto& rule) {
                if (rule.layer != layer || rule.family != family || rule.luid != static_cast<unsigned>(luid))
                    return false;
                if (rule.match == Match::tunnel) return true;
                return rule.match == Match::peer && rule.address == address &&
                       (layer == Layer::packet || (tcp && rule.port == port)) &&
                       (layer != Layer::connect || core);
            });
        };
        const bool peer = family == Family::ipv4 ? address == v4 && port == 1080 : address == v6 && port == 8443;
        const bool expected = (luid == 28 && online) || (luid == 24 && core && tcp && peer);
        CHECK((accepts(Layer::connect) && accepts(Layer::transport) && accepts(Layer::packet)) == expected);
    }
}

void smart_direct() {
    auto p = binding;
    p.first_hops.resize(1);
    const auto strict = compile(p);
    CHECK(strict.ok() && !strict.value.allow_direct);
    CHECK(std::ranges::none_of(strict.value.permits, [](const auto& r) { return r.match == Match::direct; }));
    p.allow_direct = true;
    const auto plan = compile(p);
    CHECK(plan.ok() && plan.value.allow_direct && verified_links(plan.value).ok());
    CHECK(std::ranges::count(plan.value.permits, Match::direct, &Permit::match) == 13);
    const auto initial = handshake_plan(plan.value, 17892);
    CHECK(initial == handshake_plan(strict.value, 17892) && verified_links(initial).ok());
    for (const auto& peer : {ProxyEndpoint{"2001:db8::1", 443}, ProxyEndpoint{"192.0.2.11", 53},
                             ProxyEndpoint{"192.0.2.12", 853, Transport::udp}}) {
        auto bad = p;
        bad.first_hops.push_back(peer);
        CHECK(!compile(bad).ok());
    }
    for (auto layer : {Layer::connect, Layer::transport})
    for (auto protocol : {Transport::tcp, Transport::udp}) {
        std::vector<bool> ports(65536);
        for (const auto& r : plan.value.permits) {
            if (r.match != Match::direct) continue;
            CHECK(r.family == Family::ipv4 && r.luid == p.uplink_luid);
            CHECK(r.layer == Layer::connect || r.layer == Layer::transport || r.layer == Layer::packet);
            if (r.layer != layer || r.transport != protocol) continue;
            CHECK(r.port && r.last_port >= r.port);
            for (unsigned i = r.port; i <= r.last_port; ++i) ports[i] = true;
        }
        CHECK(!ports[0] && !ports[53] && !ports[853] && std::ranges::count(ports, true) == 65533);
    }
    auto altered = plan.value;
    altered.allow_direct = false;
    CHECK(!verified_links(altered).ok());
    altered = strict.value;
    altered.allow_direct = true;
    CHECK(!verified_links(altered).ok());
    altered = plan.value;
    auto rule = std::ranges::find(altered.permits, Match::direct, &Permit::match);
    CHECK(rule != altered.permits.end());
    ++rule->last_port;
    CHECK(!verified_links(altered).ok());
    altered = plan.value;
    altered.permits.pop_back();
    CHECK(!verified_links(altered).ok());
    const auto ap = with_hotspot(plan.value, {28, 42, 70, 71, "192.168.137.1", 24});
    CHECK(ap.ok() && verified_links(ap.value).ok());

    Memory m;
    NetworkLock lock(std::make_unique<Simulated>(m));
    p.tun_luid = 0;
    p.controller_port = 17892;
    p.create_tun = true;
    const auto connection = lock.begin(lock.arm().generation, p);
    CHECK(connection.tun_pending && m.read() == initial);
    CHECK(!lock.bind_tunnel(connection.generation, binding.tun_luid).tun_pending && m.read() == initial);
    CHECK(lock.heartbeat(connection.generation, good).online() && m.read() == plan.value);
    CHECK(lock.heartbeat(connection.generation, {}).blocked() && m.read().permits.empty() && m.base);
    CHECK(lock.disable(connection.generation).blocked() && m.base && !m.removals);
    CHECK(lock.disable().phase == Phase::off && !m.base && m.removals == 1);
}

void preflight() {
    struct Checked final : Simulated {
        using Simulated::Simulated;
        mutable int calls = 0;
        Status result;
        bool throws = false;
        Status preflight(const Policy& p) const override {
            ++calls;
            if (throws) throw std::runtime_error("platform check failed");
            if (!p.create_tun || p.tun_luid || !p.allow_direct || p.controller_port != 17892)
                return {Error::invalid_policy};
            return result;
        }
    };
    Memory m;
    auto backend = std::make_unique<Checked>(m);
    auto& checks_backend = *backend;
    NetworkLock lock(std::move(backend));
    auto p = binding;
    p.first_hops.resize(1);
    p.allow_direct = true;
    p.create_tun = true;
    p.controller_port = 17892;
    CHECK(lock.preflight(p).error == Error::invalid_policy && !checks_backend.calls);
    p.tun_luid = 0;
    m.fail_next_read = true;
    CHECK(lock.preflight(p).ok() && checks_backend.calls == 1);
    for (auto reason : {Error::access_denied, Error::app_identity, Error::interface_lost, Error::weak_host}) {
        checks_backend.result = {reason, 5};
        const auto status = lock.preflight(p);
        CHECK(status.error == reason && status.native_code == 5);
    }
    checks_backend.throws = true;
    CHECK(lock.preflight(p).error == Error::internal);
    CHECK(lock.snapshot().phase == Phase::unchecked && !lock.snapshot().generation);
    CHECK(!m.base && !m.closes && !m.installs && !m.removals && m.fail_next_read.exchange(false));

    // Rejecting a proposed replacement leaves the existing session alone.
    checks_backend.throws = false;
    checks_backend.result = {};
    const auto live = start(lock);
    CHECK(lock.heartbeat(live.generation, good).online());
    const auto plan = m.read();
    const int closes = m.closes;
    checks_backend.result = {Error::weak_host};
    CHECK(lock.preflight(p).error == Error::weak_host);
    CHECK(lock.snapshot().online() && lock.snapshot().generation == live.generation);
    CHECK(m.base && m.closes == closes && m.installs == 2 && !m.removals && m.read() == plan);
}

void lifecycle() {
    Memory mem;
    {
        NetworkLock lock(std::make_unique<Simulated>(mem));
        CHECK(lock.snapshot().phase == Phase::unchecked && !mem.base && !mem.closes);
        const auto off = lock.inspect();
        CHECK(off.phase == Phase::off);
        CHECK(lock.begin(off.generation, binding).reason.error == Error::not_armed && !mem.installs);
        const auto old = lock.trip();
        CHECK(old.blocked() && mem.base);
        CHECK(lock.trip().blocked());
        CHECK(lock.begin(old.generation, binding).reason.error == Error::stale && !mem.installs);
        auto first = start(lock);
        matrix(mem.read(), false);
        CHECK(lock.heartbeat(first.generation - 1, good).phase == Phase::connecting);
        CHECK(lock.heartbeat(first.generation, good).online());
        matrix(mem.read(), true);
        CHECK(lock.heartbeat(first.generation, good).online() && mem.installs == 2);
        CHECK(lock.trip().blocked() && mem.read().permits.empty() && mem.base);
        CHECK(lock.heartbeat(first.generation, good).blocked());
        auto next = start(lock);
        CHECK(lock.heartbeat(first.generation, {}).phase == Phase::connecting);
        CHECK(lock.heartbeat(next.generation, good).online());
    }
    CHECK(mem.base && mem.read().permits.empty() && !mem.removals);
    NetworkLock restarted(std::make_unique<Simulated>(mem));
    CHECK(restarted.inspect().blocked());
    CHECK(restarted.disable().phase == Phase::off && !mem.base && mem.removals == 1);
}

void control_channel() {
    constexpr std::uint16_t port = 41973;
    CHECK(!control_plan(binding.core_path, 0).ok());
    CHECK(!control_plan(L"core.exe", port).ok());
    CHECK(!control_plan(LR"(\\host\share\core.exe)", port).ok());
    CHECK(!control_plan(LR"(C:\dir\..\core.exe)", port).ok());
    CHECK(!verified_links({}).ok());
    const auto only = control_plan(binding.core_path, port);
    CHECK(only.ok() && only.value.permits.size() == 5 && !only.value.hotspot);
    const auto local = verified_links(only.value);
    CHECK(local.ok() && !local.value.tun_luid && !local.value.uplink_luid);
    const auto& rules = only.value.permits;
    const std::array<std::uint8_t, 16> loopback{127, 0, 0, 1};
    for (const auto& r : rules) {
        CHECK(r.family == Family::ipv4 && r.match == Match::control && r.transport == Transport::tcp);
        CHECK(r.address == loopback && !r.prefix && !r.luid && !r.destination_luid);
        CHECK(!r.source_index && !r.destination_index);
    }
    CHECK(rules[0].layer == Layer::connect && rules[0].port == port && !rules[0].local_port);
    CHECK(rules[1].layer == Layer::accept && rules[1].local_port == port && !rules[1].port);
    CHECK(rules[2].layer == Layer::transport && rules[2].port == port && !rules[2].local_port);
    CHECK(rules[3].layer == Layer::transport && rules[3].local_port == port && !rules[3].port);
    CHECK(rules[4].layer == Layer::packet && !rules[4].port && !rules[4].local_port);

    auto p = binding;
    p.controller_port = port;
    const auto full = compile(p);
    CHECK(full.ok() && full.value == compile(binding).value);
    const auto online = verified_links(full.value);
    CHECK(online.ok() && online.value.uplink_luid == p.uplink_luid && online.value.tun_luid == p.tun_luid);
    const auto peers = handshake_plan(full.value, 0);
    CHECK(verified_links(peers).ok() && peers.permits.size() == 6);
    CHECK(std::ranges::all_of(peers.permits, [](auto& r) { return r.match == Match::peer; }));
    auto combined = peers;
    combined.permits.insert(combined.permits.end(), rules.begin(), rules.end());
    CHECK(handshake_plan(full.value, port) == combined);
    const auto initial = verified_links(combined);
    CHECK(initial.ok() && initial.value.uplink_luid == p.uplink_luid && !initial.value.tun_luid);
    const HotspotPath ap{28, 42, 70, 71, "192.168.137.1", 24};
    const auto sharing = with_hotspot(full.value, ap);
    CHECK(sharing.ok() && verified_links(sharing.value).ok());

    // Individually well-formed permits are not enough. Verification requires
    // exactly the generated set, including both directions at the same port.
    const Plan* variants[] = {&only.value, &combined};
    for (const auto* original : variants) {
        auto reject = [&](auto mutate) {
            auto forged = *original;
            mutate(forged);
            CHECK(!verified_links(forged).ok());
        };
        reject([](auto& f) { f.core_path = L"relative.exe"; });
        reject([](auto& f) { f.permits.pop_back(); });
        reject([](auto& f) { f.permits.push_back(f.permits.back()); });
        reject([](auto& f) { f.permits.push_back({Layer::connect, Family::ipv4, Match::loopback}); });
        reject([](auto& f) { f.permits.back().address[3] = 2; });
        reject([](auto& f) { f.permits.back().family = Family::ipv6; });
        reject([](auto& f) { ++f.permits[f.permits.size() - 2].local_port; });
        reject([](auto& f) { f.permits[f.permits.size() - 4].transport = Transport::udp; });
        reject([&](auto& f) { f.hotspot = ap; });
        reject([&](auto& f) { f.permits.insert(f.permits.end(), rules.begin(), rules.end()); });
    }
    auto mixed = full.value;
    mixed.permits.insert(mixed.permits.end(), rules.begin(), rules.end());
    CHECK(!verified_links(mixed).ok());
    mixed = combined;
    mixed.permits.front().port = 1;
    CHECK(!verified_links(mixed).ok());

    Memory m;
    NetworkLock lock(std::make_unique<Simulated>(m));
    auto state = lock.begin(lock.arm().generation, p);
    CHECK(state.phase == Phase::connecting && m.read() == combined);
    CHECK(lock.heartbeat(state.generation, good).online() && m.read() == full.value);
    p.create_tun = true;
    p.tun_luid = 0;
    state = lock.begin(lock.arm().generation, p);
    CHECK(state.tun_pending && m.read() == combined);
    CHECK(!lock.bind_tunnel(state.generation, binding.tun_luid).tun_pending && m.read() == combined);
    CHECK(lock.heartbeat(state.generation, {}).blocked() && m.read().permits.empty());
    CHECK(m.base && !m.removals);

    // Preparing an ordinary core before explicit unlock is local only.
    auto prepare = [&] { return lock.begin_control(lock.snapshot().generation, p.core_path, port); };
    CHECK(lock.begin_control(lock.snapshot().generation, p.core_path, 0).blocked());
    CHECK(m.read().permits.empty());
    state = prepare();
    CHECK(state.phase == Phase::connecting && state.control_only && m.read() == only.value);
    CHECK(lock.heartbeat(state.generation, good).blocked() && m.read().permits.empty());
    state = prepare();
    CHECK(lock.trip().blocked());
    CHECK(lock.disable(state.generation).reason.error == Error::stale);
    CHECK(m.base && m.read().permits.empty() && !m.removals);
    m.fail_install = true;
    CHECK(prepare().blocked() && m.read().permits.empty());
    m.fail_install = false;
    state = prepare();
    CHECK(state.control_only && m.read() == only.value);
    CHECK(lock.disable(state.generation).phase == Phase::off);
    CHECK(!m.base && m.read().permits.empty() && m.removals == 1);
}

void unlock_failures() {
    // The watchdog cannot take the lock during a backend call. Check expiry
    // both before removal and after a removal that outlasts the proof.
    for (bool delay_close : {true, false}) {
        Memory m;
        NetworkLock lock(std::make_unique<Simulated>(m), 100ms);
        const auto prep = lock.begin_control(lock.arm().generation, binding.core_path, 50012);
        CHECK(prep.control_only);
        if (delay_close) m.close_delay_ms = 150;
        else m.remove_delay_ms = 150;
        const auto failed = lock.disable(prep.generation);
        CHECK(failed.blocked() && failed.reason.error == Error::stale);
        CHECK(m.base && m.read().permits.empty());
        CHECK(m.removals == (delay_close ? 0 : 1));
    }
    Memory m;
    NetworkLock lock(std::make_unique<Simulated>(m));
    const auto armed = lock.arm();
    CHECK(armed.blocked());
    m.fail_verify_once = true;
    auto failed = lock.disable(armed.generation);
    CHECK(failed.blocked() && failed.reason.error == Error::wfp_read);
    CHECK(failed.reason.native_code == 1 && m.base && m.removals == 1);
    CHECK(lock.disable(armed.generation).reason.error == Error::stale);
    CHECK(m.removals == 1);
    m.fake_remove = true;
    failed = lock.disable();
    CHECK(failed.blocked() && failed.reason.error == Error::verify_failed && m.base);
    m.fake_remove = false;
    // Even when the restored block cannot be read back, keep retrying a
    // block, never an unlock.
    m.fail_read = true;
    failed = lock.disable();
    CHECK(failed.phase == Phase::unconfirmed && failed.enforcement.error == Error::wfp_read && m.base);
    m.fail_read = false;
    CHECK(lock.inspect().blocked() && m.removals == 3);
    CHECK(lock.disable().phase == Phase::off && !m.base);

    for (bool inspect_first : {false, true}) {
        Memory ordinary;
        NetworkLock inactive(std::make_unique<Simulated>(ordinary));
        if (inspect_first) CHECK(inactive.inspect().phase == Phase::off);
        ordinary.fail_verify_once = true;
        CHECK(inactive.disable().phase == Phase::unconfirmed && !ordinary.base);
        CHECK(inactive.inspect().phase == Phase::off && !ordinary.base);
        ordinary.fail_close = true;
        CHECK(inactive.disable().phase == Phase::unconfirmed);
        ordinary.fail_close = false;
        CHECK(inactive.inspect().phase == Phase::off && !ordinary.base);
        ordinary.deny = true;
        CHECK(inactive.arm().phase == Phase::unconfirmed);
        ordinary.deny = false;
        ordinary.fail_verify_once = true;
        CHECK(inactive.disable().phase == Phase::unconfirmed && !ordinary.base);
        CHECK(inactive.inspect().phase == Phase::off && !ordinary.base);
    }
}

void fail_closed() {
    Memory m;
    NetworkLock lock(std::make_unique<Simulated>(m));
    for (const auto bad : {Health{false,true,true,true}, Health{true,false,true,true},
                           Health{true,true,false,true}, Health{true,true,true,false}}) {
        const auto connection = start(lock);
        CHECK(lock.heartbeat(connection.generation, good).online());
        auto blocked = lock.heartbeat(connection.generation, bad);
        CHECK(blocked.blocked() && blocked.reason.error == Error::proxy_failed);
        CHECK(m.base && m.read().permits.empty() && !m.removals);
        CHECK(lock.heartbeat(connection.generation, good).blocked());
    }
    auto state = start(lock);
    m.lose_link = true;
    CHECK(lock.heartbeat(state.generation, good).reason.error == Error::interface_lost);
    m.lose_link = false;
    CHECK(lock.snapshot().blocked() && m.read().permits.empty());
    state = start(lock);
    m.base = false;
    CHECK(lock.heartbeat(state.generation, good).reason.error == Error::verify_failed);
    CHECK(lock.snapshot().blocked() && m.base && m.read().permits.empty());

    CHECK(lock.begin(lock.snapshot().generation, {}).reason.error == Error::invalid_policy);
    m.fail_install = true;
    CHECK(lock.begin(lock.snapshot().generation, binding).reason.error == Error::wfp_write);
    CHECK(lock.snapshot().blocked() && m.read().permits.empty());
    m.fail_install = false;
    state = start(lock);
    m.throw_install = true;
    CHECK(lock.heartbeat(state.generation, good).reason.error == Error::internal);
    m.throw_install = false;
    CHECK(lock.snapshot().blocked() && m.read().permits.empty());
    m.fail_remove = true;
    CHECK(lock.disable().phase == Phase::unconfirmed && m.base);
    m.fail_remove = false;
    CHECK(lock.disable().phase == Phase::off);
    m.deny = true;
    const auto failed = lock.arm();
    CHECK(!failed.blocked() && failed.phase == Phase::unconfirmed);
    CHECK(failed.enforcement.error == Error::access_denied && failed.enforcement.native_code == 5);
    m.deny = false;
    m.fake_install = true;
    CHECK(lock.arm().enforcement.error == Error::verify_failed && !lock.snapshot().blocked());
    m.fake_install = false;
    m.fail_read = true;
    CHECK(lock.arm().enforcement.error == Error::wfp_read && !lock.snapshot().blocked());
    m.fail_read = false;
    CHECK(lock.inspect().blocked());
}

void watchdog() {
    Memory m;
    NetworkLock lock(std::make_unique<Simulated>(m), 150ms);
    for (bool healthy : {false, true}) {
        const auto first = start(lock);
        if (healthy) CHECK(lock.heartbeat(first.generation, good).online());
        auto stopped = wait_blocked(lock);
        CHECK(stopped.blocked() && stopped.reason.error == Error::stale);
        CHECK(m.base && m.read().permits.empty());
    }
    start(lock);
    m.fail_close = true;
    const auto failed = lock.trip();
    CHECK(failed.phase == Phase::unconfirmed && !failed.blocked() && !failed.online());
    CHECK(failed.enforcement.error == Error::wfp_remove && !m.removals);
    m.fail_close = false;
    CHECK(wait_blocked(lock).blocked() && m.read().permits.empty() && !m.removals);
}

void profiles() {
    Memory m;
    NetworkLock lock(std::make_unique<Simulated>(m));
    fc::mihomo::Profile p;
    p.nodes = {{"n", "Proxy", "socks5", "192.0.2.8", 1080}};
    p.groups = {{"g", "Fallback", "fallback", {"n", "@direct"}, "https://test.invalid", 60}};
    p.rules = {{"DOMAIN", "test.invalid", "g"}, {"MATCH", "", "@direct"}};
    p.dns = {"https://203.0.113.53/dns-query"};
    auto ready = arm_profile(lock, p, binding);
    CHECK(ready.ready() && ready.config.first_hops.size() == 1);
    CHECK(m.read().permits.size() == 3);
    CHECK(ready.config.yaml.find("DIRECT") == std::string::npos);
    CHECK(lock.heartbeat(ready.state.generation, good).online());
    auto controlled = binding;
    controlled.controller_port = 49153;
    auto probing = arm_profile(lock, p, controlled);
    CHECK(probing.ready() && probing.config.probe_target == "Proxy");
    CHECK(m.read().permits.size() == 8 && m.read().permits[3].port == controlled.controller_port);
    CHECK(verified_links(m.read()).ok());
    CHECK(lock.heartbeat(probing.state.generation, good).online());
    p.nodes[0].server = "192.0.2.9";
    auto denied = arm_profile(lock, p, binding);
    CHECK(!denied.ready() && !denied.config.error.empty() && denied.state.blocked());
    CHECK(m.read().permits.empty() && m.base && !m.removals);
    CHECK(lock.heartbeat(ready.state.generation, good).blocked());
    p.nodes[0].server = "192.0.2.8";
    Policy invalid = binding;
    invalid.core_path.clear();
    auto bad = arm_profile(lock, p, invalid);
    CHECK(!bad.ready() && bad.config.yaml.empty() && bad.state.blocked());
}
} // namespace

int main() {
    try {
        policy();
        smart_direct();
        preflight();
        lifecycle();
        control_channel();
        unlock_failures();
        fail_closed();
        watchdog();
        profiles();
        std::cout << checks << " offline network lock checks passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Network lock test failed: " << error.what() << '\n';
        return 1;
    }
}
