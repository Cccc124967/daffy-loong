#include <fc/strict_hotspot.h>
#include <fc/strict_profile.h>
#include <fc/hotspot_preview.h>
#include "fake_lock.h"

namespace {
namespace hs = fc::hotspot;
const HotspotPath path{28, 29, 4, 5, "192.168.42.1", 24};
const hs::ForwardPath verified{28, 29, 4, 5, "192.168.42.1", 24};

void transport_policy() {
    auto p = binding;
    p.first_hops = {{"192.0.2.8", 443, Transport::udp}, {"192.0.2.8", 443, Transport::udp},
                    {"2001:db8::1", 443, Transport::tcp}, {"2001:db8::1", 443, Transport::udp}};
    auto policy = compile(p);
    CHECK(policy.ok());
    const auto& rules = policy.value.permits;
    CHECK(std::ranges::count(rules, Match::peer, &Permit::match) == 8);
    for (auto layer : {Layer::connect, Layer::transport})
    for (auto family : {Family::ipv4, Family::ipv6})
    for (auto protocol : {Transport::tcp, Transport::udp})
    for (auto port : {53, 80, 443, 8443}) {
        const auto found = std::ranges::count_if(rules, [&](const auto& r) {
            return r.layer == layer && r.family == family && r.match == Match::peer &&
                   r.transport == protocol && r.port == port && r.luid == 24;
        });
        CHECK(found == (port == 443 && (family == Family::ipv6 || protocol == Transport::udp) ? 1 : 0));
    }
    p.first_hops.back().transport = static_cast<Transport>(0);
    CHECK(!compile(p).ok());
}

void forwarding() {
    const auto host = compile(binding);
    CHECK(host.ok());
    const auto result = with_hotspot(host.value, path);
    CHECK(result.ok() && result.value.hotspot == path);
    CHECK(!with_hotspot(result.value, path).ok());
    const auto& rules = result.value.permits;
    CHECK(std::ranges::count(rules, Layer::forward, &Permit::layer) == 2);
    for (auto family : {Family::ipv4, Family::ipv6})
    for (auto in : {24u, 28u, 29u, 99u})
    for (auto out : {24u, 28u, 29u, 99u})
    for (auto src : {4u, 5u, 6u})
    for (auto dst : {4u, 5u, 6u}) {
        const bool forward = in == 29 && src == 5 && out == 28 && dst == 4;
        const bool back = in == 28 && src == 4 && out == 29 && dst == 5;
        const auto actual = std::ranges::any_of(rules, [&](const auto& r) {
            return r.layer == Layer::forward && family == r.family && in == r.luid &&
                   out == r.destination_luid && src == r.source_index && dst == r.destination_index;
        });
        CHECK(actual == (family == Family::ipv4 && (forward || back)));
    }
    CHECK(std::ranges::count(rules, Match::service, &Permit::match) == 14);
    for (const auto& r : rules) {
        if (r.match != Match::service) continue;
        CHECK(r.family == Family::ipv4 && r.luid == path.private_luid);
        if (r.prefix == 32) {
            CHECK(r.address[0] == (r.layer == Layer::accept ? 0 : 255));
            CHECK(r.local_port == 67 || r.layer == Layer::packet);
        } else {
            CHECK(r.prefix == 24 && r.address[0] == 192 && r.address[1] == 168 &&
                  r.address[2] == 42 && r.address[3] == 0);
        }
        if (r.layer != Layer::packet)
            CHECK((r.local_port == 53 && !r.port) ||
                  (r.local_port == 67 && r.port == 68 && r.transport == Transport::udp));
    }
    auto local = binding;
    local.tun_luid = 0;
    CHECK(!with_hotspot(compile(local).value, path).ok());
    auto reject = [&](auto change) {
        auto bad = path;
        change(bad);
        CHECK(!with_hotspot(host.value, bad).ok());
    };
    reject([](auto& p) { p.private_luid = 24; });
    reject([](auto& p) { p.private_luid = p.tun_luid; });
    reject([](auto& p) { p.private_index = p.tun_index; });
    reject([](auto& p) { p.tun_luid = 27; });
    reject([](auto& p) { p.tun_index = 0; });
    reject([](auto& p) { p.prefix = 31; });
    reject([](auto& p) { p.prefix = 8; });
    for (auto ip : {"0.0.0.0", "203.0.113.1", "192.168.42.0", "192.168.42.255", "::1", "ap.invalid"})
        reject([&](auto& p) { p.gateway = ip; });
    CHECK(private_subnet(0xac100000, 12) && !private_subnet(0xac100000, 11));
    CHECK(private_subnet(0x0a000000, 8) && !private_subnet(0xc0a80000, 8));
}

using Control = std::shared_ptr<NetworkLock>;
auto attach(const Control& lock) {
    auto state = start(*lock);
    auto guard = make_hotspot_guard(lock, state.generation);
    CHECK(!guard->reserve(28)); // handshake
    CHECK(lock->heartbeat(state.generation, good).online());
    CHECK(!guard->reserve(24));
    CHECK(guard->reserve(28));
    CHECK(lock->snapshot().hotspot_reserved && !lock->snapshot().hotspot_allowed);
    CHECK(!make_hotspot_guard(lock, state.generation)->reserve(28));
    CHECK(!guard->reserve(28));
    CHECK(lock->disable().reason.error == Error::hotspot_busy);
    return guard;
}

void lifecycle() {
    Memory data;
    auto lock = std::make_shared<NetworkLock>(std::make_unique<Simulated>(data));
    CHECK(!make_hotspot_guard(nullptr, 0)->reserve(28));
    auto guard = attach(lock);
    CHECK(!data.read().hotspot && guard->allow(verified));
    CHECK(lock->snapshot().hotspot_allowed && data.read().hotspot == path);
    auto installs = data.installs.load();
    CHECK(guard->allow(verified) && data.installs == installs);
    CHECK(lock->disable().reason.error == Error::hotspot_busy && data.base && !data.removals);
    guard->revoke();
    CHECK(!data.read().hotspot && lock->snapshot().online() && !guard->allow(verified));
    CHECK(lock->disable().reason.error == Error::hotspot_busy);
    guard->release();
    CHECK(!lock->snapshot().hotspot_reserved && lock->snapshot().online());
    CHECK(guard->reserve(28) && guard->allow(verified));
    auto altered = verified;
    altered.private_index++;
    CHECK(!guard->allow(altered) && lock->snapshot().blocked() && data.read().permits.empty());
    CHECK(lock->begin(lock->snapshot().generation, binding).reason.error == Error::hotspot_busy);
    guard->release();
    auto other = attach(lock);
    CHECK(!guard->reserve(28));
    CHECK(other->allow(verified));
    data.fail_install = true;
    other->revoke();
    CHECK(lock->snapshot().blocked() && data.read().permits.empty());
    other->release();
    data.fail_install = false;
    auto failed = attach(lock);
    data.throw_install = true;
    CHECK(!failed->allow(verified) && lock->snapshot().blocked() && data.read().permits.empty());
    failed->release();
    data.throw_install = false;
    auto abandoned = attach(lock);
    CHECK(abandoned->allow(verified));
    abandoned.reset();
    CHECK(!data.read().hotspot && lock->disable().reason.error == Error::hotspot_busy);
    CHECK(data.base && !data.removals);
}

void independent_watchdogs() {
    for (bool ap_alive : {true, false}) {
        Memory data;
        auto lock = std::make_shared<NetworkLock>(std::make_unique<Simulated>(data), 250ms);
        auto guard = attach(lock);
        CHECK(guard->allow(verified));
        const auto generation = lock->snapshot().generation;
        for (int n = 0; n < 24 && lock->snapshot().online(); ++n) {
            std::this_thread::sleep_for(25ms);
            if (ap_alive) guard->allow(verified);
            else lock->heartbeat(generation, good);
        }
        const auto state = wait_blocked(*lock);
        CHECK(state.blocked() && state.reason.error == Error::stale);
        CHECK(!state.hotspot_allowed && state.hotspot_reserved && data.read().permits.empty());
        CHECK(!guard->allow(verified) && lock->heartbeat(generation, good).blocked());
        guard->release();
    }
}

template<class Predicate> void wait_until(Predicate ready) {
    const auto limit = std::chrono::steady_clock::now() + 4s;
    while (!ready() && std::chrono::steady_clock::now() < limit) std::this_thread::sleep_for(10ms);
    CHECK(ready());
}

// Real monitor and service threads, synthetic radio / ICS and in-memory firewall.
void late_binding() {
    Memory data;
    auto lock = std::make_shared<NetworkLock>(std::make_unique<Simulated>(data));
    auto policy = binding;
    policy.create_tun = true;
    CHECK(!compile(policy).ok());
    policy.tun_luid = 0;
    auto prepare = [&] {
        auto hand = lock->begin(lock->arm().generation, policy);
        CHECK(hand.phase == Phase::connecting && hand.tun_pending);
        CHECK(!make_hotspot_guard(lock, hand.generation)->reserve(28));
        return hand.generation;
    };
    auto old = prepare();
    CHECK(lock->heartbeat(old, good).blocked());
    auto current = prepare();
    CHECK(lock->bind_tunnel(old, 28).reason.error == Error::stale && lock->snapshot().tun_pending);
    CHECK(lock->bind_tunnel(current, policy.uplink_luid).blocked());
    current = prepare();
    CHECK(lock->bind_tunnel(current, 0).blocked());
    current = prepare();
    CHECK(!lock->bind_tunnel(current, 28).tun_pending);
    CHECK(lock->bind_tunnel(current, 29).blocked());
    CHECK(data.read().permits.empty() && data.base);
}

void integrated_service() {
    Memory data;
    auto lock = std::make_shared<NetworkLock>(std::make_unique<Simulated>(data));
    Policy p{binding.core_path, 1001, 0, {{"192.0.2.65", 443, Transport::udp}}, true};
    fc::mihomo::Profile profile;
    profile.nodes = {{"quic", "UDP peer", "hysteria2", "node.invalid", 443}};
    profile.rules = {{"DOMAIN-SUFFIX", "lan", "@direct"}, {"MATCH", "", "quic"}};
    profile.dns = {"https://203.0.113.53/dns-query"};
    RuntimeNode entry;
    entry.protocol = "hysteria2";
    entry.server = "node.invalid";
    entry.port = 443;
    entry.password = "offline-example";
    entry.pinned_ip = "192.0.2.65";
    auto ready = arm_profile(*lock, profile, p, {{"quic", entry}});
    CHECK(ready.ready() && !ready.config.application_udp && ready.config.first_hops == p.first_hops);
    CHECK(ready.config.yaml.find("DIRECT") == std::string::npos);
    CHECK(ready.config.yaml.find("\ntun:\n  enable: true\n") != std::string::npos);
    CHECK(ready.state.tun_pending && !lock->bind_tunnel(ready.state.generation, 1002).tun_pending);
    CHECK(std::ranges::all_of(data.read().permits, [](auto& r) {
        return r.match == Match::peer && (r.layer == Layer::packet || r.transport == Transport::udp);
    }));
    const auto hand = ready.state;
    CHECK(lock->heartbeat(hand.generation, good).online());
    auto controls = std::make_shared<hs::preview::Controls>();
    auto service = hs::preview::make_service(controls, make_hotspot_guard(lock, hand.generation));
    CHECK(service->request_start({hs::preview::tunnel, {}}).ok());
    wait_until([&] { return service->snapshot().session.active(); });
    auto permitted = data.read();
    CHECK(lock->snapshot().hotspot_allowed && permitted.hotspot && permitted.hotspot->private_luid == 1003);
    CHECK(lock->disable().reason.error == Error::hotspot_busy);
    CHECK(lock->heartbeat(hand.generation, {}).blocked());
    // Revocation already finished, independent of the next radio poll.
    CHECK(!lock->snapshot().hotspot_allowed && data.read().permits.empty() && data.base);
    wait_until([&] { return service->snapshot().session.phase == hs::Phase::idle; });
    CHECK(service->snapshot().session.status.error == hs::Error::forwarding_denied);
    CHECK(!lock->snapshot().hotspot_reserved && lock->snapshot().blocked());
    CHECK(service->request_start({hs::preview::tunnel, {}}).ok());
    wait_until([&] { return service->snapshot().pending == hs::Operation::none; });
    CHECK(!service->snapshot().session.active() && data.read().permits.empty());
    CHECK(lock->disable().phase == Phase::off && !data.base);
}
} // namespace

int main() {
    try {
        transport_policy();
        forwarding();
        lifecycle();
        independent_watchdogs();
        late_binding();
        integrated_service();
        std::cout << checks << " offline strict hotspot checks passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Strict hotspot test failed: " << error.what() << '\n';
        return 1;
    }
}
