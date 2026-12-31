#include <fc/core_conflicts.h>

#include <algorithm>
#include <iostream>
#include <string>
#include <vector>

using namespace fc::core::conflict;

namespace {
using enum Protocol;
using enum Level;
using enum Issue;

#define CHECK(...) do { if (!(__VA_ARGS__)) { \
    std::cerr << "conflicts.cpp:" << __LINE__ << " failed\n"; return false; \
} } while (false)

constexpr std::uint16_t mixed = 7890, control = 9090;
constexpr std::uint32_t owner = 42;

Target target() {
    Target t;
    t.mixed_port = mixed;
    t.controller_port = control;
    t.bind_address = "*";
    return t;
}

Observation observed() {
    Observation o;
    o.tcp_known = o.udp_known = o.proxy_known = true;
    o.routes.known = o.routes.dns_known = true;
    return o;
}

Observation listening() {
    auto o = observed();
    o.bindings = {
        {tcp, {"127.0.0.1", control}, owner, "core.exe"},
        {tcp, {"127.0.0.1", mixed}, owner, "core.exe"},
        {udp, {"::ffff:7f00:1", mixed}, owner, "core.exe"}
    };
    return o;
}

bool has(const Report& report, Issue issue, Level level, const Binding& binding = {}) {
    return std::ranges::find(report.findings, Finding{issue, level, binding}) != report.findings.end();
}

bool validation() {
    auto t = target();
    const auto o = observed();
    CHECK(analyze(t, o) == Report{});
    CHECK(points_to_listener(t, "LOCALHOST.", mixed, tcp));
    CHECK(points_to_listener(t, "::ffff:7f00:1", mixed, udp));
    CHECK(points_to_listener(t, "127.0.0.1", control, tcp));
    CHECK(!points_to_listener(t, "127.0.0.1", control, udp));
    CHECK(!points_to_listener(t, "127.0.0.2", mixed, tcp));
    CHECK(!points_to_listener(t, "host.invalid", mixed, tcp));
    t.allow_lan = true;
    CHECK(!points_to_listener(t, "192.0.2.10", mixed, tcp));
    CHECK(points_to_listener(t, "::1", mixed, tcp));
    t.allow_lan = false;
    t.protection = true;
    CHECK(analyze(t, o) == Report{});
    const auto invalid = [&](const Target& value) {
        const auto report = analyze(value, o);
        return report.decision == Decision::block && has(report, invalid_target, blocked);
    };
    t.mixed_port = 0;
    CHECK(invalid(t));
    t = target();
    t.controller_port = 0;
    CHECK(invalid(t));
    t.controller_port = mixed;
    CHECK(invalid(t));
    t = target();
    t.running = true;
    CHECK(invalid(t));
    t.own_pid = owner;
    t.after_stop = true;
    CHECK(invalid(t));
    t = target();
    t.allow_lan = true;
    for (const auto* bad : {"", "localhost", "name.invalid", "::1", "[127.0.0.1]",
                            "127.0.0.1%zone", "[fe80::1%7]", "[::1", "127.0.0.1:7890"}) {
        t.bind_address = bad;
        CHECK(invalid(t));
    }
    using namespace std::string_literals;
    t.bind_address = "127.0.0.1\0.invalid"s;
    CHECK(invalid(t));
    return true;
}

bool collisions() {
    auto t = target();
    auto o = observed();
    for (const auto protocol : {tcp, udp}) {
        for (const auto* address : {"127.0.0.1", "0.0.0.0", "::", "::ffff:127.0.0.1",
                                    "::ffff:7f00:1", "unrecognized"}) {
            // Unknown PID 0 must not match an unset owner.
            const Binding item{protocol, {address, mixed}, 0, {}};
            o.bindings = {item};
            const auto report = analyze(t, o);
            CHECK(report.decision == Decision::block && has(report, mixed_busy, blocked, item));
            CHECK(report.suggested_mixed && !report.suggested_controller);
        }
    }
    o.bindings = {{tcp, {"127.0.0.2", mixed}}, {udp, {"::1", mixed}},
                  {tcp, {"192.0.2.8", control}}, {udp, {"127.0.0.1", control}}};
    CHECK(analyze(t, o) == Report{});
    t.allow_lan = true;
    auto report = analyze(t, o);
    CHECK(report.findings.size() == 2);
    CHECK(has(report, mixed_busy, blocked, o.bindings[0]));
    CHECK(has(report, mixed_busy, blocked, o.bindings[1]));
    t.bind_address = "0.0.0.0";
    CHECK(analyze(t, o).findings.size() == 1);
    t.bind_address = "[::1]";
    report = analyze(t, o);
    CHECK(report.findings.size() == 1 && has(report, mixed_busy, blocked, o.bindings[1]));
    t.bind_address = "[::]";
    CHECK(analyze(t, o).findings.size() == 2);
    // Strict mode always binds the mixed port to IPv4 loopback.
    t.protection = true;
    CHECK(analyze(t, o) == Report{});
    o.bindings = {{tcp, {"::", control}, 123, "other.exe"}};
    report = analyze(t, o);
    CHECK(has(report, controller_busy, blocked, o.bindings.front()));
    CHECK(report.suggested_controller && !report.suggested_mixed);
    return true;
}

bool managed_lan() {
    auto t = target();
    t.allow_lan = t.lan_tcp_only = t.running = true;
    t.own_pid = owner;
    t.bind_address = "192.168.1.8";
    auto o = listening();
    o.bindings.pop_back();
    CHECK(analyze(t, o).decision == Decision::block); // LAN socket absent
    o.bindings.push_back({tcp, {"192.168.1.8", mixed}, owner});
    CHECK(analyze(t, o) == Report{});
    CHECK(points_to_listener(t, "127.0.0.1", mixed, tcp));
    CHECK(points_to_listener(t, "192.168.1.8", mixed, tcp));
    CHECK(!points_to_listener(t, "192.168.1.8", mixed, udp));
    CHECK(!points_to_listener(t, "192.168.1.8", control, tcp));
    o.bindings[1].pid = 900;
    CHECK(analyze(t, o).decision == Decision::block);
    o.bindings[1].pid = owner;
    o.bindings[0].local.address = "0.0.0.0";
    CHECK(analyze(t, o).decision == Decision::block);
    o.bindings[0].local.address = "127.0.0.1";
    o.bindings.back().local.address = "fd00::7";
    t.bind_address = "[fd00::7]";
    CHECK(analyze(t, o) == Report{});
    o.bindings.erase(o.bindings.begin() + 1);
    CHECK(analyze(t, o).decision == Decision::block); // local endpoint absent
    t.bind_address = "*";
    for (const auto* all : {"::", "0.0.0.0"}) {
        o.bindings.back().local.address = all;
        CHECK(analyze(t, o) == Report{});
        o.bindings.push_back({udp, {all, mixed}, owner});
        CHECK(has(analyze(t, o), unexpected_bind, blocked, o.bindings.back()));
        o.bindings.pop_back();
    }
    t.protection = true;
    CHECK(analyze(t, o).decision == Decision::block);
    return true;
}

bool suggestions() {
    auto t = target();
    t.mixed_port = 49151;
    t.controller_port = 1024;
    auto o = observed();
    o.bindings = {{tcp, {"127.0.0.1", 49151}}, {tcp, {"127.0.0.1", 1024}},
                  {udp, {"192.0.2.1", 1025}}, {tcp, {"::1", 1026}}};
    o.proxy.manual = true;
    o.proxy.local = {{"localhost", 1027}};
    const auto report = analyze(t, o);
    CHECK(report.decision == Decision::block);
    CHECK(report.suggested_mixed == 1028 && report.suggested_controller == 1029);
    o.udp_known = false;
    const auto partial = analyze(t, o);
    CHECK(!partial.suggested_mixed && !partial.suggested_controller && has(partial, udp_unknown, blocked));
    o = observed();
    t.mixed_port = 65535;
    t.controller_port = 80;
    o.bindings = {{udp, {"::", 65535}}, {tcp, {"::", 80}}};
    const auto outside = analyze(t, o);
    CHECK(outside.suggested_mixed == 7890 && outside.suggested_controller == 7891);

    // Exhaust all candidates using synthetic records outside the target ports.
    o.bindings.reserve(49152);
    for (unsigned port = 1024; port < 49152; ++port)
        o.bindings.push_back({udp, {"127.0.0.1", static_cast<std::uint16_t>(port)}});
    const auto exhausted = analyze(t, o);
    CHECK(exhausted.decision == Decision::block);
    CHECK(!exhausted.suggested_mixed && !exhausted.suggested_controller);
    return true;
}

bool ownership() {
    auto t = target();
    t.own_pid = owner;
    t.running = true;
    auto o = listening();
    CHECK(analyze(t, o) == Report{});
    // Process names do not establish ownership.
    o.bindings[1].pid = owner + 1;
    auto report = analyze(t, o);
    CHECK(has(report, mixed_busy, blocked, o.bindings[1]));
    CHECK(has(report, listener_missing, blocked, {tcp, {"127.0.0.1", mixed}}));
    o = listening();
    o.bindings[0].local.address = "0.0.0.0";
    report = analyze(t, o);
    CHECK(has(report, unexpected_bind, blocked, o.bindings[0]));
    CHECK(has(report, listener_missing, blocked, {tcp, {"127.0.0.1", control}}));
    o = listening();
    o.bindings.pop_back();
    report = analyze(t, o);
    CHECK(has(report, listener_missing, blocked, {udp, {"127.0.0.1", mixed}}));
    o.udp_known = false;
    report = analyze(t, o);
    CHECK(report.findings.size() == 1 && has(report, udp_unknown, blocked));
    o.bindings.clear();
    o.tcp_known = false;
    report = analyze(t, o);
    CHECK(report.findings.size() == 2 && has(report, tcp_unknown, blocked));

    o = listening();
    t.allow_lan = true;
    o.bindings[1].local.address = "0.0.0.0";
    o.bindings[2].local.address = "::";
    CHECK(analyze(t, o) == Report{});
    t.bind_address = "0.0.0.0";
    CHECK(analyze(t, o) == Report{});
    t.protection = true;
    report = analyze(t, o);
    CHECK(has(report, unexpected_bind, blocked, o.bindings[1]));
    CHECK(has(report, unexpected_bind, blocked, o.bindings[2]));
    return true;
}

bool proxies() {
    auto t = target();
    auto o = observed();
    o.proxy.autodetect = true;
    auto report = analyze(t, o);
    CHECK(report.decision == Decision::clear && has(report, autodetect, notice));
    o.proxy.manual = o.proxy.remote = o.proxy.pac = true;
    for (const bool strict : {false, true}) {
        t.protection = strict;
        const auto level = strict ? blocked : warning;
        const auto decision = strict ? Decision::block : Decision::confirm;
        report = analyze(t, o);
        CHECK(report.decision == decision && has(report, proxy_remote, level));
        CHECK(has(report, pac, level) && has(report, autodetect, notice));
        auto unknown = o;
        unknown.proxy_known = false;
        report = analyze(t, unknown);
        CHECK(report.decision == decision && report.findings.size() == 1 && has(report, proxy_unknown, level));
        auto bad = observed();
        bad.proxy.manual = true;
        CHECK(has(analyze(t, bad), proxy_malformed, level));
        bad.proxy.malformed = true;
        CHECK(has(analyze(t, bad), proxy_malformed, level));
    }
    t.protection = false;
    o = observed();
    o.proxy.manual = true;
    o.proxy.local = {{"127.0.0.1", mixed}, {"localhost", mixed}};
    CHECK(analyze(t, o) == Report{});
    o.proxy.local = {{"::1", mixed}};
    report = analyze(t, o);
    CHECK(has(report, proxy_stale, warning, {tcp, {"::1", mixed}}));
    o.proxy.local = {{"localhost", control}};
    report = analyze(t, o);
    CHECK(report.decision == Decision::block && has(report, proxy_controller, blocked, {tcp, {"localhost", control}}));
    o.proxy.local = {{"localhost", 1080}};
    o.bindings = {{udp, {"::", 1080}}, {tcp, {"192.0.2.20", 1080}}};
    CHECK(has(analyze(t, o), proxy_stale, warning, {tcp, {"localhost", 1080}}));
    o.tcp_known = false;
    report = analyze(t, o);
    CHECK(report.findings.size() == 1 && has(report, tcp_unknown, blocked));
    o.tcp_known = true;
    o.bindings.push_back({tcp, {"::1", 1080}, 100, "proxy.exe"});
    report = analyze(t, o);
    CHECK(report.decision == Decision::confirm && has(report, proxy_local, warning, o.bindings.back()));
    t.protection = true;
    CHECK(has(analyze(t, o), proxy_local, blocked, o.bindings.back()));
    return true;
}

bool routing() {
    auto t = target();
    t.uplink_luid = 77;
    auto o = observed();
    auto& routes = o.routes;
    routes.ambiguous = routes.foreign_tun = routes.uplink_mismatch = true;
    routes.local_dns = routes.tunnel_dns = routes.own_tun_missing = true;
    for (const bool strict : {false, true}) {
        t.protection = strict;
        const auto level = strict ? blocked : warning;
        const auto decision = strict ? Decision::block : Decision::confirm;
        const auto report = analyze(t, o);
        CHECK(report.decision == decision && report.findings.size() == 5);
        for (const auto issue : {foreign_tun, competing_route, uplink_mismatch, local_dns, tunnel_dns})
            CHECK(has(report, issue, level));
        auto unknown = observed();
        unknown.routes = {};
        const auto partial = analyze(t, unknown);
        CHECK(partial.decision == decision && has(partial, routes_unknown, level) && has(partial, dns_unknown, level));
    }
    t.protection = false;
    t.uplink_luid = 0;
    t.running = true;
    t.own_pid = owner;
    o.bindings = listening().bindings;
    auto live = analyze(t, o);
    CHECK(live.decision == Decision::warn && live.findings.size() == 4);
    t.tun = true;
    t.own_tun_luid = 88;
    live = analyze(t, o);
    CHECK(live.decision == Decision::block && has(live, own_tun_missing, blocked));
    return true;
}

bool restart_and_stop() {
    auto t = target();
    t.own_pid = owner;
    auto o = listening();
    o.proxy.manual = true;
    o.proxy.local = {{"127.0.0.1", mixed}};
    // An explicit replacement releases the old child's sockets. Changing
    // the mixed port still leaves a proxy pointing to the old listener.
    CHECK(analyze(t, o) == Report{});
    t.mixed_port = 7891;
    auto report = analyze(t, o);
    CHECK(report.decision == Decision::confirm && report.findings.size() == 1);
    CHECK(has(report, proxy_stale, warning, {tcp, {"127.0.0.1", mixed}}));
    t.mixed_port = mixed;
    t.running = true;
    CHECK(analyze(t, o) == Report{});
    t.running = false;
    t.after_stop = t.protection = true;
    o.routes = {};
    o.routes.foreign_tun = true;
    // A PID retained for display no longer proves ownership after stop.
    report = analyze(t, o);
    CHECK(report.decision == Decision::warn && report.findings.size() == 4);
    CHECK(has(report, controller_busy, warning, o.bindings[0]));
    CHECK(has(report, mixed_busy, warning, o.bindings[1]));
    CHECK(has(report, mixed_busy, warning, o.bindings[2]));
    CHECK(has(report, proxy_local, warning, o.bindings[1]));
    CHECK(!report.suggested_mixed && !report.suggested_controller);
    o.bindings.clear();
    report = analyze(t, o);
    CHECK(report.findings.size() == 1 && has(report, proxy_stale, warning, {tcp, {"127.0.0.1", mixed}}));
    o.proxy.local = {{"127.0.0.1", control}};
    o.tcp_known = o.udp_known = false;
    report = analyze(t, o);
    CHECK(report.decision == Decision::warn && has(report, tcp_unknown, warning) && has(report, udp_unknown, warning));
    CHECK(has(report, proxy_controller, warning, {tcp, {"127.0.0.1", control}}));
    return true;
}

bool stability() {
    const auto t = target();
    auto o = observed();
    const Binding a{tcp, {"0.0.0.0", mixed}, 100, "a.exe"};
    const Binding b{tcp, {"0.0.0.0", mixed}, 100, "b.exe"};
    const Binding c{tcp, {"0.0.0.0", mixed}, 101, "a.exe"};
    const Binding d{tcp, {"127.0.0.1", mixed}, 1, "d.exe"};
    const Binding e{udp, {"0.0.0.0", mixed}, 1, "e.exe"};
    const Binding f{tcp, {"127.0.0.1", control}, 1, "f.exe"};
    o.bindings = {e, c, f, b, a, d, e, a};
    o.proxy.manual = true;
    o.proxy.local = {{"::1", 1081}, {"::1", 1081}, {"localhost", 1080}};
    const auto report = analyze(t, o);
    CHECK(report.findings == std::vector<Finding>{
        {mixed_busy, blocked, a}, {mixed_busy, blocked, b}, {mixed_busy, blocked, c},
        {mixed_busy, blocked, d}, {mixed_busy, blocked, e}, {controller_busy, blocked, f},
        {proxy_stale, warning, {tcp, {"localhost", 1080}}}, {proxy_stale, warning, {tcp, {"::1", 1081}}}
    });
    std::ranges::reverse(o.bindings);
    std::ranges::reverse(o.proxy.local);
    CHECK(analyze(t, o) == report);
    for (int i = static_cast<int>(invalid_target); i <= static_cast<int>(proxy_loop); ++i) {
        const auto text = describe(static_cast<Issue>(i));
        CHECK(text && *text);
    }
    return true;
}
} // namespace

int main() {
    return validation() && collisions() && managed_lan() && suggestions() && ownership() && proxies() &&
           routing() && restart_and_stop() && stability() ? 0 : 1;
}
