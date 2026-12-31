#include <fc/core_conflicts.h>

#include <algorithm>
#include <array>
#include <bitset>
#include <set>
#include <tuple>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#endif

namespace fc::core::conflict {
namespace {
struct Address {
    std::array<unsigned char, 16> bytes{};
    int family = 0;
    bool any() const { return bytes == decltype(bytes){}; }
    bool operator==(const Address&) const = default;
};

Address numeric(std::string_view name) {
    if (name.find('\0') != name.npos) return {};
    if (name == "*") name = "::";
    if (name.starts_with('[') && name.ends_with(']')) name = name.substr(1, name.size() - 2);
    // Profile binds have no scope. Treat a scoped collision conservatively.
    const std::string text(name.substr(0, name.find('%')));
    Address result;
    if (inet_pton(AF_INET, text.c_str(), result.bytes.data()) == 1) result.family = AF_INET;
    else if (inet_pton(AF_INET6, text.c_str(), result.bytes.data()) == 1) {
        auto& b = result.bytes;
        if (b[10] == 255 && b[11] == 255 && std::all_of(b.begin(), b.begin() + 10, [](auto v) { return !v; })) {
            std::copy_n(b.begin() + 12, 4, b.begin());
            std::fill(b.begin() + 4, b.end(), std::uint8_t{});
            result.family = AF_INET;
        } else result.family = AF_INET6;
    }
    return result;
}

bool overlaps(const Address& a, const Address& b) {
    // A wildcard IPv6 socket may be dual-stack. IP Helper cannot show IPV6_V6ONLY.
    if (!a.family || !b.family) return true;
    if (a.family == b.family) return a == b || a.any() || b.any();
    return (a.family == AF_INET6 ? a : b).any();
}

bool matches(const Address& listen, const std::string& host) {
    if (host == "localhost")
        return overlaps(listen, numeric("127.0.0.1")) || overlaps(listen, numeric("::1"));
    return overlaps(listen, numeric(host));
}

void suggest(Report& report, const Target& t, const Observation& o, bool mixed, bool control) {
    if (!o.tcp_known || !o.udp_known || (!mixed && !control) || t.after_stop) return;
    std::bitset<65536> used;
    used.set(t.mixed_port).set(t.controller_port);
    for (auto port : t.extra_tcp) used.set(port);
    for (const auto& b : o.bindings) used.set(b.local.port);
    for (const auto& local : o.proxy.local) used.set(local.port);
    auto candidate = [&](unsigned old) -> std::uint16_t {
        // Stay outside well-known and default dynamic ports. Never guess a
        // reservation, or suggest a port referenced by a stale manual proxy.
        constexpr unsigned first = 1024, count = 49152 - first;
        const auto start = old >= first && old < first + count ? old + 1 : 7890u;
        for (unsigned i = 0; i < count; ++i) {
            const auto port = first + (start - first + i) % count;
            if (!used.test(port)) {
                used.set(port);
                return static_cast<std::uint16_t>(port);
            }
        }
        return 0;
    };
    if (mixed) report.suggested_mixed = candidate(t.mixed_port);
    if (control) report.suggested_controller = candidate(t.controller_port);
}
} // namespace

bool points_to_listener(const Target& t, std::string_view host, std::uint16_t port, Protocol protocol) {
    const bool control = protocol == Protocol::tcp && port == t.controller_port;
    const auto& extra = protocol == Protocol::tcp ? t.extra_tcp : t.extra_udp;
    if (!control && port != t.mixed_port && std::ranges::find(extra, port) == extra.end()) return false;
    const bool mixed = !control && port == t.mixed_port;
    if (mixed && t.lan_tcp_only && protocol == Protocol::udp) return false;
    const auto bind = numeric(!mixed || !t.allow_lan || t.protection ? "127.0.0.1" : t.bind_address);
    if (host.ends_with('.')) host.remove_suffix(1);
    if (std::ranges::equal(host, std::string_view("localhost"), [](char a, char b) {
            return a == b || (a >= 'A' && a <= 'Z' && a - 'A' + 'a' == b);
        })) return (mixed && t.lan_tcp_only) || matches(bind, "localhost");
    const auto address = numeric(host);
    if (!address.family || address.any() || !bind.family) return false;
    if (mixed && t.lan_tcp_only && address == numeric("127.0.0.1")) return true;
    if (!bind.any()) return address == bind;
    // A wildcard bind does not make every remote address local.
    const bool loop = address.family == AF_INET ? address.bytes.front() == 127 : address == numeric("::1");
    return loop && overlaps(address, bind);
}

Report analyze(const Target& t, const Observation& o) {
    Report report;
    const auto caution = t.protection && !t.after_stop ? Level::blocked : Level::warning;
    const auto hard = t.after_stop ? Level::warning : Level::blocked;
    auto add = [&](Issue issue, Level level, const Binding& binding = {}) {
        report.findings.push_back({issue, level, binding});
        if (level == Level::blocked) report.decision = Decision::block;
        if (level == Level::warning && report.decision != Decision::block)
            report.decision = t.running || t.after_stop ? Decision::warn : Decision::confirm;
    };

    const std::string mixed = t.allow_lan && !t.protection ? t.bind_address : "127.0.0.1";
    const Address listen = numeric(mixed), loop = numeric("127.0.0.1");
    const bool valid_bind = mixed == "*" || (mixed.find('%') == mixed.npos &&
        (mixed.find(':') != mixed.npos ? mixed.starts_with('[') && mixed.ends_with(']')
                                       : !mixed.starts_with('[')));
    const bool separate_local = t.lan_tcp_only && !listen.any() && listen != loop;
    if ((t.lan_tcp_only && (!t.allow_lan || t.protection)) ||
        !valid_bind || !listen.family || !t.mixed_port || !t.controller_port || t.controller_port == t.mixed_port ||
        (t.running && (!t.own_pid || t.after_stop)))
        add(Issue::invalid_target, Level::blocked);
    if (!o.tcp_known) add(Issue::tcp_unknown, hard);
    if (!o.udp_known) add(Issue::udp_unknown, hard);

    bool have_tcp = false, have_udp = false, have_controller = false, have_local = false;
    bool busy = false, controller_busy = false;
    std::set<std::pair<Protocol, std::uint16_t>> requested;
    for (auto p : t.extra_tcp) requested.emplace(Protocol::tcp, p);
    for (auto p : t.extra_udp) requested.emplace(Protocol::udp, p);
    auto missing = requested;
    auto ours = [&](const Binding& b) { return !t.after_stop && t.own_pid && t.own_pid == b.pid; };
    for (const auto& b : o.bindings) {
        const auto key = std::pair{b.protocol, b.local.port};
        if (requested.contains(key)) {
            const auto actual = numeric(b.local.address);
            if (ours(b)) {
                if (t.running && actual != loop) add(Issue::unexpected_bind, hard, b);
                else missing.erase(key);
            } else if (overlaps(loop, actual)) add(Issue::mixed_busy, hard, b);
            continue;
        }
        const bool control = b.local.port == t.controller_port && b.protocol == Protocol::tcp;
        if (!control && b.local.port != t.mixed_port) continue;
        const auto actual = numeric(b.local.address);
        const auto& expected = control ? loop : listen;
        if (!control && t.lan_tcp_only && b.protocol == Protocol::udp) {
            if (ours(b) && t.running) add(Issue::unexpected_bind, hard, b);
            continue;
        }
        if (ours(b)) {
            if (!t.running) continue; // A replacement will release its predecessor's sockets.
            if (!control && separate_local && actual == loop) have_local = true;
            else if (actual != expected && !(!control && expected.any() && actual.any() && actual.family &&
                                        (mixed == "*" || actual.family == AF_INET6)))
                add(Issue::unexpected_bind, hard, b);
            else if (control) have_controller = true;
            else if (b.protocol == Protocol::tcp) have_tcp = true;
            else have_udp = true;
        } else if (overlaps(expected, actual) || (!control && separate_local && overlaps(loop, actual))) {
            add(control ? Issue::controller_busy : Issue::mixed_busy, hard, b);
            (control ? controller_busy : busy) = true;
        }
    }
    if (t.running) {
        for (auto [protocol, port] : missing)
            add(Issue::listener_missing, hard, {protocol, {"127.0.0.1", port}});
        if (o.tcp_known && !have_controller)
            add(Issue::listener_missing, hard, {Protocol::tcp, {"127.0.0.1", t.controller_port}});
        if (o.tcp_known && !have_tcp)
            add(Issue::listener_missing, hard, {Protocol::tcp, {mixed, t.mixed_port}});
        if (o.tcp_known && separate_local && !have_local)
            add(Issue::listener_missing, hard, {Protocol::tcp, {"127.0.0.1", t.mixed_port}});
        if (o.udp_known && !have_udp && !t.lan_tcp_only)
            add(Issue::listener_missing, hard, {Protocol::udp, {mixed, t.mixed_port}});
    }

    if (t.inspect_proxy && !o.proxy_known) add(Issue::proxy_unknown, caution);
    else if (t.inspect_proxy) {
        const auto& p = o.proxy;
        if (p.malformed || (p.manual && p.local.empty() && !p.remote)) add(Issue::proxy_malformed, caution);
        if (p.remote) add(Issue::proxy_remote, caution);
        if (p.pac) add(Issue::pac, caution);
        if (p.autodetect) add(Issue::autodetect, Level::notice);
        for (const auto& ep : p.local) {
            const Binding endpoint{Protocol::tcp, ep};
            if (ep.port == t.controller_port && matches(loop, ep.address)) {
                add(Issue::proxy_controller, hard, endpoint);
                continue;
            }
            const bool uses_mixed = ep.port == t.mixed_port &&
                (matches(listen, ep.address) || (separate_local && matches(loop, ep.address)));
            bool found = false;
            for (const auto& b : o.bindings) {
                if (b.protocol != Protocol::tcp || b.local.port != ep.port ||
                    !matches(numeric(b.local.address), ep.address)) continue;
                if (ours(b) && (!t.running || uses_mixed))
                    continue;
                add(Issue::proxy_local, caution, b);
                found = true;
            }
            if (found || (!t.after_stop && uses_mixed)) continue;
            // "Stale" is only a claim about an observed missing local listener.
            if (o.tcp_known) add(Issue::proxy_stale, caution, endpoint);
        }
    }

    if (!t.after_stop) {
        const auto& r = o.routes;
        if (!r.known) add(Issue::routes_unknown, caution);
        if (r.foreign_tun) add(Issue::foreign_tun, caution);
        if (r.ambiguous) add(Issue::competing_route, caution);
        if (r.uplink_mismatch && t.uplink_luid) add(Issue::uplink_mismatch, caution);
        if (t.running && t.tun && r.own_tun_missing) add(Issue::own_tun_missing, hard);
        if (!r.dns_known) add(Issue::dns_unknown, caution);
        if (r.local_dns) add(Issue::local_dns, caution);
        if (r.tunnel_dns) add(Issue::tunnel_dns, caution);
    }
    suggest(report, t, o, busy, controller_busy);
    // OS enumeration order must not invalidate a confirmation.
    std::ranges::sort(report.findings, {}, [](const Finding& f) {
        const auto& b = f.binding;
        return std::tie(f.issue, f.level, b.protocol, b.local.port, b.local.address, b.pid, b.process);
    });
    report.findings.erase(std::unique(report.findings.begin(), report.findings.end()), report.findings.end());
    return report;
}

const char* describe(Issue issue) noexcept {
    switch (issue) {
    case Issue::invalid_target: return "待检测端口、绑定地址或进程身份无效";
    case Issue::tcp_unknown: return "无法完整读取 TCP 监听表";
    case Issue::udp_unknown: return "无法完整读取 UDP 绑定表";
    case Issue::mixed_busy: return "混合端口与其他进程的绑定范围重叠";
    case Issue::controller_busy: return "控制端口与其他进程的绑定范围重叠";
    case Issue::listener_missing: return "未找到当前内核需要的监听端点";
    case Issue::unexpected_bind: return "当前内核的实际绑定地址与配置不符";
    case Issue::proxy_unknown: return "无法核实当前用户的系统代理";
    case Issue::proxy_malformed: return "系统代理设置无法安全解析";
    case Issue::proxy_remote: return "系统代理包含非回环地址或主机名";
    case Issue::proxy_local: return "系统代理指向其他本地监听端点";
    case Issue::proxy_stale: return "系统代理指向未监听的本地端口";
    case Issue::proxy_controller: return "系统代理误指向内核控制端口";
    case Issue::pac: return "已配置代理自动配置脚本，实际代理取决于脚本";
    case Issue::autodetect: return "已启用自动检测代理，仅记录开关状态";
    case Issue::routes_unknown: return "无法完整核实系统路由";
    case Issue::foreign_tun: return "排除自有 TUN 后，其他隧道拥有优先公网路由";
    case Issue::competing_route: return "检测到可能竞争公网流量的路由";
    case Issue::uplink_mismatch: return "指定的物理出口不可用或缺少上行路由";
    case Issue::own_tun_missing: return "受管 TUN 已失去公网主路由";
    case Issue::dns_unknown: return "无法核实活动网卡的 DNS 设置";
    case Issue::local_dns: return "活动网卡的 DNS 指向本地回环地址";
    case Issue::tunnel_dns: return "DNS 服务器由其他隧道配置或经其访问";
    case Issue::proxy_loop: return "代理首跳指向本次内核自己的混合端口或控制端口";
    }
    return "未知代理冲突";
}

} // namespace fc::core::conflict
