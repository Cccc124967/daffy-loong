#include <fc/strict_profile.h>
#include "runtime_nodes.h"

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#endif

#include <algorithm>
#include <array>
#include <charconv>
#include <compare>
#include <iomanip>
#include <locale>
#include <optional>
#include <set>
#include <sstream>
#include <string_view>
#include <utility>

namespace fc::strict {
namespace {

using runtime::Mode;

StrictProfile failure(std::string message) {
    StrictProfile failed;
    failed.error = std::move(message);
    return failed;
}

// Compare addresses as bytes. In particular, expanded and compressed IPv6
// spellings must not defeat the check for a DNS/first-hop endpoint collision.
struct PeerKey {
    alignas(in6_addr) std::array<unsigned char, 16> address{};
    bool v6 = false;
    std::uint16_t port = 0;
    Transport transport = Transport::tcp;
    auto operator<=>(const PeerKey&) const = default;
};

std::optional<PeerKey> peer_key(const ProxyEndpoint& endpoint) {
    if (!valid_peer(endpoint)) return {};
    PeerKey key;
    key.v6 = endpoint.ip.find(':') != std::string::npos;
    key.port = endpoint.port;
    key.transport = endpoint.transport;
    if (inet_pton(key.v6 ? AF_INET6 : AF_INET, endpoint.ip.c_str(), key.address.data()) != 1)
        return {};
    return key;
}

// The editor has already validated syntax and disallowed fragments and
// credentials. Keep only literal unicast DoH endpoints. Mihomo's
// DNS parser drops URL query parameters, so those URLs cannot be kept verbatim.
std::optional<PeerKey> doh_key(std::string_view uri) {
    constexpr std::string_view prefix = "https://";
    if (!uri.starts_with(prefix) || uri.find_first_of("?#") != uri.npos) return {};
    uri.remove_prefix(prefix.size());
    auto authority = uri.substr(0, uri.find('/'));
    ProxyEndpoint endpoint;
    endpoint.port = 443;
    if (authority.starts_with('[')) {
        const auto end = authority.find(']');
        if (end == authority.npos) return {};
        endpoint.ip = authority.substr(1, end - 1);
        authority.remove_prefix(end + 1);
    } else {
        endpoint.ip = authority.substr(0, authority.find(':'));
        authority.remove_prefix(endpoint.ip.size());
    }
    if (!authority.empty()) {
        if (authority.front() != ':') return {};
        const auto end = authority.data() + authority.size();
        const auto [pos, ec] = std::from_chars(authority.data() + 1, end, endpoint.port);
        if (ec != std::errc{} || pos != end) return {};
    }
    return peer_key(endpoint);
}

bool unsafe_name(std::string_view name, Mode mode) {
    // The editor already reserves DIRECT, REJECT, PASS, COMPATIBLE and GLOBAL.
    // Also exclude names that become a different target after Unicode trimming.
    if ((mode == Mode::strict && name == "FC-DNS") || name == "PASS-RULE") return true;
    for (const std::string_view space : {"\u00A0", "\u1680", "\u2000", "\u2001", "\u2002",
                                         "\u2003", "\u2004", "\u2005", "\u2006", "\u2007",
                                         "\u2008", "\u2009", "\u200A", "\u202F", "\u205F", "\u3000"})
        if (name.starts_with(space) || name.ends_with(space)) return true;
    return false;
}

std::string dns_target(const mihomo::Profile& p, const std::set<std::string>& referenced) {
    if (!p.home_target.empty()) return p.home_target;
    if (!p.nodes.empty()) return p.nodes.front().id;
    for (const auto& route : p.routes)
        if (referenced.contains(route.id)) return route.id;
    return {};
}

std::string policy(const mihomo::Profile& profile, const std::string& id) {
    if (id == "@direct") return "DIRECT";
    return id == "@reject" ? "REJECT" : mihomo::target_name(profile, id);
}

void write_groups(std::ostream& out, const mihomo::Profile& p, const StrictProfile* strict) {
    out << (p.groups.empty() && !strict ? "proxy-groups: []\n" : "proxy-groups:\n");
    for (const auto& group : p.groups) {
        out << "  - name: " << std::quoted(group.name) << "\n    type: " << group.type << '\n';
        if (group.follow_home && !p.home_target.empty())
            out << "    default-selected: " << std::quoted(policy(p, p.home_target)) << '\n';
        out << "    proxies:\n";
        for (const auto& id : mihomo::effective_members(p, group))
            out << "      - " << std::quoted(policy(p, id)) << '\n';
        if (!group.url.empty()) out << "    url: " << std::quoted(group.url) << '\n';
        if (group.interval) out << "    interval: " << group.interval << '\n';
        if (group.tolerance) out << "    tolerance: " << group.tolerance << '\n';
        if (group.timeout_ms) out << "    timeout: " << group.timeout_ms << '\n';
        if (strict) out << "    empty-fallback: REJECT\n    disable-udp: " << !strict->application_udp << '\n';
    }
    if (!strict) return;
    // #FC-DNS must resolve to an existing proxy, never to an interface name.
    // The core's implicit GLOBAL selector would otherwise include DIRECT.
    out << "  - name: \"FC-DNS\"\n    type: select\n    proxies:\n      - "
        << std::quoted(strict->probe_target) << "\n    empty-fallback: REJECT\n    disable-udp: true\n"
           "  - name: GLOBAL\n    type: select\n    proxies: [REJECT]\n    empty-fallback: REJECT\n";
}

void write_rules(std::ostream& out, const mihomo::Profile& p, const StrictProfile* strict) {
    out << "rules:\n";
    if (strict && !strict->application_udp) out << "  - \"NETWORK,UDP,REJECT\"\n";
    for (const auto& r : p.rules) {
        if (strict && r.type == "MATCH") break;
        auto line = r.type + ",";
        if (r.type != "MATCH") line += r.value + ",";
        line += policy(p, r.target);
        if (r.no_resolve) line += ",no-resolve";
        out << "  - " << std::quoted(line) << '\n';
    }
    if (!strict) return;
    const auto& final_target = p.rules.back().target;
    if (final_target != "@reject") {
        const auto selected = policy(p, final_target);
        out << "  - " << std::quoted("NETWORK,TCP," + selected) << '\n';
        if (strict->application_udp) out << "  - " << std::quoted("NETWORK,UDP," + selected) << '\n';
    }
    // A UDP-incompatible adapter skips the matching rule. Never exhaust the
    // rule list, since that would select the core's intrinsic DIRECT policy.
    out << "  - \"MATCH,REJECT\"\n";
}

void write_proxies(std::ostream& out, const mihomo::Profile& p, const std::vector<runtime::Path>& paths) {
    std::set<std::string> names;
    for (const auto& node : p.nodes) names.insert(runtime::canonical(node.name));
    for (const auto& group : p.groups) names.insert(runtime::canonical(group.name));
    for (const auto& route : p.routes) names.insert(runtime::canonical(route.name));
    out << (paths.empty() ? "proxies: []\n" : "proxies:\n");
    for (const auto& path : paths) {
        std::string dialer;
        for (std::size_t i = 0; i < path.hops.size(); ++i) {
            auto alias = path.name;
            if (i + 1 < path.hops.size()) {
                auto stem = path.name + " · 中转 " + std::to_string(i + 1);
                alias = stem;
                for (std::size_t n = 2; !names.insert(runtime::canonical(alias)).second; ++n)
                    alias = stem + " (" + std::to_string(n) + ")";
            }
            runtime::write_proxy(out, path.hops[i], alias, dialer);
            dialer = std::move(alias);
        }
    }
}

// Emit from typed fields only. The UI's SOCKS5-only serializer is never
// patched, and untrusted text cannot create proxy options or YAML sections.
std::string render(const mihomo::Profile& p, const std::vector<runtime::Path>& paths,
                   const StrictProfile* strict) {
    std::ostringstream out;
    out.imbue(std::locale::classic());
    out << std::boolalpha;
    if (strict) out << "profile:\n  store-selected: false\n  store-fake-ip: false\n"
                       "geo-auto-update: false\n";
    out << "mixed-port: " << p.mixed_port << "\nallow-lan: " << p.allow_lan << '\n';
    if (p.allow_lan) {
        out << "bind-address: " << std::quoted(p.bind_address) << "\nlan-allowed-ips:\n";
        for (const auto& cidr : p.lan_allowed_ips) out << "  - " << std::quoted(cidr) << '\n';
        if (!p.lan_disallowed_ips.empty()) {
            out << "lan-disallowed-ips:\n";
            for (const auto& cidr : p.lan_disallowed_ips) out << "  - " << std::quoted(cidr) << '\n';
        }
    }
    out << "mode: " << p.mode << "\nlog-level: " << p.log_level << "\nipv6: " << p.ipv6
        << "\nunified-delay: " << p.unified_delay << "\ntcp-concurrent: " << p.tcp_concurrent
        << "\ndns:\n  enable: " << p.dns_enabled << '\n';
    if (p.dns_enabled)
        out << "  enhanced-mode: " << (p.fake_ip ? "fake-ip" : "redir-host") << '\n';
    if (p.dns_enabled && p.fake_ip) {
        out << "  fake-ip-range: " << std::quoted(p.fake_ip_range) << '\n'
            << "  fake-ip-filter:" << (p.fake_ip_filter.empty() ? " []\n" : "\n");
        for (const auto& domain : p.fake_ip_filter) out << "    - " << std::quoted(domain) << '\n';
    }
    if (strict) {
        out << "  prefer-h3: false\n  use-system-hosts: false\n  fallback: []\n";
        for (const auto key : {"nameserver", "default-nameserver", "proxy-server-nameserver"}) {
            out << "  " << key << ":\n";
            for (const auto& server : p.dns) out << "    - " << std::quoted(server + "#FC-DNS") << '\n';
        }
    } else if (p.dns_enabled) {
        out << "  nameserver:\n";
        for (const auto& server : p.dns) out << "    - " << std::quoted(server) << '\n';
    }
    write_proxies(out, p, paths);
    write_groups(out, p, strict);
    write_rules(out, p, strict);
    if (!out) return {};
    auto yaml = std::move(out).str();
    if (!runtime::valid_text(yaml, true)) return {};
    return yaml;
}

std::string validate_editor_shape(const mihomo::Profile& source, const RuntimeNodes* table) {
    if (!table) return mihomo::validate(source);
    // Retain all existing graph, rule, URL, host and port constraints. Use a
    // temporary projection solely for the editor's protocol restriction.
    auto shape = source;
    const auto project = [](mihomo::Node& node) {
        if (!runtime::recognized(runtime::canonical(node.protocol))) return false;
        node.protocol = "socks5";
        return true;
    };
    if (!std::ranges::all_of(shape.nodes, project)) return "不支持该节点协议";
    for (auto& route : shape.routes)
        if (!std::ranges::all_of(route.hops, project)) return "不支持该线路协议";
    return mihomo::validate(shape);
}

// Paths own only references to the private working copy and runtime table.
// Bind precisely the nodes and route aliases that will actually be emitted.
std::string bind_paths(mihomo::Profile& p, const RuntimeNodes* table, Mode mode,
                       const std::set<std::string>& referenced, std::vector<runtime::Path>& paths) {
    for (auto& node : p.nodes) {
        if (unsafe_name(node.name, mode)) return "节点名称不可用";
        auto& path = paths.emplace_back();
        path.name = node.name;
        if (!runtime::bind_hop(path.hops.emplace_back(), node, table, mode))
            return "运行时节点身份、地址或协议参数无效";
    }
    for (auto& route : p.routes) {
        if (unsafe_name(route.name, mode)) return "线路名称不可用";
        if (!referenced.contains(route.id)) {
            if (mode == Mode::strict)
                for (auto& hop : route.hops) hop.udp = false;
            continue;
        }
        auto& path = paths.emplace_back();
        path.name = route.name;
        for (auto& hop : route.hops)
            if (!runtime::bind_hop(path.hops.emplace_back(), hop, table, mode))
                return "运行时线路节点身份、地址或协议参数无效";
    }
    for (auto& path : paths)
        if (!runtime::pin_entry(path)) return "代理首跳地址绑定无效";
    return {};
}

NormalProfile normal(const mihomo::Profile& source, const RuntimeNodes* table) {
    if (auto error = validate_editor_shape(source, table); !error.empty()) return {{}, std::move(error)};
    auto p = source;
    std::set<std::string> referenced;
    for (const auto& group : p.groups) {
        if (unsafe_name(group.name, Mode::normal)) return {{}, "策略组名称不可用"};
        for (const auto& member : mihomo::effective_members(p, group)) referenced.insert(member);
    }
    std::vector<runtime::Path> paths;
    if (auto error = bind_paths(p, table, Mode::normal, referenced, paths); !error.empty())
        return {{}, std::move(error)};
    if (table) {
        // Each outbound gets its own UDP capability. Never silently drop an
        // explicitly requested datagram or the UDP required by a QUIC relay.
        for (auto& path : paths) {
            const auto wire = runtime::requirements(path, path.hops.back().accepts_udp, Mode::normal);
            if (!wire.tcp && !wire.udp) return {{}, "线路的上游无法承载下一跳所需的流量"};
        }
    }
    auto yaml = render(p, paths, nullptr);
    if (yaml.empty()) return {{}, "普通模式配置生成失败"};
    return {std::move(yaml), {}};
}

StrictProfile prepare(const mihomo::Profile& source, const std::vector<ProxyEndpoint>& authorized,
                      const RuntimeNodes* table) {
    if (source.mode != "rule") return failure("严格模式只允许规则模式");
    if (!source.dns_enabled) return failure("严格模式需要启用内置 DNS");
    if (auto error = validate_editor_shape(source, table); !error.empty()) return failure(std::move(error));

    std::set<PeerKey> allowed;
    for (const auto& endpoint : authorized) {
        const auto key = peer_key(endpoint);
        if (!key) return failure("授权列表包含无效的代理端点");
        allowed.insert(*key);
    }
    StrictProfile result;
    auto& p = result.profile;
    p = source;
    p.allow_lan = false;
    std::erase_if(p.dns, [&](const auto& uri) {
        const auto key = doh_key(uri);
        return !key || allowed.contains(*key);
    });
    if (p.dns.empty()) return failure("需要独立于代理 TCP 首跳、使用 IP 地址的 HTTPS DNS 服务器");

    std::set<std::string> referenced;
    for (auto& g : p.groups) {
        if (unsafe_name(g.name, Mode::strict)) return failure("严格模式下策略组名称不可用");
        std::erase(g.members, "@direct");
        if (g.members.empty() && !(g.follow_home && !p.home_target.empty())) g.members.push_back("@reject");
        referenced.insert(g.members.begin(), g.members.end());
    }
    for (auto& rule : p.rules)
        if (rule.target == "@direct") rule.target = "@reject";
    const auto target = dns_target(p, referenced);
    if (target.empty()) return failure("严格模式缺少可承载 DNS 的代理节点或线路");
    result.probe_target = policy(p, target);
    referenced.insert(target);

    std::vector<runtime::Path> paths;
    if (auto error = bind_paths(p, table, Mode::strict, referenced, paths); !error.empty())
        return failure(std::move(error));

    // Check every possible exit, including nested selections, home and fallback.
    // A single incapable path disables application datagrams for the whole plan.
    result.application_udp = table && std::ranges::all_of(paths, [](runtime::Path& path) {
        const auto wire = runtime::requirements(path, true);
        return wire.tcp || wire.udp;
    });
    std::set<PeerKey> used;
    const auto authorize = [&](const mihomo::Node& node, Transport transport) {
        ProxyEndpoint endpoint{node.server, static_cast<std::uint16_t>(node.port), transport};
        const auto key = peer_key(endpoint);
        if (!key || !allowed.contains(*key)) return false;
        if (used.insert(*key).second) result.first_hops.push_back(std::move(endpoint));
        return true;
    };
    for (auto& path : paths) {
        const auto wire = runtime::requirements(path, result.application_udp);
        if (!wire.udp && !wire.tcp) return failure("线路的上游无法承载下一跳所需的流量");
        const auto& first = *path.hops.front().node;
        if ((wire.tcp && !authorize(first, Transport::tcp)) || (wire.udp && !authorize(first, Transport::udp)))
            return failure("代理首跳需要单独授权对应的 IP、端口和传输协议");
    }
    result.yaml = render(p, paths, &result);
    if (!result.ok()) return failure("严格模式配置生成失败");
    return result;
}

Preparation arm(NetworkLock& lock, const mihomo::Profile& source, const Policy& policy, const RuntimeNodes* table) {
    Preparation result;
    result.state = lock.arm();
    if (!result.state.blocked()) return result;
    auto config = prepare(source, policy.first_hops, table);
    if (!config.ok()) {
        result.config.error = std::move(config.error);
        return result;
    }
    Policy filtered{policy.core_path, policy.uplink_luid, policy.tun_luid, config.first_hops,
                    policy.create_tun, policy.controller_port};
    if (policy.create_tun) {
        // Only the explicit managed-TUN mode requests these settings. An
        // existing tunnel remains the responsibility of its trusted owner.
        config.yaml += "tun:\n  enable: true\n  device: FC-Strict\n  stack: gvisor\n"
                       "  auto-route: true\n  auto-detect-interface: true\n  strict-route: true\n"
                       "  dns-hijack:\n    - \"any:53\"\n    - \"tcp://any:53\"\n";
    }
    result.state = lock.begin(result.state.generation, filtered);
    if (result.state.phase == Phase::connecting && result.state.reason.ok())
        result.config = std::move(config);
    return result;
}

} // namespace

NormalProfile make_normal_profile(const mihomo::Profile& source, const RuntimeNodes& table) {
    return normal(source, &table);
}

NormalProfile make_normal_profile(const mihomo::Profile& source) {
    return normal(source, nullptr);
}

StrictProfile make_strict_profile(const mihomo::Profile& source, const std::vector<ProxyEndpoint>& authorized) {
    return prepare(source, authorized, nullptr);
}

StrictProfile make_strict_profile(const mihomo::Profile& source, const std::vector<ProxyEndpoint>& authorized,
                                  const RuntimeNodes& table) {
    return prepare(source, authorized, &table);
}

Preparation arm_profile(NetworkLock& lock, const mihomo::Profile& source, const Policy& policy) {
    return arm(lock, source, policy, nullptr);
}

Preparation arm_profile(NetworkLock& lock, const mihomo::Profile& source, const Policy& policy, const RuntimeNodes& table) {
    return arm(lock, source, policy, &table);
}

} // namespace fc::strict
