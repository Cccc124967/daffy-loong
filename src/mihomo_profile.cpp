#include "mihomo_profile.h"
#include "lan_policy.h"

#include <algorithm>
#include <charconv>
#include <iomanip>
#include <map>
#include <set>
#include <sstream>
#include <string_view>
#include <utility>

#include "config_samples.h"
#include "i18n.h"

namespace fc::mihomo {
namespace {
using View = std::string_view;

bool single_line(View s) {
    return !s.empty() && s.front() != ' ' && s.back() != ' ' &&
           std::none_of(s.begin(), s.end(), [](unsigned char c) { return c < 32 || c == 127; }) &&
           s.find("\xc2\x85") == s.npos && s.find("\xe2\x80\xa8") == s.npos && s.find("\xe2\x80\xa9") == s.npos;
}

int number(View s) {
    if (s.empty() || s.size() > 5 || s.front() == '-') return -1;
    int value = 0;
    const auto end = s.data() + s.size();
    auto [pos, ec] = std::from_chars(s.data(), end, value);
    return ec == std::errc{} && pos == end ? value : -1;
}

bool valid_port(int n) { return n > 0 && n <= 65535; }

// Only parse literals. Rendering a demo must never cause a network lookup.
bool ip(View s, bool v6) {
    in6_addr addr{};
    return lan::literal(s, v6, &addr);
}

using lan::parse_network;

bool host(View s) {
    if (s.empty() || s.size() > 253) return false;
    if (s.find(':') != s.npos) return ip(s, true);
    if (s.find_first_not_of("0123456789.") == s.npos) return ip(s, false);
    if (s.ends_with('.')) s.remove_suffix(1);
    if (s.empty() || s.ends_with('.')) return false;
    while (!s.empty()) {
        auto label = s.substr(0, s.find('.'));
        if (label.empty() || label.size() > 63 || label.front() == '-' || label.back() == '-') return false;
        for (unsigned char c : label)
            if (c < 128 && !(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') &&
                !(c >= '0' && c <= '9') && c != '-') return false;
        if (label.size() == s.size()) break;
        s.remove_prefix(label.size() + 1);
    }
    return true;
}

bool valid_proxy(const Node& n) {
    return n.protocol == "socks5" && host(n.server) && valid_port(n.port);
}

std::string name_key(std::string name) {
    for (char& c : name) if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
    return name;
}

using Names = std::set<std::string>;
const Names reserved_names{"直连", "拒绝", "direct", "reject", "reject-drop", "pass", "compatible", "global"};

Names policy_names(const Profile& p) {
    auto names = reserved_names;
    for (const auto& n : p.nodes) names.insert(name_key(n.name));
    for (const auto& g : p.groups) names.insert(name_key(g.name));
    for (const auto& r : p.routes) names.insert(name_key(r.name));
    return names;
}

std::string unique_name(Names& names, const std::string& base) {
    auto alias = base;
    for (size_t suffix = 2; !names.insert(name_key(alias)).second; ++suffix)
        alias = base + " (" + std::to_string(suffix) + ")";
    return alias;
}

bool host_port(View s) {
    if (s.starts_with('[')) {
        const auto end = s.find(']');
        if (end == s.npos || !ip(s.substr(1, end - 1), true)) return false;
        s.remove_prefix(end + 1);
        return s.empty() || (s.starts_with(':') && valid_port(number(s.substr(1))));
    }
    const auto colon = s.find(':');
    return host(s.substr(0, colon)) && (colon == s.npos || valid_port(number(s.substr(colon + 1))));
}

bool probe_url(View s) {
    if (!single_line(s) || s.find_first_of(" \\#\"") != s.npos) return false;
    if (!s.starts_with("https://") && !s.starts_with("http://")) return false;
    s.remove_prefix(s.find("://") + 3);
    return host_port(s.substr(0, s.find_first_of("/?")));
}

bool dns_server(View s) {
    if (!single_line(s) || s.find_first_of(" ,#\\") != s.npos) return false;
    if (s == "system" || ip(s, false) || ip(s, true)) return true;
    if (s.starts_with("https://")) return probe_url(s);
    if (!s.starts_with("tls://") && !s.starts_with("quic://")) return false;
    return host_port(s.substr(s.find("://") + 3));
}

std::string fake_ip_error(const Profile& p) {
    const auto range = parse_network(p.fake_ip_range);
    if (!range || range->v6 || range->prefix == 0 || range->prefix > 29)
        return fc::tr("config.error.fakeip_range");
    std::set<std::string> filters;
    for (auto entry : p.fake_ip_filter) {
        if (!single_line(entry)) return fc::tr("config.error.fakeip_domain");
        if (entry.ends_with('.')) entry.pop_back();
        View domain = entry;
        if (domain.starts_with("+.") || domain.starts_with("*.")) domain.remove_prefix(2);
        if (domain.ends_with('.') || domain.find(':') != domain.npos || ip(domain, false) || !host(domain))
            return fc::tr("config.error.fakeip_wildcard");
        for (char& c : entry) if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
        if (!filters.insert(entry).second) return fc::tr("config.error.fakeip_duplicate");
    }
    return {};
}

std::string group_error(const Profile& p, const std::set<View>& ids) {
    enum class Visit { unseen, active, done };
    struct Entry { const Group& group; Visit state = Visit::unseen; };
    std::map<View, Entry> groups;
    for (const auto& g : p.groups) {
        if (g.type != "select" && g.type != "url-test" && g.type != "fallback") return fc::tr("config.error.strategy");
        if (g.type != "select" || !g.url.empty()) {
            if (!probe_url(g.url)) return fc::tr("config.error.test_url");
            if (g.interval < 1) return fc::tr("config.error.interval");
        }
        if (g.interval < 0 || g.timeout_ms < 0 || g.tolerance < 0) return fc::tr("config.error.negative");
        if (g.follow_home && g.type != "select") return fc::tr("config.error.follow_home");
        if (g.members.empty() && !g.follow_home) return fc::tr("config.error.no_members");
        std::set<View> members;
        for (const auto& id : g.members) {
            if (!ids.contains(id)) return fc::tr("config.error.missing_member");
            if (!members.insert(id).second) return fc::tr("config.error.duplicate_member");
        }
        groups.emplace(g.id, Entry{g});
    }
    // A group may be shared by multiple parents. Only a reference to a group
    // still on the current path forms a cycle.
    const auto cyclic = [&](const auto& self, Entry& entry) -> bool {
        if (entry.state != Visit::unseen) return entry.state == Visit::active;
        entry.state = Visit::active;
        for (const auto& id : entry.group.members)
            if (auto it = groups.find(id); it != groups.end() && self(self, it->second)) return true;
        entry.state = Visit::done;
        return false;
    };
    for (auto& [id, entry] : groups)
        if (cyclic(cyclic, entry)) return fc::tr("config.error.cycle");
    return {};
}

std::string rule_error(const Rule& rule, bool last) {
    const View type = rule.type, value = rule.value;
    const bool cidr = type == "IP-CIDR" || type == "IP-CIDR6";
    if (rule.no_resolve && !cidr && type != "GEOIP") return fc::tr("config.error.no_resolve");
    if (type == "MATCH") return last && value.empty() ? "" : fc::tr("config.error.fallback");
    if (!single_line(value) || value.find(',') != value.npos) return fc::tr("config.error.match");
    if (cidr) {
        const auto net = parse_network(value);
        if (!net || net->v6 != (type == "IP-CIDR6")) return fc::tr("config.error.cidr");
    } else if (type == "DST-PORT") {
        if (!valid_port(number(value))) return fc::tr("config.error.destination_port");
    } else if (type == "NETWORK") {
        if (value != "TCP" && value != "UDP") return fc::tr("config.error.rule_type");
    } else if (type == "DOMAIN" || type == "DOMAIN-SUFFIX") {
        if (!host(value)) return fc::tr("config.error.domain");
    } else if (type != "DOMAIN-KEYWORD" && type != "GEOIP") return fc::tr("config.error.rule_type");
    return {};
}

std::string policy(const Profile& profile, const std::string& id) {
    if (id == "@direct") return "DIRECT";
    if (id == "@reject") return "REJECT";
    for (const auto& g : profile.groups) if (g.id == id) return g.name;
    for (const auto& n : profile.nodes) if (n.id == id) return n.name;
    for (const auto& route : profile.routes) if (route.id == id) return route.name;
    return {};
}

void write_proxies(std::ostream& out, const Profile& p, const BindHop& bind) {
    bool any = false;
    const auto emit = [&](const Node& n, const std::string& name, const std::string& dialer = {}, View route = {}) {
        if (!any) out << "proxies:\n";
        any = true;
        out << "  - name: " << std::quoted(name);
        if (n.protocol == "home") {
            // Never publish a working proxy or a made-up address. Unresolved
            // local references are blocked by the managed YAML compiler.
            out << "\n    type: reject\n    x-daffy-route: " << std::quoted(route)
                << "\n    x-daffy-hop: " << std::quoted(n.id) << '\n';
        } else {
            out << "\n    type: " << n.protocol << "\n    server: " << std::quoted(n.server)
                << "\n    port: " << n.port << "\n    udp: " << n.udp << '\n';
        }
        if (!dialer.empty()) out << "    dialer-proxy: " << std::quoted(dialer) << '\n';
    };
    for (const auto& n : p.nodes) emit(n, n.name);

    // Each route owns its proxy aliases, so sharing a hop never changes another
    // route's dialer or the behavior of a rule pinned to a standalone node.
    if (!p.routes.empty()) {
        std::set<View> used;
        auto names = policy_names(p);
        for (const auto& g : p.groups) {
            used.insert(g.members.begin(), g.members.end());
            if (g.follow_home) used.insert(p.home_target);
        }
        for (const auto& route : p.routes) {
            if (!used.contains(route.id)) continue;
            std::string dialer;
            for (size_t i = 0; i + 1 < route.hops.size(); ++i) {
                auto alias = unique_name(names, route.name + " · 中转 " + std::to_string(i + 1));
                if (bind) bind(route.hops[i], alias, dialer);
                else emit(route.hops[i], alias, dialer, route.id);
                dialer = std::move(alias);
            }
            if (bind) bind(route.hops.back(), route.name, dialer);
            else emit(route.hops.back(), route.name, dialer, route.id);
        }
    }
    if (!any) out << "proxies: []\n";
}
} // namespace

std::string target_name(const Profile& profile, const std::string& id) {
    if (id == "@direct") return fc::tr("config.rule.direct");
    if (id == "@reject") return fc::tr("config.rule.reject");
    auto name = policy(profile, id);
    return name.empty() ? id : name;
}

std::string unique_route_name(const Profile& p, std::string name) {
    auto names = policy_names(p);
    if (!names.contains(name_key(name))) return name;
    return unique_name(names, name + " · 线路");
}

std::vector<std::string> effective_members(const Profile& p, const Group& g) {
    if (!g.follow_home || p.home_target.empty()) return g.members;
    std::vector<std::string> result{p.home_target};
    for (const auto& id : g.members)
        if (id != p.home_target) result.push_back(id);
    return result;
}

std::string validate_lan(const Profile& p) {
    const auto issue = lan::validate(p);
    return issue ? fc::tr(issue.key) : std::string{};
}

std::string validate(const Profile& p) {
    if (!valid_port(p.mixed_port)) return fc::tr("config.error.mixed_port");
    if (auto error = validate_lan(p); !error.empty()) return error;
    if (auto error = fake_ip_error(p); !error.empty()) return error;
    if (p.mode != "rule" && p.mode != "direct" && p.mode != "global") return fc::tr("config.error.mode");
    const auto& level = p.log_level;
    if (level != "debug" && level != "info" && level != "warning" && level != "error" && level != "silent")
        return fc::tr("config.error.log_level");
    if (p.dns_enabled && p.dns.empty()) return fc::tr("config.error.dns_empty");
    for (const auto& s : p.dns)
        if (!dns_server(s)) return fc::tr("config.error.dns_server");

    std::set<View> ids{"@direct", "@reject"};
    auto names = reserved_names;
    auto define = [&](const auto& item) {
        return single_line(item.id) && ids.insert(item.id).second && names.insert(name_key(item.name)).second;
    };
    for (const auto& n : p.nodes)
        if (!single_line(n.name) || n.name.find(',') != n.name.npos || !define(n) || !valid_proxy(n))
            return fc::tr("config.error.node");
    for (const auto& route : p.routes) {
        if (!single_line(route.name) || route.name.find(',') != route.name.npos || !define(route))
            return fc::tr("config.error.route");
        if (route.hops.empty() || !std::ranges::all_of(route.hops, [](const Node& hop) {
            return hop.protocol == "home" ? single_line(hop.id) && hop.server.empty() && !hop.port : valid_proxy(hop);
        }))
            return fc::tr("config.error.route_node");
    }
    // Only concrete outbounds can be selected on Home, never another group or a built-in policy.
    if (!p.home_target.empty() &&
        (p.home_target == "@direct" || p.home_target == "@reject" || !ids.contains(p.home_target)))
        return fc::tr("config.error.route_missing");
    for (const auto& g : p.groups) {
        if (!single_line(g.name) || g.name.find(',') != g.name.npos)
            return fc::tr("config.error.group_name");
        if (!define(g)) return fc::tr("config.error.group_reserved");
    }
    if (auto error = group_error(p, ids); !error.empty()) return error;
    if (p.rules.empty() || p.rules.back().type != "MATCH") return fc::tr("config.error.no_fallback");
    for (const auto& r : p.rules) {
        if (!ids.contains(r.target) || std::ranges::find(p.routes, r.target, &Route::id) != p.routes.end())
            return fc::tr("config.error.policy");
        if (auto error = rule_error(r, &r == &p.rules.back()); !error.empty()) return error;
    }
    return {};
}

std::string save_group(Profile& p, Group group) {
    auto next = p;
    if (group.type == "select") {
        group.url.clear();
        group.interval = group.tolerance = group.timeout_ms = 0;
    } else group.follow_home = false;
    if (group.id.empty()) {
        for (size_t i = 1; ; ++i) {
            group.id = "group-" + std::to_string(i);
            if (std::ranges::find(p.nodes, group.id, &Node::id) == p.nodes.end() &&
                std::ranges::find(p.routes, group.id, &Route::id) == p.routes.end() &&
                std::ranges::find(p.groups, group.id, &Group::id) == p.groups.end()) break;
        }
        next.groups.push_back(std::move(group));
    } else {
        auto it = std::ranges::find(next.groups, group.id, &Group::id);
        if (it == next.groups.end()) return fc::tr("config.error.edit_missing");
        *it = std::move(group);
    }
    if (auto error = validate(next); !error.empty()) return error;
    p.groups = std::move(next.groups);
    return {};
}

std::string remove_group(Profile& p, const std::string& id) {
    auto it = std::ranges::find(p.groups, id, &Group::id);
    if (it == p.groups.end()) return fc::tr("config.error.delete_missing");
    for (const auto& group : p.groups)
        if (std::ranges::find(group.members, id) != group.members.end())
            return fc::tf("config.error.used_by_group", sample_label(current_language(), group.id, group.name));
    for (size_t i = 0; i < p.rules.size(); ++i)
        if (p.rules[i].target == id)
            return fc::tf("config.error.used_by_rule", i + 1);
    p.groups.erase(it);
    return {};
}

std::string yaml(const Profile& p) {
    return yaml_for_binding(p, {});
}

std::string yaml_for_binding(const Profile& p, const BindHop& bind) {
    if (!validate(p).empty()) return {};
    // Only validated enums and numbers are emitted as plain scalars. All dynamic
    // text is single-line and quoted, including each complete comma-separated rule.
    std::ostringstream out;
    out.imbue(std::locale::classic());
    out << std::boolalpha
        << "mixed-port: " << p.mixed_port << '\n'
        << "allow-lan: " << p.allow_lan << '\n';
    if (p.allow_lan) {
        out << "bind-address: " << std::quoted(p.bind_address) << "\nlan-allowed-ips:\n";
        for (const auto& cidr : p.lan_allowed_ips) out << "  - " << std::quoted(cidr) << '\n';
        if (!p.lan_disallowed_ips.empty()) {
            out << "lan-disallowed-ips:\n";
            for (const auto& cidr : p.lan_disallowed_ips) out << "  - " << std::quoted(cidr) << '\n';
        }
    }
    out << "mode: " << p.mode << '\n'
        << "log-level: " << p.log_level << '\n'
        << "ipv6: " << p.ipv6 << '\n'
        << "unified-delay: " << p.unified_delay << '\n'
        << "tcp-concurrent: " << p.tcp_concurrent << '\n'
        << "dns:\n  enable: " << p.dns_enabled << '\n';
    if (p.dns_enabled) {
        out << "  enhanced-mode: " << (p.fake_ip ? "fake-ip" : "redir-host") << '\n';
        if (p.fake_ip) {
            out << "  fake-ip-range: " << std::quoted(p.fake_ip_range) << '\n'
                << "  fake-ip-filter:" << (p.fake_ip_filter.empty() ? " []\n" : "\n");
            for (const auto& domain : p.fake_ip_filter) out << "    - " << std::quoted(domain) << '\n';
        }
        out << "  nameserver:\n";
        for (const auto& s : p.dns) out << "    - " << std::quoted(s) << '\n';
    }
    write_proxies(out, p, bind);
    out << (p.groups.empty() ? "proxy-groups: []\n" : "proxy-groups:\n");
    for (const auto& g : p.groups) {
        out << "  - name: " << std::quoted(g.name) << "\n    type: " << g.type << '\n';
        if (g.follow_home && p.home_target.empty())
            out << "    x-daffy-home: pending\n";
        else if (g.follow_home)
            out << "    default-selected: " << std::quoted(policy(p, p.home_target)) << '\n';
        out << "    proxies:\n";
        if (g.follow_home && p.home_target.empty() && g.members.empty()) out << "      - \"REJECT\"\n";
        for (const auto& id : effective_members(p, g)) out << "      - " << std::quoted(policy(p, id)) << '\n';
        if (!g.url.empty()) out << "    url: " << std::quoted(g.url) << '\n';
        if (g.interval) out << "    interval: " << g.interval << '\n';
        if (g.tolerance) out << "    tolerance: " << g.tolerance << '\n';
        if (g.timeout_ms) out << "    timeout: " << g.timeout_ms << '\n';
    }
    out << "rules:\n";
    for (const auto& r : p.rules) {
        std::string entry = r.type + ",";
        if (r.type != "MATCH") entry += r.value + ",";
        entry += policy(p, r.target);
        if (r.no_resolve) entry += ",no-resolve";
        out << "  - " << std::quoted(entry) << '\n';
    }
    return out.str();
}
} // namespace fc::mihomo
