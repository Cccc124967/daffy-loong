#include "yaml_tree.h"
#include "config_samples.h"

namespace fc::mihomo {
namespace {
using namespace detail;

constexpr View general_keys[]{"mixed-port", "allow-lan", "bind-address", "lan-allowed-ips",
    "lan-disallowed-ips", "mode", "log-level", "ipv6", "unified-delay", "tcp-concurrent"};
constexpr View dns_keys[]{"enable", "enhanced-mode", "nameserver", "fake-ip-range", "fake-ip-filter"};
constexpr View sections[]{"", "dns", "proxies", "proxy-groups", "rules"};

bool contains(const auto& keys, View key) {
    return std::ranges::find(keys, key) != std::end(keys);
}

void read_lan(const Item& root, Profile& p, const Profile& base) {
    root.read("allow-lan", p.allow_lan);
    // Disabled sections omit their children from generated YAML. Keep the
    // user's dormant form settings across unrelated edits and re-enabling.
    if (!p.allow_lan) {
        p.bind_address = base.bind_address;
        p.lan_allowed_ips = base.lan_allowed_ips;
        p.lan_disallowed_ips = base.lan_disallowed_ips;
    } else {
        // An active imported policy stands alone. Never fill a missing
        // allowlist from another profile or from the form's suggestions.
        // Missing/invalid ranges keep this section in the source editor.
        p.lan_allowed_ips.clear();
    }
    root.read("bind-address", p.bind_address);
    root.read("lan-allowed-ips", p.lan_allowed_ips);
    root.read("lan-disallowed-ips", p.lan_disallowed_ips);
}

void read_general(const Item& root, Profile& p, const Profile& base) {
    const auto* port = root.find("mixed-port");
    p.mixed_port_set = port && port->integer() != 0;
    if (p.mixed_port_set) p.mixed_port = port->port(true);
    root.read("mode", p.mode);
    root.read("log-level", p.log_level);
    for (auto* word : {&p.mode, &p.log_level})
        for (auto& c : *word) if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
    root.read("ipv6", p.ipv6);
    root.read("tcp-concurrent", p.tcp_concurrent);
    root.read("unified-delay", p.unified_delay);
    read_lan(root, p, base);
}

// A separate anchored setting can lock the whole General tab. Home can
// still identify an explicit policy, but must never infer it from an alias,
// a merged mapping or a missing allowlist. Runtime authorization is separate.
void project_plain_lan(const Item& root, Profile& p) try {
    const auto* flag = root.find("allow-lan");
    if (!flag || !flag->plain || flag->text != "true" || root.decorated || root.find("<<")) return;
    for (auto key : {"allow-lan", "mixed-port", "bind-address", "lan-allowed-ips", "lan-disallowed-ips"})
        if (auto* item = root.find(key); item && item->protected_tree) return;
    auto candidate = p;
    read_lan(root, candidate, p);
    if (validate_lan(candidate).empty()) p = std::move(candidate);
} catch (const Invalid&) {
    // The text-only editor retains the original value and its diagnostics.
}

void read_dns(const Item& root, Profile& p, const Profile& base) {
    p.dns_enabled = false;
    p.dns = base.dns;
    p.fake_ip = base.fake_ip;
    p.fake_ip_filter = base.fake_ip_filter;
    p.fake_ip_range = base.fake_ip_range;
    if (const auto* dns = root.find("dns")) {
        if (dns->kind != YAML_MAPPING_START_EVENT) fail(dns->line, "yaml.import.map");
        dns->read("enable", p.dns_enabled);
        if (const auto* mode = dns->find("enhanced-mode")) {
            if (mode->scalar() != "fake-ip" && mode->text != "redir-host") fail(mode->line, "yaml.import.dns");
            p.fake_ip = mode->text == "fake-ip";
        }
        if (p.dns_enabled && base.dns_enabled) p.dns.clear();
        if (p.fake_ip && base.fake_ip && base.dns_enabled && p.dns_enabled) p.fake_ip_filter.clear();
        dns->read("nameserver", p.dns);
        dns->read("fake-ip-range", p.fake_ip_range);
        dns->read("fake-ip-filter", p.fake_ip_filter);
    }
}

struct Proxy {
    Node node;
    std::string dialer, route;
    int line;
    bool same_hop(const Node& other) const {
        return node.server == other.server && node.port == other.port && node.udp == other.udp &&
               node.protocol == other.protocol;
    }
};

std::vector<Proxy> read_proxies(const Item& root) {
    std::vector<Proxy> entries;
    const auto* proxies = root.find("proxies");
    if (!proxies) return entries;
    for (const auto& row : proxies->list()) {
        auto& entry = entries.emplace_back();
        entry.line = row.line;
        auto& node = entry.node;
        node.name = row.require("name").scalar();
        node.protocol = row.require("type").scalar();
        row.read("dialer-proxy", entry.dialer);
        if (row.find("x-daffy-route")) {
            row.fields({"name", "type", "x-daffy-route", "x-daffy-hop", "dialer-proxy"});
            entry.route = row.require("x-daffy-route").scalar();
            node.id = row.require("x-daffy-hop").scalar();
            if (node.protocol != "reject" || node.id.empty() ||
                (!entry.route.starts_with("route:") && entry.route != "endpoint:" + node.id))
                fail(row.line, "yaml.import.alias");
            node.protocol = "home";
            continue;
        }
        row.fields({"name", "type", "server", "port", "udp", "dialer-proxy"});
        if (node.protocol != "socks5") fail(row.line, "yaml.import.protocol");
        node.server = row.require("server").scalar();
        node.port = row.require("port").port();
        node.udp = false;
        row.read("udp", node.udp);
    }
    return entries;
}

using Policies = std::map<std::string, std::string, std::less<>>;

// The previous writer saved Home aliases as home-N.example.invalid instead
// of stable IDs. Only an explicit default-selected proves a live binding.
// Never infer a fixed route or a catalog index from that number or name.
constexpr auto old_home = "legacy:home";
bool old_home_hop(const Node& n) {
    constexpr View prefix = "home-", suffix = ".example.invalid";
    View host = n.server;
    if (n.protocol != "socks5" || n.port != 1080 || !host.starts_with(prefix) || !host.ends_with(suffix))
        return false;
    host.remove_prefix(prefix.size());
    host.remove_suffix(suffix.size());
    return !host.empty() && host.find_first_not_of("0123456789") == View::npos;
}

std::string resolve(const Policies& policies, View name, int line) {
    if (auto it = policies.find(name); it != policies.end()) return it->second;
    named(line, "yaml.import.policy", name);
}

// Recover the saved chain by stable ID even after a Home switch or rename.
// The runtime always resolves that ID again against the live catalog.
void read_nodes(const Item& root, const Profile& base, Profile& p, Policies& policies) {
    auto rows = read_proxies(root);
    std::map<View, Proxy*> names;
    std::set<View> dialers;
    for (auto& row : rows) {
        if (!names.emplace(row.node.name, &row).second) fail(row.line, "yaml.import.name");
        if (!row.dialer.empty()) dialers.insert(row.dialer);
    }
    if (const auto* groups = root.find("proxy-groups"); groups &&
        std::ranges::any_of(rows, [](const Proxy& row) { return old_home_hop(row.node); })) {
        for (const auto& group : groups->list()) {
            const auto* pinned = group.find("default-selected");
            if (!pinned || !names.contains(pinned->scalar())) continue;
            auto* step = names.at(pinned->scalar());
            if (!old_home_hop(step->node) || !step->route.empty()) continue;
            for (;;) {
                if (!step->route.empty() || (!old_home_hop(step->node) && !legacy_sample_node(step->node)))
                    fail(step->line, "yaml.import.alias");
                step->route = old_home;
                if (step->dialer.empty()) break;
                if (!names.contains(step->dialer)) fail(step->line, "yaml.import.alias");
                step = names.at(step->dialer);
            }
        }
    }
    std::set<View> hops;
    p.routes = base.routes;
    std::erase_if(p.routes, [](const Route& r) { return r.id == old_home; });
    std::set<View> linked;
    for (const auto& row : rows) {
        if (row.route.empty() || dialers.contains(row.node.name)) continue;
        if (!linked.insert(row.route).second) fail(row.line, "yaml.import.alias");
        Route saved{row.route, row.node.name, {}};
        for (auto* step = &row; ; ) {
            if (step->route != row.route || !hops.insert(step->node.name).second)
                fail(step->line, "yaml.import.alias");
            saved.hops.push_back(step->node);
            if (step->dialer.empty()) break;
            if (!names.contains(step->dialer)) fail(step->line, "yaml.import.alias");
            step = names.at(step->dialer);
        }
        std::ranges::reverse(saved.hops);
        auto prior = std::ranges::find(p.routes, saved.id, &Route::id);
        if (prior == p.routes.end()) p.routes.push_back(saved);
        else if (prior->name != saved.name || !std::ranges::equal(prior->hops, saved.hops, {}, &Node::id, &Node::id))
            *prior = saved;
        policies.emplace(saved.name, saved.id);
    }
    // A real proxy supplied by a user can have the same name as a Home
    // route. A name alone never grants permission to replace that proxy.
    std::erase_if(p.routes, [&](const Route& route) {
        return !linked.contains(route.id) && names.contains(route.name) &&
               !route.hops.empty() && route.hops.front().protocol == "home";
    });
    for (const auto& route : p.routes) {
        if (linked.contains(route.id) || !names.contains(route.name)) continue;
        View alias = route.name;
        for (auto it = route.hops.rbegin(); it != route.hops.rend(); ++it) {
            if (!names.contains(alias)) fail(names.at(route.name)->line, "yaml.import.alias");
            const auto* proxy = names.at(alias);
            if (!hops.insert(alias).second || !proxy->same_hop(*it)) fail(proxy->line, "yaml.import.alias");
            alias = proxy->dialer;
        }
        if (!alias.empty()) fail(names.at(route.name)->line, "yaml.import.alias");
        policies.emplace(route.name, route.id);
    }
    std::set<std::string> reserved;
    std::map<View, const Node*> originals;
    std::map<std::pair<View, int>, const Node*> unique_hosts;
    for (const auto& n : base.nodes) {
        reserved.emplace(n.id);
        originals.emplace(n.name, &n);
        auto [index, inserted] = unique_hosts.emplace(std::pair{View(n.server), n.port}, &n);
        if (!inserted) index->second = nullptr;
    }
    for (const auto& g : base.groups) reserved.emplace(g.id);
    for (const auto& r : base.routes) reserved.emplace(r.id);
    int serial = 0;
    for (auto& row : rows) {
        auto& node = row.node;
        if (hops.contains(node.name)) continue;
        if (!row.dialer.empty() || !row.route.empty()) fail(row.line, "yaml.import.alias");
        const auto found = originals.find(node.name);
        if (found != originals.end()) node.id = found->second->id;
        else if (auto match = unique_hosts.find({node.server, node.port});
                 match != unique_hosts.end() && match->second && !names.contains(match->second->name)) {
            // An unambiguous rename keeps the stable Home selection intact.
            node.id = match->second->id;
            match->second = nullptr;
        } else {
            do { node.id = "yaml-node-" + std::to_string(++serial); } while (reserved.contains(node.id));
        }
        if (!policies.emplace(node.name, node.id).second) fail(row.line, "yaml.import.name");
        p.nodes.push_back(node);
    }
    p.home_target = base.home_target;
    if (!p.home_target.empty() && std::ranges::find(p.nodes, p.home_target, &Node::id) == p.nodes.end() &&
        std::ranges::find(p.routes, p.home_target, &Route::id) == p.routes.end())
        p.home_target.clear();
}

void read_groups(const Item& root, const Profile& base, Profile& p, Policies& policies) {
    const auto* groups = root.find("proxy-groups");
    if (!groups) return;
    if (groups->list().size() > 512) fail(groups->line, "yaml.import.limit");
    std::set<std::string> reserved;
    for (const auto& g : base.groups) reserved.insert(g.id);
    int serial = 0;
    for (const auto& row : groups->list()) {
        row.fields({"name", "type", "proxies", "default-selected", "url", "interval", "tolerance", "timeout", "x-daffy-home"});
        auto& group = p.groups.emplace_back();
        group.name = row.require("name").scalar();
        group.type = row.require("type").scalar();
        row.read("url", group.url);
        row.read("interval", group.interval);
        row.read("tolerance", group.tolerance);
        row.read("timeout", group.timeout_ms);
        auto old = std::ranges::find(base.groups, group.name, &Group::name);
        if (old != base.groups.end()) group.id = old->id;
        else {
            do { group.id = "yaml-group-" + std::to_string(++serial); } while (reserved.contains(group.id));
        }
        if (!policies.emplace(group.name, group.id).second) fail(row.line, "yaml.import.name");
    }
    // Resolve forward group references only after collecting all names.
    for (std::size_t i = 0; i < p.groups.size(); ++i) {
        auto& group = p.groups[i];
        const auto& row = groups->children[i];
        for (const auto& proxy : row.require("proxies").list())
            group.members.push_back(resolve(policies, proxy.scalar(), proxy.line));
        const auto prev = std::ranges::find(base.groups, group.id, &Group::id);
        if (const auto* pending = row.find("x-daffy-home")) {
            if (pending->scalar() != "pending" || row.find("default-selected")) fail(row.line, "yaml.import.default");
            p.home_target.clear();
            group.follow_home = true;
            if (group.members.size() == 1 && group.members.front() == "@reject") group.members.clear();
        } else if (const auto* pinned = row.find("default-selected")) {
            const auto id = resolve(policies, pinned->scalar(), pinned->line);
            if (id.starts_with("route:") || id.starts_with("endpoint:") || id == old_home ||
                std::ranges::any_of(p.nodes, [&](const Node& node) { return node.id == id && legacy_sample_node(node); }))
                p.home_target = id;
            if (p.home_target.empty() || group.members.empty() || group.members.front() != p.home_target ||
                resolve(policies, pinned->scalar(), pinned->line) != p.home_target ||
                std::ranges::count(group.members, p.home_target) != 1) fail(pinned->line, "yaml.import.default");
            group.follow_home = true;
            // The generator moves a pinned Home member to the front, merging
            // it with the live default. Recover the original fixed position.
            group.members.erase(group.members.begin());
            if (prev != base.groups.end()) {
                auto fixed = std::ranges::find(prev->members, p.home_target);
                if (fixed != prev->members.end()) {
                    const auto pos = std::min<std::ptrdiff_t>(fixed - prev->members.begin(), std::ssize(group.members));
                    group.members.insert(group.members.begin() + pos, p.home_target);
                }
            }
        }
    }
}

void read_rules(const Item& root, Profile& p, const Policies& policies) {
    for (const auto& row : root.require("rules").list()) {
        View fields = row.scalar();
        auto pop = [&]() {
            auto value = fields.substr(0, fields.find(','));
            fields.remove_prefix(value.size() + (value.size() < fields.size()));
            while (value.starts_with(' ')) value.remove_prefix(1);
            while (value.ends_with(' ')) value.remove_suffix(1);
            return value;
        };
        if (fields.ends_with(',')) fail(row.line, "yaml.import.rule");
        auto& rule = p.rules.emplace_back();
        rule.type = pop();
        if (rule.type != "MATCH") rule.value = pop();
        auto target = pop();
        if (target.empty()) fail(row.line, "yaml.import.rule");
        rule.target = resolve(policies, target, row.line);
        if (!fields.empty()) {
            if (pop() != "no-resolve" || !fields.empty()) fail(row.line, "yaml.import.rule");
            rule.no_resolve = true;
        }
    }
}

// Each form is an optional view of the source. In particular, DNS policy
// dictionaries are siblings of editable DNS settings, not a reason to discard
// those settings. Never deserialize an opaque section into an old sample.
ImportResult project(const Item& root, const Profile& base) {
    if (root.kind != YAML_MAPPING_START_EVENT) fail(root.line, "yaml.import.map");
    if (const auto* port = root.find("mixed-port"); port && port->kind != YAML_ALIAS_EVENT) {
        if (port->integer() > 65535) fail(port->line, "config.error.mixed_port");
    }
    ImportResult result;
    auto& p = result.profile;
    auto& coverage = result.coverage;
    auto& locked = coverage.text_only;
    p.dns_enabled = false;
    p.rules = {{"MATCH", "", "@reject"}}; // Never emitted for a text-only rule list.
    const auto* dns = root.find("dns");
    coverage.extended = root.protected_tree;
    for (const auto& entry : root.children) {
        if (contains(general_keys, entry.key)) {
            if (entry.protected_tree) locked[0] = true;
        } else if (!contains(sections, entry.key) || entry.key.empty()) coverage.extended = true;
    }
    if (dns) {
        locked[1] = dns->decorated || dns->find("<<");
        for (const auto& child : dns->children) {
            if (!contains(dns_keys, child.key)) coverage.extended = true;
            else if (child.protected_tree || child.children.size() > 4096) locked[1] = true;
        }
    }
    // Merged root keys may affect any tab. Aliases remain opaque and never
    // get expanded. Large sections stay in the virtualized text editor.
    if (root.decorated || root.find("<<")) locked.fill(true);
    if (root.find("proxy-providers")) locked[2] = true;
    for (int tab = 2; tab <= 4; ++tab) {
        const auto* field = root.find(sections[tab]);
        if (field && (field->protected_tree || field->children.size() > 4096)) locked[tab] = true;
    }
    auto attempt = [&](int tab, auto decode) {
        if (locked[tab]) return;
        try {
            auto candidate = p;
            decode(candidate);
            if (validate(candidate).empty()) {
                p = std::move(candidate);
                return;
            }
        } catch (const Invalid&) {
            // A valid mihomo extension can be outside the form's vocabulary.
        }
        locked[tab] = true;
    };
    attempt(0, [&](Profile& next) { read_general(root, next, base); });
    if (locked[0]) {
        // An opaque sibling (e.g. an anchored setting) must not substitute
        // the form defaults for a plain mode or listener on the Home screen.
        const auto* port = root.find("mixed-port");
        p.mixed_port_set = port && port->kind == YAML_SCALAR_EVENT && port->integer() != 0;
        if (p.mixed_port_set) p.mixed_port = port->port(true);
        if (const auto* mode = root.find("mode"); mode && mode->kind == YAML_SCALAR_EVENT) {
            auto name = mode->text;
            for (auto& c : name) if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
            if (name == "direct" || name == "global" || name == "rule") p.mode = std::move(name);
        }
        project_plain_lan(root, p);
    }
    if (!p.mixed_port_set) coverage.extended = true;
    if (!root.find("mixed-port") && (root.find("port") || root.find("socks-port")))
        p.mixed_port = 17891; // Managed fallback only. Keep the original document unchanged.
    attempt(1, [&](Profile& next) {
        // A pasted DNS map with no nameserver must not inherit example hosts.
        const auto* enabled = dns ? dns->find("enable") : nullptr;
        if (enabled && enabled->text == "false" && !coverage.extended) read_dns(root, next, base);
        else read_dns(root, next, Profile{});
    });
    Policies policies{{"DIRECT", "@direct"}, {"REJECT", "@reject"}};
    attempt(2, [&](Profile& next) { read_nodes(root, base, next, policies); });
    if (locked[2]) locked[3] = true;
    attempt(3, [&](Profile& next) { read_groups(root, base, next, policies); });
    if (locked[3]) locked[4] = true;
    attempt(4, [&](Profile& next) {
        next.rules.clear();
        read_rules(root, next, policies);
    });
    // Renaming policies would break references in opaque rules. Leave those
    // related edits to the full editor where every reference is visible.
    if (locked[4] && (!p.groups.empty() || root.find("proxy-groups"))) locked[3] = true;
    coverage.extended |= std::ranges::any_of(locked, [](bool b) { return b; });
    return result;
}
} // namespace

ImportResult import_yaml(std::string_view source, const Profile& base) try {
    return project(Reader(source).parse(), base);
} catch (const Invalid& e) {
    return {{}, e.line ? tf("yaml.import.line", e.line, e.message) : e.message, e.line};
}

std::string yaml_section(std::string_view source, int tab) try {
    if (tab < 0 || tab > 4) return {};
    const auto root = Reader(source).parse();
    std::string result;
    for (const auto& part : root.children) {
        if ((tab == 0 && contains(general_keys, part.key)) ||
            (tab > 0 && part.key == sections[tab]) ||
            (tab == 2 && part.key == "proxy-providers") ||
            (tab == 4 && (part.key == "rule-providers" || part.key == "sub-rules"))) {
            if (!result.empty()) result += '\n';
            result += source.substr(part.key_begin, part.end - part.key_begin);
        }
    }
    return result.empty() ? std::string(source) : result;
} catch (const Invalid&) {
    return std::string(source);
}

} // namespace fc::mihomo
