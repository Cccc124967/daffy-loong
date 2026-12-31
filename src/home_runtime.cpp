#include "home_runtime.h"
#include "desktop_core.h"
#include "yaml_tree.h"

#include <iomanip>
#include <set>
#include <sstream>

namespace fc {
namespace {
using Rows = std::vector<std::string>;
using View = std::string_view;
constexpr View session_settings = "profile: {store-selected: false, store-fake-ip: false}\ngeo-auto-update: false\n";

HomeDocument compile(View source, mihomo::RouteLabels labels = {}) {
    mihomo::RuntimeIssue issue;
    auto doc = mihomo::compile_client_yaml(source, DesktopCore::controller_port, true, &issue, std::move(labels));
    if (!doc) return {{}, issue.key.empty() ? "live.invalid" : issue.key, issue.field};
    return {std::move(doc), {}};
}

// Mirror the resolver's stable-ID lookup. Keep only the actual runtime
// aliases and display names, never an endpoint's options or resolved row.
std::optional<Rows> bind_rows(const std::vector<RouteHop>& hops, const std::vector<Endpoint>& catalog,
                              const ResolveHops& resolve, mihomo::RouteLabels& labels) {
    auto rows = resolve(hops);
    if (!rows || rows->size() != hops.size()) return {};
    std::map<View, const Endpoint*> requested;
    for (const auto& hop : hops) requested.emplace(hop.id, nullptr);
    for (const auto& node : catalog) {
        const auto it = requested.find(node.id);
        if (it != requested.end() && !node.retired) it->second = &node;
    }
    for (const auto& hop : hops)
        if (const auto* node = requested.at(hop.id))
            labels.push_back({hop.name, node->name, hop.dialer});
    return rows;
}

std::string proxy_list(const Rows& rows) {
    std::string out;
    for (const auto& row : rows) out += "  - " + row + "\n";
    return out;
}

// The last hop alone is the selectable outbound. Never let mihomo create
// its default GLOBAL selector, which also contains DIRECT and relay hops.
std::vector<RouteHop> private_path(const Home& home, const std::vector<Endpoint>& catalog,
                                   const std::string& prefix) {
    std::vector<RouteHop> out;
    auto append = [&](int id) {
        auto upstream = out.empty() ? std::string{} : out.back().name;
        out.push_back({catalog.at(id).id, prefix + std::to_string(out.size() + 1), std::move(upstream)});
    };
    for (int id : home.relays) append(id);
    append(home.selected);
    return out;
}

HomeDocument single_mode(const Home& home, const std::vector<Endpoint>& catalog, int port, const ResolveHops& resolve) {
    auto text = "mixed-port: " + std::to_string(port) + "\nallow-lan: false\nlog-level: silent\n" +
                std::string(session_settings);
    if (home.mode == ProxyMode::direct)
        return compile(text + "mode: direct\nrules: ['MATCH,DIRECT']\n");
    const auto path = private_path(home, catalog, "FC-Hop-");
    mihomo::RouteLabels labels;
    auto rows = bind_rows(path, catalog, resolve, labels);
    if (!rows) return {{}, "live.node"};
    text += "mode: global\nproxies:\n" + proxy_list(*rows) +
            "proxy-groups:\n  - {name: GLOBAL, type: select, proxies: [" + path.back().name + "]}\n"
            "rules: ['MATCH,REJECT']\n";
    return compile(text, std::move(labels));
}

// Only replace known fictional nodes from the built-in templates. Retain
// explicit real nodes, fixed routes and the original order of all rules.
void bind_legacy_samples(mihomo::Profile& p) {
    std::set<std::string> samples;
    std::erase_if(p.nodes, [&](const auto& n) {
        if (!legacy_sample_node(n)) return false;
        samples.emplace(n.id);
        return true;
    });
    if (samples.empty()) return;
    std::erase_if(p.rules, [](const auto& rule) {
        return rule.type == "DOMAIN" && rule.value == "intranet.example.invalid" && rule.target == "@direct";
    });
    std::erase_if(p.dns, [](View addr) {
        return addr == "192.0.2.53" || addr == "198.51.100.53" || addr == "tls://office.example.invalid" ||
               addr == "https://dns.invalid/dns-query" || addr == "tls://game.example.invalid";
    });
    if (p.dns.empty()) p.dns.push_back("system");
    for (auto& group : p.groups) {
        if (group.url == "https://check.example.invalid/204") group.url = default_probe_url;
        bool seen = group.follow_home;
        std::erase_if(group.members, [&](std::string& id) {
            if (samples.contains(id)) id = p.home_target;
            return id == p.home_target && std::exchange(seen, true);
        });
    }
    std::string fallback;
    for (auto& rule : p.rules) {
        if (!samples.contains(rule.target)) continue;
        if (fallback.empty()) {
            fallback = "fc-runtime-default";
            p.groups.push_back({fallback, mihomo::unique_route_name(p, "FC-Home"), "select", {p.home_target}});
        }
        rule.target = fallback;
    }
}

bool valid_path(const Home& home, const std::vector<Endpoint>& catalog) {
    std::set<int> path;
    auto available = [&](int index) {
        return size_t(index) < catalog.size() && !catalog[index].retired && path.insert(index).second;
    };
    if (!available(home.selected) || !std::ranges::all_of(home.relays, available)) return false;
    if (home.active_group.empty()) return home.relays.empty();
    const auto line = std::ranges::find(home.custom, home.active_group, &Group::id);
    return line != home.custom.end() && line->path.size() == path.size() && line->path.back() == home.selected &&
           std::equal(home.relays.begin(), home.relays.end(), line->path.begin());
}

struct Patch {
    size_t pos, length;
    std::string value;
};
void apply_patches(std::string& text, std::vector<Patch>& edits) {
    std::ranges::sort(edits, std::greater{}, &Patch::pos);
    for (const auto& edit : edits) text.replace(edit.pos, edit.length, edit.value);
}

View match_target(View line) {
    auto trim = [](View s) {
        const auto pos = s.find_first_not_of(" \t");
        return pos == s.npos ? View{} : s.substr(pos, s.find_last_not_of(" \t") - pos + 1);
    };
    const auto comma = line.find(',');
    if (comma == line.npos || trim(line.substr(0, comma)) != "MATCH") return {};
    const auto target = trim(line.substr(comma + 1));
    return target.find(',') == target.npos ? target : View{};
}

enum class RoutePolicy { preserve, proxy_only, explicit_selection };

// Work on the managed session body only. Never serialize a form projection
// in place of a complete user document. Opaque fields and rules stay intact.
HomeDocument user_profile(const Home& home, View source, const std::vector<Endpoint>& catalog,
                          int port, const ResolveHops& resolve, RoutePolicy policy, std::string bound_exit = {},
                          mihomo::RouteLabels labels = {}) {
    using namespace mihomo::detail;
    auto checked = compile(source, labels);
    if (!checked.document) return checked;
    auto base = std::move(checked.document);
    const auto root = Reader(base->body()).parse();
    const auto mode = home.mode == ProxyMode::global ? "global" : home.mode == ProxyMode::direct ? "direct" : "rule";
    if ((policy == RoutePolicy::preserve || home.mode == ProxyMode::direct) &&
        base->profile().mixed_port == port && base->profile().mode == mode)
        return {std::move(base), {}};

    auto text = base->body();
    std::vector<Patch> edits;
    auto replace = [&](const Item& item, std::string value) {
        if (item.decorated) throw Invalid{};
        edits.push_back({item.begin, item.end - item.begin, std::move(value)});
    };
    auto prepend = [&](const std::string& key, const Rows& rows) {
        if (auto* list = root.find(key)) {
            if (list->decorated) throw Invalid{};
            std::string items;
            if (list->flow) {
                for (const auto& row : rows) items += row + ", ";
                edits.push_back({list->begin + 1, 0, std::move(items)});
            } else {
                const auto line_start = text.rfind('\n', list->begin) + 1;
                const auto indent = text.substr(line_start, list->begin - line_start);
                if (indent.find_first_not_of(' ') != indent.npos || text.at(list->begin) != '-') throw Invalid{};
                for (const auto& row : rows) items += "- " + row + "\n" + indent;
                edits.push_back({list->begin, 0, std::move(items)});
            }
        } else text += key + ":\n" + proxy_list(rows);
    };

    if (base->profile().mixed_port != port) replace(root.require("mixed-port"), std::to_string(port));
    if (base->profile().mode != mode) replace(root.require("mode"), mode);

    const Item* match = nullptr;
    View target;
    bool builtin = false;
    if (policy != RoutePolicy::preserve && home.mode == ProxyMode::rule) {
        const auto& rules = root.require("rules").list();
        if (rules.empty()) return {{}, "live.noMatch"};
        match = &rules.back();
        target = match_target(match->scalar());
        if (target.empty()) return {{}, "live.noMatch"};
        builtin = target == "DIRECT" || target == "REJECT" || target == "REJECT-DROP" ||
                  target == "PASS" || target == "PASS-RULE" || target == "COMPATIBLE";
        if (builtin && policy == RoutePolicy::proxy_only) policy = RoutePolicy::preserve;
    }
    if (policy != RoutePolicy::preserve && home.mode != ProxyMode::direct) {
        if (!valid_path(home, catalog)) return {{}, "live.node"};
        std::set<std::string> names;
        const Item* global = nullptr;
        for (auto key : {View("proxies"), View("proxy-groups")})
            if (auto* list = root.find(key))
                for (const auto& node : list->list())
                    if (const auto* name = node.find("name")) {
                        names.insert(name->scalar());
                        if (key == "proxy-groups" && name->scalar() == "GLOBAL") global = &node;
                    }
        if (match && !builtin && target != "GLOBAL" && !names.contains(std::string(target))) return {{}, "live.noMatch"};
        if (bound_exit.empty()) {
            auto path = private_path(home, catalog, "FC-Hop-");
            for (int n = 2; std::ranges::any_of(path, [&](const auto& hop) { return names.contains(hop.name); }); ++n)
                path = private_path(home, catalog, "FC-" + std::to_string(n) + "-Hop-");
            auto rows = bind_rows(path, catalog, resolve, labels);
            if (!rows) return {{}, "live.node"};
            prepend("proxies", *rows);
            bound_exit = path.back().name;
        }
        std::ostringstream quoted;
        quoted << std::quoted(match ? "MATCH," + bound_exit : bound_exit);
        if (match) replace(*match, quoted.str());
        else {
            // Explicit global selection must not expose the private relay
            // hops or allow mihomo's implicit DIRECT default to win.
            auto selector = "{name: GLOBAL, type: select, proxies: [" + quoted.str() + "]}";
            if (global) replace(*global, std::move(selector));
            else prepend("proxy-groups", {selector});
        }
    }
    apply_patches(text, edits);
    return compile(text, std::move(labels));
}

HomeDocument rule_mode(const Home& home, const ConfigDemo& plans, const std::vector<Endpoint>& catalog,
                       int port, const ResolveHops& resolve) {
    auto p = plans.profile();
    sync_routes(p, home, catalog);
    if (p.home_target.empty()) return {{}, "live.node"};
    p.mode = "rule";
    p.mixed_port = port;
    bind_legacy_samples(p);
    std::vector<RouteHop> hops;
    auto text = mihomo::yaml_for_binding(p, [&](const auto& hop, const auto& name, const auto& dialer) {
        hops.push_back({hop.id, name, dialer});
    });
    if (text.empty()) return {{}, "live.invalid"};
    mihomo::RouteLabels labels;
    if (!hops.empty()) {
        auto rows = bind_rows(hops, catalog, resolve, labels);
        if (!rows) return {{}, "live.node"};
        // Typed serializer emits the proxies key exactly once at column 0.
        const auto pos = text.find("\nproxies:");
        if (pos == text.npos) return {{}, "live.invalid"};
        text.replace(pos + 1, text.find('\n', pos + 1) - pos, "proxies:\n" + proxy_list(*rows));
    }
    return compile(std::string(session_settings) + text, std::move(labels));
}

bool requires_home(const mihomo::Profile& p) {
    return std::ranges::any_of(p.groups, &mihomo::Group::follow_home) ||
           std::ranges::any_of(p.nodes, legacy_sample_node);
}

bool requires_binding(const mihomo::Profile& p) {
    return requires_home(p) || std::ranges::any_of(p.groups, [](const auto& group) {
        return std::ranges::any_of(group.members, [](View id) { return id.starts_with("route:"); });
    });
}

// The editor serializes linked routes as blocked local references.
// Replace only those rows in the private payload, retaining the user's own
// proxies and all settings the forms cannot represent.
HomeDocument bound_profile(const Home& home, const ConfigDemo& plans, const std::vector<Endpoint>& catalog,
                           int port, const ResolveHops& resolve, bool override_route) {
    using namespace mihomo::detail;
    auto p = plans.profile();
    sync_routes(p, home, catalog);
    if (requires_home(p) && (!valid_path(home, catalog) || p.home_target.empty())) return {{}, "live.node"};
    // Fixed group members do not require an active Home selection, but a
    // missing pinned line must never silently change the group's behavior.
    for (const auto& group : plans.profile().groups)
        for (const auto& id : group.members)
            if (id.starts_with("route:") && std::ranges::find(p.routes, id, &mihomo::Route::id) == p.routes.end())
                return {{}, "live.node"};
    bind_legacy_samples(p);
    std::vector<RouteHop> hops;
    if (mihomo::yaml_for_binding(p, [&](const auto& hop, const auto& name, const auto& dialer) {
            hops.push_back({hop.id, name, dialer});
        }).empty()) return {{}, "live.invalid"};

    const auto& original = plans.stored() && !plans.modified() ? plans.document()->baseline : plans.profile();
    auto text = plans.stored() ? mihomo::patch_yaml(plans.yaml, original, p, plans.document()->coverage)
                               : std::optional{std::string(session_settings) + mihomo::yaml(p)};
    if (!text) return {{}, "live.invalid"};
    mihomo::RouteLabels labels;
    if (!hops.empty()) {
        auto rows = bind_rows(hops, catalog, resolve, labels);
        if (!rows) return {{}, "live.node"};
        auto root = Reader(*text).parse();
        std::map<View, size_t> expected;
        for (size_t i = 0; i < hops.size(); ++i) expected.emplace(hops[i].name, i);
        std::vector<Patch> edits;
        for (const auto& node : root.require("proxies").list()) {
            const auto it = expected.find(node.require("name").scalar());
            if (it == expected.end()) continue;
            const auto* hop = node.find("x-daffy-hop");
            if (node.protected_tree || !node.find("x-daffy-route") || !hop ||
                hop->scalar() != hops[it->second].id) return {{}, "live.invalid"};
            edits.push_back({node.begin, node.end - node.begin, std::move((*rows)[it->second])});
            expected.erase(it);
        }
        if (!expected.empty()) return {{}, "live.invalid"};
        apply_patches(*text, edits);
    }
    const auto exit = mihomo::target_name(p, p.home_target);
    const bool bound = std::ranges::find(hops, exit, &RouteHop::name) != hops.end();
    // A follow-home group already routes through the bound exit. Bypassing
    // the group would silently change the user's policy and rule targets.
    if (home.mode == ProxyMode::rule && match_follows_home(p)) override_route = false;
    return user_profile(home, *text, catalog, port, resolve,
                        override_route ? RoutePolicy::explicit_selection : RoutePolicy::preserve,
                        bound ? exit : std::string{}, std::move(labels));
}
} // namespace

HomeDocument profile_document(const Home& home, const ConfigDemo& plans, const std::vector<Endpoint>& catalog,
                              int port, const ResolveHops& resolve, bool override_route) try {
    if (plans.invalid_file() || plans.patch_failed()) return {{}, "live.invalid"};
    if (requires_binding(plans.profile()))
        return bound_profile(home, plans, catalog, port, resolve, override_route);
    return user_profile(home, plans.yaml, catalog, port, resolve,
                        override_route ? RoutePolicy::explicit_selection : RoutePolicy::preserve);
} catch (...) {
    return {{}, "live.invalid"};
}

HomeDocument home_document(const Home& home, const ConfigDemo& plans, const std::vector<Endpoint>& catalog,
                           int port, const ResolveHops& resolve) try {
    if (home.mode != ProxyMode::direct && !valid_path(home, catalog)) return {{}, "live.node"};
    if (plans.profile().allow_lan)
        return profile_document(home, plans, catalog, port, resolve, true);
    if (home.mode != ProxyMode::rule) return single_mode(home, catalog, port, resolve);
    if (plans.invalid_file() || plans.patch_failed()) return {{}, "live.invalid"};
    if (plans.stored() && requires_binding(plans.profile()))
        return bound_profile(home, plans, catalog, port, resolve, false);
    if (plans.extended() || plans.stored())
        return user_profile(home, plans.yaml, catalog, port, resolve, RoutePolicy::proxy_only);
    return rule_mode(home, plans, catalog, port, resolve);
} catch (...) {
    return {{}, "live.invalid"};
}
} // namespace fc
