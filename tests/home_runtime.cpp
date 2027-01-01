#include "home_runtime.h"
#include "protected_yaml.h"
#include "yaml_tree.h"

#include <iostream>
#include <stdexcept>

namespace {
using namespace fc;
using mihomo::detail::Reader;
#define CHECK(...) do { if (!(__VA_ARGS__)) throw std::runtime_error( \
    "home_runtime.cpp " + std::to_string(__LINE__) + ": " #__VA_ARGS__); } while (false)

const std::vector<Endpoint> catalog{{"local-1", "First"}, {"local-2", "Exit"}};
constexpr int port = 17891;

Home linked_home() {
    Home h;
    h.selected = 1;
    h.relays = {0};
    h.custom = {{"custom", "Office", "", {0, 1}}};
    h.active_group = "custom";
    return h;
}

// No clients, processes, credentials, files, or network calls.
std::optional<std::vector<std::string>> resolve(const std::vector<RouteHop>& hops) {
    std::vector<std::string> rows;
    for (const auto& hop : hops) {
        if (hop.id != "local-1" && hop.id != "local-2") return {};
        auto row = "{type: socks5, server: 192.0.2.8, port: 1080, name: '" + hop.name + "'";
        if (!hop.dialer.empty()) row += ", dialer-proxy: '" + hop.dialer + "'";
        rows.push_back(row + ", password: dummy}");
    }
    return rows;
}

void load(ConfigDemo& plans, const std::string& source) {
    auto parsed = mihomo::import_yaml(source, plans.profile());
    CHECK(parsed.ok());
    plans.profiles[plans.selected] = parsed.profile;
    plans.documents[plans.selected] = {source, parsed.profile, parsed.coverage};
    plans.select(plans.selected);
}

std::string body(const HomeDocument& result) {
    CHECK(result.document && result.error.empty() && result.document->runtime_only());
    CHECK(result.document->profile().mixed_port == port);
    return result.document->body();
}

void labels(const HomeDocument& result, std::string_view first, std::string_view exit) {
    CHECK(result.document);
    const auto& names = result.document->route_labels();
    CHECK(names.size() == 2);
    CHECK(names[0].alias == first && names[0].name == "First" && names[0].dialer.empty());
    CHECK(names[1].alias == exit && names[1].name == "Exit" && names[1].dialer == first);
}

void home_labels() {
    auto h = linked_home();
    DesktopPreview session(h, catalog);
    h.mode = ProxyMode::global;
    auto renamed = catalog;
    const auto global = home_document(h, session.config, renamed, port, resolve);
    renamed.front().name = "Changed";
    labels(global, "FC-Hop-1", "FC-Hop-2");
    CHECK(body(global).find("First") == std::string::npos && body(global).find("Exit") == std::string::npos);
    h.mode = ProxyMode::direct;
    const auto direct = home_document(h, session.config, catalog, port, {});
    CHECK(direct.document && direct.document->route_labels().empty());
    h.mode = ProxyMode::rule;
    const auto rules = home_document(h, session.config, catalog, port, resolve);
    const auto root = Reader(body(rules)).parse();
    labels(rules, root.require("proxies").list().front().require("name").scalar(), "Office");
    for (const auto mode : {ProtectionMode::smart, ProtectionMode::strict}) {
        const auto plan = mihomo::compile_protected_yaml(*rules.document, mode);
        if (!plan.ok()) throw std::runtime_error("home protection: " + plan.error);
        CHECK(plan.allow_direct == (mode == ProtectionMode::smart));
        CHECK(plan.first_hops.size() == 1 && plan.first_hops.front().ip == "192.0.2.8");
        CHECK(plan.probe_target == "Office");
        CHECK(mihomo::compile_protected_yaml(*global.document, mode).ok());
        CHECK(!mihomo::compile_protected_yaml(*direct.document, mode).ok());
    }
}

void user_profiles() {
    ConfigDemo plans;
    const std::string source = R"(mixed-port: 7890
mode: global
port: 18130
authentication: ['test:only']
tun: {enable: true, stack: mixed, mtu: 1410}
x-extra: &extra {keep: 'original', rules: ['MATCH,Nested']}
dns: {enable: true, nameserver: [system], nameserver-policy: {'+.lan': system}}
proxies: [{name: FC-Hop-1, type: ss, server: 192.0.2.7, port: 443, cipher: aes-128-gcm, password: own}]
proxy-groups: [{name: Other, type: select, proxies: [FC-Hop-1]}]
rules: ['DOMAIN,example.org,DIRECT', 'MATCH,Other']
)";
    load(plans, source);
    CHECK(plans.extended());
    Home none;
    for (auto mode : {ProxyMode::rule, ProxyMode::direct, ProxyMode::global}) {
        none.mode = mode;
        const auto result = profile_document(none, plans, {}, port, {}, false);
        const auto text = body(result);
        CHECK(result.document->route_labels().empty());
        CHECK(result.document->proxy_auth() == "test:only" && result.document->listeners().size() == 1);
        CHECK(text.find("tun:\n  enable: false") != text.npos && text.find("mtu: 1410") != text.npos);
        CHECK(result.document->profile().mode ==
              (mode == ProxyMode::global ? "global" : mode == ProxyMode::direct ? "direct" : "rule"));
        CHECK(text.find("password: own") != text.npos && text.find("MATCH,Other") != text.npos);
        CHECK(text.find("MATCH,Nested") != text.npos && text.find("'+.lan': system") != text.npos);
        CHECK(text.find("dummy") == text.npos);
    }
    auto h = linked_home();
    const auto selected_profile = profile_document(h, plans, catalog, port, resolve, true);
    labels(selected_profile, "FC-2-Hop-1", "FC-2-Hop-2");
    const auto overridden = body(selected_profile);
    auto rule = Reader(overridden).parse();
    CHECK(rule.require("rules").list().back().scalar() == "MATCH,FC-2-Hop-2");
    CHECK(rule.require("rules").list().front().scalar() == "DOMAIN,example.org,DIRECT");
    CHECK(rule.require("x-extra").require("rules").list().front().scalar() == "MATCH,Nested");
    CHECK(rule.require("proxies").list().size() == 3);
    CHECK(rule.require("proxies").list()[1].require("dialer-proxy").scalar() == "FC-2-Hop-1");
    h.mode = ProxyMode::global;
    const auto global = Reader(body(profile_document(h, plans, catalog, port, resolve, true))).parse();
    const auto& groups = global.require("proxy-groups").list();
    CHECK(groups.size() == 2 && groups.front().require("name").scalar() == "GLOBAL");
    CHECK(groups.front().require("proxies").list().front().scalar() == "FC-2-Hop-2");
    CHECK(global.require("rules").list().back().scalar() == "MATCH,Other");
    ConfigDemo custom;
    load(custom, "mixed-port: 7890\nproxy-groups:\n  - name: GLOBAL\n    type: select\n    proxies: [DIRECT]\n"
                 "  - name: Secondary\n    type: select\n    proxies: [REJECT]\nrules: ['MATCH,DIRECT']\n");
    const auto existing = Reader(body(profile_document(h, custom, catalog, port, resolve, true))).parse();
    CHECK(existing.require("proxy-groups").list().size() == 2);
    CHECK(existing.require("proxy-groups").list().front().require("proxies").list().front().scalar() == "FC-Hop-2");
    CHECK(existing.require("proxy-groups").list().back().require("name").scalar() == "Secondary");
    h.mode = ProxyMode::direct;
    CHECK(body(profile_document(h, plans, {}, port, {}, true)).find("dummy") == std::string::npos);
    CHECK(plans.yaml == source);
    h.mode = ProxyMode::rule;
    CHECK(profile_document(h, plans, {}, port, {}, true).error == "live.node");
    CHECK(!profile_document(h, plans, catalog, 17892, resolve, false).document);
    for (auto target : {"DIRECT", "REJECT", "REJECT-DROP", "PASS", "PASS-RULE", "COMPATIBLE"}) {
        const auto match = std::string("MATCH,") + target;
        load(plans, "mixed-port: 7890\nrules: ['" + match + "']\n");
        CHECK(body(profile_document(h, plans, catalog, port, {}, false)).find(match) != std::string::npos);
        CHECK(body(home_document(h, plans, catalog, port, {})).find(match) != std::string::npos);
        const auto selected = Reader(body(profile_document(h, plans, catalog, port, resolve, true))).parse();
        CHECK(selected.require("rules").list().back().scalar() == "MATCH,FC-Hop-2");
    }
    load(plans, "mixed-port: 7890\nrules: ['DOMAIN,example.org,DIRECT']\n");
    CHECK(profile_document(h, plans, catalog, port, {}, false).document);
    CHECK(profile_document(h, plans, catalog, port, resolve, true).error == "live.noMatch");
    plans.documents[plans.selected].invalid = true;
    CHECK(!profile_document(h, plans, catalog, port, resolve, false).document);
}

void bound_profiles() {
    auto h = linked_home();
    DesktopPreview session(h, catalog);
    auto& plans = session.config;
    for (int i = 0; i < int(plans.profiles.size()); ++i) {
        plans.select(i);
        auto p = plans.profile();
        p.dns = {"tls://192.0.2.22"};
        p.fake_ip = true;
        plans.update(std::move(p));
        const auto original = plans.yaml + "x-extra: {keep: 'opaque'}\n";
        load(plans, original);
        CHECK(plans.extended());
        for (auto mode : {ProxyMode::rule, ProxyMode::global, ProxyMode::direct}) {
            h.mode = mode;
            const auto bound = profile_document(h, plans, catalog, port, resolve, false);
            const auto text = body(bound);
            CHECK(text.find("tls://192.0.2.22") != text.npos && text.find("fake-ip") != text.npos);
            CHECK(text.find("x-extra: {keep: 'opaque'}") != text.npos);
            const auto root = Reader(text).parse();
            const auto& nodes = root.require("proxies").list();
            CHECK(nodes.size() == 2 && nodes.back().require("name").scalar() == "Office");
            labels(bound, nodes.front().require("name").scalar(), "Office");
            CHECK(nodes.front().require("password").scalar() == "dummy");
            CHECK(nodes.back().require("dialer-proxy").scalar() == nodes.front().require("name").scalar());
            const auto selected = Reader(body(profile_document(h, plans, catalog, port, resolve, true))).parse();
            CHECK(selected.require("proxies").list().size() == 2);
            if (mode == ProxyMode::rule) {
                CHECK(selected.require("rules").list().back().scalar() == root.require("rules").list().back().scalar());
                const auto& group = selected.require("proxy-groups").list().back();
                CHECK(group.require("default-selected").scalar() == "Office");
            }
            if (mode == ProxyMode::global)
                CHECK(selected.require("proxy-groups").list().front().require("proxies").list().front().scalar() == "Office");
            CHECK(plans.yaml == original);
        }
    }
    h.mode = ProxyMode::rule;
    Home changed;
    changed.selected = 0;
    const auto switched = Reader(body(profile_document(changed, plans, catalog, port, resolve, true))).parse();
    CHECK(switched.require("proxies").list().size() == 1);
    CHECK(switched.require("proxy-groups").list().front().require("default-selected").scalar() == "First");
    CHECK(switched.require("rules").list().back().scalar() == "MATCH," + plans.profile().groups.front().name);
    auto missing = catalog;
    missing.back().retired = true;
    CHECK(!profile_document(h, plans, missing, port, resolve, false).document);
}

void template_bindings() {
    Home absent;
    absent.selected = -1;
    Home single;
    single.selected = 0;
    const auto linked = linked_home();
    for (int i = 0; i <= whitelist_profile; ++i) {
        DesktopPreview empty(absent, catalog);
        empty.config.select(i);
        const auto pending = empty.config.yaml + "x-keep: pending # retained\n";
        CHECK(!mihomo::compile_client_yaml(pending, 17892));
        CHECK(profile_document(absent, empty.config, catalog, port, resolve, false).error == "live.node");
        DesktopPreview active(linked, catalog);
        active.config.select(i);
        const auto saved = active.config.yaml + "x-keep: linked # retained\n";
        CHECK(!mihomo::compile_client_yaml(saved, 17892));
        load(active.config, pending);
        CHECK(match_follows_home(active.config.profile()));
        const auto resolved = body(profile_document(linked, active.config, catalog, port, resolve, true));
        CHECK(resolved.find("x-keep: pending") != resolved.npos && resolved.find("x-daffy-") == resolved.npos);
        CHECK(Reader(resolved).parse().require("proxies").list().size() == 2);
        CHECK(active.config.yaml == pending);
        DesktopPreview restarted(single, catalog);
        restarted.config.select(i);
        load(restarted.config, saved);
        restarted.show_saved_routes(catalog);
        CHECK(!restarted.config.modified() && restarted.config.profile().home_target == "endpoint:local-1");
        const auto rebound = body(profile_document(single, restarted.config, catalog, port, resolve, true));
        const auto root = Reader(rebound).parse();
        CHECK(root.require("proxies").list().size() == 1);
        CHECK(root.require("proxies").list().front().require("name").scalar() == "First");
        CHECK(root.require("proxy-groups").list().back().require("default-selected").scalar() == "First");
        CHECK(restarted.config.yaml == saved && rebound.find("x-keep: linked") != rebound.npos);
        load(empty.config, saved);
        empty.show_saved_routes(catalog);
        CHECK(empty.config.profile().home_target.empty() && empty.config.yaml == saved && !empty.config.modified());
        CHECK(profile_document(absent, restarted.config, catalog, port, resolve, false).error == "live.node");
    }
}

void legacy_binding() {
    const auto h = linked_home();
    DesktopPreview active(h, catalog);
    const std::string saved = R"(mixed-port: 17891
mode: rule
dns: {enable: true, nameserver: ['192.0.2.53']}
proxies:
  - {name: '香港 01', type: socks5, server: hk.example.invalid, port: 1080}
  - {name: Office, type: socks5, server: actual.test, port: 1080}
proxy-groups:
  - {name: Auto, type: url-test, proxies: ['香港 01', Office], url: 'https://check.example.invalid/204', interval: 300}
  - {name: Backup, type: fallback, proxies: ['香港 01'], url: 'https://check.example.invalid/204', interval: 300}
rules: ['MATCH,Auto']
x-extra: keep
)";
    load(active.config, saved);
    const auto text = body(profile_document(h, active.config, catalog, port, resolve, false));
    CHECK(active.config.yaml == saved && text.find("x-extra: keep") != text.npos && text.find(".invalid") == text.npos);
    const auto root = Reader(text).parse();
    CHECK(root.require("dns").require("nameserver").list().front().scalar() == "system");
    const auto& nodes = root.require("proxies").list();
    CHECK(nodes.size() == 3 && nodes.front().require("name").scalar() == "Office");
    CHECK(nodes.front().require("server").scalar() == "actual.test");
    CHECK(nodes.back().require("name").scalar() != "Office");
    const auto& groups = root.require("proxy-groups").list();
    CHECK(groups.front().require("type").scalar() == "url-test" && groups.back().require("type").scalar() == "fallback");
    CHECK(groups.front().require("url").scalar() == default_probe_url && groups.back().require("url").scalar() == default_probe_url);
    CHECK(groups.front().require("proxies").list().front().scalar() == nodes.back().require("name").scalar());
    const std::string old_chain = R"(mixed-port: 17891
mode: rule
proxies:
  - {name: 'Office · 中转 1', type: socks5, server: home-5.example.invalid, port: 1080}
  - {name: Office, type: socks5, server: home-6.example.invalid, port: 1080, dialer-proxy: 'Office · 中转 1'}
proxy-groups:
  - {name: Default, type: select, default-selected: Office, proxies: [Office]}
rules: ['MATCH,Default']
)";
    load(active.config, old_chain);
    CHECK(match_follows_home(active.config.profile()));
    Home single;
    single.selected = 0;
    const auto rebound = Reader(body(profile_document(single, active.config, catalog, port, resolve, true))).parse();
    CHECK(rebound.require("proxies").list().size() == 1);
    CHECK(rebound.require("proxies").list().front().require("name").scalar() == "First");
    CHECK(active.config.yaml == old_chain);
    auto fixed = old_chain;
    fixed.erase(fixed.find("default-selected:"), std::string("default-selected: Office, ").size());
    load(active.config, fixed);
    CHECK(!profile_document(h, active.config, catalog, port, resolve, true).document);
}

void starter_route() {
    ConfigDemo plans;
    load(plans, starter_yaml);
    const auto direct = Reader(body(profile_document({}, plans, {}, port, resolve, false))).parse();
    CHECK(direct.require("rules").list().size() == 1);
    CHECK(direct.require("rules").list().back().scalar() == "MATCH,DIRECT");
    CHECK(!direct.find("proxies") && !direct.find("proxy-providers"));
    Home home;
    home.selected = 0;
    const auto selected = Reader(body(profile_document(home, plans, catalog, port, resolve, true))).parse();
    CHECK(selected.require("proxies").list().size() == 1);
    CHECK(selected.require("rules").list().back().scalar() ==
          "MATCH," + selected.require("proxies").list().front().require("name").scalar());
    CHECK(plans.yaml == starter_yaml);
    CHECK(!profile_document(home, plans, {}, port, resolve, true).document);
}

void changed_fallback() {
    auto home = linked_home();
    DesktopPreview session(home, catalog);
    auto& plans = session.config;
    auto p = plans.profile();
    CHECK(p.groups.front().follow_home);
    p.rules.back().target = "@direct";
    plans.update(p);
    load(plans, plans.yaml);
    const auto external = Reader(body(profile_document(home, plans, catalog, port, resolve, false))).parse();
    CHECK(external.require("rules").list().back().scalar() == "MATCH,DIRECT");
    const auto selected = Reader(body(profile_document(home, plans, catalog, port, resolve, true))).parse();
    CHECK(selected.require("rules").list().back().scalar() == "MATCH,Office");
}

void pinned_profiles() {
    auto h = linked_home();
    h.selected = -1;
    h.active_group.clear();
    h.relays.clear();
    ConfigDemo plans;
    mihomo::Profile p;
    p.dns = {"system"};
    sync_routes(p, h, catalog);
    p.groups = {{"pinned", "Pinned", "select", {"route:custom"}}};
    p.rules = {{"MATCH", "", "pinned"}};
    plans.update(p);
    load(plans, plans.yaml + "x-keep: true\n");
    const auto source = body(profile_document(h, plans, catalog, port, resolve, false));
    CHECK(source.find("x-keep: true") != source.npos && source.find("MATCH,Pinned") != source.npos);
    CHECK(Reader(source).parse().require("proxies").list().size() == 2);
    h.custom.clear();
    CHECK(profile_document(h, plans, catalog, port, resolve, false).error == "live.node");
}
void shared_routes() {
    auto home = linked_home();
    ConfigDemo plans;
    const std::string saved = "mixed-port: 7890\nallow-lan: true\nbind-address: '*'\n"
        "lan-allowed-ips: [192.168.0.0/16]\nlan-disallowed-ips: [192.168.9.17/32]\n"
        "authentication: ['test:dummy']\nrules: ['MATCH,DIRECT']\n";
    load(plans, saved);
    std::shared_ptr<const mihomo::ClientYaml> original;
    for (auto mode : {ProxyMode::direct, ProxyMode::global, ProxyMode::rule}) {
        home.mode = mode;
        auto result = home_document(home, plans, catalog, port, resolve);
        CHECK(result.document && result.document->profile().allow_lan && plans.yaml == saved);
        CHECK(result.document->profile().mixed_port == port);
        if (!original) original = result.document;
        CHECK(original->same_lan(*result.document));
        CHECK(result.document->proxy_auth() == "test:dummy");
        const auto runtime = result.document->managed_body(false);
        CHECK(runtime.find("    port: 17891\n    udp: false") != runtime.npos);
        CHECK(runtime.find("192.168.9.17/32") != runtime.npos);
        CHECK(runtime.find("daffy-local") == runtime.npos);
    }
}
} // namespace

int main() try {
    home_labels();
    shared_routes();
    user_profiles();
    bound_profiles();
    template_bindings();
    legacy_binding();
    pinned_profiles();
    starter_route();
    changed_fallback();
    std::cout << "PASS profile routing, DNS, extensions, credentials isolation\n";
    return 0;
} catch (const std::exception& error) {
    std::cerr << error.what() << '\n';
    return 1;
}
