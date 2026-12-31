#include "yaml_import.h"
#include "client_yaml.h"
#include "config_samples.h"
#include <iostream>
#include <stdexcept>

using namespace fc;
using namespace fc::mihomo;
#define CHECK(...) do { if (!(__VA_ARGS__)) throw std::runtime_error(#__VA_ARGS__); } while (0)

namespace {
std::string replace(std::string s, const std::string& old, const std::string& value) {
    auto pos = s.find(old);
    CHECK(pos != s.npos);
    s.replace(pos, old.size(), value);
    return s;
}
void round_trip(const Profile& p) {
    auto raw = yaml(p);
    CHECK(!raw.empty());
    auto result = import_yaml("# Heading\n" + raw + "\n# Final comment", p);
    if (!result.ok()) throw std::runtime_error(result.error);
    CHECK(!result.coverage.extended);
    CHECK(result.profile == p);
}

void check_lan_runtime() {
    constexpr auto controller = 17892;
    const std::string base = "mixed-port: 18080\nallow-lan: true\n";
    const std::string acl = "lan-allowed-ips: ['192.168.5.0/24', 'fd00:1234::/64']\n";
    Profile dormant;
    dormant.bind_address = "192.168.5.72";
    dormant.lan_disallowed_ips = {"192.168.5.15/32"};
    const auto missing_acl = import_yaml(base, dormant);
    CHECK(missing_acl.ok() && missing_acl.coverage.extended && missing_acl.coverage.text_only[0]);
    const auto independent = import_yaml(base + acl, dormant);
    CHECK(independent.ok() && independent.profile.bind_address == "*" && independent.profile.lan_disallowed_ips.empty());
    const auto anchored = import_yaml(base + acl + "ipv6: &enabled true\n", dormant);
    CHECK(anchored.ok() && anchored.coverage.text_only[0] && anchored.profile.allow_lan);
    CHECK(anchored.profile.lan_allowed_ips == independent.profile.lan_allowed_ips);
    for (auto ambiguous : {"ipv6: &enabled true\n", "lan-allowed-ips: &ranges [10.0.0.0/8]\n",
                           "x-allowed: &ranges [10.0.0.0/8]\nlan-allowed-ips: *ranges\n"}) {
        const auto imported = import_yaml(base + ambiguous, dormant);
        CHECK(imported.ok() && imported.coverage.text_only[0] && !imported.profile.allow_lan);
        CHECK(!compile_client_yaml(base + ambiguous, controller));
    }
    const auto inactive = import_yaml("mixed-port: 18080\nallow-lan: false\n", dormant);
    CHECK(inactive.ok() && inactive.profile.bind_address == dormant.bind_address);
    auto enabled = inactive.profile;
    enabled.allow_lan = true;
    const auto patched = patch_yaml("mixed-port: 18080\nallow-lan: false\n", inactive.profile, enabled, inactive.coverage);
    CHECK(patched && patched->find("lan-allowed-ips:") != patched->npos && patched->find("192.168.5.15/32") != patched->npos);
    CHECK(compile_client_yaml(*patched, controller));
    const std::string source = base + acl +
        "bind-address: '192.168.5.4'\n"
        "lan-disallowed-ips:\n  - 192.168.5.9/32\n  - 'fd00:1234::5/128'\n"
        "external-controller: '0.0.0.0:19222'\nsecret: unwanted\n"
        "authentication: ['alice:private']\nskip-auth-prefixes: [127.0.0.0/8, '::1/128']\n"
        "dns: {enable: true, listen: '127.0.0.1:18083', nameserver: [system]}\n"
        "tun: {enable: true, stack: mixed}\n"
        "x-label: &label 线路\nx-copy: *label\nrules: ['MATCH,DIRECT']\n";
    const auto doc = compile_client_yaml(source, controller, false, nullptr, {{"FC-1", "线路", ""}});
    CHECK(doc && doc->source() == source && doc->profile().allow_lan);
    const auto& p = doc->profile();
    CHECK(p.bind_address == "192.168.5.4" && p.mixed_port == 18080 && validate_lan(p).empty());
    CHECK(p.lan_allowed_ips == std::vector<std::string>{"192.168.5.0/24", "fd00:1234::/64"});
    CHECK(p.lan_disallowed_ips == std::vector<std::string>{"192.168.5.9/32", "fd00:1234::5/128"});
    CHECK(doc->listeners().size() == 1 && doc->listeners().front().field == "dns.listen");
    CHECK(doc->proxy_auth() == "alice:private" && doc->body().find("daffy-lan") == source.npos);
    const auto managed = doc->managed_body(false);
    CHECK(managed.find("mixed-port: 0\nallow-lan: true\nbind-address: \"192.168.5.4\"") != source.npos);
    CHECK(managed.find("name: daffy-lan\n    type: mixed\n    listen: \"192.168.5.4\"\n    port: 18080\n    udp: false") != source.npos);
    CHECK(managed.find("name: daffy-local\n    type: mixed\n    listen: \"127.0.0.1\"\n    port: 18080\n    udp: false") != source.npos);
    for (auto field : {"192.168.5.0/24", "fd00:1234::/64", "192.168.5.9/32", "fd00:1234::5/128",
                       "127.0.0.1/32", "alice:private", "127.0.0.1:18083", "tun:\n  enable: false",
                       "x-copy: *label", "MATCH,DIRECT"})
        CHECK(managed.find(field) != source.npos);
    for (auto field : {"mixed-port: 18080", "external-controller", "unwanted", "users:", "udp: true"})
        CHECK(managed.find(field) == source.npos);
    CHECK(doc->managed_body(true).find("tun:") == source.npos && managed.starts_with(doc->managed_body(true)));
    CHECK(import_yaml(managed, {}).ok());
    const auto local = loopback_only(*doc);
    CHECK(local && local->runtime_only() && !local->profile().allow_lan && local->controller_port() == controller);
    CHECK(local->route_labels().size() == 1 && local->route_labels()[0].name == "线路");
    CHECK(local->profile().mixed_port == 18080 && local->proxy_auth() == doc->proxy_auth());
    CHECK(local->listeners() == doc->listeners() && local->tunnel().options == doc->tunnel().options);
    CHECK(local->managed_body(false) == local->body() && local->managed_body(true) == local->without_tun());
    for (auto field : {"bind-address:", "lan-allowed-ips:", "lan-disallowed-ips:", "daffy-lan"})
        CHECK(local->body().find(field) == source.npos);
    CHECK(doc->source() == source && doc->managed_body(false) == managed);
    CHECK(!doc->same_lan(*local) && !local->same_lan(*local));
    const auto expanded = replace(source, "'alice:private'", "'alice:private', 'bob:second'");
    const auto shared = compile_client_yaml(expanded, controller);
    const auto rerouted = compile_client_yaml(replace(expanded, "MATCH,DIRECT", "MATCH,REJECT"), controller, true);
    CHECK(shared && rerouted && shared->same_lan(*rerouted) && !doc->same_lan(*shared));
    for (auto [from, to] : std::initializer_list<std::pair<std::string, std::string>>{
            {"bob:second", "bob:third"}, {"127.0.0.0/8", "127.0.0.1/32"}, {"18080", "18081"},
            {"192.168.5.4", "192.168.5.5"}, {"192.168.5.0/24", "192.168.5.0/25"},
            {"192.168.5.9/32", "192.168.5.10/32"}}) {
        const auto changed = compile_client_yaml(replace(expanded, from, to), controller);
        CHECK(changed && !shared->same_lan(*changed));
    }
    const auto disabled = compile_client_yaml(
        "mixed-port: 18080\nallow-lan: false\nbind-address: '192.168.5.4'\n"
        "lan-allowed-ips: [10.0.0.0/8]\nlan-disallowed-ips: [127.0.0.1/32]\n"
        "listeners: [{name: local, type: http, listen: 127.0.0.1, port: 19000}]\n", controller);
    CHECK(disabled && disabled->body().find("127.0.0.1/32") != source.npos);
    for (bool tun : {true, false}) {
        const auto off = disabled->managed_body(tun);
        CHECK(off.find("allow-lan: false") != off.npos && off.find("mixed-port: 18080") != off.npos);
        CHECK(off.find("listeners:") != off.npos && off.find("bind-address:") == off.npos);
        CHECK(off.find("lan-allowed-ips:") == off.npos && off.find("lan-disallowed-ips:") == off.npos);
    }

    const auto wildcard = compile_client_yaml(
        R"({"allow-lan":true,"mixed-port":18080,"port":0,"lan-allowed-ips":["127.0.0.1/32","10.0.0.0/8"],"listeners":[]})",
        controller);
    CHECK(wildcard && wildcard->profile().bind_address == "*");
    const auto text = wildcard->managed_body(false);
    CHECK(text.find("lan-disallowed-ips: []") != text.npos);
    CHECK(text.find("listen: \"0.0.0.0\"") != text.npos && text.find("daffy-local") == text.npos);
    CHECK(text.find("127.0.0.1/32") == text.rfind("127.0.0.1/32"));
    CHECK(text.find("listeners:") == text.rfind("listeners:"));
    const auto v6 = compile_client_yaml(base + acl + "bind-address: '[fd00:1234::1]'\n", controller);
    CHECK(v6 && v6->managed_body(true).find("listen: \"fd00:1234::1\"") != source.npos);
    CHECK(v6->managed_body(true).find("daffy-local") != source.npos);
    for (auto invalid : {"", "lan-allowed-ips: []", "lan-allowed-ips: 10.0.0.0/8",
                         "lan-allowed-ips: [0.0.0.0/0]", "lan-allowed-ips: ['::/0']",
                         "lan-allowed-ips: ['::ffff:10.1.2.0/120']", "lan-allowed-ips: [10.1.2.3/24]",
                         "lan-allowed-ips: [10.0.0.0/8,10.0.0.0/8]", "lan-allowed-ips: [10.0.0.0/33]",
                         "lan-allowed-ips: [10.0.0.0/08]", "lan-allowed-ips: &unsafe [10.0.0.0/8]",
                         "lan-allowed-ips: [\"10.0.0.0\\0bad/8\"]"}) {
        RuntimeIssue issue;
        CHECK(!compile_client_yaml(base + invalid, controller, true, &issue));
        CHECK(issue.field == "lan-allowed-ips" && !issue.key.empty());
    }
    for (auto invalid : {"bind-address: 'host.invalid'", "bind-address: '[::ffff:c000:201]'",
                         "lan-disallowed-ips: [127.0.0.0/8]", "lan-disallowed-ips: [127.0.0.1/32]",
                         "lan-disallowed-ips: [192.168.5.0/24]", "lan-disallowed-ips: ['fd00:1234:0::/64']",
                         "port: 18081", "socks-port: 18082", "skip-auth-prefixes: [10.0.0.0/8]",
                         "listeners: [{name: own, type: mixed, port: 18081, listen: 127.0.0.1}]",
                         "dns: {enable: true, listen: '0.0.0.0:1053'}", "external-controller-pipe: any"})
        CHECK(!compile_client_yaml(base + acl + invalid, controller));
}

void check_runtime() {
    const auto opaque = import_yaml("mixed-port: 18905\nmode: Global\nipv6: &enabled true\n", Profile{});
    CHECK(opaque.ok() && opaque.coverage.text_only[0]);
    CHECK(opaque.profile.mixed_port == 18905 && opaque.profile.mode == "global");
    constexpr auto controller = 17892;
    const std::string source =
        "mixed-port: 18080\n"
        "secret: 'original-control-token'\n"
        "external-controller: 0.0.0.0:9090\n"
        "x-base: &base {type: vless, network: ws, port: 443, tls: true}\n"
        "proxies:\n"
        "  - <<: *base\n"
        "    name: 🇯🇵 东京\n"
        "    server: jp.example\n"
        "    uuid: 'synthetic-uuid'\n"
        "    ws-opts: {path: /chat}\n"
        "  - {name: Auth, type: socks5, server: us.example, port: 1080, password: '01#:#', username: demo}\n"
        "proxy-providers:\n"
        "  pool: {type: http, url: 'https://pool.example/path?abc', path: ./proxy/pool.yaml}\n"
        "proxy-groups:\n"
        "  - {name: Auto, type: load-balance, proxies: [🇯🇵 东京, Auth], use: [pool]}\n"
        "rule-providers:\n"
        "  web: {type: file, path: ./rules/web.yaml, behavior: domain}\n"
        "sniffer: {enable: true}\n"
        "dns:\n  enable: true\n  nameserver: [system]\n  nameserver-policy: {'+.internal': system}\n"
        "rules: ['RULE-SET,web,Auto', 'MATCH,DIRECT']\n";
    CHECK(import_yaml(source, {}).coverage.extended);
    const auto accepted = compile_client_yaml(source, controller);
    CHECK(accepted && accepted->source() == source);
    CHECK(accepted->profile().mixed_port == 18080 && !accepted->profile().allow_lan);
    const auto& body = accepted->body();
    for (const auto* part : {"vless", "🇯🇵 东京", "synthetic-uuid", "01#:#", "pool.example",
                             "load-balance", "nameserver-policy", "RULE-SET,web,Auto", "sniffer"})
        CHECK(body.find(part) != body.npos);
    CHECK(body.find("original-control-token") == body.npos && body.find("0.0.0.0:9090") == body.npos);
    CHECK(import_yaml(body, {}).ok());
    const auto json = compile_client_yaml(R"({"mixed-port":19091,"rules":["MATCH,DIRECT"],"secret":"old"})", controller);
    CHECK(json && json->body().find("old") == std::string::npos);
    CHECK(!compile_client_yaml("mixed-port: 7890\nx-options: &opts {listen: '0.0.0.0:53'}\ndns: {<<: *opts}\n", controller));
    CHECK(!compile_client_yaml("mixed-port: 7890\nx-options: &opts {enable: true}\ntun: *opts\n", controller));
    for (auto suffix : {"allow-lan: true", "tun: {auto-route: false}", "port: 17892",
                        "listeners: [{type: mixed, port: 8080}]", "external-controller-pipe: x",
                        "tunnels: ['tcp,127.0.0.1:2222,localhost:22,DIRECT']"}) {
        CHECK(import_yaml(source + suffix, {}).ok());
        CHECK(!compile_client_yaml(source + suffix, controller));
    }
    const std::string extra =
        "port: 18081\nsocks-port: 18082\nauthentication: ['alice:demo', 'bob:test']\n"
        "listeners: [{name: web, type: http, listen: 127.0.0.1, port: 18083}]\n"
        "dns: {enable: true, listen: '127.0.0.1:18084', nameserver: [system]}\n"
        "tun: {enable: true, device: old, stack: mixed, mtu: 1400, dns-hijack: ['any:53'], "
        "route-exclude-address: ['192.0.2.0/24']}\n";
    auto config = compile_client_yaml(extra, controller);
    CHECK(config && config->profile().mixed_port == 17891 && config->source() == extra);
    CHECK(config->proxy_auth() == "alice:demo" && config->listeners().size() == 4);
    CHECK(config->listeners().back().udp && config->listeners().back().port == 18084);
    CHECK(config->without_tun().find("tun:") == std::string_view::npos);
    CHECK(config->body().find("tun:\n  enable: false") != std::string::npos);
    CHECK(config->body().find("device: old") == std::string::npos);
    const auto roundtrip = compile_client_yaml(config->body(), controller, true);
    CHECK(roundtrip && roundtrip->body() == config->body() && roundtrip->source().empty());
    for (auto [suffix, field] : std::initializer_list<std::pair<std::string, std::string>>{
            {"port: 18080", "port"}, {"socks-port: 17892", "socks-port"},
            {"authentication: [sensitive-value]", "authentication"},
            {"authentication: ['a:1', 'a:2']", "authentication"},
            {"tun: {stack: bad}", "tun.stack"}, {"tun: {mtu: 80}", "tun.mtu"},
            {"tun: {auto-route: false}", "tun.auto-route"}, {"redir-port: 2222", "redir-port"},
            {"dns: {enable: true, listen: '0.0.0.0:53'}", "dns.listen"},
            {"listeners: [{name: open, type: http, port: 80}]", "listeners.listen"}}) {
        RuntimeIssue issue;
        CHECK(!compile_client_yaml("mixed-port: 18080\n" + suffix, controller, true, &issue));
        CHECK(issue.field == field && !issue.key.empty());
    }
    for (auto [from, to] : std::initializer_list<std::pair<std::string, std::string>>{
            {"port: 443", "port: 18080"}, {"mixed-port: 18080", "mixed-port: 17892"},
            {"jp.example", "preview.example.invalid"}, {"./proxy/pool.yaml", "../unowned"},
            {"dns:\n", "dns:\n  listen: 0.0.0.0:53\n"}}) {
        CHECK(!compile_client_yaml(replace(source, from, to), controller));
    }
}
}

int main() try {
    for (int i = 0; i <= whitelist_profile; ++i) round_trip(sample_profile(i));
    auto standalone = sample_profile(whitelist_profile);
    standalone.nodes = {{"hk", "香港 01", "socks5", "hk.test", 1080},
                        {"jp", "东京 01", "socks5", "jp.test", 1080},
                        {"sg", "新加坡 01", "socks5", "sg.test", 1080}};
    standalone.groups.front().members = {"hk", "jp", "sg"};
    auto base = standalone;
    base.allow_lan = true;
    base.lan_disallowed_ips = {"192.168.1.123/32"};
    base.fake_ip = true;
    base.home_target = "jp";
    round_trip(base);
    base.routes.push_back({"route:h", "Home", {base.nodes[0], base.nodes[1], base.nodes[2]}});
    base.home_target = "route:h";
    round_trip(base);
    base.groups[0].members.insert(base.groups[0].members.begin()+1, base.home_target);
    base.groups.push_back({"next", "Home · 中转 1", "select", {"hk","@reject","@direct"}});
    round_trip(base);
    const auto raw = yaml(base);
    // A replacement config may be entirely independent of the current Home
    // selection, including a real single-upstream desktop core profile.
    Profile local;
    local.mixed_port = 17891;
    local.dns_enabled = false;
    local.log_level = "silent";
    local.nodes.push_back({"upstream", "FC-SOCKS5", "socks5", "upstream.invalid", 1080, false});
    local.rules = {{"NETWORK", "TCP", "upstream"}, {"MATCH", "", "@reject"}};
    round_trip(local);
    auto home = standalone;
    home.home_target = "jp";
    auto renamed = yaml(home);
    const auto old_name = home.nodes[1].name;
    while (renamed.find(old_name) != renamed.npos)
        renamed = replace(renamed, old_name, "Tokyo relay");
    const auto same_host = import_yaml(renamed, home);
    CHECK(same_host.ok() && same_host.profile.home_target == "jp");
    CHECK(same_host.profile.nodes[1].name == "Tokyo relay");
    auto replacement = import_yaml(yaml(local), home);
    CHECK(replacement.ok() && replacement.profile.home_target.empty());
    CHECK(replacement.profile.nodes.size() == 1 && replacement.profile.rules.front().type == "NETWORK");
    CHECK(yaml(replacement.profile) == yaml(local));
    replacement = import_yaml("mixed-port: 7890\nproxies: []\nrules: ['MATCH,REJECT']\n", home);
    CHECK(replacement.ok() && replacement.profile.nodes.empty() && replacement.profile.groups.empty());
    CHECK(replacement.profile.home_target.empty());
    CHECK(import_yaml(replace(yaml(local), "NETWORK,TCP", "NETWORK,unknown"), home).coverage.text_only[4]);
    auto good = import_yaml(replace(raw, "mixed-port: 7890", "mixed-port: 1234  # port"), base);
    CHECK(good.ok() && good.profile.mixed_port == 1234 && good.profile.routes == base.routes);
    CHECK(import_yaml(replace(raw, "dialer-proxy:", "bad-proxy:"), base).coverage.text_only[2]);
    CHECK(import_yaml(replace(raw, "dialer-proxy: \"Home", "dialer-proxy: \"Unknown"), base).coverage.text_only[2]);
    CHECK(!import_yaml(replace(raw, "mixed-port: 7890", "mixed-port: 65536"), base).ok());
    CHECK(import_yaml(replace(raw, "default-selected: \"Home\"", "default-selected: \"DIRECT\""), base).coverage.text_only[3]);
    CHECK(!import_yaml("mixed-port: 80\nmixed-port: 81\n", base).ok());
    CHECK(!import_yaml("mixed-port: 80\n" + raw, base).ok());
    CHECK(import_yaml("mixed-port: 0", base).coverage.extended);
    CHECK(!import_yaml("mixed-port: hi", base).ok());
    CHECK(!import_yaml("mixed-port: [1234, 42", base).ok());
    CHECK(import_yaml("mixed-port: 8080\nrules: &r []", base).coverage.text_only[4]);
    CHECK(!import_yaml("mixed-port: 8080\nrules: *r", base).ok());
    CHECK(import_yaml("mixed-port: !!int 8080\nrules: [\"MATCH,DIRECT\"]", base).coverage.extended);
    CHECK(!import_yaml(raw + "\n---\n" + raw, base).ok());
    CHECK(import_yaml("tun:\n  enable: true\n" + raw, base).coverage.extended);
    CHECK(!import_yaml("# note\n- 42\n", base).ok());
    CHECK(!import_yaml("x: &a [*a]", base).ok());
    CHECK(!import_yaml("x: {same: 1, 'same': 2}", base).ok());
    CHECK(!import_yaml(std::string(max_import_bytes+1, 'x'), base).ok());
    const std::string simple =
        "mixed-port: 1234\n"
        "proxies: [{name: 'A: B', type: socks5, server: proxy.invalid, port: 1080, udp: true}]\n"
        "proxy-groups:\n"
        "  - {name: Main, type: select, proxies: [Next, 'A: B', DIRECT, REJECT]}\n"
        "  - {name: Next, type: select, proxies: ['A: B']}\n"
        "rules: ['DOMAIN,example.com,A: B', 'MATCH,Main']\n";
    good = import_yaml(simple, {});
    CHECK(good.ok() && good.profile.groups[0].members[0] == good.profile.groups[1].id);
    round_trip(good.profile);
    CHECK(import_yaml(replace(simple, "proxies: ['A: B']", "proxies: [Main]"), {}).coverage.text_only[3]);
    CHECK(import_yaml(replace(simple, "MATCH,Main", "MATCH,Missing"), {}).coverage.text_only[4]);
    CHECK(import_yaml(replace(simple, "udp: true", "udp: maybe"), {}).coverage.text_only[2]);
    CHECK(import_yaml(replace(simple, "udp: true", "password: 'hidden'"), {}).coverage.text_only[2]);
    check_runtime();
    check_lan_runtime();
    const auto zh = import_yaml("bad: ]\n" + raw, base);
    apply_language(Language::en);
    const auto en = import_yaml("bad: ]\n" + raw, base);
    CHECK(zh.line == 1 && en.line == 1 && zh.error != en.error && en.error.starts_with("Line 1"));
    CHECK(raw == yaml(base));
    std::cout << "PASS YAML import round trips, Home aliases, typed edits, references, syntax and limits\n";
} catch (const std::exception& error) {
    std::cerr << "FAIL " << error.what() << '\n';
    return 1;
}
