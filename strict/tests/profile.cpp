#include <fc/strict_profile.h>

#include <iostream>
#include <stdexcept>
#include <string_view>

namespace {
using fc::mihomo::Profile;
using fc::strict::make_normal_profile;
using fc::strict::make_strict_profile;
using fc::strict::ProxyEndpoint;
using fc::strict::RuntimeNode;
using fc::strict::RuntimeNodes;
using fc::strict::Transport;
using Peers = std::vector<ProxyEndpoint>;

int checks = 0;
#define CHECK(expr) do { ++checks; if (!(expr)) throw std::runtime_error(#expr); } while (false)

const Peers authorized{{"192.0.2.1", 1080}, {"192.0.2.2", 8443}, {"198.51.100.3", 1080}};
constexpr auto doh = "https://203.0.113.53/dns-query";

Profile example() {
    Profile p;
    p.nodes = {{"one", "A", "socks5", "192.0.2.1", 1080},
               {"two", "B", "socks5", "192.0.2.2", 8443}};
    p.dns = {"system", "192.0.2.53", "https://dns.example.invalid/dns-query", doh, "quic://192.0.2.4"};
    p.routes = {
        {"chain", "Route", {{"entry", "Entry", "socks5", "198.51.100.3", 1080},
                           {"relay", "Relay", "socks5", "198.51.100.4", 1090},
                           {"exit", "Exit", "socks5", "exit.example.invalid", 1091}}},
        {"unused", "Not exported", {{"unused", "Unused", "socks5", "192.0.2.99", 8000}}}
    };
    p.groups = {
        {"outer", "Manual", "select", {"@direct", "fail", "one"}},
        {"fail", "Failover", "fallback", {"auto", "@direct", "chain"}, "https://test.example.invalid", 120},
        {"auto", "Fast", "url-test", {"one", "two", "@direct"}, "https://test.example.invalid", 300, 25},
        {"closed", "Closed", "select", {"@direct"}},
        {"home", "Follow", "select", {"@direct"}, "", 0, 0, 0, true}
    };
    p.home_target = "chain";
    p.rules = {{"DOMAIN-SUFFIX", "local", "@direct"},
               {"IP-CIDR", "198.51.100.0/24", "@direct", true},
               {"DOMAIN", "proxy.example.invalid", "outer"},
               {"MATCH", "", "fail"}};
    return p;
}

void rejects(const Profile& p, const Peers& allowed = authorized) {
    const auto failed = make_strict_profile(p, allowed);
    CHECK(!failed.ok());
    CHECK(!failed.error.empty());
    CHECK(failed.yaml.empty());
    CHECK(failed.first_hops.empty());
    CHECK(failed.probe_target.empty());
    CHECK(failed.profile == Profile{});
}

void copy_and_rules() {
    auto p = example();
    p.allow_lan = true;
    const auto saved = p;
    const auto plan = make_strict_profile(p, authorized);
    CHECK(plan.ok());
    CHECK(plan.probe_target == "Route");
    CHECK(p == saved);
    p = {};
    const auto& copy = plan.profile;
    CHECK(fc::mihomo::validate(copy).empty());
    CHECK(copy.rules.size() == saved.rules.size());
    CHECK(copy.rules[0].target == "@reject");
    CHECK(copy.rules[1].target == "@reject");
    CHECK(copy.rules[2] == saved.rules[2]);
    CHECK(copy.rules[3] == saved.rules[3]);
    using Members = std::vector<std::string>;
    CHECK(copy.groups[0].members == Members({"fail", "one"}));
    CHECK(copy.groups[1].members == Members({"auto", "chain"}));
    CHECK(copy.groups[2].members == Members({"one", "two"}));
    CHECK(copy.groups[3].members == Members{"@reject"});
    CHECK(fc::mihomo::effective_members(copy, copy.groups[4]) == Members{"chain"});
    CHECK(copy.dns == Members{doh});
    for (const auto& node : copy.nodes) CHECK(!node.udp);
    for (const auto& route : copy.routes)
        for (const auto& hop : route.hops) CHECK(!hop.udp);
    CHECK(plan.first_hops == authorized);
    const auto& yaml = plan.yaml;
    CHECK(yaml.find("allow-lan: false") != yaml.npos);
    CHECK(yaml.find("bind-address:") == yaml.npos);
    CHECK(yaml.find("DIRECT") == yaml.npos);
    CHECK(yaml.find("\n    udp: true\n") == yaml.npos);
    CHECK(yaml.find("store-selected: false") != yaml.npos);
    CHECK(yaml.find("default-selected: \"Route\"") != yaml.npos);
    CHECK(yaml.find("dialer-proxy: \"Route · 中转 1\"") != yaml.npos);
    CHECK(yaml.find("dialer-proxy: \"Route · 中转 2\"") != yaml.npos);
    CHECK(yaml.find("192.0.2.99") == yaml.npos);
    CHECK(yaml.find("name: GLOBAL\n    type: select\n    proxies: [REJECT]") != yaml.npos);
    CHECK(yaml.find("name: \"FC-DNS\"\n    type: select\n    proxies:\n      - \"Route\"") != yaml.npos);
    std::size_t groups = 0;
    for (std::size_t pos = 0; (pos = yaml.find("empty-fallback: REJECT", pos)) != yaml.npos; ++pos)
        ++groups;
    CHECK(groups == copy.groups.size() + 2);
    CHECK(yaml.ends_with("rules:\n"
                         "  - \"NETWORK,UDP,REJECT\"\n"
                         "  - \"DOMAIN-SUFFIX,local,REJECT\"\n"
                         "  - \"IP-CIDR,198.51.100.0/24,REJECT,no-resolve\"\n"
                         "  - \"DOMAIN,proxy.example.invalid,Manual\"\n"
                         "  - \"NETWORK,TCP,Failover\"\n"
                         "  - \"MATCH,REJECT\"\n"));
}

void minimal_and_routes() {
    auto p = example();
    p.rules = {{"MATCH", "", "@direct"}};
    p.groups.clear();
    p.home_target.clear();
    const auto locked = make_strict_profile(p, authorized);
    CHECK(locked.ok());
    CHECK(locked.probe_target == "A");
    CHECK(locked.profile.rules.front().target == "@reject");
    CHECK(locked.first_hops.size() == 2);
    CHECK(locked.yaml.ends_with("rules:\n  - \"NETWORK,UDP,REJECT\"\n  - \"MATCH,REJECT\"\n"));
    CHECK(locked.yaml.find("dialer-proxy") == locked.yaml.npos);
    p.nodes.clear();
    rejects(p);
    p.home_target = "chain";
    const auto routed = make_strict_profile(p, authorized);
    CHECK(routed.ok());
    CHECK(routed.first_hops == Peers{authorized.back()});
    CHECK(routed.yaml.find("name: \"Route\"") != routed.yaml.npos);
    p.home_target.clear();
    p.groups = {{"chain-group", "Group", "select", {"chain"}}};
    p.rules[0].target = "chain-group";
    const auto referenced = make_strict_profile(p, authorized);
    CHECK(referenced.ok());
    CHECK(referenced.probe_target == "Route");
    CHECK(referenced.first_hops == routed.first_hops);
    p.routes[0].hops[0].server = "first.example.invalid";
    rejects(p);
}

void dns_and_peers() {
    auto p = example();
    p.fake_ip = true;
    p.dns.push_back("https://[2001:db8::53]:8443/dns-query");
    const auto safe = make_strict_profile(p, authorized);
    CHECK(safe.ok());
    CHECK(safe.profile.dns.size() == 2);
    CHECK(safe.yaml.find("enhanced-mode: fake-ip") != safe.yaml.npos);
    CHECK(safe.yaml.find("  prefer-h3: false") != safe.yaml.npos);
    CHECK(safe.yaml.find("  fallback: []") != safe.yaml.npos);
    CHECK(safe.yaml.find("\"system\"") == safe.yaml.npos);
    CHECK(safe.yaml.find("192.0.2.53") == safe.yaml.npos);
    CHECK(safe.yaml.find("dns.example.invalid") == safe.yaml.npos);
    for (const std::string key : {"nameserver", "proxy-server-nameserver", "default-nameserver"})
        CHECK(safe.yaml.find("\n  " + key + ":\n"
                             "    - \"https://203.0.113.53/dns-query#FC-DNS\"\n"
                             "    - \"https://[2001:db8::53]:8443/dns-query#FC-DNS\"\n") != safe.yaml.npos);
    p.dns_enabled = false;
    rejects(p);
    p.dns_enabled = true;
    for (const auto server : {"system", "192.0.2.53", "tls://192.0.2.53", "quic://192.0.2.53",
                              "https://dns.example.invalid", "https://192.0.2.53/dns-query#DIRECT",
                              "https://192.0.2.53/dns-query?param=1", "https://192.0.2.2:8443/dns-query"}) {
        p.dns = {server};
        rejects(p);
    }
    p.dns = {doh};
    rejects(p, {});
    rejects(p, {authorized[0], authorized[1]});
    rejects(p, {authorized[0], {"192.0.2.2", 443}, authorized[2]});
    p.nodes[1].server = "2001:db8::2";
    p.nodes[1].port = 443;
    const Peers v6{authorized[0], {"2001:db8:0:0:0:0:0:2", 443}, authorized[2]};
    CHECK(make_strict_profile(p, v6).ok());
    p.dns = {"https://[2001:db8::2]/dns-query"};
    rejects(p, v6);
    p.dns = {doh};
    p.nodes[0].server = "198.51.100.3"; // also the first hop in Route
    const auto shared = make_strict_profile(p, v6);
    CHECK(shared.ok());
    CHECK(shared.first_hops.size() == 2);
}

void rejects_invalid_source() {
    for (const auto mode : {"global", "direct", "other"}) {
        auto p = example();
        p.mode = mode;
        rejects(p);
    }
    auto p = example();
    p.groups[2].members.push_back("outer");
    rejects(p);
    p = example();
    p.nodes[0].server = "entry.example.invalid";
    rejects(p);
    for (const auto name : {"FC-DNS", "PASS-RULE", "DIRECT", "DIRECT\u3000", "COMPATIBLE", "GLOBAL"}) {
        p = example();
        p.groups[1].name = name;
        rejects(p);
    }
}

void literal_values() {
    auto p = example();
    p.nodes.front().id = "@fc-dns";
    p.nodes.front().name = "Node \"A\"";
    p.groups = {{"fail", "Fail", "fallback", {"@direct"}, "https://test.example.invalid", 120}};
    p.rules = {{"DOMAIN-KEYWORD", "DIRECT", "fail"}, {"MATCH", "", "@fc-dns"}};
    p.home_target.clear();
    p.dns.push_back("https://192.0.2.2:8443/dns-query");
    const auto plan = make_strict_profile(p, authorized);
    CHECK(plan.ok());
    CHECK(plan.profile.dns.size() == 1);
    CHECK(plan.profile.groups.front().members == std::vector<std::string>{"@reject"});
    CHECK(plan.yaml.find("DOMAIN-KEYWORD,DIRECT,Fail") != plan.yaml.npos);
    CHECK(plan.yaml.find("NETWORK,TCP,Node \\\"A\\\"") != plan.yaml.npos);
    CHECK(plan.probe_target == "Node \"A\"");
}

const ProxyEndpoint tcp{"192.0.2.15", 443, Transport::tcp};
const ProxyEndpoint udp{"192.0.2.15", 443, Transport::udp};
constexpr auto fake_secret = "not-a-real-secret";

Profile single() {
    Profile p;
    p.nodes = {{"n", "Exit", "socks5", tcp.ip, tcp.port}};
    p.dns = {doh};
    p.rules = {{"DOMAIN-SUFFIX", "local", "@direct"}, {"MATCH", "", "n"}};
    return p;
}

RuntimeNode options(const std::string& protocol) {
    RuntimeNode node;
    node.server = tcp.ip;
    node.port = tcp.port;
    node.protocol = protocol;
    if (protocol == "vless") node.uuid = "00000000-0000-4000-8000-000000000001";
    else if (protocol == "socks5" || protocol == "http" || protocol == "https") {
        node.username = "offline-user";
        node.password = fake_secret;
    } else node.password = fake_secret;
    if (protocol == "ss") node.cipher = "aes-256-gcm";
    return node;
}

void invalid(const RuntimeNode& cfg) {
    const auto result = make_strict_profile(single(), {tcp, udp}, {{"n", cfg}});
    CHECK(!result.ok() && !result.error.empty());
    CHECK(result.yaml.empty() && result.first_hops.empty() && result.profile == Profile{});
    CHECK(result.error.find(fake_secret) == result.error.npos);
    CHECK(result.probe_target.empty());
}

void ordinary_options() {
    auto p = example();
    p.mixed_port = 15432;
    p.allow_lan = true;
    p.bind_address = "[::1]";
    p.lan_disallowed_ips = {"192.168.22.0/24"};
    p.ipv6 = true;
    p.fake_ip = true;
    p.fake_ip_filter = {};
    p.log_level = "warning";
    p.tcp_concurrent = p.unified_delay = false;
    p.nodes[1].udp = false;
    p.groups[1].timeout_ms = 1500;
    p.groups[3].members.push_back("@reject");
    for (const auto mode : {"rule", "global", "direct"}) {
        p.mode = mode;
        const auto original = p;
        const auto normal = make_normal_profile(p);
        CHECK(normal.ok() && p == original);
        CHECK(normal.yaml == fc::mihomo::yaml(p));
        CHECK(normal.yaml.find("IP-CIDR,198.51.100.0/24,DIRECT,no-resolve") != normal.yaml.npos);
        CHECK(normal.yaml.find("Not exported") == normal.yaml.npos);
        CHECK(normal.yaml.find("FC-DNS") == normal.yaml.npos);
    }
    p = {};
    p.dns_enabled = false;
    p.rules = {{"MATCH", "", "@direct"}};
    const auto direct = make_normal_profile(p, {});
    CHECK(direct.ok() && direct.yaml == fc::mihomo::yaml(p));
    CHECK(direct.yaml.ends_with("dns:\n  enable: false\nproxies: []\nproxy-groups: []\nrules:\n  - \"MATCH,DIRECT\"\n"));
    p.allow_lan = true;
    p.lan_allowed_ips = {"0.0.0.0/0"};
    CHECK(!make_normal_profile(p).ok());
    p = example();
    p.groups[2].members.push_back("outer");
    CHECK(!make_normal_profile(p).ok());
}

void ordinary_runtime() {
    auto p = single();
    p.mode = "global";
    p.dns = {"system", "tls://dns.example.invalid", "192.0.2.53"};
    p.allow_lan = true;
    p.lan_disallowed_ips = {"10.1.0.0/16"};
    for (const std::string protocol : {"socks5", "http", "https", "vless", "trojan", "ss", "hysteria2"}) {
        auto cfg = options(protocol);
        p.nodes.front().protocol = protocol;
        p.nodes.front().server = cfg.server = "first.example.invalid";
        cfg.udp = protocol != "http" && protocol != "https";
        const auto source = p;
        const auto normal = make_normal_profile(p, {{"n", cfg}});
        CHECK(normal.ok() && normal.error.empty() && source == p);
        const auto& out = normal.yaml;
        const auto type = protocol == "https" ? "http" : protocol;
        CHECK(out.find("type: " + type + "\n    server: \"first.example.invalid\"") != out.npos);
        CHECK(out.find("mode: global") != out.npos);
        CHECK(out.find("allow-lan: true") != out.npos);
        CHECK(out.find("lan-disallowed-ips:\n  - \"10.1.0.0/16\"") != out.npos);
        CHECK(out.find("  nameserver:\n    - \"system\"\n    - \"tls://dns.example.invalid\"") != out.npos);
        CHECK(out.ends_with("  - \"DOMAIN-SUFFIX,local,DIRECT\"\n  - \"MATCH,Exit\"\n"));
        CHECK(out.find(protocol == "vless" ? cfg.uuid : fake_secret) != out.npos);
        if (protocol == "socks5") CHECK(out.find("    udp: true\n") != out.npos);
        for (const auto field : {"\ntun:", "\nsecret:", "\nexternal-controller", "#FC-DNS", "NETWORK,UDP,REJECT"})
            CHECK(out.find(field) == out.npos);
        CHECK(!make_normal_profile(p, {}).ok());
        if (protocol != "socks5") CHECK(!make_normal_profile(p).ok());
    }
}

void ordinary_chain() {
    auto p = single();
    p.nodes.front().name = "Route · 中转 1";
    p.routes = {{"r", "Route", {{"in", "Entry", "trojan", tcp.ip, 443},
                                 {"out", "Exit", "hysteria2", "last.example.invalid", 443}}}};
    p.home_target = "r";
    p.groups = {{"follow", "Home", "select", {"@direct", "n"}, "", 0, 0, 0, true}};
    p.rules.back().target = "follow";
    RuntimeNodes table{{"n", options("https")}, {"in", options("trojan")}, {"out", options("hysteria2")}};
    table["out"].server = "last.example.invalid";
    CHECK(!make_normal_profile(p, table).ok()); // The upstream must carry QUIC.
    table["in"].udp = true;
    table["in"].network = "grpc";
    table["in"].grpc_service = "test.rpc";
    const auto normal = make_normal_profile(p, table);
    CHECK(normal.ok());
    const auto& out = normal.yaml;
    CHECK(out.find("dialer-proxy: \"Route · 中转 1 (2)\"") != out.npos);
    CHECK(out.find("default-selected: \"Route\"\n    proxies:\n      - \"Route\"\n      - \"DIRECT\"") != out.npos);
    CHECK(out.find("grpc-service-name: \"test.rpc\"") != out.npos);
    CHECK(out.find("type: trojan\n    server: \"192.0.2.15\"\n    port: 443\n    udp: true") != out.npos);
    table["out"].port = 8443;
    CHECK(!make_normal_profile(p, table).ok());
    table.erase("out");
    CHECK(!make_normal_profile(p, table).ok());
    p.groups[0].follow_home = false;
    const auto detached = make_normal_profile(p, table);
    CHECK(detached.ok() && detached.yaml.find("last.example.invalid") == detached.yaml.npos);
}

void ordinary_invalid() {
    const auto p = single();
    auto reject = [&](const RuntimeNode& node) {
        const auto result = make_normal_profile(p, {{"n", node}});
        CHECK(!result.ok() && result.yaml.empty() && !result.error.empty());
        CHECK(result.error.find(fake_secret) == result.error.npos);
    };
    auto cfg = options("https");
    cfg.password = "测试词\"\\: #one";
    const auto quoted = make_normal_profile(p, {{"n", cfg}});
    CHECK(quoted.ok() && quoted.yaml.find("password: \"测试词\\\"\\\\: #one\"") != quoted.yaml.npos);
    for (const auto fragment : {"\nsecret: abc", "\rtun:", "\xc2\x85", "\xe2\x80\xa8",
                                "\xc0\x80", "\xed\xa0\x80", "\xf4\x90\x80\x80", "\xe4"}) {
        cfg.password = std::string(fake_secret) + fragment;
        reject(cfg);
        invalid(cfg);
    }
    cfg.password = fake_secret;
    cfg.password.push_back('\0');
    reject(cfg);
    cfg = options("trojan");
    cfg.network = "ws\nexternal-controller: abc";
    reject(cfg);
    cfg = options("http");
    cfg.udp = true;
    reject(cfg);
    cfg = options("ss");
    cfg.server = "198.51.100.7";
    reject(cfg);
    cfg = options("https");
    cfg.tls = false;
    reject(cfg);
    auto bad = p;
    bad.nodes[0].protocol = "vless";
    CHECK(!make_normal_profile(bad, {{"n", options("trojan")}}).ok());
    bad = p;
    bad.nodes[0].server = cfg.server = "x\xe2\x80\xa8.example.invalid";
    cfg.tls = true;
    CHECK(!make_normal_profile(bad, {{"n", cfg}}).ok());
    bad = p;
    bad.rules[0].value = "local\nexternal-controller: bad";
    CHECK(!make_normal_profile(bad, {{"n", options("ss")}}).ok());
}

void runtime_protocols() {
    const auto base = single();
    auto cfg = options("vless");
    cfg.sni = "example.invalid";
    cfg.network = "WebSocket";
    cfg.ws_host = "ws.example.invalid";
    cfg.ws_path = "/data";
    cfg.udp = true;
    const auto ws = make_strict_profile(base, {tcp, udp}, {{"n", cfg}});
    CHECK(ws.ok() && ws.application_udp && ws.first_hops == Peers{tcp});
    CHECK(ws.profile.nodes[0].protocol == "vless");
    CHECK(base == single());
    CHECK(ws.yaml.find("type: vless") != ws.yaml.npos);
    CHECK(ws.yaml.find("uuid: \"" + cfg.uuid + "\"") != ws.yaml.npos);
    CHECK(ws.yaml.find("servername: \"example.invalid\"") != ws.yaml.npos);
    CHECK(ws.yaml.find("network: ws\n    ws-opts:\n      path: \"/data\"") != ws.yaml.npos);
    CHECK(ws.yaml.find("Host: \"ws.example.invalid\"") != ws.yaml.npos);
    CHECK(ws.yaml.find("DOMAIN-SUFFIX,local,REJECT") != ws.yaml.npos);
    CHECK(ws.yaml.ends_with("  - \"NETWORK,TCP,Exit\"\n  - \"NETWORK,UDP,Exit\"\n  - \"MATCH,REJECT\"\n"));

    cfg = options("trojan");
    cfg.network = "gRPC";
    cfg.grpc_service = "offline.test";
    cfg.sni = "tls.example.invalid";
    cfg.udp = true;
    const auto grpc = make_strict_profile(base, {tcp}, {{"n", cfg}});
    CHECK(grpc.ok() && grpc.application_udp && grpc.first_hops == Peers{tcp});
    CHECK(grpc.yaml.find("sni: \"tls.example.invalid\"") != grpc.yaml.npos);
    CHECK(grpc.yaml.find("grpc-service-name: \"offline.test\"") != grpc.yaml.npos);
    CHECK(grpc.yaml.find("skip-cert-verify: false") != grpc.yaml.npos);
    auto changed = cfg;
    changed.password = "another-offline-value";
    const auto other = make_strict_profile(base, {tcp}, {{"n", changed}});
    CHECK(other.ok() && other.profile == grpc.profile && other.yaml != grpc.yaml);
    CHECK(grpc.yaml.find(fake_secret) != grpc.yaml.npos && grpc.error.empty());

    for (const auto protocol : {"socks5", "http", "https"}) {
        cfg = options(protocol);
        cfg.password = "word\": #line\\tail";
        const auto account = make_strict_profile(base, {tcp, udp}, {{"n", cfg}});
        CHECK(account.ok() && !account.application_udp && account.first_hops == Peers{tcp});
        CHECK(account.yaml.find("username: \"offline-user\"") != account.yaml.npos);
        CHECK(account.yaml.find("password: \"word\\\": #line\\\\tail\"") != account.yaml.npos);
        CHECK(account.yaml.find("NETWORK,UDP,REJECT") != account.yaml.npos);
        if (cfg.protocol == "https") {
            CHECK(account.yaml.find("type: http\n") != account.yaml.npos);
            CHECK(account.yaml.find("tls: true") != account.yaml.npos);
        }
        cfg.udp = true;
        invalid(cfg); // Even a matching UDP peer does not pin a SOCKS5 ASSOCIATE relay.
        cfg.udp = false;
        cfg.username.clear();
        invalid(cfg);
    }
}

void transports() {
    auto p = single();
    auto cfg = options("hysteria2");
    const auto quic = make_strict_profile(p, {tcp, udp}, {{"n", cfg}});
    CHECK(quic.ok() && !quic.application_udp && quic.first_hops == Peers{udp});
    CHECK(quic.yaml.find("type: hysteria2") != quic.yaml.npos);
    CHECK(quic.yaml.find("ports:") == quic.yaml.npos);
    CHECK(quic.yaml.find("NETWORK,UDP,REJECT") != quic.yaml.npos);
    CHECK(!make_strict_profile(p, {tcp}, {{"n", cfg}}).ok());
    cfg.udp = true;
    p.dns = {"https://192.0.2.15/dns-query"};
    CHECK(make_strict_profile(p, {udp}, {{"n", cfg}}).application_udp);
    CHECK(!make_strict_profile(p, {udp, tcp}, {{"n", cfg}}).ok());
    p = single();
    cfg = options("ss");
    CHECK(make_strict_profile(p, {tcp, udp}, {{"n", cfg}}).first_hops == Peers{tcp});
    cfg.udp = true;
    CHECK(!make_strict_profile(p, {tcp}, {{"n", cfg}}).ok());
    CHECK(!make_strict_profile(p, {udp}, {{"n", cfg}}).ok());
    const auto ss = make_strict_profile(p, {udp, tcp, udp}, {{"n", cfg}});
    CHECK(ss.ok() && ss.application_udp && ss.first_hops == Peers({tcp, udp}));
    CHECK(ss.yaml.find("cipher: \"aes-256-gcm\"") != ss.yaml.npos);
    p.nodes[0].udp = false;
    const auto no_udp = make_strict_profile(p, {tcp}, {{"n", cfg}});
    CHECK(no_udp.ok() && !no_udp.application_udp && no_udp.first_hops == Peers{tcp});
    p = single();
    p.nodes.push_back({"b", "Backup", "http", tcp.ip, tcp.port});
    p.groups = {{"fail", "Fallback", "fallback", {"n", "b"}, "https://test.invalid", 300},
                {"manual", "Manual", "select", {"fail"}}};
    p.rules.back().target = "manual";
    const auto mixed = make_strict_profile(p, {tcp, udp}, {{"n", cfg}, {"b", options("http")}});
    CHECK(mixed.ok() && !mixed.application_udp && mixed.first_hops == Peers{tcp});
    CHECK(mixed.yaml.find("NETWORK,UDP,REJECT") != mixed.yaml.npos);
}

void runtime_chain() {
    auto p = single();
    p.nodes.clear();
    p.groups = {{"g", "Chain", "select", {"route"}}};
    p.routes = {{"route", "Two", {{"a", "First", "socks5", tcp.ip, tcp.port},
                                  {"b", "Second", "socks5", "198.51.100.4", 443}}}};
    p.rules.back().target = "g";
    RuntimeNodes table{{"a", options("ss")}, {"b", options("vless")}};
    table["b"].server = "198.51.100.4";
    table["b"].udp = true;
    const auto stream = make_strict_profile(p, {tcp}, table);
    CHECK(stream.ok() && stream.application_udp && stream.first_hops == Peers{tcp});
    CHECK(stream.yaml.find("dialer-proxy: \"Two · 中转 1\"") != stream.yaml.npos);
    CHECK(!stream.profile.routes[0].hops[0].udp && stream.profile.routes[0].hops[1].udp);
    table["b"] = options("hysteria2");
    table["b"].server = "198.51.100.4";
    CHECK(!make_strict_profile(p, {tcp, udp}, table).ok()); // SS may not carry the required QUIC.
    table["a"].udp = true;
    const auto bound = make_strict_profile(p, {udp}, table);
    CHECK(bound.ok() && !bound.application_udp && bound.first_hops == Peers{udp});
    table["a"] = options("trojan");
    table["a"].udp = true;
    const auto encapsulated = make_strict_profile(p, {tcp}, table);
    CHECK(encapsulated.ok() && !encapsulated.application_udp && encapsulated.first_hops == Peers{tcp});
    table["b"].server = "198.51.100.5";
    CHECK(!make_strict_profile(p, {tcp}, table).ok());
    table.erase("b");
    CHECK(!make_strict_profile(p, {tcp}, table).ok());
}

void pinned_entries() {
    auto p = single();
    auto cfg = options("vless");
    p.nodes.front().server = cfg.server = "edge.example.invalid";
    cfg.network = "ws";
    CHECK(!make_strict_profile(p, {tcp}, {{"n", cfg}}).ok());
    cfg.pinned_ip = tcp.ip;
    p.routes = {{"multi", "Chain", {{"first", "First", "socks5", tcp.ip, tcp.port}, p.nodes.front()}}};
    p.home_target = "multi";
    RuntimeNodes table{{"n", cfg}, {"first", options("trojan")}};
    auto result = make_strict_profile(p, {tcp}, table);
    CHECK(result.ok() && result.first_hops == Peers{tcp});
    CHECK(p.nodes.front().server == cfg.server);
    CHECK(result.profile.nodes.front().server == tcp.ip);
    CHECK(result.profile.routes.front().hops.back().server == cfg.server);
    CHECK(result.yaml.find("servername: \"edge.example.invalid\"") != result.yaml.npos);
    CHECK(result.yaml.find("Host: \"edge.example.invalid\"") != result.yaml.npos);
    table["n"].pinned_ip = "198.51.100.7";
    CHECK(!make_strict_profile(p, {tcp}, table).ok());
    table["n"].pinned_ip = "127.0.0.1";
    CHECK(!make_strict_profile(p, {tcp}, table).ok());
    table["n"] = options("socks5");
    table["n"].tls = true;
    table["n"].server = cfg.server;
    table["n"].pinned_ip = tcp.ip;
    CHECK(!make_strict_profile(p, {tcp}, table).ok());
    cfg = options("ss");
    cfg.pinned_ip = "192.0.2.16";
    CHECK(!make_strict_profile(single(), {{cfg.pinned_ip, 443}}, {{"n",cfg}}).ok());
}

void refuse_invalid_runtime() {
    CHECK(!make_strict_profile(single(), {tcp}, {}).ok());
    auto p = single();
    p.nodes.front().protocol = "Trojan";
    CHECK(make_strict_profile(p, {tcp}, {{"n", options("trojan")}}).ok());
    CHECK(!make_strict_profile(p, {tcp}, {{"n", options("ss")}}).ok());
    auto cfg = options("ss");
    cfg.server = "192.0.2.99";
    invalid(cfg);
    cfg = options("ss");
    cfg.port = 444;
    invalid(cfg);
    cfg = options("ss");
    cfg.cipher = "none";
    invalid(cfg);
    cfg = options("vless");
    cfg.uuid = "invalid";
    invalid(cfg);
    cfg = options("trojan");
    cfg.password += "\n    dialer-proxy: DIRECT";
    invalid(cfg);
    cfg = options("trojan");
    cfg.tls = false;
    invalid(cfg);
    cfg = options("trojan");
    cfg.network = "ws";
    cfg.ws_path = "//unexpected.invalid";
    invalid(cfg);
    cfg.ws_path = "/path";
    cfg.ws_host = "name\r\nHost: bad";
    invalid(cfg);
    cfg = options("vless");
    cfg.network = "grpc";
    cfg.grpc_service = "bad\nservice";
    invalid(cfg);
    cfg = options("hysteria2");
    cfg.network = "ws";
    invalid(cfg);
    cfg = options("https");
    cfg.sni = "domain:443";
    invalid(cfg);
    invalid(options("direct"));
}
} // namespace

int main() {
    try {
        copy_and_rules();
        minimal_and_routes();
        dns_and_peers();
        rejects_invalid_source();
        literal_values();
        ordinary_options();
        ordinary_runtime();
        ordinary_chain();
        ordinary_invalid();
        runtime_protocols();
        transports();
        runtime_chain();
        pinned_entries();
        refuse_invalid_runtime();
        std::cout << checks << " offline strict profile checks passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Strict profile check failed: " << error.what() << '\n';
        return 1;
    }
}
