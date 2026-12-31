#include "protected_yaml.h"
#include "yaml_tree.h"

#include <iostream>
#include <stdexcept>

namespace {
using namespace fc;
using namespace fc::mihomo;
using strict::ProxyEndpoint;
using strict::Transport;
using Peers = std::vector<ProxyEndpoint>;

#define CHECK(...) do { if (!(__VA_ARGS__)) throw std::runtime_error( \
    "protected_yaml.cpp " + std::to_string(__LINE__) + ": " #__VA_ARGS__); } while (false)

std::shared_ptr<const ClientYaml> input(std::string_view text, RouteLabels labels = {}, bool home = false) {
    auto doc = compile_client_yaml(std::string("mixed-port: 17891\n") + std::string(text),
                                   17892, home, nullptr, std::move(labels));
    CHECK(doc);
    return doc;
}

void failed(const ProtectedYaml& result) {
    CHECK(!result.ok() && result.yaml.empty() && result.first_hops.empty() && result.probe_target.empty());
    CHECK(!result.allow_direct && !result.error.empty() && result.error.find("private") == std::string::npos);
}

const std::string home = R"(mode: rule
profile: {store-selected: true}
authentication: ["user:private"]
dns: {enable: true, nameserver: [system], fallback: [8.8.8.8], listen: "127.0.0.1:5353"}
tun: {enable: true, strict-route: false, route-exclude-address: ["0.0.0.0/0"]}
proxies:
  - {name: relay, type: ss, server: relay.example, port: 443, cipher: aes-128-gcm, password: "private", udp: true}
  - {name: exit, type: socks5, server: exit.example, port: 1080, dialer-proxy: relay, udp: true}
  - {name: unused, type: socks5, server: unused.example, port: 1081}
proxy-groups:
  - {name: outer, type: select, proxies: [unused, nested], default-selected: nested}
  - {name: nested, type: select, proxies: [exit]}
rules:
  - DOMAIN-SUFFIX,example.cn,DIRECT
  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve
  - MATCH,outer
)";
const RouteLabels labels{{"relay", "First", ""}, {"exit", "Second", "relay"}};

void protected_copy() {
    const auto doc = input(home, labels, true);
    const auto original = doc->body();
    unsigned lookups = 0;
    const auto resolve = [&](std::string_view server) {
        CHECK(server == "relay.example");
        ++lookups;
        return "192.0.2.9";
    };
    for (const auto mode : {ProtectionMode::smart, ProtectionMode::strict}) {
        const bool smart = mode == ProtectionMode::smart;
        const auto result = compile_protected_yaml(*doc, mode, resolve);
        CHECK(result.ok() && result.allow_direct == smart);
        CHECK(result.probe_target == "exit");
        CHECK(result.first_hops == Peers{{"192.0.2.9", 443, Transport::tcp}});
        const auto root = detail::Reader(result.yaml).parse();
        CHECK(!root.find("tun") && !root.find("external-controller") && !root.find("secret"));
        CHECK(result.yaml.find("unused") == std::string::npos);
        CHECK(result.yaml.find("relay.example") == std::string::npos);
        CHECK(result.yaml.find("exit.example") != std::string::npos);
        CHECK((result.yaml.find("DOMAIN-SUFFIX,example.cn,DIRECT") != std::string::npos) == smart);
        CHECK((result.yaml.find("IP-CIDR,10.0.0.0/8,REJECT,no-resolve") != std::string::npos) == !smart);
        const auto& rules = root.require("rules").list();
        CHECK(rules.front().text == "NETWORK,UDP,REJECT");
        CHECK(rules[rules.size()-2].text == "NETWORK,TCP,exit");
        CHECK(rules.back().text == "MATCH,REJECT");
        const auto& groups = root.require("proxy-groups").list();
        CHECK(groups.size() == 2 && groups[0].require("name").text == "FC-DNS");
        CHECK(groups[0].require("proxies").list().front().text == "exit");
        CHECK(groups[1].require("proxies").list().front().text == "REJECT");
        const auto& dns = root.require("dns");
        CHECK(dns.require("listen").text == "127.0.0.1:5353" && dns.require("fallback").list().empty());
        for (const auto* key : {"nameserver", "default-nameserver", "proxy-server-nameserver", "direct-nameserver"})
            CHECK(dns.require(key).list().front().text == "https://1.1.1.1/dns-query#FC-DNS");
        const auto typed = compile_client_yaml(result.yaml, 17892, true);
        CHECK(typed && typed->listeners() == doc->listeners() && typed->proxy_auth() == doc->proxy_auth());
    }
    CHECK(lookups == 2 && doc->runtime_only() && doc->source().empty() && doc->body() == original);
    failed(compile_protected_yaml(*doc, ProtectionMode::strict));
    failed(compile_protected_yaml(*doc, ProtectionMode::strict, [](auto){ return "127.0.0.1"; }));
    failed(compile_protected_yaml(*doc, ProtectionMode::strict, [](auto){ return "2001:db8::1"; }));
    failed(compile_protected_yaml(*doc, ProtectionMode::strict, [](auto) -> std::string { throw std::runtime_error("private"); }));
    auto bad = labels;
    bad.back().dialer.clear();
    failed(compile_protected_yaml(*input(home, bad), ProtectionMode::smart, resolve));
    bad = labels;
    bad.erase(bad.begin());
    failed(compile_protected_yaml(*input(home, bad), ProtectionMode::smart, resolve));
    CHECK(lookups == 2);
}

void global_and_transports() {
    const auto global = input(R"(mode: global
proxies:
  - {name: edge, type: trojan, server: edge.example, port: 443, password: '0012', udp: true, network: ws}
proxy-groups: [{name: GLOBAL, type: select, proxies: [edge]}]
rules: [MATCH]
)");
    const auto text = global->source();
    const auto pinned = compile_protected_yaml(*global, ProtectionMode::strict, [](auto){return "1.1.1.1";});
    CHECK(pinned.ok() && pinned.probe_target == "edge" && !pinned.allow_direct);
    CHECK(pinned.first_hops == Peers{{"1.1.1.1", 443}});
    CHECK(text == global->source() && text.find("edge.example") != std::string::npos);
    CHECK(pinned.yaml.find("1.0.0.1/dns-query#FC-DNS") != std::string::npos);
    const auto root = detail::Reader(pinned.yaml).parse();
    const auto& edge = root.require("proxies").list().front();
    CHECK(edge.require("server").text == "1.1.1.1");
    CHECK(edge.require("sni").text == "edge.example" && edge.require("password").text == "0012");
    CHECK(edge.require("ws-opts").require("headers").require("Host").text == "edge.example");
    CHECK(root.require("proxy-groups").list().back().require("proxies").list().front().text == "edge");

    const std::string ss =
        "proxies:\n  - {name: first, type: ss, cipher: aes-256-gcm, server: 192.0.2.1, port: 443, udp: true, password: x}\n";
    const auto direct = compile_protected_yaml(*input(ss+"rules: ['MATCH,first']\n"), ProtectionMode::smart);
    CHECK(direct.ok() && !direct.allow_direct);
    CHECK(direct.first_hops == Peers{{"192.0.2.1",443}, {"192.0.2.1",443,Transport::udp}});
    const auto quic = compile_protected_yaml(*input(ss +
        "  - {name: last, type: hysteria2, server: 192.0.2.2, port: 8443, password: x, dialer-proxy: first}\n"
        "rules: ['MATCH,last']\n"), ProtectionMode::strict);
    CHECK(quic.ok() && quic.first_hops == Peers{{"192.0.2.1",443,Transport::udp}});
}

void invalid() {
    const std::string proxy = "proxies: [{name: node, type: http, server: 192.0.2.1, port: 1080}]\n";
    for (const auto text : {
          "rules: ['MATCH,DIRECT']",
          "rules: ['DOMAIN,example.com,node','MATCH,DIRECT']",
          "rules: ['GEOIP,CN,DIRECT','MATCH,node']",
          "dns: {enable: true, enhanced-mode: fake-ip, fake-ip-filter: ['geosite:cn']}\nrules: ['MATCH,node']",
          "rules: ['DOMAIN,a.example,COMPATIBLE','MATCH,node']",
          "rules: ['DOMAIN,a.example,PASS','MATCH,node']",
          "rules: ['MATCH,node','MATCH,REJECT']",
          "rules: ['MATCH,missing']",
          "mode: direct\nrules: ['MATCH,node']",
          "mode: global\nrules: ['MATCH,node']",
          "proxy-groups: [{name: proxy, type: select, proxies: [DIRECT,node]}]\nrules: ['MATCH,proxy']",
          "proxy-groups: [{name: proxy, type: select, proxies: [proxy]}]\nrules: ['MATCH,proxy']",
          "proxy-providers: {source: {type: file, path: config.yaml}}\nrules: ['MATCH,node']",
          "listeners: [{type: mixed, name: l, port: 7891, listen: 127.0.0.1, proxy: DIRECT}]\nrules: ['MATCH,node']"}) {
        const auto doc = input(proxy + text);
        failed(compile_protected_yaml(*doc, ProtectionMode::smart));
        failed(compile_protected_yaml(*doc, ProtectionMode::strict));
    }
    for (const auto text : {"type: direct", "type: private", "type: http, dialer-proxy: DIRECT",
                            "type: http, dialer-proxy: node", "type: http, interface-name: lo",
                            "type: hysteria2, password: x, ports: '443-445'", "type: http, Server: private"}) {
        failed(compile_protected_yaml(*input(std::string("proxies: [{name: node, server: 192.0.2.9, port: 443, ") +
             text + "}]\nrules: ['MATCH,node']\n"), ProtectionMode::smart));
    }
    for (const auto port : {"53", "853"})
        failed(compile_protected_yaml(*input(std::string("proxies: [{name: node, type: http, server: 192.0.2.9, port: ") +
               port + "}]\nrules: ['MATCH,node']\n"), ProtectionMode::strict));
    failed(compile_protected_yaml(*input(proxy + "rules: ['IP-CIDR,0.0.0.0/0,DIRECT','MATCH,node']"), ProtectionMode::smart));
    failed(compile_protected_yaml(*input(proxy + "rules: ['DST-PORT,1-65535,DIRECT','MATCH,node']"), ProtectionMode::smart));
    failed(compile_protected_yaml(*input(proxy + "rules: ['DST-PORT,53,DIRECT','MATCH,node']"), ProtectionMode::smart));
}
} // namespace

int main() try {
    protected_copy();
    global_and_transports();
    invalid();
    return 0;
} catch (const std::exception& e) {
    std::cerr << e.what() << '\n';
    return 1;
}
