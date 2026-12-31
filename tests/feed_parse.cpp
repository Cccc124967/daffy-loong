#include "feed_parse.h"
#include "feed_rows.h"
#include <iostream>
#include <string>
#include <string_view>

// All fixtures are local strings. This target has no download, storage or
// speed-test sources. InetPton only parses the syntax of numeric addresses.
namespace {
using namespace fc::feed;
#define CHECK(...) do { if (!(__VA_ARGS__)) throw __LINE__; } while (false)

void projected(const ParsedFeed& feed, std::size_t count, int skipped = 0) {
    CHECK(feed.error.empty() && feed.nodes.size() == count && feed.skipped == skipped);
    for (const auto& n : feed.nodes) {
        CHECK(!n.name.empty() && n.code.size() == 2 && !n.protocol.empty() && !n.host.empty());
        CHECK(n.port > 0 && n.port <= 65535);
        for (const auto* value : {&n.name, &n.protocol, &n.host, &n.code}) {
            for (auto secret : {"test-only", "demo-secret", "dummy", "password", "token=", "://"})
                CHECK(value->find(secret) == std::string::npos);
        }
    }
}

void clash() {
    const auto body = R"(
# Clash/mihomo provider, with unrelated private fields and repeated names
profile: {url: 'https://example.invalid/?token=test-only'}
template: &base
  type: vless
  server: &host cn.example.invalid
  port: "443"
  uuid: dummy
  network: ws
  ws-opts:
    path: /?token=demo-secret
    headers: {Host: token.example.invalid}
  reality-opts: {public-key: test-only, short-id: demo-secret}
fallback: &alt {port: 88, tcp: false}
proxies:
  - {name: 香港 01, <<: *base}
  - {name: '🇸🇬 新加坡 02', <<: [*base, *alt], tcp: true}
  - &ss {name: Local, server: *host, port: 1888, type: ss, password: test-only, udp: true}
  - *ss
  - {name: hk03, server: '[2001:db8::1]', port: 8443, type: hysteria2}
  - name: USA West
    type: http
    tls: true
    server: 192.0.2.4
    port: 8443
  - {name: JP1, server: *host, port: 65535, type: socks5, tcp: false}
  - {name: 德国, server: *host, port: 863, type: tuic}
  - {name: 'US [FR]', server: *host, port: 51820, type: wireguard}
  - {name: Missing, type: direct}
  - {name: Invalid, type: http, server: 192.0.2.999, port: 80}
  - {name: Wrong, type: vless, server: x, port: 65536}
  - {name: Useless, type: vless, server: x, port: '80.0'}
  - {name: Nested, type: vless, server: {url: test-only}, port: 80}
  - {name: Unsupported, type: foo, server: x, port: 80}
  - {name: 'https://example.invalid/?token=test-only', type: ss, server: x, port: 80}
  - {name: Bad, type: ss, server: 'x@y', port: 80}
  - {name: Bad, type: ss, server: 'x?token=test-only', port: 80}
proxy-groups: [{name: group, type: select, proxies: [Local]}]
rules: ["MATCH,group"]
)";
    const auto f = parse(std::string("\xef\xbb\xbf") + body);
    projected(f, 9, 9);
    CHECK(f.nodes[0] == ParsedNode{"香港 01", "HK", "VLESS", "cn.example.invalid", 443, true});
    CHECK(f.nodes[1] == ParsedNode{"🇸🇬 新加坡 02", "SG", "VLESS", "cn.example.invalid", 443, true});
    CHECK(f.nodes[2] == ParsedNode{"Local", "ZZ", "Shadowsocks", "cn.example.invalid", 1888, true});
    CHECK(f.nodes[2] == f.nodes[3]);
    CHECK(f.nodes[4] == ParsedNode{"hk03", "HK", "Hysteria2", "2001:db8::1", 8443, false});
    CHECK(f.nodes[5] == ParsedNode{"USA West", "US", "HTTPS", "192.0.2.4", 8443, true});
    CHECK(!f.nodes[6].tcp && !f.nodes[7].tcp && !f.nodes[8].tcp);
    CHECK(f.nodes[7].code == "DE");
    projected(parse("[{name: Osaka, type: ss, server: x, port: 1}]"), 1);
    const auto plugin = parse("proxies: [{name: 印度尼西亚, type: ss, server: x, port: 443, "
                              "plugin: v2ray-plugin, plugin-opts: {mode: quic}}]");
    projected(plugin, 1);
    CHECK(!plugin.nodes.front().tcp && plugin.nodes.front().code == "ID");
}

void shares() {
    const auto f = parse(R"(# sample list
ss://YWVzLTI1Ni1nY206dGVzdC1vbmx5QHNzLmV4YW1wbGUuaW52YWxpZDo4NDQz#US-01
ss://YWVzLTI1Ni1nY206dGVzdC1vbmx5@[2001:db8::7]:8443/?plugin=test-only#Tokyo%2002
ssr://anAuZXhhbXBsZS5pbnZhbGlkOjE0MzM6b3JpZ2luOmFlcy0xMjgtY2ZiOnBsYWluOmRHVnpkQzF2Ym14NS8_cmVtYXJrcz1WRzlyZVc4Z01ESQ
vless://dummy@vless.example.invalid:443?type=ws&path=%2Fdemo-secret#%E9%A6%99%E6%B8%AF%2003
trojan://test-only%40foo@trojan.example.invalid:8443?security=tls
HY2://demo-secret@192.0.2.4:7443/?sni=test-only#HK1
tuic://dummy:demo-secret@tuic.example.invalid:443#Singapore
vmess://eyJwcyI6ICJcdWQ4M2NcdWRkZWZcdWQ4M2NcdWRkZjVKUCAwMSIsICJhZGQiOiAidm0uZXhhbXBsZS5pbnZhbGlkIiwgInBvcnQiOiAiODA4MCIsICJuZXQiOiAid3MiLCAiaWQiOiAiZHVtbXkifQ==
vmess://eyJwcyI6ICJGcmFua2Z1cnQgREU4IiwgImFkZCI6ICJ2bS5leGFtcGxlLmludmFsaWQiLCAicG9ydCI6IDE0MzMsICJuZXQiOiAicXVpYyIsICJpZCI6ICJkdW1teSJ9
anytls://demo-secret@x.example.invalid:443#New+Zealand
socks5://[2001:db8::5]:1080
trojan://demo-secret@example.invalid:443?type=quic#UK-1
bad://test-only@x:80
ss://%%%#bad
trojan://bad@bad.invalid:0
vless://dummy@foo:443#This%0Ainjects
https://bad.example.invalid:80/sub?token=test-only
vmess://ew==
trojan://bad@x:80#%ff
vless://test-only:443
not a share
)");
    // Neither VMess JSON net=quic nor Trojan type=quic is convertible.
    projected(f, 10, 11);
    CHECK(f.nodes[0] == ParsedNode{"US-01", "US", "Shadowsocks", "ss.example.invalid", 8443, true});
    CHECK(f.nodes[1] == ParsedNode{"Tokyo 02", "JP", "Shadowsocks", "2001:db8::7", 8443, true});
    CHECK(f.nodes[2] == ParsedNode{"Tokyo 02", "JP", "ShadowsocksR", "jp.example.invalid", 1433, true});
    CHECK(f.nodes[3].name == "香港 03" && f.nodes[3].tcp);
    CHECK(f.nodes[4].name == "Trojan trojan.example.invalid:8443");
    CHECK(!f.nodes[5].tcp && !f.nodes[6].tcp && f.nodes[6].code == "SG");
    CHECK(f.nodes[7] == ParsedNode{"🇯🇵JP 01", "JP", "VMess", "vm.example.invalid", 8080, true});
    CHECK(f.nodes[8].name == "New+Zealand" && f.nodes[9].protocol == "SOCKS5");
    const auto plugin = parse("ss://YWVzLTI1Ni1nY206dGVzdC1vbmx5@x:443/?plugin=v2ray-plugin%3Bmode%3Dquic");
    projected(plugin, 1);
    CHECK(!plugin.nodes.front().tcp);
}

void share_options() {
    for (auto link : {
            "vless://dummy@x.invalid:443?type=xhttp",
            "vless://dummy@x.invalid:443?network=%78http",
            "trojan://test-only@x.invalid:443?transport=quic",
            "vmess://dummy@x.invalid:443?type=kcp",
            "vmess://eyJhZGQiOiJ4LmludmFsaWQiLCJwb3J0Ijo0NDMsIm5ldCI6InhodHRwIiwiaWQiOiJkdW1teSJ9",
            "dmxlc3M6Ly9kdW1teUB4LmludmFsaWQ6NDQzP3R5cGU9eGh0dHAjSEs="}) {
        auto result = parse(link);
        CHECK(result.error == "feed.unsupportedTransport" && result.nodes.empty() && result.skipped == 1);
    }
    for (auto link : {
            "vless://dummy@x.invalid:443?security=reality",
            "vless://dummy@x.invalid:443?security=unknown",
            "trojan://test-only@x.invalid:443?type=%zz",
            "trojan://test-only@x.invalid:443?type=ws&path=%ff",
            "vmess://eyJhZGQiOiJ4LmludmFsaWQiLCJwb3J0Ijo0NDMsIm5ldCI6IndzIn0=",
            "vmess://eyJhZGQiOiJ4LmludmFsaWQiLCJwb3J0Ijo0NDMsIm5ldCI6ImgyIiwiaWQiOiJkdW1teSIsImFpZCI6ImEifQ==",
            "ss://bad@x.invalid:443",
            "https://missing-password@x.invalid:443"}) {
        auto result = parse(link);
        CHECK(result.error == "feed.invalid" && result.nodes.empty() && result.skipped == 1);
    }
    for (auto type : {"", "tcp", "raw", "ws", "websocket", "grpc", "h2"})
        projected(parse(std::string("vless://dummy@x.invalid:443?type=") + type), 1);
    // Native provider YAML bypasses the share-link transport converter.
    projected(parse("proxies: [{name: HK, type: vless, server: x.invalid, port: 443, uuid: dummy, network: xhttp}]"), 1);
}

void special_links() {
    const std::string wg = "wg://AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8%3D@192.0.2.1:51820"
                           "?address=10.0.0.2%2F32&publicKey=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE%3D";
    auto f = parse(wg + "#US\nmierus://demo:test-only@[2001:db8::1]?profile=JP&port=UDP-7443\n"
                        "mieru://demo:demo-secret@x.invalid:443#FR\nwg://bad@x.invalid:443");
    projected(f, 3, 1);
    CHECK(f.nodes[0] == ParsedNode{"US", "US", "WireGuard", "192.0.2.1", 51820, false});
    CHECK(f.nodes[1] == ParsedNode{"JP", "JP", "Mieru", "2001:db8::1", 7443, false});
    CHECK(f.nodes[2] == ParsedNode{"FR", "FR", "Mieru", "x.invalid", 443, true});
    for (auto suffix : {"&reserved=1,2", "&reserved=1,2,256", "&address=10.0.0.3", "&mtu=abc",
                        "&ipv6=not-an-ip", "&allowed-ips=10.0.1.1/33", "&unknown=option"})
        CHECK(parse(wg + suffix).error == "feed.invalidWg");
    for (auto bad : {"mieru://bad@x.invalid:443", "mierus://a:b@x.invalid?port=TCP-80&port=UDP-443",
                     "mieru://a:b@x.invalid:80?multiplexing=unknown", "mieru://a:b@x.invalid:443?transport=QUIC"})
        CHECK(parse(bad).error == "feed.invalidMieru");
}

void cache_documents() {
    const auto mixed = "dmxlc3M6Ly9leGFtcGxlLXNlY3JldEBzYW1lLmludmFsaWQ6NDQzP3R5cGU9eGh0dHAjQmFkDQp0cm9qYW46Ly9leGFt"
                       "cGxlLXNlY3JldEBzYW1lLmludmFsaWQ6NDQzP3R5cGU9Z3JwYyZzZXJ2aWNlTmFtZT1DaGF0I0dvb2QNCg==";
    CHECK(detail::rejected_links(mixed, false) == std::vector<bool>{true, false});
    std::string body = mixed;
    const auto parsed = detail::parse_for_cache(body);
    projected(parsed, 1, 1);
    CHECK(body == "trojan://example-secret@same.invalid:443?type=grpc&serviceName=Chat#Good");
    CHECK(detail::visit(body, {}).nodes == parsed.nodes && detail::rejected_links(body, false) == std::vector<bool>{false});
    for (auto original : {
            "dHJvamFuOi8vZXhhbXBsZS1zZWNyZXRAc2FtZS5pbnZhbGlkOjQ0Mz90eXBlPWdycGMmc2VydmljZU5hbWU9Q2hhdCNHb29kDQo=",
            "# old parser skips this bad line too\r\nbad://ignored\r\nvless://dummy@x.invalid:443?type=ws\r\n",
            "proxies: [{name: HK, type: vless, server: x.invalid, port: 443, uuid: dummy, network: xhttp}]\r\n",
            "vless://dummy@x.invalid:443?type=xhttp"}) {
        body = original;
        const auto result = detail::parse_for_cache(body);
        CHECK(body == original);
        CHECK(result.nodes == parse(original).nodes && result.error == parse(original).error);
    }
}

void wrapped() {
    const auto paris = parse("trojan://dummy@example.org:443#Paris%2001");
    projected(paris, 1);
    CHECK(paris.nodes.front().code == "FR");
    const auto f = parse("dHJvamFuOi8vZGVtby1zZWNyZXRAYWJjLmV4YW1wbGUuaW52YWxpZDo0NDMj5Y-w5YyXIDAxCnNzOi8v\r\n"
                         "WVdWekxURXlPQzFuWTIwNlpHVnRieTF6WldOeVpYUUB4eXouZXhhbXBsZS5pbnZhbGlkOjkwOTAj5p2x5Lqs8J-Hr_Cfh7UK");
    projected(f, 2);
    CHECK(f.nodes[0].name == "台北 01" && f.nodes[1].code == "JP");
    auto yaml = parse("cHJveGllczogW3tuYW1lOiBVSywgdHlwZTogdmxlc3MsIHBvcnQ6IDgwLCBzZXJ2ZXI6IGFiYy5leGFtcGxlLmludmFsaWR9XQ==");
    projected(yaml, 1);
    CHECK(yaml.nodes[0].code == "GB");
}

void invalid() {
    for (auto bytes : {"", "  \r\n", "proxies: []", "proxies: [", "proxies: *missing",
                       "proxies: &loop [*loop]", "proxies: [{name: x, name: y}]", "proxies: []\n---\nproxies: []",
                       "<html>login</html>", "not a subscription", "https://x.invalid:8888/?token=test-only",
                       "YQ==YQ==", "cHJveGllczogW3tuYW1lOiBVSyw=", "proxies: [1,2,null]",
                       "proxies: []\ntoken: demo-secret", "proxies: [{type: vless, server: x, port: 80}]"}) {
        const auto f = parse(bytes);
        CHECK(f.nodes.empty() && (f.error == "feed.invalid" || f.error == "feed.empty"));
    }
    CHECK(parse(std::string(8u * 1024 * 1024 + 1, ' ')).error == "feed.limit");
    std::string many = "proxies:\n  - &one {name: HK1, type: ss, server: x, port: 80}\n";
    for (int i = 0; i < 2047; ++i) many += "  - *one\n";
    projected(parse(many), 2048);
    CHECK(parse(many + "  - *one").error == "feed.limit");
    many.clear();
    for (int i = 0; i < 2049; ++i) many += "vless://dummy@x:443\n";
    CHECK(parse(many).error == "feed.limit");
}

} // namespace

int main() try {
    clash();
    shares();
    share_options();
    special_links();
    cache_documents();
    wrapped();
    invalid();
    std::cout << "PASS offline feed parsing, aliases, links, redaction and bounds\n";
} catch (int line) {
    std::cerr << "Offline feed parser test failed on line " << line << '\n';
    return 1;
}
