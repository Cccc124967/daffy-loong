#include "route_nodes.h"

#include "feed_store.h"
#include "feed_rows.h"
#include "home_runtime.h"
#include "local_ini.h"
#include "node_credentials.h"
#include "node_draft.h"
#include "wire_graph.h"
#include "yaml_tree.h"
#include <fstream>
#include <future>
#include <iostream>

// No HTTP, DNS, socket probes, desktop host, controller or system settings.
// Stage only synthetic records in a per-process directory, exactly as after
// an import. Verify the serialized payload in memory with the YAML reader.
namespace {
using namespace fc;
namespace fs = std::filesystem;
#define CHECK(...) do { if (!(__VA_ARGS__)) throw __LINE__; } while (false)

int stage(Home& home, std::string name, std::string body, int source = -1) {
    feed::Change change;
    CHECK(feed::prepare(change, name, source).empty());
    feed::Snapshot snapshot;
    if (source >= 0) {
        auto prior = feed::read(change.id, change.previous);
        CHECK(prior);
        snapshot = std::move(*prior);
    }
    snapshot.location = "https://offline.invalid/?token=fixture-location";
    snapshot.body = std::move(body);
    snapshot.refreshed = 1810000000;
    auto parsed = feed::detail::parse_for_cache(snapshot.body);
    CHECK(parsed.error.empty() && feed::merge(snapshot, parsed.nodes));
    CHECK(feed::stage(change.id, change.version, snapshot));
    CHECK(feed::publish(change, snapshot, home).empty());
    return source < 0 ? home.subscription : source;
}

int manual(Home& home, std::string protocol, bool anonymous = false) {
    auto draft = NodeDraft::manual().with_protocol(protocol);
    draft.name = protocol + (anonymous ? " open" : " local");
    draft.options.server = "[2001:db8::1]";
    draft.options.port = "00443";
    draft.options.network = "WebSocket";
    if (draft.protocol == "Trojan") {
        draft.transport.ws_path = "/fixture-stream?x=2&y=3";
        draft.transport.ws_host = "edge.invalid:443";
    }
    if (draft.uuid()) {
        draft = draft.with_network("TCP").with_reality(true);
        draft.transport.public_key = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE";
        draft.transport.short_id = "0001";
        draft.transport.vision = true;
    }
    if (draft.tls()) draft.options.sni = "sni.invalid";
    if (!anonymous) {
        if (draft.account_auth()) draft.username = "offline-account";
        draft.credential = draft.uuid() ? "00000000-0000-4000-8000-000000000002" : "offline-manual\"#:,\\!🚀";
    }
    CHECK(draft.problem(true).empty());
    home = add_local(home, draft);
    CHECK(home.saved && catalog_problem().empty() && endpoints().back().name == draft.name);
    return int(endpoints().size()) - 1;
}

auto compile(const std::vector<int>& ids) {
    std::vector<RouteHop> hops;
    std::string dialer;
    for (int id : ids) {
        auto name = "中继 #\"☁\" " + std::to_string(hops.size());
        hops.push_back({endpoints().at(id).id, name, dialer});
        dialer = name;
    }
    auto lines = route_nodes(hops);
    CHECK(lines && lines->size() == hops.size());
    CHECK(std::async(std::launch::async, snapshot_routes(), hops).get() == lines);
    std::string yaml = "proxies:\n";
    for (const auto& line : *lines) {
        CHECK(line.find("fixture-location") == line.npos && line.find("unrelated-secret") == line.npos);
        CHECK(line.find_first_of("\r\n") == line.npos);
        yaml += "  - " + line + "\n";
    }
    auto root = mihomo::detail::Reader(yaml).parse();
    CHECK(root.children.size() == 1);
    const auto& rows = root.require("proxies").list();
    CHECK(rows.size() == hops.size());
    for (size_t i = 0; i < rows.size(); ++i) {
        CHECK(rows[i].require("name").scalar() == hops[i].name);
        if (i) CHECK(rows[i].require("dialer-proxy").scalar() == hops[i].dialer);
        else CHECK(!rows[i].find("dialer-proxy"));
    }
    return rows;
}

void check_manual(Home& home) {
    for (auto type : {"SOCKS5", "HTTP", "HTTPS", "VLESS", "Shadowsocks", "Trojan", "Hysteria2"})
        manual(home, type);
    manual(home, "SOCKS5", true);
    auto ids = WireGraph::candidates(local_source);
    CHECK(ids.size() == 8);
    auto rows = compile(ids);
    for (size_t i = 0; i < rows.size(); ++i) {
        CHECK(rows[i].require("server").scalar() == "2001:db8::1" && rows[i].require("port").scalar() == "443");
        if (i < 3) CHECK(rows[i].require("username").scalar() == "offline-account");
        if (i != 3 && i < 7) CHECK(rows[i].require("password").scalar() == "offline-manual\"#:,\\!🚀");
    }
    CHECK(!rows.back().find("username") && !rows.back().find("password"));
    CHECK(rows[2].require("type").scalar() == "http" && rows[2].require("tls").scalar() == "true");
    CHECK(rows[3].require("uuid").scalar() == "00000000-0000-4000-8000-000000000002");
    CHECK(rows[3].require("servername").scalar() == "sni.invalid");
    CHECK(rows[3].require("reality-opts").require("short-id").scalar() == "0001");
    CHECK(rows[3].require("client-fingerprint").scalar() == "chrome");
    CHECK(rows[3].require("flow").scalar() == "xtls-rprx-vision");
    CHECK(rows[4].require("cipher").scalar() == "aes-128-gcm");
    CHECK(rows[5].require("network").scalar() == "ws");
    CHECK(rows[5].require("ws-opts").require("path").scalar() == "/fixture-stream?x=2&y=3");
    CHECK(rows[5].require("ws-opts").require("headers").require("Host").scalar() == "edge.invalid:443");
    CHECK(rows[6].require("sni").scalar() == "sni.invalid");
    auto edit = NodeDraft::edit(endpoints()[ids[3]], home.catalog_revision).with_network("gRPC");
    CHECK(edit.keep_auth && edit.credential.empty() && edit.transport.reality && !edit.transport.vision);
    edit.transport.grpc_service = "fixture-grpc";
    home = edit_local(home, edit);
    CHECK(home.saved && catalog_problem().empty());
    auto updated = compile({ids[3]});
    CHECK(!updated[0].find("flow") && updated[0].require("uuid").scalar() == rows[3].require("uuid").scalar());
    CHECK(updated[0].require("grpc-opts").require("grpc-service-name").scalar() == "fixture-grpc");
    CHECK(updated[0].require("reality-opts").require("short-id").scalar() == "0001");
    const auto& locked = endpoints().at(ids[1]);
    detail::discard_credentials(locked); // Losing a protected file cannot turn auth off.
    CHECK(!route_nodes({{locked.id, "bad"}}));
}

void check_catalog(Home& home) {
    const auto source = stage(home, "Provider", R"(template: &tls
  type: vless
  server: v6.invalid
  port: 8443
  uuid: fixture-uuid
  tls: true
  network: ws
  dialer-proxy: unrelated-secret
  DIALER-PROXY: unrelated-secret
  SERVER: unrelated-secret
  ip-version: ipv6-prefer
  ws-opts:
    path: "/?token=fixture-ws"
    headers: {Host: edge.invalid}
  alpn: [h2, "http/1.1"]
server: &host alternate.invalid
proxies:
  - {name: "A", <<: [*tls, {port: 80}]}
  - {type: direct}
  - {name: "A", <<: *tls, server: *host, uuid: fixture-second}
  - &old {name: "removed", server: other.invalid, port: 1080, type: socks5}
  - *old
  - {name: incomplete, type: trojan, server: test.invalid, port: 443}
secret: unrelated-secret
rules: ["MATCH,unrelated-secret"]
)");
    auto ids = WireGraph::candidates(source);
    CHECK(ids.size() == 5);
    const auto local = WireGraph::candidates(local_source).front();
    WireGraph graph;
    CHECK(graph.add(ids[0]) && graph.add(local) && graph.add(ids[1]));
    CHECK(graph.connect(graph.start, ids[0]) && graph.connect(ids[0], local) &&
          graph.connect(local, ids[1]) && graph.connect(ids[1], graph.finish));
    const auto path = graph.resolved_path();
    auto rows = compile(path);
    CHECK(rows[0].require("port").port() == 8443 && rows[0].require("uuid").scalar() == "fixture-uuid");
    CHECK(rows[0].require("tls").plain && rows[0].require("tls").scalar() == "true");
    CHECK(rows[0].require("ws-opts").require("headers").require("Host").scalar() == "edge.invalid");
    CHECK(rows[0].require("ws-opts").require("path").scalar() == "/?token=fixture-ws");
    CHECK(rows[0].require("ip-version").scalar() == "ipv6-prefer" && rows[0].require("alpn").list().size() == 2);
    CHECK(rows[1].require("username").scalar() == "offline-account");
    CHECK(rows[2].require("server").scalar() == "alternate.invalid");
    CHECK(rows[2].require("uuid").scalar() == "fixture-second");
    CHECK(compile({ids[3], ids[3]}).size() == 2);
    CHECK(!route_nodes({{endpoints().at(ids[4]).id,"broken"}}));
    const auto old = endpoints().at(ids[3]).id;
    const auto previous = snapshot_routes();
    stage(home, "Provider", R"(proxies:
  - {name: "A", type: vless, server: alternate.invalid, port: 8443, uuid: rotated-second}
  - {name: "New", type: ss, server: other.invalid, port: 443, cipher: aes-128-gcm, password: 000123}
  - {name: "A", type: vless, server: v6.invalid, port: 8443, uuid: rotated-first}
)", source);
    auto next = WireGraph::candidates(source);
    CHECK(next.size() == 3 && next.front() == ids[1] && next.back() == ids[0]);
    CHECK(endpoints()[ids[3]].retired && !route_nodes({{old, "removed"}}));
    // A resolver captured before refresh must never bind a new catalog entry.
    std::vector<RouteHop> added{{endpoints().at(next[1]).id, "new"}};
    CHECK(route_nodes(added) && !std::async(std::launch::async, previous, added).get());
    auto updated = compile(graph.resolved_path());
    CHECK(updated.front().require("uuid").scalar() == "rotated-first");
    CHECK(updated.back().require("uuid").scalar() == "rotated-second");
    auto pool = graph.add_pool();
    CHECK(graph.attach_source(pool, source) == 1 && graph.pools.at(pool).members.front() == next[1]);
    WireGraph all;
    auto group = all.add_pool();
    CHECK(all.attach_source(group, source) == 3 && all.pools.at(group).members == next);
    CHECK(compile(next)[1].require("password").scalar() == "000123");
}

void check_launch_yaml(Home& home, int exit) {
    const auto local = WireGraph::candidates(local_source).front();
    auto graph = WireGraph::from_path({local, exit});
    home = save_group(home, graph.export_group({.name = "混合线路"}), true);
    CHECK(home.saved && !home.active_group.empty() && home.selected == exit && home.relays == std::vector{local});
    CHECK(home == load_home());
    ConfigDemo plans;
    auto check = [&](ProxyMode mode) {
        auto state = home;
        state.mode = mode;
        const auto result = home_document(state, plans, endpoints(), 17890, route_nodes);
        CHECK(result.error.empty() && result.document && result.document->runtime_only());
        CHECK(result.document->source().empty() && plans.yaml.find("offline-account") == std::string::npos);
        const auto& body = result.document->body();
        if (mode == ProxyMode::direct) {
            CHECK(body.find("offline-account") == body.npos && body.find("demo-secret") == body.npos);
            return;
        }
        const auto root = mihomo::detail::Reader(body).parse();
        const auto& rows = root.require("proxies").list();
        CHECK(rows.size() == 2 && !rows.front().find("dialer-proxy"));
        CHECK(rows.front().require("username").scalar() == "offline-account");
        CHECK(rows.back().require("password").scalar() == "demo-secret");
        CHECK(rows.back().require("dialer-proxy").scalar() == rows.front().require("name").scalar());
        CHECK(body.find("example.invalid") == body.npos);
    };
    check(ProxyMode::global);
    check(ProxyMode::direct);
    for (int i = 0; i < int(plans.profiles.size()); ++i) {
        plans.select(i);
        check(ProxyMode::rule);
    }
}

void check_shares(Home& home) {
    auto source = stage(home, "Links", R"(ss://YWVzLTI1Ni1nY206dGVzdC1vbmx5QHNzLmV4YW1wbGUuaW52YWxpZDo4NDQz#US
bad://ignored
ss://YWVzLTI1Ni1nY206dGVzdC1vbmx5@[2001:db8::7]:8443/?plugin=obfs-local%3Bobfs%3Dtls%3Bobfs-host%3Dx.invalid#Tokyo
ssr://anAuZXhhbXBsZS5pbnZhbGlkOjE0MzM6b3JpZ2luOmFlcy0xMjgtY2ZiOnBsYWluOmRHVnpkQzF2Ym14NS8_cmVtYXJrcz1WRzlyZVc4Z01ESQ
vless://demo@vless.invalid:443?security=reality&sni=sni.invalid&pbk=key&sid=0000&fp=chrome&type=grpc&serviceName=service#HK
trojan://test-only%40foo@trojan.invalid:8443?security=tls&type=ws&path=%2Fdemo&host=ws.invalid
HY2://demo-secret@192.0.2.4:7443/?sni=test-only&obfs=salamander&obfs-password=secret#HK1
tuic://dummy:demo-secret@tuic.invalid:443#Singapore
vmess://eyJwcyI6ICJcdWQ4M2NcdWRkZWZcdWQ4M2NcdWRkZjVKUCAwMSIsICJhZGQiOiAidm0uZXhhbXBsZS5pbnZhbGlkIiwgInBvcnQiOiAiODA4MCIsICJuZXQiOiAid3MiLCAiaWQiOiAiZHVtbXkifQ==
anytls://demo-secret@x.invalid:443#NZ
socks5://[2001:db8::5]:1080
https://user%3Ax:pw%40%3A@x.invalid:443
wireguard://AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8%3D@192.0.2.1:51820?address=10.0.0.2%2F32%2Cfd00%3A%3A2%2F128&publickey=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=&reserved=1,2,3&mtu=1360&allowed-ips=0.0.0.0/0,::/0&dns=10.0.0.1#WG
mieru://fixture-user:fixture-password%40%3A@x.invalid:443?transport=TCP&multiplexing=low#M1
mierus://demo:demo-secret@[2001:db8::1]?profile=M2&port=UDP-4567&udp=false
wg://AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8@192.0.2.1:51820?ip=10.0.0.3&public-key=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE&reserved=AQID&psk=AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=
)");
    auto rows = compile(WireGraph::candidates(source));
    CHECK(rows.size() == 15);
    CHECK(rows[0].require("password").scalar() == "test-only");
    CHECK(rows[1].require("plugin-opts").require("host").scalar() == "x.invalid");
    CHECK(rows[2].require("password").scalar() == "test-only" && rows[2].require("protocol").scalar() == "origin");
    CHECK(rows[3].require("reality-opts").require("short-id").scalar() == "0000");
    CHECK(rows[3].require("grpc-opts").require("grpc-service-name").scalar() == "service");
    CHECK(rows[4].require("ws-opts").require("path").scalar() == "/demo");
    CHECK(rows[4].require("password").scalar() == "test-only@foo");
    CHECK(rows[5].require("obfs-password").scalar() == "secret");
    CHECK(rows[6].require("uuid").scalar() == "dummy");
    CHECK(rows[7].require("uuid").scalar() == "dummy" && rows[7].require("network").scalar() == "ws");
    CHECK(rows[8].require("password").scalar() == "demo-secret");
    CHECK(!rows[9].find("username"));
    CHECK(rows[10].require("password").scalar() == "pw@:" && rows[10].require("username").scalar() == "user:x");
    CHECK(rows[11].require("ip").scalar() == "10.0.0.2" && rows[11].require("ipv6").scalar() == "fd00::2");
    CHECK(rows[11].require("allowed-ips").list().size() == 2 && rows[11].require("dns").list().size() == 1);
    CHECK(rows[11].require("reserved").list()[1].scalar() == "2" && rows[11].require("mtu").scalar() == "1360");
    CHECK(rows[12].require("username").scalar() == "fixture-user" && rows[12].require("password").scalar() == "fixture-password@:");
    CHECK(rows[12].require("transport").scalar() == "TCP" && rows[12].require("multiplexing").scalar() == "MULTIPLEXING_LOW");
    CHECK(rows[13].require("transport").scalar() == "UDP" && rows[13].require("port").scalar() == "4567");
    CHECK(rows[13].require("udp").scalar() == "false");
    CHECK(rows[14].require("reserved").list()[2].scalar() == "3" && rows[14].find("pre-shared-key"));
    CHECK(rows[14].require("private-key").scalar() == rows[11].require("private-key").scalar());
    CHECK(rows[14].require("public-key").scalar() == rows[11].require("public-key").scalar());
    check_launch_yaml(home, WireGraph::candidates(source)[5]);
    auto wrapped = stage(home, "Base64", "dHJvamFuOi8vZGVtby1zZWNyZXRAYWJjLmV4YW1wbGUuaW52YWxpZDo0NDMj5Y-w5YyXIDAxCg==");
    auto last = WireGraph::candidates(wrapped);
    CHECK(compile(last)[0].require("password").scalar() == "demo-secret");
    const auto& profile = subscriptions().at(wrapped);
    feed::discard(profile.id, profile.snapshot);
    CHECK(!route_nodes({{endpoints().at(last[0]).id, "missing"}}));
}

void check_legacy_links(Home& home) {
    // An older provider could project an unusable WG row but skip a valid
    // mierus:// row. Neither may rebind the following saved Trojan node.
    feed::Change change;
    CHECK(feed::prepare(change, "Legacy links", -1).empty());
    feed::Snapshot snapshot;
    snapshot.location = "https://offline.invalid/?token=fixture-location";
    snapshot.body = "wg://bad@x.invalid:443#bad\ntrojan://demo-secret@x.invalid:443#keep\n"
                    "mierus://demo:fixture-secret@x.invalid?port=TCP-443#new";
    snapshot.refreshed = 1810000000;
    auto parsed = feed::detail::visit(snapshot.body, {}, true);
    CHECK(parsed.nodes.size() == 2 && feed::merge(snapshot, parsed.nodes));
    snapshot.legacy_links = true;
    CHECK(feed::stage(change.id, change.version, snapshot));
    CHECK(feed::publish(change, snapshot, home).empty());
    const int source = home.subscription;
    const auto before = WireGraph::candidates(source);
    CHECK(before.size() == 2 && !route_nodes({{endpoints()[before[0]].id, "bad"}}));
    CHECK(compile({before[1]})[0].require("password").scalar() == "demo-secret");
    stage(home, "Legacy links", snapshot.body, source);
    const auto after = WireGraph::candidates(source);
    CHECK(after.size() == 2 && after.front() == before.back() && endpoints()[before.front()].retired);
    CHECK(compile(after)[1].require("password").scalar() == "fixture-secret");
}

void check_link_projection(Home& home) {
    // FCFEED02 kept links that would fail only when selected. Preserve the
    // other rows' credentials before refresh, even across rejected entries.
    feed::Change change;
    CHECK(feed::prepare(change, "Transport links", -1).empty());
    feed::Snapshot snapshot;
    snapshot.location = "https://offline.invalid/links";
    snapshot.body = "vless://fixture-bad@x.invalid:443?type=xhttp#Unsupported\n"
                    "vless://fixture-first@x.invalid:443?type=websocket&path=%2Ftest#First\n"
                    "vless://fixture-bad@x.invalid:443?security=reality#MissingKey\n"
                    "trojan://fixture-last@y.invalid:443?transport=grpc&serviceName=probe#Last";
    snapshot.refreshed = 1810000000;
    auto old = feed::detail::visit(snapshot.body, {});
    CHECK(old.nodes.size() == 4 && feed::merge(snapshot, old.nodes));
    CHECK(feed::stage(change.id, change.version, snapshot));
    CHECK(feed::publish(change, snapshot, home).empty());
    const auto source = home.subscription;
    const auto before = WireGraph::candidates(source);
    CHECK(before.size() == 4 && !route_nodes({{endpoints()[before[0]].id, "bad"}}));
    CHECK(!route_nodes({{endpoints()[before[2]].id, "bad"}}));
    const auto check_good = [&](const std::vector<int>& ids) {
        const auto rows = compile(ids);
        CHECK(rows.size() == 2 && rows[0].require("uuid").scalar() == "fixture-first");
        CHECK(rows[0].require("network").scalar() == "ws");
        CHECK(rows[0].require("ws-opts").require("path").scalar() == "/test");
        CHECK(rows[1].require("password").scalar() == "fixture-last");
        CHECK(rows[1].require("network").scalar() == "grpc");
        CHECK(rows[1].require("grpc-opts").require("grpc-service-name").scalar() == "probe");
    };
    check_good({before[1], before[3]});
    stage(home, "Transport links", snapshot.body, source);
    const auto after = WireGraph::candidates(source);
    CHECK(after == std::vector{before[1], before[3]});
    CHECK(endpoints()[before[0]].retired && endpoints()[before[2]].retired);
    const auto& profile = subscriptions()[source];
    auto current = feed::read(profile.id, profile.snapshot);
    CHECK(current && !current->legacy_links && current->body ==
          "vless://fixture-first@x.invalid:443?type=websocket&path=%2Ftest#First\n"
          "trojan://fixture-last@y.invalid:443?transport=grpc&serviceName=probe#Last");
    CHECK(feed::detail::visit(current->body, {}).nodes.size() == 2);
    check_good(after);
}

void check_boundaries(Home& home) {
    const auto source = stage(home, "Escapes", R"(proxies:
  - name: Opaque
    server: 192.0.2.11
    port: 443
    type: trojan
    password: "quoted\"\\x\nrules: [REJECT]\u2028#"
  - {name: Unsupported, server: 192.0.2.11, port: 443, type: ss, cipher: aes-128-gcm}
)");
    const auto ids = WireGraph::candidates(source);
    CHECK(ids.size() == 2);
    const auto good = endpoints().at(ids[0]).id;
    const auto bad = endpoints().at(ids[1]).id;
    CHECK(compile({ids[0]})[0].require("password").scalar() == "quoted\"\\x\nrules: [REJECT]\xe2\x80\xa8#");
    CHECK(!route_nodes({{good, "first"}, {bad, "broken", "first"}}));
    CHECK(!route_nodes({{good, "first"}, {good, "first"}}));
    CHECK(!route_nodes({{good, "loop", "loop"}}));
    // A syntactically valid protected file with a stale projection must not
    // pair a different server's credentials with the saved endpoint.
    feed::Change change;
    CHECK(feed::prepare(change, "Escapes", source).empty());
    auto snapshot = feed::read(change.id, change.previous);
    CHECK(snapshot);
    snapshot->body.replace(snapshot->body.find("192.0.2.11"), 10, "192.0.2.12");
    CHECK(feed::stage(change.id, change.version, *snapshot));
    CHECK(feed::publish(change, *snapshot, home).empty());
    CHECK(!route_nodes({{good, "mismatch"}}));
}
} // namespace

int main() try {
    const auto root = fs::temp_directory_path() / (L"fc-route-nodes-" + std::to_wstring(GetCurrentProcessId()) +
                                                   L"-" + std::to_wstring(GetTickCount64()));
    CHECK(fs::create_directory(root));
    struct Cleanup {
        fs::path directory;
        ~Cleanup() { std::error_code ec; fs::remove_all(directory, ec); }
    } cleanup{root};
    CHECK(SetEnvironmentVariableW(L"LOCALAPPDATA", root.c_str()));
    CHECK(ini::path(ini::File::catalog) == root / "FuckingClash" / "catalog.ini");
    auto home = load_home();
    CHECK(home.saved && !route_nodes({{"hk-01","legacy"}}));
    check_manual(home);
    check_catalog(home);
    check_legacy_links(home);
    check_link_projection(home);
    check_boundaries(home);
    check_shares(home);
    for (const auto& file : fs::directory_iterator(ini::path(ini::File::catalog).parent_path())) {
        std::ifstream stream(file.path(), std::ios::binary);
        CHECK(stream);
        const std::string bytes(std::istreambuf_iterator<char>{stream}, {});
        for (auto secret : {"fixture-", "offline-account", "offline-manual", "rotated-", "demo-secret",
                            "AAECAwQFBgcICQoLDA0OD", "AQEBAQEBAQEBAQEBAQ", "00000000-0000-4000-8000-000000000002"})
            CHECK(bytes.find(secret) == bytes.npos);
    }
    std::cout << "PASS offline route node resolution, protected credentials, provider updates and share links\n";
} catch (int line) {
    std::cerr << "Offline route node test failed at line " << line << '\n';
    return 1;
} catch (...) {
    std::cerr << "Unexpected offline route node test failure\n";
    return 1;
}
