#include "wire_graph.h"
#include "group_view.h"
#include "feed_store.h"
#include "local_ini.h"
#include "node_view.h"
#include "form_flight.h"
#include "node_draft.h"
#include "route_view.h"
#include <filesystem>
#include <iostream>
#include <numeric>
#include <stdexcept>
#include <tuple>

using namespace fc;
namespace fs = std::filesystem;
using Graph = WireGraph;
constexpr int start = Graph::start, finish = Graph::finish, none = Graph::none;
static int checks = 0;
int check_wire_gestures();
#define CHECK(...) do { if (!(__VA_ARGS__)) throw std::runtime_error(std::to_string(__LINE__) + ": " #__VA_ARGS__); ++checks; } while(0)
#include "landscape_clock.h"
#include "relay_model.h"
#include "relay_graph.h"
#include "traffic_stats.h"

static void partial(const Graph& g) {
    CHECK(!g.complete() && g.path().empty() && !g.problem().empty());
}
static void reject(Graph& g, int from, int to) {
    auto saved = g;
    CHECK(!g.connect(from, to));
    CHECK(saved == g);
}

static void route_view_checks(const Home& chosen) {
    CHECK(load_route_view() == 0);
    for (int layout : {1, 2, 0}) {
        CHECK(save_route_view(layout) && load_route_view() == layout);
        CHECK(load_home() == chosen);
    }
    CHECK(!save_route_view(3) && !save_route_view(-1));
    CHECK(ini::write(ini::File::route_view, "[route-view]\nlayout=future\n"));
    CHECK(load_route_view() == 0 && !save_route_view(1));
    CHECK(ini::read(ini::File::route_view)->at("layout") == "future");
    CHECK(fs::remove(ini::path(ini::File::route_view)));

    // A YAML exit hides the retained route. Explicitly choosing it again
    // must still count as switching back, even with the same node IDs.
    auto yaml = chosen;
    yaml.yaml_target = "YAML-only route";
    CHECK(refresh_home(yaml) == yaml && config_text(yaml) == config_text(chosen));
    CHECK(current_group(yaml).path.empty() && group_delay(current_group(yaml)) == 0);
    CHECK(std::ranges::none_of(group_items(yaml), &GroupItem::active));
    CHECK(std::ranges::none_of(shortcuts(yaml), &GroupItem::active));
    CHECK(select_group(yaml, "missing") == yaml && select_endpoint(yaml, "missing") == yaml);
    CHECK(select_group(yaml, chosen.active_group) == chosen);
    CHECK(set_chain(yaml, chosen.relays, chosen.selected) == chosen);
    CHECK(save_group(yaml, current_group(chosen), false) == chosen);
    CHECK(selected_route_changed(yaml, chosen));
    auto pinless = set_favorites(yaml, {});
    CHECK(pinless.yaml_target == yaml.yaml_target && !selected_route_changed(yaml, pinless));
    CHECK(load_home().yaml_target.empty());
    const auto id = endpoints()[chosen.selected].id;
    auto node = select_endpoint(pinless, id);
    CHECK(node.yaml_target.empty() && current_group(node).id == id);
    auto same_node = node;
    same_node.yaml_target = yaml.yaml_target;
    CHECK(select_group(same_node, id) == node && select_endpoint(same_node, id) == node);
    CHECK(ini::write(ini::File::preview, config_text(chosen)) && load_home() == chosen);
}

static void layout_checks(const Home& legacy) {
    auto draft = current_group(legacy);
    const auto text = config_text(legacy);
    const auto key = "group." + draft.id + ".positions=";
    CHECK(draft.positions.empty() && text.find(key) == std::string::npos);

    // Broken optional geometry must never make a valid saved path unreadable.
    const auto id = endpoints()[0].id;
    for (const auto& raw : {id + ":1.1:0", id + ":nan:0", id + ":0:0x", id + ":0:0," + id + ":1:1",
                            id + ":0", endpoints()[2].id + ":0:0", std::string("missing:0:0")}) {
        CHECK(ini::write(ini::File::preview, text + key + raw + "\n"));
        CHECK(load_home() == legacy);
    }

    // Coordinates are keyed by node, independently of route or insertion order.
    draft.positions = {{0, 1.f / 3, 0.12345678f}, {4, 0.31415927f, 0.8765432f}};
    auto saved = save_group(legacy, draft, false);
    CHECK(load_home() == saved && current_group(saved) == draft);
    CHECK(config_text(saved).find(key + id + ":") != std::string::npos);
    auto moved = draft;
    moved.positions[0].x = 0.875f;
    auto updated = save_group(saved, moved, false);
    CHECK(current_group(load_home()) == moved);
    CHECK(save_group(saved, draft, false) == updated);
    auto reordered = set_chain(updated, {0, 1}, 4);
    CHECK(load_home() == reordered && current_group(reordered).positions == moved.positions);
    auto shorter = set_chain(reordered, {1}, 0);
    CHECK(load_home() == shorter && current_group(shorter).positions == CanvasLayout{moved.positions[0]});

    // Groups sharing a node retain independent layouts. Deleting one removes its key.
    Group another{"", "独立布局", {}, {0}, {{0, 0.5f, 0.5f}}};
    auto both = save_group(shorter, another, false);
    CHECK(current_group(load_home()).positions == another.positions);
    auto remaining = remove_group(both, draft.id);
    CHECK(load_home() == remaining && current_group(remaining).positions == another.positions);
    CHECK(config_text(remaining).find(key) == std::string::npos);
    auto reset = current_group(remaining);
    reset.positions.clear();
    auto automatic = save_group(remaining, reset, false);
    CHECK(load_home() == automatic && current_group(automatic) == reset);
    CHECK(config_text(automatic).find(".positions=") == std::string::npos);
}

static void refresh_checks() {
    const auto original = load_home();
    CHECK(original.saved && original.updated.empty() && original.last_update(0).empty());
    CHECK(original.last_update(-1).empty() && original.last_update(local_source).empty());
    for (const auto* tab : {"aurora", "pacific"}) {
        auto raw = config_text(original);
        const auto source = raw.find("subscription=");
        CHECK(source != raw.npos);
        raw.erase(source, raw.find('\n', source) - source + 1);
        raw += std::string("subscription=") + tab + "\nupdated." + tab + "=1700000000\n";
        CHECK(ini::write(ini::File::preview, raw));
        const auto migrated = load_home();
        CHECK(migrated.saved && migrated.updated.empty() && migrated.subscription == 1);
        CHECK(config_text(migrated).find(tab) == std::string::npos);
    }
    for (const auto& invalid : {"updated.local=1", "updated.missing=1", "updated.aurora=123x", "updated.aurora=-1"}) {
        CHECK(ini::write(ini::File::preview, config_text(original) + invalid + "\n"));
        CHECK(!load_home().saved);
    }
    CHECK(ini::write(ini::File::preview, config_text(original)));
    CHECK(load_home() == original);
}

static void flight_checks() {
    const NodeMetrics normal(864, 760, false);
    auto at = [&](bool local, bool empty, float t) {
        const auto extent = FormFlight::launch_width + t * (FormFlight::width - FormFlight::launch_width);
        return FormFlight(1100, 760, normal, local, empty, extent, local ? 389.f : 259.f, 1.13f);
    };
    // Source and destination are icon centers in window coordinates.
    for (const auto& [local, empty, x, y] : {
             std::tuple{true, false, 1026.f, 94.f}, std::tuple{false, false, 942.f, 94.f},
             std::tuple{true, true, 644.f, 536.f}}) {
        const auto begin = at(local, empty, 0);
        const auto end = at(local, empty, 1);
        CHECK(std::abs(begin.header_x + 351.f - x) < .01f);
        CHECK(std::abs(begin.header_y + 421.f - end.height * .5f - y) < .01f);
        CHECK(begin.body == 0 && begin.title_y > 30 && begin.title_scale < 1);
        CHECK(begin.header_x > 0 && begin.title_x < 0);
        // Easing changes the clock, but every offset must follow the same straight path.
        for (float t : {.25f, .5f, .75f}) {
            const auto frame = at(local, empty, t);
            for (auto offset : {&FormFlight::x, &FormFlight::y, &FormFlight::surface_y,
                                &FormFlight::header_x, &FormFlight::header_y,
                                &FormFlight::title_x, &FormFlight::title_y}) {
                CHECK(std::abs(frame.*offset - (1.f - t) * (begin.*offset)) < .01f);
            }
        }
        CHECK(end.x == 0 && end.y == 0 && end.surface_y == 0);
        CHECK(end.header_x == 0 && end.header_y == 0 && end.title_x == 0 && end.title_y == 0);
        CHECK(end.title_scale == 1 && end.body == 1 && end.height == (local ? 389 : 259));
    }
}

static void shortcut_checks() {
    const auto original = load_home();
    CHECK(original.saved && !original.system_proxy && !original.proxy_request);
    const auto old = ini::read(ini::File::preview);
    const auto request = toggle_system(original);
    CHECK(request.system_proxy && request.proxy_request && ini::read(ini::File::preview) == old);
    CHECK(config_text(request) == config_text(original));
    CHECK(refresh_home(request).system_proxy && !refresh_home(request).proxy_request);
    CHECK(!toggle_system(request).system_proxy && toggle_system(request).proxy_request);
    auto legacy = config_text(original);
    legacy.replace(legacy.find("system_proxy=false"), 18, "system_proxy=true");
    CHECK(ini::write(ini::File::preview, legacy) && load_home() == original);
    auto current = set_favorites(request, {0, 1});
    CHECK(current.saved && current.system_proxy && !current.proxy_request);
    CHECK(!load_home().system_proxy && ini::read(ini::File::preview)->at("system_proxy") == "false");
    current = load_home();
    CHECK(current.favorite_slots() == FavoriteSlots{0, 1, -1, -1});
    CHECK(ini::read(ini::File::preview)->at("favorites") == "jp-tokyo-01,hk-01");

    auto sheet = GroupSheet::arrange(current, 3);
    CHECK(sheet.page == GroupSheet::Page::pins && sheet.pins == current.favorite_slots());
    sheet.place(0);
    CHECK(sheet.pins == FavoriteSlots{-1, 1, -1, 0});
    sheet.slot = 1;
    sheet.place(0);
    CHECK(sheet.pins == FavoriteSlots{-1, 0, -1, 1} && load_home() == current);
    const auto sparse = set_favorite_slots(current, sheet.pins);
    CHECK(sparse.saved && sparse.favorites == current.favorites && load_home() == sparse);
    CHECK(ini::read(ini::File::preview)->at("favorites") == "none,jp-tokyo-01,none,hk-01");
    CHECK(set_favorite_slots(current, {2, -1, -1, -1}) == sparse); // Same IDs, stale positions.
    CHECK(set_favorite_slots(sparse, {0, -1, 0, -1}) == sparse);
    CHECK(set_favorite_slots(sparse, {-2, -1, 3, -1}) == sparse);
    CHECK(set_favorite_slots(sparse, {100000, -1, 3, -1}) == sparse);
    const auto tiles = shortcut_grid(sparse, sparse.favorite_slots());
    CHECK(tiles.size() == 4 && !tiles[0].pin && tiles[1].pin == 2 && !tiles[2].pin && tiles[3].pin == 4);
    CHECK(shortcuts(sparse).size() == 2 && !shortcuts(sparse).front().delay());
    RouteSweep batch;
    batch.choose = batch.pinned = true;
    batch.selection = current_group(sparse).id;
    batch.revision = sparse.catalog_revision;
    batch.paths = RouteSweep::routes(sparse, true);
    batch.samples["hk-01"].result = {SpeedStatus::timeout};
    batch.samples["jp-tokyo-01"].result = {SpeedStatus::ok, 57};
    CHECK(batch.best() == "jp-tokyo-01");
    auto measured = sparse;
    auto stale = batch;
    stale.selection = "different";
    CHECK(!stale.publish(measured));
    CHECK(!slot_choices(sparse, sheet.pins, Language::en, "toKYo").empty());
    CHECK(slot_choices(sparse, sheet.pins, Language::en, "absent fixture").empty());
    auto partial = toggle_pin(sparse, 0);
    CHECK(partial.favorite_slots() == FavoriteSlots{-1, -1, -1, 1});
    partial = toggle_pin(partial, 2);
    CHECK(partial.favorite_slots() == FavoriteSlots{2, -1, -1, 1});
    const auto pinned = save_group(partial, {"", "New pin", {}, {3, 4}}, true);
    const auto first = int(endpoints().size() + partial.custom.size());
    CHECK(pinned.favorite_slots() == FavoriteSlots{2, -1, -1, first} && pinned == load_home());
    const auto unpinned = save_group(pinned, {"", "Unpinned", {}, {1, 3}}, false);
    CHECK(unpinned.favorite_slots() == pinned.favorite_slots() && unpinned.custom.size() == pinned.custom.size() + 1);
    const auto moved = set_favorite_slots(unpinned, {first, -1, 3, first + 1});
    const auto removed = remove_group(moved, pinned.active_group);
    CHECK(removed.favorite_slots() == FavoriteSlots{-1, -1, 3, first} && load_home() == removed);
    CHECK(removed.active_group == unpinned.active_group && shortcuts(removed).back().group.id == unpinned.active_group);
    const auto cleared = set_favorite_slots(removed, empty_favorites);
    CHECK(cleared.saved && cleared.favorites.empty() && load_home() == cleared);
    const auto lone = save_group(cleared, {"", "Only pin", {}, {2}}, true);
    CHECK(lone.favorite_slots() == FavoriteSlots{-1, -1, -1, first + 1} && load_home() == lone);
    for (auto value : {"none,missing", "none,hk-01,,none", "none,hk-01,none,hk-01", "none,none,none,none,none"}) {
        CHECK(ini::write(ini::File::preview, config_text(cleared) + "favorites=" + value + "\n"));
        CHECK(!load_home().saved);
    }
    CHECK(ini::write(ini::File::preview, config_text(cleared) + "favorites=none\n") && load_home() == cleared);
    CHECK(ini::write(ini::File::preview, config_text(original)) && load_home() == original);
}

static void option_checks(const Home& state) {
    NodeDraft blank;
    CHECK(!blank.problem(true).empty() && !blank.problem(false).empty());
    CHECK(blank.options.server.empty() && blank.credential.empty() && blank.username.empty());
    auto sample = blank;
    sample.name = "VLESS fixture";
    sample.options.server = "fixture.example.org";
    sample.options.port = "443";
    sample.credential = "09adbf00-325e-428a-910e-8eb7400ff9ab";
    CHECK(sample.problem(true).empty() && sample.link.empty());
    auto subscription = blank;
    subscription.name = "Test";
    CHECK(!subscription.problem(false).empty());
    subscription.link = "https://feeds.example.org/test";
    CHECK(subscription.problem(false).empty());
    for (const auto& protocol : {"Trojan", "Hysteria2", "Shadowsocks"}) {
        auto changed = sample.with_protocol(protocol);
        CHECK(changed.credential.empty() && !changed.problem(true).empty());
        changed.credential = "entered-value";
        CHECK(changed.problem(true).empty());
        CHECK(!changed.with_protocol("VLESS").problem(true).empty());
    }
    auto manual = sample;
    manual.credential = "entered-value";
    CHECK(!manual.problem(true).empty() && manual.with_protocol("Trojan").credential.empty());
    auto proxy = NodeDraft::manual();
    CHECK(proxy.options.server.empty() && proxy.username.empty() && proxy.credential.empty());
    proxy.name = "Proxy fixture";
    proxy.options.server = "fixture.example.org";
    CHECK(proxy.socks() && proxy.options.port == "1080" && proxy.problem(true).empty());
    CHECK(proxy.with_protocol("HTTP").options.port == "8080");
    CHECK(proxy.with_protocol("HTTPS").options.port == "443");
    for (const auto& protocol : {"SOCKS5", "HTTP", "HTTPS"}) {
        auto auth = proxy.with_protocol(protocol);
        CHECK(auth.account_auth() && auth.problem(true).empty());
        auth.username = "test-user";
        auth.credential = "test-password";
        CHECK(auth.problem(true).empty());
        auth.credential.clear();
        CHECK(!auth.problem(true).empty());
        auth.username.clear();
        CHECK(auth.problem(true).empty());
        auth.credential = "entered-value";
        CHECK(!auth.problem(true).empty());
        auth.username = "entered-user";
        auth.options.port = "54321";
        CHECK(auth.problem(true).empty());
        const auto other = auth.with_protocol("VLESS");
        CHECK(other.credential.empty() && other.username.empty() && other.options.port == "54321");
    }
    proxy.options.udp = proxy.options.tcp = false;
    CHECK(!proxy.problem(true).empty());
    proxy.options.udp = true;
    CHECK(proxy.problem(true).empty());
    CHECK(NodeDraft::region("uk") == "GB" && NodeDraft::region("hk") == "HK");
    for (const auto& url : {"https://demo.invalid/list?token=ignored", "http://127.0.0.1:1", "HTTPS://[::1]:65535/"})
        CHECK(link_problem(url).empty());
    for (const auto& url : {"", "file:///demo", "https:///x", "http://:80", "http://bad host", "http://[::1]:0",
                            "http://192.0.2.999", "http://[2001::db8::1]",
                            "https://example.invalid:65536", "https://abc:xyz", "https://example.invalid/\nnext"})
        CHECK(!link_problem(url).empty());

    NodeOptions o;
    CHECK(!node_problem("VLESS", o).empty());
    o.server = "demo.invalid";
    for (const auto& port : {"", "0", "65536", "1.0", "443x", "80\nother=true"}) {
        o.port = port;
        CHECK(!node_problem("VLESS", o).empty());
    }
    const auto before = ini::read(ini::File::catalog);
    CHECK(add_local(state, "无效端口", "HK", "VLESS", o) == state && !catalog_problem().empty());
    CHECK(ini::read(ini::File::catalog) == before);

    o.port = "8443";
    o.network = "WebSocket";
    o.sni = "front.invalid";
    o.udp = false;
    auto next = add_local(state, "测试甲", "HK", "VLESS", o);
    CHECK(next.saved && catalog_problem().empty() && endpoints().back().options == o);
    CHECK(local_details(endpoints().back()).find("demo.invalid:8443") != std::string::npos);
    const auto id = endpoints().back().id;
    o.tls = false;
    o.network = "gRPC";
    next = add_local(next, "测试乙", "JP", "Trojan", o);
    CHECK(next.saved && catalog_problem().empty() && endpoints().back().options.tls);
    CHECK(endpoints().back().options.network == "gRPC" && endpoints().back().options.sni == o.sni);
    o.server = "2001:db8::1";
    next = add_local(next, "测试丙", "DE", "Hysteria2", o);
    CHECK(next.saved && catalog_problem().empty() && endpoints().back().options.network == "UDP");
    CHECK(endpoints().back().options.udp && endpoints().back().options.tls);
    o.cipher = "aes-256-gcm";
    next = add_local(next, "测试丁", "GB", "Shadowsocks", o);
    CHECK(next.saved && catalog_problem().empty() && endpoints().back().options.cipher == o.cipher);
    CHECK(!endpoints().back().options.tls && endpoints().back().options.sni.empty());
    const auto fields = ini::read(ini::File::catalog);
    CHECK(fields && fields->at(id + ".network") == "WebSocket" && fields->at(id + ".port") == "8443");
    CHECK(!fields->contains(endpoints().back().id + ".sni"));
    CHECK(load_home().saved);
    o.server = "https://secret.invalid/path?token=sensitive";
    CHECK(add_local(next, "无效地址", "HK", "VLESS", o) == next && !catalog_problem().empty());
    CHECK(ini::read(ini::File::catalog) == fields);

    o.server = "192.0.2.10";
    o.port = "1080";
    o.tcp = o.udp = false;
    CHECK(add_local(next, "无转发", "HK", "SOCKS5", o) == next && !catalog_problem().empty());
    CHECK(ini::read(ini::File::catalog) == fields);
    for (const auto& mode : {std::string("TCP"), std::string("UDP"), std::string("TCP · UDP")}) {
        o.tcp = mode != "UDP";
        o.udp = mode != "TCP";
        next = add_local(next, "转发 " + mode, "HK", "SOCKS5", o);
        const auto& node = endpoints().back();
        CHECK(next.saved && catalog_problem().empty() && node.options.tcp == o.tcp && node.options.udp == o.udp);
        CHECK(!node.options.tls && node.options.sni.empty());
        CHECK(local_details(node) == "192.0.2.10:1080\n" + mode);
    }
    o.tcp = false;
    o.udp = true;
    o.tls = true;
    next = add_local(next, "普通代理", "HK", "HTTP", o);
    CHECK(next.saved && catalog_problem().empty() && local_details(endpoints().back()) == "192.0.2.10:1080\nTCP");
    o.tls = false;
    next = add_local(next, "安全代理", "HK", "HTTPS", o);
    CHECK(next.saved && catalog_problem().empty());
    CHECK(local_details(endpoints().back()) == "192.0.2.10:1080\nTCP · TLS\nSNI  front.invalid");
    CHECK(load_home() == next);
}

// Exercise catalog growth with the same encrypted projections that real
// imports publish. This target has no network transport.
static Home add_fixture(Home state, const std::string& name) {
    feed::Change job;
    CHECK(feed::prepare(job, name, -1).empty());
    feed::Snapshot s;
    s.location = "https://feeds.example.org/fixture";
    s.body = "proxies: [{name: Fixture, type: ss, server: node.example.org, port: 443}]";
    s.refreshed = std::time(nullptr);
    CHECK(feed::merge(s, {{"Fixture", "ZZ", "Shadowsocks", "node.example.org", 443, true}}));
    CHECK(feed::stage(job.id, job.version, s));
    CHECK(feed::publish(job, s, state).empty());
    return state;
}

static void catalog_checks() {
    CHECK(local_source == 0 && subscriptions().size() == 3);
    CHECK(std::ranges::none_of(endpoints(), [](const auto& e) { return e.source == local_source; }));
    const auto original = endpoints();
    const auto group = save_group(load_home(), {"", "分组测试", {}, {1, 2}}, true);
    const auto active = current_group(group);
    const auto pinned = [&](const Home& state) {
        return groups(state).at(state.favorites.back()).id == active.id;
    };
    CHECK(pinned(group));
    // Startup with both types of record, a pinned custom group and a local endpoint.
    CHECK(ini::write(ini::File::catalog, "[catalog]\nentries=s001,n002\ns001.name=订阅甲\n"
                     "n002.name=自建甲\nn002.code=JP\nn002.protocol=Trojan\n"));
    auto restored = load_home();
    CHECK(restored.saved && restored.catalog_revision == 2 && pinned(restored));
    CHECK(subscriptions().size() == 4 && subscriptions()[3].id == "s001");
    CHECK(endpoints().back().id == "n002" && endpoints().back().source == local_source);
    CHECK(endpoints().back().options.server.empty());
    CHECK(current_group(restored) == active && restored.subscription == group.subscription);
    CHECK(select_subscription(restored, local_source) == restored);
    CHECK(set_favorites(group, {group.favorites.back()}) == restored);

    const auto before = ini::read(ini::File::catalog);
    for (const auto& name : {"", " Fixture A ", "订阅甲", "分组测试", "one\ntwo", "https://invalid.test/"}) {
        CHECK(add_local(restored, name, "US", "VLESS") == restored && !catalog_problem().empty());
    }
    CHECK(add_local(restored, "自建甲", "US", "VLESS") == restored && !catalog_problem().empty());
    CHECK(add_local(restored, "自建乙", "USA", "VLESS") == restored && !catalog_problem().empty());
    CHECK(add_local(restored, "自建乙", "US", "unknown") == restored && !catalog_problem().empty());
    CHECK(ini::read(ini::File::catalog) == before);
    auto local = add_local(restored, " 自建乙 ", "uk", "VLESS");
    CHECK(catalog_problem().empty() && local.saved && local.catalog_revision == 3);
    CHECK(endpoints().back().name == "自建乙" && endpoints().back().code == "GB");
    CHECK(pinned(local) && current_group(local) == active && load_home() == local);
    const auto local_id = endpoints().back().id;
    auto imported = add_fixture(local, "订阅乙");
    CHECK(imported.saved && imported.subscription == 4 && subscriptions()[4].real());
    CHECK(imported.updated.empty() && !imported.last_update(4).empty() && imported.last_update(3).empty());
    CHECK(current_group(imported) == active && pinned(imported) && load_home() == imported);
    const auto fixture_id = endpoints().back().id;
    CHECK(subscriptions()[imported.subscription].name == "订阅乙" && endpoints().back().source == 4);
    auto picked = select_endpoint(imported, local_id);
    CHECK(picked.saved && picked.active_group.empty() && picked.subscription == imported.subscription);
    CHECK(current_group(picked).id == local_id && load_home() == picked);
    for (int i = 0; i < 8; ++i) {
        picked = add_fixture(picked, "新增订阅 " + std::to_string(i));
        CHECK(picked.saved && subscriptions()[5 + i].real() && picked.subscription == 5 + i);
        CHECK(current_group(picked).id == local_id && pinned(picked));
    }
    CHECK(std::equal(original.begin(), original.end(), endpoints().begin()));
    const auto first_feed = select_endpoint(picked, fixture_id);
    CHECK(first_feed.subscription == 4 && current_group(load_home()).id == fixture_id && pinned(first_feed));
    CHECK(first_feed.last_update(4) == imported.last_update(4) && first_feed.updated.empty());
    CHECK(select_group(first_feed, active.id).active_group == active.id);

    const NodeDirectory directory(first_feed.catalog_revision);
    CHECK(directory.all.front() == local_source && directory.remote.front() == 1);
    CHECK(directory.count(local_source) == 2);
    CHECK(std::ranges::is_sorted(directory.all, {}, source_order));
    const auto sorted = directory.rows(2, true);
    CHECK(sorted.front().endpoint.id == "hk-01" && directory.rows(2, false).front().endpoint.id == "jp-tokyo-01");
    const auto forward = directory.rows(2, true, true, "hk-01");
    const auto reverse = directory.rows(2, false, true, "hk-01");
    CHECK(forward.back().endpoint.id == "hk-01" && forward.back().row == 0 && reverse.back().row == 1);
    CHECK(forward.size() == sorted.size() && reverse.size() == sorted.size());
    for (size_t i = 0; i < forward.size(); ++i) {
        CHECK(forward[i].endpoint == reverse[i].endpoint);
        CHECK(forward[i] == sorted.at(forward[i].row));
        CHECK(reverse[i] == directory.entries[2].at(reverse[i].row));
    }
    for (const auto& size : {NodeMetrics(596,586,true), NodeMetrics(864), NodeMetrics(1322,960)}) {
        const SourceRail rail(size.info - 2 * size.inner, int(directory.remote.size()));
        float offset = 0;
        for (int id : directory.remote) {
            offset = rail.reveal(offset, id);
            const float start_x = (source_order(id)-1) * rail.tab - offset;
            CHECK(start_x >= 0 && start_x + rail.tab <= rail.viewport);
            CHECK(rail.reveal(offset, local_source) == offset);
        }
        CHECK(offset == rail.extent() && rail.step(offset, true) == offset);
        CHECK(rail.step(0, false) == 0 && rail.step(offset, false) < offset);
    }

    option_checks(load_home());
    // A malformed catalog must survive attempted edits without corruption.
    CHECK(ini::write(ini::File::catalog, "[catalog]\nentries=n003\nn003.name=missing\n"));
    CHECK(!refresh_home(first_feed).saved);
    CHECK(!add_local(first_feed, "新节点", "JP", "Trojan").saved && !catalog_problem().empty());
    CHECK(ini::read(ini::File::catalog)->at("entries") == "n003");
    for (const auto& source : subscriptions())
        if (source.real()) feed::discard(source.id, source.snapshot);
    fs::remove(ini::path(ini::File::catalog));
}

int main() try {
    // Only this process reads and writes the disposable preview profile.
    const auto dir = fs::temp_directory_path() /
        (L"FuckingClash-wire-" + std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64()));
    CHECK(fs::create_directory(dir));
    CHECK(SetEnvironmentVariableW(L"LOCALAPPDATA", dir.c_str()));
    CHECK(ini::path(ini::File::preview) == dir / "FuckingClash" / "preview.ini");

    Graph g;
    partial(g);
    CHECK(!g.add(start) && !g.add(finish) && !g.add(none));
    CHECK(!g.add(int(endpoints().size())));
    CHECK(g.add(3) && g.add(4) && !g.add(4) && g.add(0));
    CHECK(g.nodes == std::vector<int>{3,4,0} && g.edges.empty());
    CHECK(g.has(3) && !g.has(start) && !g.has(2));
    CHECK(g.role(4) == "待连接");
    partial(g);
    reject(g, 0, 0);
    reject(g, 3, 1);
    reject(g, 1, 4);
    reject(g, start, finish);
    reject(g, start, none);
    reject(g, 0, start);
    reject(g, finish, 4);
    CHECK(g.connect(0, finish) && g.role(0) == "出口");
    CHECK(g.connect(3, 0) && g.next(3) == 0 && g.prev(0) == 3);
    CHECK(g.connect(4, 3));
    partial(g);
    reject(g, 0, 4);
    CHECK(g.connect(start, 4));
    CHECK(g.complete() && g.problem().empty());
    CHECK(g.path() == std::vector<int>{4,3,0});
    CHECK(g.role(4) == "中转 1" && g.role(3) == "中转 2" && g.role(0) == "出口");
    reject(g, 0, 4);
    reject(g, 3, 4);
    auto old = g;
    CHECK(g.connect(4, 3) && g == old);
    CHECK(g.connect(4, 0) && g.prev(3) == none && g.next(3) == none);
    partial(g);
    g.remove(3);
    CHECK(g.path() == std::vector<int>{4,0});
    g.disconnect(0);
    CHECK(g.prev(finish) == none && g.role(0) == "待连接");
    partial(g);
    CHECK(g.connect(0, finish));
    g.remove(4);
    partial(g);
    CHECK(g.connect(start, 0));
    CHECK(g.path() == std::vector<int>{0});
    g.remove(0);
    partial(g);
    CHECK(g == Graph{});
    CHECK(Graph::from_path({}) == Graph{});
    CHECK(Graph::from_path({0,0}) == Graph{});
    CHECK(Graph::from_path({1,-1,0}) == Graph{});

    // Bound the exhaustive check even if more subscriptions are added.
    std::vector<int> path(std::min<std::size_t>(6, endpoints().size()));
    std::iota(path.begin(), path.end(), 0);
    int permutations = 0;
    do {
        auto route = Graph::from_path(path);
        CHECK(route.path() == path);
        for (auto edge: route.edges) {
            auto test = route;
            test.disconnect(edge.from);
            partial(test);
            CHECK(test.connect(edge.from, edge.to) && test.path() == path);
        }
        for (int i = 0; i < int(path.size()); ++i)
            for (int j = 0; j < i; ++j)
                reject(route, path[i], path[j]);
        ++permutations;
    } while (std::next_permutation(path.begin(),path.end()));

    auto home = load_home();
    CHECK(home.saved && home.custom.empty());
    auto state = save_group(home, {"", "连线测试", "草稿", old.path()}, true);
    CHECK(state.saved && load_home() == state);
    auto restored = current_group(load_home());
    auto edited = Graph::from_path(restored.path);
    CHECK(edited.path() == old.path());
    edited.remove(3);
    partial(edited);
    CHECK(edited.connect(4, 0));
    restored.path = edited.path();
    auto state2 = save_group(state, restored, false);
    CHECK(load_home() == state2 && current_group(state2) == restored);
    CHECK(state2.selected == 0 && state2.relays == std::vector<int>{4});
    CHECK(state2.favorites == state.favorites);
    route_view_checks(state2);
    layout_checks(state2);
    checks += check_wire_gestures();
    refresh_checks();
    shortcut_checks();
    flight_checks();
    landscape_checks();
    relay_model_checks();
    relay_graph_checks();
    traffic_range_checks();
    traffic_layout_checks();
    traffic_stats_checks();
    catalog_checks();
    fs::remove(ini::path(ini::File::preview));
    fs::remove(dir / "FuckingClash");
    fs::remove(dir);
    std::cout << "PASS " << checks << " assertions, " << permutations << " permutations and isolated save/reload.\n";
} catch (const std::exception& e) {
    std::cerr << e.what() << '\n';
    return 1;
}
