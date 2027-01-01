#include "feeds.h"
#include "feed_store.h"
#include "feed_rows.h"
#include "local_ini.h"
#include "node_view.h"
#include "node_credentials.h"
#include "node_draft.h"
#include <atomic>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <map>
#include <thread>

// This target links URL parsing but no HTTP transport or latency worker.
// All cache and profile reads happen after redirecting LOCALAPPDATA.
namespace {
using namespace fc;
using namespace fc::feed;
using namespace std::chrono_literals;
namespace fs = std::filesystem;
#define CHECK(...) do { if (!(__VA_ARGS__)) throw __LINE__; } while (false)

constexpr auto address = "https://feeds.example.org/sub?token=private-test-token";
constexpr auto alternate = "https://feeds.example.org/replacement?token=private-test-token";
constexpr auto initial = R"(proxies:
  - {name: HK, type: ss, server: hk.example.org, port: 443, password: example-secret}
  - {name: Tokyo, type: trojan, server: jp.example.org, port: 8443, password: example-secret}
  - {name: Skip, type: direct}
)";
constexpr auto changed = R"(proxies:
  - {name: Tokyo, type: trojan, server: moved.example.org, port: 9443, password: example-secret}
  - {name: Seoul, type: tuic, server: kr.example.org, port: 443, password: example-secret}
  - {name: HK, type: ss, server: hk.example.org, port: 443, password: example-secret}
)";
constexpr auto removed = R"(proxies:
  - {name: HK, type: ss, server: hk.example.org, port: 443, password: example-secret}
)";

struct Memory {
    Response reply{initial, {1, 3, 8, 1924992000, true}, {}};
    std::atomic<int> calls{};
    std::atomic<bool> block{};
    Response operator()(const std::string& url, std::stop_token stop) {
        if (url != address && url != alternate) return {{}, {}, "unexpected"};
        ++calls;
        while (block && !stop.stop_requested()) std::this_thread::sleep_for(1ms);
        return reply; // Even a successful late result must not commit after cancellation.
    }
};

template<class Fn> void wait_until(Fn done) {
    const auto until = std::chrono::steady_clock::now() + 5s;
    while (!done()) {
        CHECK(std::chrono::steady_clock::now() < until);
        std::this_thread::sleep_for(1ms);
    }
}

void finish(Service& service, Home& home, std::string_view error = {}) {
    bool committed = false;
    wait_until([&] {
        if (auto next = service.poll(home)) {
            CHECK(!committed && next->saved);
            home = std::move(*next);
            committed = true;
        }
        return !service.status().busy;
    });
    CHECK(service.status().error == error && committed == error.empty());
    CHECK(!service.poll(home));
    CHECK(load_home() == home);
}

auto stored(int count) {
    std::map<fs::path, std::string> data;
    int files = 0;
    for (const auto& file : fs::directory_iterator(ini::path(ini::File::catalog).parent_path())) {
        std::ifstream stream(file.path(), std::ios::binary);
        CHECK(stream);
        auto& bytes = data[file.path()];
        bytes.assign(std::istreambuf_iterator<char>(stream), {});
        CHECK(!bytes.empty());
        for (auto secret : {"private-test-token", "example-secret", "feeds.example.org", "hk.example.org",
                            "file-only-secret", "fixture-private", "manual-account", "manual-pass"}) CHECK(bytes.find(secret) == std::string::npos);
        if (file.path().extension() == ".bin") ++files;
        else CHECK(file.path().extension() == ".ini");
    }
    CHECK(files == count);
    return data;
}

void clean(Memory& memory) {
    auto home = load_home();
    const auto check_empty = [&] {
        CHECK(home.saved && home.subscription == local_source && home.selected == -1);
        CHECK(home.favorites.empty() && current_group(home).path.empty());
        const NodeDirectory directory(home.catalog_revision);
        CHECK(subscriptions().size() == 1 && directory.profile(local_source).id == "local");
        CHECK(directory.all == std::vector<int>{local_source} && directory.remote.empty());
        CHECK(!directory.count(local_source) && !node_count(local_source));
        CHECK(std::ranges::all_of(endpoints(), [](const Endpoint& node) {
            return node.retired && !can_measure_node(node);
        }));
        CHECK(!memory.calls);
    };
    check_empty();

    // A pre-upgrade preview can refer to either deleted tab even with no catalog.ini.
    // Restore valid settings and discard references to their generated favorites.
    for (const auto* tab : {"aurora", "pacific"}) {
        CHECK(ini::write(ini::File::preview,
            std::string("[preview]\nendpoint=hk-01\nsystem_proxy=false\ntun=false\nmode=direct\nsubscription=")
            + tab + "\nupdated.aurora=1700000000\nupdated.pacific=1700000001\n"
                    "favorites=hk-01,jp-tokyo-01,sg-01,us-la-01\n"));
        home = load_home();
        check_empty();
        CHECK(home.mode == ProxyMode::direct && !home.system_proxy && !home.tun);
        const auto migrated = config_text(home);
        CHECK(!migrated.empty() && migrated.find("aurora") == migrated.npos && migrated.find("pacific") == migrated.npos);
    }

    NodeOptions options;
    options.server = "manual.example.org";
    options.port = "1080";
    options.tls = options.udp = false;
    auto draft = NodeDraft::manual();
    draft.name = "Manual";
    draft.options = options;
    draft.username = "manual-account";
    draft.credential = "manual-pass";
    home = add_local(home, draft);
    CHECK(home.saved && catalog_problem().empty() && load_home() == home);
    const NodeDirectory manual(home.catalog_revision);
    CHECK(manual.remote.empty() && manual.count(local_source) == 1);
    const auto& node = manual.entries.at(local_source).front().endpoint;
    CHECK(!node.retired && !node.subscription_node && node.options == options && can_measure_node(node));
    home = select_endpoint(home, node.id);
    const int selected = home.selected;
    CHECK(selected >= 0 && endpoints().at(selected).id == node.id);
    home = set_favorites(home, {selected});
    CHECK(home.saved && home.favorites == std::vector<int>{selected});
    int submitted = 0;
    auto sweep = manual.start_sweep(local_source, 4200, [&](const SpeedTarget& target) {
        CHECK(target.kind == SpeedTarget::Kind::node_tcp && !target.route);
        CHECK(target.host == options.server && target.port == 1080 && target.timeout_ms == 4200);
        ++submitted;
        return std::make_shared<SpeedMailbox>(SpeedResult{SpeedStatus::ok, 17});
    });
    sweep.poll();
    CHECK(submitted == 1 && sweep.success() && record_sweep(home, sweep));
    CHECK(endpoints().at(selected).delay == 17 && !memory.calls);

    Service service(std::ref(memory));
    CHECK(service.add("First", address, false));
    finish(service, home);
    const NodeDirectory directory(home.catalog_revision);
    CHECK(memory.calls == 1 && directory.remote == std::vector<int>{home.subscription});
    CHECK(directory.profile(home.subscription).real() && directory.count(home.subscription) == 2);
    CHECK(directory.count(local_source) == 1 && home.selected == selected);
    CHECK(endpoints().at(selected).options == options && endpoints().at(selected).delay == 17);
    CHECK(home.favorites == std::vector<int>{selected} && load_home() == home);
    stored(2);
    // A refreshed feed can introduce new node slots, but cannot take over
    // a manual credential file or change the manual node's identity.
    memory.reply.body = changed;
    CHECK(service.refresh(home.subscription));
    finish(service, home);
    CHECK(endpoints().at(selected).id == node.id && home.favorites == std::vector<int>{selected});
    const auto auth = local_credentials(endpoints().at(selected));
    CHECK(auth && auth->username == draft.username && auth->password == draft.credential);
    stored(2);
}

void legacy(Memory& memory, const fs::path& root, bool cold) {
    // The old importer persisted only a name, but preview.ini could refer to
    // one of its six generated IDs. Never bind that ID to an unrelated exit.
    std::string catalog = "[catalog]\nentries=s001,s002\ns001.name=FixtureFeed\ns002.name=Other\n";
    if (cold) {
        Snapshot s;
        s.location = address;
        s.body = initial;
        s.refreshed = std::time(nullptr);
        CHECK(merge(s, parse(initial).nodes) && stage("s001", "b001", s));
        catalog += "s001.snapshot=b001\n";
    }
    CHECK(ini::write(ini::File::catalog, catalog));
    CHECK(ini::write(ini::File::preview,
        "[preview]\nsystem_proxy=false\ntun=false\nmode=rule\nsubscription=s001\nupdated.s001=1700000000\n"
        "groups=g001\ngroup.g001.name=Saved route\ngroup.g001.path=hk-01,s001-CH\n"
        "active_group=g001\nfavorites=s001-CH,g001\n"));
    auto home = load_home();
    const auto tabs = source_tabs(false);
    CHECK(tabs.size() == 2 && subscriptions().size() == tabs.size() + 1);
    const int primary = tabs.front(), secondary = tabs.back();
    const auto check_route = [&] {
        CHECK(home.saved && home.active_group == "g001" && !group_delay(current_group(home)));
        CHECK(endpoints().at(home.selected).id == "s001-CH" && endpoints().at(home.selected).retired);
        CHECK(home.favorites.size() == 1 && groups(home).at(home.favorites.front()).id == "g001");
        CHECK(source_tabs(false) == tabs && subscriptions()[primary].id == "s001" && subscriptions()[secondary].id == "s002");
        int retired = 0;
        for (const auto& node : endpoints()) if (node.source == primary && node.retired) {
            CHECK(!node.delay && !can_measure_node(node));
            ++retired;
        }
        CHECK(retired == 6 && load_home() == home);
    };
    check_route();
    CHECK(home.subscription == primary && !memory.calls);
    const auto other = subscriptions()[secondary];
    CHECK(other.needs_link() && !node_count(secondary));
    Service service(std::ref(memory));
    if (!cold) {
        const auto pending = subscriptions()[primary];
        CHECK(pending.needs_link() && !pending.real() && !pending.usage_known && pending.expires.empty());
        CHECK(!pending.fraction() && pending.percent().empty() && home.last_update(primary).empty());
        CHECK(!node_count(primary) && !NodeDirectory(home.catalog_revision).count(primary));
        const auto original = stored(0);
        memory.reply.body = "proxies: []";
        CHECK(service.add("FixtureFeed", address, false));
        finish(service, home, "feed.empty");
        memory.reply.body = initial;
        memory.block = true;
        const auto ticket = service.add("FixtureFeed", address, false);
        CHECK(ticket);
        wait_until([&] { return memory.calls == 2; });
        service.cancel(ticket);
        finish(service, home, "feed.cancelled");
        memory.block = false;
        CHECK(subscriptions()[primary] == pending && stored(0) == original);

        home = select_subscription(home, secondary); // Filling an existing tab must not select the last tab.
        CHECK(service.add("  FixtureFeed  ", address, false));
        finish(service, home);
        CHECK(memory.calls == 3 && home.subscription == primary && subscriptions()[primary].usage_known);
    }
    check_route();
    const auto bound = subscriptions()[primary];
    CHECK(bound.real() && !bound.needs_link() && bound.name == "FixtureFeed" && !home.last_update(primary).empty());
    const auto fields = ini::read(ini::File::catalog);
    CHECK(fields && fields->at("entries") == "s001,s002" && fields->at("s001.snapshot") == bound.snapshot);
    const NodeDirectory visible(home.catalog_revision);
    CHECK(visible.count(primary) == 2 && visible.profile(primary).real() && subscriptions()[secondary] == other);
    const auto& first = visible.entries.at(primary).front().endpoint;
    CHECK(first.id == "s001-0" && first.name == "HK" && first.subscription_node && can_measure_node(first));
    const auto cache = stored(1);
    if (cold) return;

    CHECK(service.add("FixtureFeed", address, false));
    finish(service, home, "home.catalog.usedName");
    CHECK(memory.calls == 3 && stored(1) == cache);
    memory.reply.body = changed;
    CHECK(service.refresh(primary));
    finish(service, home);
    CHECK(memory.calls == 4 && node_count(primary) == 3 && subscriptions()[primary].snapshot != bound.snapshot);
    CHECK(subscriptions()[secondary] == other && !read(bound.id, bound.snapshot));
    check_route();

    // Binding a second legacy tab from disk must preserve the first tab's slots.
    const auto path = root / L"fixture-private.yaml";
    { std::ofstream file(path); file << removed; CHECK(file); }
    const auto bytes = path.u8string();
    CHECK(service.add("Other", std::string(bytes.begin(), bytes.end()), true));
    finish(service, home);
    CHECK(memory.calls == 4 && home.subscription == secondary && subscriptions()[secondary].from_file);
    CHECK(node_count(secondary) == 1 && node_count(primary) == 3);
    check_route();
    stored(2);
}

void remote(Service& service, Memory& memory, Home& home) {
    const auto first = int(endpoints().size());
    const auto source = int(subscriptions().size());
    CHECK(service.add("  Synthetic  ", "  " + std::string(address) + " ", false));
    finish(service, home);
    CHECK(memory.calls == 1 && home.subscription == source && home.selected == first);
    CHECK(service.status().count == 2 && service.status().skipped == 1);
    const auto saved = subscriptions().at(source);
    CHECK(saved.real() && !saved.from_file && saved.name == "Synthetic");
    CHECK(saved.usage_known && saved.bytes_used == 4 && saved.bytes_total == 8 && !saved.expires.empty());
    CHECK(saved.refreshed > 0 && !home.last_update(source).empty());
    const auto original = read(saved.id, saved.snapshot);
    CHECK(original && original->location == address && original->body == initial);
    const auto cache = stored(1);
    CHECK(service.add("Synthetic", address, false));
    finish(service, home, "home.catalog.usedName");
    CHECK(service.add("Invalid", "not-a-location", false));
    finish(service, home, "feed.badUrl");
    CHECK(service.refresh(local_source));
    finish(service, home, "feed.stale");
    CHECK(memory.calls == 1 && stored(1) == cache);

    const int exit = first + 1;
    auto hk = endpoints().at(first), jp = endpoints().at(exit);
    CHECK(hk.subscription_node && hk.options.tcp && hk.source == source && hk.name == "HK" && !hk.delay);
    CHECK(jp.name == "Tokyo" && jp.options.port == "8443" && !jp.retired);
    home = select_endpoint(home, jp.id);
    CHECK(home.selected == exit && home.active_group.empty());
    home = set_favorites(home, {exit});
    Group route;
    route.path = {first, exit};
    route.name = "Offline route";
    home = save_group(home, route, true);
    CHECK(home.custom.size() == 1 && !home.active_group.empty());
    const auto id = home.active_group;
    const auto check_route = [&] {
        CHECK(home.active_group == id && home.selected == exit && home.relays == std::vector{first});
        CHECK(current_group(home).path == route.path);
        const int custom = int(endpoints().size());
        if (endpoints()[exit].retired) CHECK(home.favorites == std::vector<int>{custom});
        else CHECK(home.favorites == std::vector<int>{exit, custom});
        CHECK(home.favorite_slots() == FavoriteSlots{endpoints()[exit].retired ? -1 : exit, -1, -1, custom});
        CHECK(groups(home).at(home.favorites.back()).id == id);
        CHECK(endpoints().at(first).id == hk.id && endpoints().at(exit).id == jp.id);
        CHECK(load_home() == home);
    };
    check_route();
    CHECK(RelayPool{{exit, first}, false}.selected() == exit);
    CHECK(record_delays(home, {{hk.id, 10}, {jp.id, 20}}));
    CHECK(RelayPool{{exit, first}, false}.selected() == first);
    CHECK(RelayPool{{exit, first}, true}.selected() == exit);
    CHECK(!group_delay(current_group(home))); // TCP sums are not proxy measurements.
    CHECK(record_route_delays(home, {{{first, exit}, {SpeedStatus::ok, 107}}}));
    CHECK(group_delay(current_group(home)) == 107);
    CHECK(endpoints()[first].delay == 10 && endpoints()[exit].delay == 20);
    auto stale = home;
    memory.reply = {changed, {}, {}};
    CHECK(service.refresh(source) && service.status().refreshing(source));
    finish(service, home);
    CHECK(home.subscription == source && !subscriptions().at(source).usage_known);
    CHECK(!read(saved.id, saved.snapshot) && subscriptions().at(source).snapshot != saved.snapshot);
    CHECK(!record_delays(stale, {{jp.id, 55}}));
    CHECK(endpoints().at(exit).options.server == "moved.example.org" && endpoints().at(exit).options.port == "9443");
    CHECK(endpoints()[first].feed_order == 2 && endpoints()[exit].feed_order == 0);
    CHECK(endpoints().back().name == "Seoul" && !endpoints().back().options.tcp);
    CHECK(!group_delay(current_group(home)));
    check_route();

    memory.reply.body = removed;
    CHECK(service.refresh(source));
    finish(service, home);
    CHECK(endpoints()[exit].retired && select_endpoint(home, jp.id) == home);
    CHECK(RelayPool{{exit, first}, true}.selected() == first);
    check_route();
    memory.reply.body = changed;
    CHECK(service.refresh(source));
    finish(service, home);
    CHECK(!endpoints()[exit].retired && endpoints().size() == std::size_t(first + 3));
    check_route();
    home = select_subscription(home, source);
}

void failures(Service& service, Memory& memory, Home& home) {
    const int index = home.subscription;
    const auto before = stored(1);
    const auto nodes = endpoints();
    const auto sources = subscriptions();
    for (const auto* body : {"proxies: [", "proxies: []", "<html>log in</html>"}) {
        memory.reply.body = body;
        CHECK(service.refresh(index));
        finish(service, home, body == std::string_view("proxies: []") ? "feed.empty" : "feed.invalid");
    }
    memory.reply.body = "vless://example-secret@x.invalid:443?type=xhttp\n"
                        "trojan://example-secret@x.invalid:443?transport=quic";
    CHECK(service.refresh(index));
    finish(service, home, "feed.unsupportedTransport");
    CHECK(stored(1) == before && endpoints() == nodes && subscriptions() == sources);
    memory.reply = {{}, {}, "feed.timeout"};
    CHECK(service.refresh(index));
    finish(service, home, "feed.timeout");

    memory.reply = {initial, {}, {}};
    memory.block = true;
    const auto calls = memory.calls.load();
    const auto ticket = service.refresh(index);
    wait_until([&] { return memory.calls > calls; });
    CHECK(ticket && !service.add("Busy", address, false) && !service.refresh(index));
    service.cancel(ticket - 1);
    CHECK(service.status().busy);
    service.cancel(ticket);
    finish(service, home, "feed.cancelled");
    const auto second = memory.calls.load();
    CHECK(service.refresh(index));
    wait_until([&] { return memory.calls > second; });
    service.stop();
    finish(service, home, "feed.cancelled");
    memory.block = false;

    // Deny replacement but permit reads. The staged file must be discarded.
    const auto path = ini::path(ini::File::catalog);
    const auto handle = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                    nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    CHECK(handle != INVALID_HANDLE_VALUE);
    std::unique_ptr<void, decltype(&CloseHandle)> lock(handle, CloseHandle);
    CHECK(service.refresh(index));
    finish(service, home, "home.catalog.write");
    lock.reset();
    CHECK(stored(1) == before && endpoints() == nodes && subscriptions() == sources);

    // An older worker may finish after a newer revision has been committed.
    Memory delayed;
    delayed.block = true;
    Service old(std::ref(delayed));
    CHECK(old.refresh(index));
    wait_until([&] { return delayed.calls == 1; });
    memory.reply.body = changed;
    CHECK(service.refresh(index));
    finish(service, home);
    const auto committed = stored(1);
    delayed.block = false;
    finish(old, home, "feed.stale");
    CHECK(stored(1) == committed);
}

void local(Service& service, Memory& memory, Home& home, const fs::path& root) {
    const auto path = root / L"fixture-private 本地.yaml";
    const auto encoded = path.u8string();
    const std::string location(encoded.begin(), encoded.end());
    const auto calls = memory.calls.load();
    const auto first = int(endpoints().size());
    const auto selected = home.selected;
    const std::string original = "vless://file-only-secret@x.invalid:443?type=xhttp#First\r\n"
                                 "trojan://file-only-secret@local.example.org:443#Paris\r\n";
    { std::ofstream file(path, std::ios::binary); file << original; CHECK(file); }
    CHECK(service.add("From disk", location, true));
    finish(service, home);
    const int source = home.subscription;
    const auto feed = subscriptions().at(source);
    CHECK(feed.from_file && feed.real() && !feed.usage_known && home.selected == selected);
    CHECK(service.status().count == 1 && service.status().skipped == 1);
    CHECK(endpoints().at(first).name == "Paris");
    const auto cached = read(feed.id, feed.snapshot);
    CHECK(cached && cached->from_file && cached->location == location);
    CHECK(!cached->legacy_links && cached->body == "trojan://file-only-secret@local.example.org:443#Paris");
    for (int i = 0; i < 2; ++i) {
        CHECK(service.refresh(source));
        finish(service, home);
        const auto& same = subscriptions().at(source);
        CHECK(same.snapshot != feed.snapshot && same.route_version() == feed.route_version());
    }
    {
        std::ifstream file(path, std::ios::binary);
        CHECK(std::string(std::istreambuf_iterator<char>{file}, {}) == original);
    }
    { std::ofstream file(path); file << "trojan://replaced@local.example.org:443#Paris"; CHECK(file); }
    CHECK(service.refresh(source));
    finish(service, home);
    CHECK(subscriptions().at(source).route_version() != feed.route_version());
    CHECK(endpoints().at(first).name == "Paris" && !endpoints().at(first).retired);
    { std::ofstream file(path); file << initial; CHECK(file); }
    CHECK(service.refresh(source));
    finish(service, home);
    CHECK(service.status().count == 2 && endpoints().at(first).retired);
    CHECK(fs::remove(path));
    const auto cache = stored(2);
    CHECK(service.refresh(source));
    finish(service, home, "feed.fileError");
    CHECK(memory.calls == calls && stored(2) == cache);

    // Growing an earlier source must not renumber the later file's nodes.
    const auto later = endpoints().at(first + 1);
    const int previous = int(endpoints().size());
    const auto pin = home.active_group;
    memory.reply.body = std::string(changed) + "  - {name: Paris, type: ss, server: new.example.org, port: 8080}\n";
    home = select_subscription(home, source - 1);
    CHECK(home.subscription == source - 1 && service.refresh(source - 1));
    home = select_subscription(home, source); // A later tab choice wins over a pending refresh.
    finish(service, home);
    CHECK(home.subscription == source && home.selected == selected && int(endpoints().size()) == previous + 1);
    CHECK(endpoints().at(first + 1) == later && endpoints().back().source == source - 1);
    CHECK(groups(home).at(home.favorites.back()).id == pin && home.active_group == pin);
    stored(2);
}

void management(Service& service, Memory& memory, Home& home) {
    const auto tabs = source_tabs(false);
    CHECK(tabs.size() == 2);
    const auto first = tabs.front(), second = tabs.back();
    const auto original = subscriptions()[first], other = subscriptions()[second];
    const auto calls = memory.calls.load();
    const auto route = current_group(home);
    const auto route_id = endpoints()[home.selected].id;
    CHECK(!service.schedule(original.refreshed + 24 * 3600) && memory.calls == calls);
    auto change = NodeDraft::edit(original, home.catalog_revision);
    CHECK(change.link.empty() && !change.refresh_hours && change.problem(false).empty());
    change.name = other.name;
    CHECK(edit_subscription(home, change) == home && !catalog_problem().empty());
    change.name = "Renamed subscription";
    change.refresh_hours = 6;
    home = edit_subscription(home, change);
    CHECK(catalog_problem().empty() && home.saved && home == load_home());
    CHECK(memory.calls == calls && subscriptions()[first].name == change.name);
    CHECK(subscriptions()[first].snapshot == original.snapshot && subscriptions()[first].refresh_hours == 6);
    CHECK(subscriptions()[second] == other && current_group(home) == route && home.subscription == second);
    CHECK(remove_entry(home, change) == home && !catalog_problem().empty());
    const auto saved = stored(2);
    const auto due = original.refreshed + 6 * 3600;
    CHECK(!service.schedule(due - 1));
    memory.reply = {{}, {}, "feed.timeout"};
    CHECK(service.schedule(due) && service.status().refreshing(first));
    CHECK(!service.schedule(due));
    finish(service, home, "feed.timeout");
    CHECK(!service.schedule(due + 1) && memory.calls == calls + 1 && stored(2) == saved);

    change = NodeDraft::edit(subscriptions()[first], home.catalog_revision);
    change.link = alternate;
    change.name = "Replaced";
    change.refresh_hours = 0;
    CHECK(service.replace(first, change));
    finish(service, home, "feed.timeout");
    CHECK(stored(2) == saved);
    memory.reply = {initial, {}, {}};
    CHECK(service.replace(first, change));
    finish(service, home);
    const auto updated = subscriptions()[first];
    CHECK(updated.name == change.name && !updated.refresh_hours && updated.id == original.id);
    const auto snapshot = read(updated.id, updated.snapshot);
    CHECK(snapshot && snapshot->location == alternate && !read(updated.id, original.snapshot));
    CHECK(home.subscription == second && subscriptions()[second] == other);
    CHECK(endpoints()[home.selected].id == route_id && current_group(home) == route);
    // The same display name at a different address must not steal a saved hop.
    CHECK(endpoints()[home.selected].retired);
    CHECK(service.replace(first, change));
    finish(service, home, "feed.stale");
    CHECK(!service.schedule(due + 86400));
    stored(2);

    home = select_subscription(home, first);
    const auto erase = NodeDraft::edit(updated, home.catalog_revision);
    CHECK(!removal_impact(Language::en, home, erase).empty());
    home = remove_entry(home, erase);
    CHECK(home.saved && catalog_problem().empty() && home == load_home());
    CHECK(home.subscription == second && subscriptions()[second] == other);
    CHECK(source_tabs(false) == std::vector<int>{second} && source_order(second) == 1);
    CHECK(NodeDirectory(home.catalog_revision).count(first) == 0 && node_count(second) > 0);
    CHECK(endpoints()[home.selected].retired && current_group(home) == route && !read(updated.id, updated.snapshot));
    CHECK(!ini::read(ini::File::catalog)->contains(updated.id + ".name"));
    CHECK(service.refresh(first));
    finish(service, home, "feed.stale");
    stored(1);
    home = remove_entry(home, NodeDraft::edit(other, home.catalog_revision));
    CHECK(home.saved && home.subscription == local_source && source_tabs(false).empty());
    CHECK(load_home() == home && current_group(home) == route);
    stored(0);
    CHECK(service.add(updated.name, address, false, 12));
    finish(service, home);
    CHECK(home.subscription > second && subscriptions()[home.subscription].refresh_hours == 12);
    CHECK(source_tabs(false) == std::vector<int>{home.subscription} && source_order(home.subscription) == 1);
    CHECK(current_group(home) == route && endpoints()[home.selected].retired);
    const auto inserted = subscriptions()[home.subscription];
    const auto next_due = inserted.refreshed + 12 * 3600;
    CHECK(!service.schedule(next_due - 1));
    CHECK(service.schedule(next_due));
    finish(service, home);
    CHECK(subscriptions()[home.subscription].snapshot != inserted.snapshot);
    CHECK(subscriptions()[home.subscription].refresh_hours == 12 && !service.schedule(next_due + 1));
    stored(1);
}
void duplicate_links(Service& service, Memory& memory, Home& home) {
    // The old projection could not distinguish these two endpoints.
    // Only the second slot has a usable transport. It must survive both
    // migration and subsequent refreshes without yielding to the first.
    Change change;
    CHECK(prepare(change, "Same address", -1).empty());
    Snapshot old;
    old.location = address;
    old.body = "vless://fixture-private@same.invalid:443?type=xhttp#Same\n"
               "vless://example-secret@same.invalid:443?type=ws#Same";
    old.refreshed = 1810000000;
    auto parsed = feed::detail::visit(old.body, {});
    CHECK(parsed.nodes.size() == 2 && parsed.nodes[0] == parsed.nodes[1]);
    CHECK(merge(old, parsed.nodes));
    CHECK(stage(change.id, change.version, old) && publish(change, old, home).empty());
    const auto source = home.subscription;
    auto first = int(endpoints().size()) - 2;
    CHECK(endpoints()[first].id == change.id + "-0" && endpoints()[first+1].id == change.id + "-1");
    memory.reply = {"vless://fixture-private@same.invalid:443?type=xhttp#Same", {}, {}};
    CHECK(service.refresh(source));
    finish(service, home, "feed.unsupportedTransport");
    CHECK(subscriptions()[source].snapshot == change.version);
    CHECK(endpoints()[first].retired && !endpoints()[first+1].retired);
    CHECK(subscriptions()[source].unsupported_links == 1);
    memory.reply.body = old.body;
    for (int refresh = 0; refresh < 2; ++refresh) {
        CHECK(service.refresh(source));
        finish(service, home);
        CHECK(service.status().count == 1 && service.status().skipped == 1);
        CHECK(endpoints()[first].retired && !endpoints()[first+1].retired);
        CHECK(endpoints()[first+1].feed_order == 0);
        const auto& provider = subscriptions()[source];
        const auto updated = read(provider.id, provider.snapshot);
        CHECK(updated && !updated->legacy_links && updated->slots.size() == 2);
        CHECK(updated->body == "vless://example-secret@same.invalid:443?type=ws#Same");
        CHECK(provider.unsupported_links == 0 && feed::detail::visit(updated->body, {}).nodes.size() == 1);
        CHECK(updated->slots[0].order == -1 && updated->slots[1].order == 0);
    }
}
} // namespace

int main(int argc, char** argv) try {
    const auto root = fs::temp_directory_path() / (L"fc-feeds-" + std::to_wstring(GetCurrentProcessId()) +
                                                    L"-" + std::to_wstring(GetTickCount64()));
    CHECK(fs::create_directory(root));
    struct Cleanup {
        fs::path directory;
        ~Cleanup() { std::error_code ignored; fs::remove_all(directory, ignored); }
    } cleanup{root};
    CHECK(SetEnvironmentVariableW(L"LOCALAPPDATA", root.c_str()));
    CHECK(ini::path(ini::File::catalog) == root / "FuckingClash" / "catalog.ini");
    install_catalog_validation();
    Memory memory;
    if (argc == 2 && std::string_view(argv[1]) == "clean") {
        clean(memory);
        std::cout << "PASS offline empty catalog, old tabs, manual TCP and first subscription\n";
        return 0;
    }
    if (argc == 2 && (std::string_view(argv[1]) == "legacy" || std::string_view(argv[1]) == "legacy-cold")) {
        legacy(memory, root, std::string_view(argv[1]) == "legacy-cold");
        std::cout << "PASS offline legacy subscription and saved route (" << argv[1] << ")\n";
        return 0;
    }
    if (argc == 2 && std::string_view(argv[1]) == "cold") {
        // Seed a complete on-disk profile before the process-wide catalog is initialized.
        Snapshot s;
        s.location = address;
        s.body = initial;
        s.refreshed = std::time(nullptr);
        CHECK(merge(s, parse(initial).nodes));
        CHECK(stage("f001", "b001", s));
        for (bool legacy : {true, false}) {
            Snapshot links;
            links.location = address;
            links.body = "vless://fixture-private@same.invalid:443?type=xhttp#Unsupported\n"
                         "vless://example-secret@same.invalid:443?type=ws#Survivor";
            links.refreshed = s.refreshed;
            auto prior = feed::detail::visit(links.body, {}, legacy);
            CHECK(prior.nodes.size() == 2 && merge(links, prior.nodes));
            links.legacy_links = legacy;
            CHECK(stage(legacy ? "f003" : "f004", "b001", links));
        }
        CHECK(ini::write(ini::File::catalog,
            "[catalog]\nentries=f002,n001,f001,f003,f004\nf002.removed=2\nn001.removed=1\n"
            "f001.name=Synthetic\nf001.snapshot=b001\nf001.hours=24\n"
            "f003.name=LinksV1\nf003.snapshot=b001\nf004.name=LinksV2\nf004.snapshot=b001\n"));
        CHECK(ini::write(ini::File::preview,
            "[preview]\nendpoint=f001-1\nsubscription=f002\nsystem_proxy=false\ntun=false\nmode=rule\n"
            "favorites=f002-0,n001,g1\ngroups=g1\ngroup.g1.name=Old\ngroup.g1.path=n001,f002-1\n"));
        const auto before = stored(3);
        auto loaded = load_home();
        CHECK(loaded.saved && endpoints().at(loaded.selected).name == "Tokyo");
        CHECK(subscriptions().at(loaded.subscription).real() && !memory.calls);
        CHECK(subscriptions()[loaded.subscription].refresh_hours == 24);
        const auto sources = source_tabs(false);
        CHECK(sources.size() == 3 && sources[0] == loaded.subscription);
        CHECK(subscriptions()[sources[0]].unsupported_links == 0);
        for (int source : {sources[1], sources[2]}) {
            const auto& item = subscriptions()[source];
            CHECK(item.unsupported_links == 1 && node_count(source) == 1);
            auto prior = read(item.id, item.snapshot);
            CHECK(prior && prior->legacy_links == (source == sources[1]));
            CHECK(prior->slots.size() == 2 && prior->slots[0].order == 0 && prior->slots[1].order == 1);
            CHECK(prior->body.find("type=xhttp") != std::string::npos);
            for (const auto& node : endpoints()) if (node.source == source) {
                CHECK(node.retired == (node.feed_order == 0));
                CHECK(node.id == item.id + "-" + std::to_string(node.feed_order));
            }
        }
        CHECK(loaded.favorites == std::vector{int(endpoints().size())});
        CHECK(loaded.custom.size() == 1 && !group_delay(loaded.custom.front()));
        for (int index : loaded.custom.front().path) CHECK(endpoints()[index].retired);
        CHECK(load_home() == loaded);
        CHECK(stored(3) == before);
        CHECK(ini::write(ini::File::preview,
            "[preview]\nendpoint=f004-0\nsubscription=f004\nsystem_proxy=false\ntun=false\nmode=rule\n"));
        auto unsupported = load_home();
        CHECK(unsupported.saved && unsupported.selected == -1);
        CHECK(select_endpoint(unsupported, "f003-0") == unsupported);
        auto usable = select_endpoint(unsupported, "f004-1");
        CHECK(usable.saved && endpoints().at(usable.selected).id == "f004-1");
        CHECK(select_endpoint(usable, "f004-0") == usable && !memory.calls);
        std::cout << "PASS offline cold start with encrypted subscription and selected node\n";
        return 0;
    }
    Service service(std::ref(memory));
    auto home = load_home();
    CHECK(home.saved && fs::is_empty(root));
    remote(service, memory, home);
    failures(service, memory, home);
    local(service, memory, home, root);
    management(service, memory, home);
    duplicate_links(service, memory, home);
    std::cout << "PASS offline subscription import, refresh, encrypted cache, stable routes and rollback\n";
} catch (int line) {
    std::cerr << "Subscription test failed on line " << line << '\n';
    return 1;
}
