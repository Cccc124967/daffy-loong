#include "service_model.h"
#include "node_view.h"
#include <chrono>
#include <iostream>
#include <stdexcept>

using namespace fc;
using namespace std::chrono_literals;

#define CHECK(...) do { if (!(__VA_ARGS__)) throw std::runtime_error( \
    "speed.cpp " + std::to_string(__LINE__) + ": " #__VA_ARGS__); } while (false)

// This executable does not link the Windows probe, desktop core, or launcher.
static void check_services() {
    Checks checks;
    const ServiceRoute route{{}, SpeedRoute{777, 17891, 1, 2}};
    std::vector<SpeedTarget> requests;
    auto submit = [&](SpeedTarget t) {
        requests.push_back(t);
        return std::make_shared<SpeedMailbox>(SpeedResult{SpeedStatus::pending});
    };
    CHECK(!checks.busy());
    const auto offline = checks.start(-1, 1, {}, submit).tick({});
    CHECK(!offline.busy() && requests.empty());
    for (const auto& s : offline.samples) CHECK(s.result.status == SpeedStatus::offline);
    CHECK(checks.start(99, 10, route, submit) == checks && requests.empty());
    auto batch = checks.start(2, 5, route, submit).start(-1, 60000, route, submit);
    CHECK(batch.busy() && requests.size() == std::size(services));
    CHECK(requests.front().host == services[2].host && requests.front().timeout_ms == 5);
    for (const auto& request : requests) {
        CHECK(request.kind == SpeedTarget::Kind::managed_https);
        CHECK(!request.monitoring() && request.local_failure().status == SpeedStatus::failed);
        CHECK(request.route == route.listener && request.port == 443);
    }
    CHECK(batch.samples[2].timeout_ms == 5 && batch.samples[1].timeout_ms == 60000);
    for (auto& s : batch.samples) s.ticket->store({SpeedStatus::ok, 3});
    batch.samples[2].ticket->store({SpeedStatus::timeout});
    auto finished = batch.tick(route);
    CHECK(!finished.busy() && finished.samples[2].result.status == SpeedStatus::timeout);
    CHECK(finished.samples[1].result.ms == 3 && !finished.samples[1].ticket);
    CHECK(checks.samples[1].result.status == SpeedStatus::idle);
    CHECK(finished.start(1, 99, route, submit).samples[2] == finished.samples[2]);
}

static void check_route_changes() {
    std::vector<Endpoint> nodes{{"relay-a", "same"}, {"relay-b", "same"}, {"exit", "same"}};
    std::vector<Subscription> sources(2);
    nodes[2].subscription_node = true;
    nodes[2].source = 1;
    sources[1].snapshot = "snapshot-a";
    Home home;
    home.selected = 2;
    home.relays = {0, 1};
    home.active_group = "line";
    auto current = [&] {
        return ServiceRoute{service_selection(home, nodes, sources), SpeedRoute{777, 17891, 1, 2}};
    };
    const auto a = current();
    int submitted = 0;
    auto submit = [&](SpeedTarget t) {
        ++submitted;
        CHECK(t.route == a.listener);
        return std::make_shared<SpeedMailbox>(SpeedResult{SpeedStatus::pending});
    };
    auto pending = Checks{}.start(0, 5000, a, submit);
    pending.samples[0].ticket->store({SpeedStatus::ok, 28});
    auto done = pending.tick(a);
    CHECK(!done.busy() && done.samples[0].result.ms == 28);
    auto expires = [&](ServiceRoute changed) {
        CHECK(done.stale(changed));
        const auto empty = done.tick(changed);
        CHECK(!empty.route && empty.samples[0].result.status == SpeedStatus::idle);
        CHECK(empty.tick(a) == empty); // Switching back never resurrects A.
    };
    // Catalog rebasing, unrelated UI edits and delay updates retain the line.
    std::swap(nodes[0], nodes[1]);
    home.relays = {1, 0};
    ++home.catalog_revision;
    ++home.delay_revision;
    nodes[1].delay = 22;
    home.subscription = 1;
    home.favorites.push_back(1);
    CHECK(!done.stale(current()) && done.tick(current()) == done);
    nodes[1].options.server = "changed.test";
    expires(current());
    nodes[1].options.server.clear();
    nodes[1].credential_version = "replacement";
    expires(current());
    nodes[1].credential_version.clear();
    sources[1].snapshot = "snapshot-b";
    expires(current());
    sources[1].snapshot = "snapshot-a";
    nodes[2].retired = true;
    expires(current());
    nodes[2].retired = false;
    home.mode = ProxyMode::global;
    expires(current());
    home.mode = ProxyMode::rule;
    home.active_group = "another";
    expires(current());
    home.active_group = "line";
    home.relays = {0, 1};
    const auto b = current();
    expires(b);
    home.yaml_target = "policy";
    const auto yaml = current();
    expires(yaml);
    const ServiceBindings bindings{true, {"fixed"}};
    home.custom = {{"fixed", "line", {}, {0, 2}}, {"other", "ignored", {}, {1}}};
    auto rule_selection = [&] { return service_selection(home, nodes, sources, bindings); };
    const auto rule = rule_selection();
    home.custom[1].path = {0};
    CHECK(rule == rule_selection());
    home.custom[0].path = {1, 2};
    CHECK(rule != rule_selection());
    home.custom[0].path = {0, 2};
    home.selected = -1;
    home.relays.clear();
    CHECK(rule != rule_selection()); // An earlier rule still follows Home.
    CHECK(current() == yaml); // A YAML override hides the older Home choice.
    home.yaml_target = "DIRECT";
    CHECK(current() != yaml);
    home.mode = ProxyMode::direct;
    home.yaml_target.clear();
    const auto direct = rule_selection();
    home.selected = 2;
    CHECK(rule_selection() == direct);
    for (const auto& listener : {SpeedRoute{777, 17891, 2, 2}, SpeedRoute{777, 17891, 1, 3},
                                 SpeedRoute{778, 17891, 1, 2}, SpeedRoute{777, 17892, 1, 2},
                                 SpeedRoute{777, 17891, 1, 2, true}})
        expires({a.selection, listener});
    const ServiceRoute stopped{a.selection, {}};
    expires(stopped);

    // A new click can arrive before the next polling tick. Cancel even
    // when a view still holds the old ticket and ignore late replies.
    auto running = done.start(1, 3000, a, submit);
    const auto old = running.samples[1].ticket;
    auto retry = running.start(1, 4000, b, submit);
    CHECK(submitted == 3 && old->cancellation().stop_requested());
    CHECK(retry.samples[0].result.status == SpeedStatus::idle && retry.samples[1].ticket != old);
    old->store({SpeedStatus::ok, 999});
    CHECK(retry.tick(b).busy());
    auto back = retry.tick(a);
    CHECK(retry.samples[1].ticket->cancellation().stop_requested());
    CHECK(!back.busy() && !back.route && !back.failed);
    auto offline = done.start(3, 50, stopped, submit).tick(stopped);
    CHECK(submitted == 3 && offline.unavailable && !offline.busy());
    CHECK(offline.samples[0].result.status == SpeedStatus::idle && !offline.tick(a).route);
}

static void check_nodes() {
    NodeDirectory directory;
    auto& rows = directory.entries[local_source];
    rows.clear();
    auto node = [&](std::string id, std::string host, std::string protocol = "SOCKS5") {
        Endpoint entry{id, id, "US", protocol, 123, local_source};
        entry.options.server = std::move(host);
        rows.push_back({entry, int(rows.size())});
    };
    node("slow", "a.test");
    node("fast", "[::1]");
    node("demo", "node.example.invalid");
    node("udp", "udp.test", "Hysteria2");
    node("udp2", "udp.test");
    rows.back().endpoint.options.tcp = false;
    node("legacy", "");
    node("malformed", "a.test");
    rows.back().endpoint.options.port = "120000";
    std::vector<SpeedTarget> requests;
    auto submit = [&](SpeedTarget t) {
        requests.push_back(t);
        return std::make_shared<SpeedMailbox>(SpeedResult{SpeedStatus::pending});
    };
    CHECK(!directory.start_sweep(1, 123, submit).running() && requests.empty());
    auto sweep = directory.start_sweep(local_source, 123, submit);
    CHECK(sweep.running() && requests.size() == 2 && requests[1].host == "::1");
    for (const auto& request : requests) {
        CHECK(request.kind == SpeedTarget::Kind::node_tcp && !request.route);
        CHECK(request.port == 443 && request.timeout_ms == 123);
    }
    sweep.samples.at("fast").ticket->store({SpeedStatus::ok, 13});
    sweep.poll();
    CHECK(sweep.running() && sweep.result(rows[1].endpoint).ms == 13);
    CHECK(directory.rows(local_source, true, false, {}, sweep).front().endpoint.id == "slow");
    sweep.samples.at("slow").ticket->store({SpeedStatus::ok, 66});
    sweep.poll();
    CHECK(!sweep.running() && sweep.success() && sweep.show_status());
    CHECK(directory.rows(local_source, true, false, {}, sweep).front().endpoint.id == "fast");
    CHECK(sweep.result(rows[2].endpoint).status == SpeedStatus::unsupported);
    sweep.poll();
    CHECK(!sweep.show_status() && sweep.result(rows[1].endpoint).ms == 13);
    sweep = directory.start_sweep(local_source, 123, submit);
    sweep.samples.at("fast").ticket->store({SpeedStatus::timeout});
    sweep.samples.at("slow").ticket->store({SpeedStatus::failed});
    sweep.poll();
    CHECK(!sweep.running() && !sweep.success() && sweep.show_status());
}

static void check_addresses() {
    for (const auto host : {"sub.example.org", "Edge.Example.NET.", "xn--bcher-kva.com",
                            "8.8.8.8", "[2606:4700:4700::1111]", "2001:4860:4860::8888"})
        CHECK(subscription_host(host));
    for (const auto host : {"", "localhost", "LoCalHosT.", "edge.LOCALHOST.", "gateway.local",
                            "router.home", "host.lan", "raw", "abc.invalid", "host.example",
                            "invalid..host", "user:pass@host", "edge.example.org:443", "host.name/path",
                            "0x7f000001", "127.1", "0177.0.0.1", "0x7f.0x0.0x0.0x1", "0.0.0.0", "127.0.0.1",
                            "10.0.0.1", "172.16.0.1", "172.31.255.255", "192.168.1.1", "169.254.169.254",
                            "100.64.0.1", "100.127.255.255", "192.0.2.1", "198.51.100.1", "203.0.113.1",
                            "224.0.0.1", "240.0.0.1", "198.18.255.1", "255.255.255.255",
                            "::", "[::1]", "::ffff:127.0.0.1", "fe80::1", "[fe80::1%1]", "fd00::1234",
                            "ff02::1", "2002:7f00:1::", "64:ff9b::7f00:1", "2001:db8::1", "3fff::42"})
        CHECK(!subscription_host(host));
    CHECK(!subscription_host(std::string("good.example.org\0hidden", 23)));
    CHECK(!subscription_address(nullptr, 0));
    sockaddr_in numeric{};
    numeric.sin_family = AF_INET;
    const auto address = reinterpret_cast<const sockaddr*>(&numeric);
    CHECK(InetPtonA(AF_INET, "10.0.0.2", &numeric.sin_addr) == 1);
    CHECK(!subscription_address(address, sizeof(numeric)));
    CHECK(InetPtonA(AF_INET, "8.8.8.8", &numeric.sin_addr) == 1);
    CHECK(!subscription_address(address, sizeof(numeric) - 1));
    CHECK(subscription_address(address, sizeof(numeric)));
    sockaddr_in6 scoped{};
    scoped.sin6_family = AF_INET6;
    CHECK(InetPtonA(AF_INET6, "2001:4860:4860::8888", &scoped.sin6_addr) == 1);
    scoped.sin6_scope_id = 42;
    CHECK(!subscription_address(reinterpret_cast<const sockaddr*>(&scoped), sizeof(scoped)));
}

static void check_subscription_nodes() {
    std::vector<Endpoint> feed;
    auto node = [&](std::string id, std::string server, int order) -> Endpoint& {
        auto& entry = feed.emplace_back(Endpoint{id, id, "ZZ", "VMess", 0, 0});
        entry.options.server = std::move(server);
        entry.subscription_node = true;
        entry.feed_order = order;
        return entry;
    };
    node("fast", "alpha.example.org", 2);
    node("duplicate", "Alpha.Example.org", 3);
    node("retired", "retired.example.org", 1).retired = true;
    node("slow", "[2606:4700:4700::1111]", 0);
    node("failure", "alpha.example.org", 4).options.port = "8443";
    node("udp", "udp.example.org", 5).options.tcp = false;
    node("private", "127.0.0.1", 6);
    node("bad", "server.example.org", 7).options.port = "65536";
    const NodeDirectory directory(3, 0, feed);
    const auto& rows = directory.entries[0];
    CHECK(directory.count(0) == 7);
    CHECK(rows.front().endpoint.id == "slow");
    CHECK(rows[1].endpoint.id == "fast" && rows[1].row == 1);
    CHECK(!can_measure_node(feed[2]));
    auto https = directory.proxy_sweep(0, 1834, [](const measurement::Paths& targets, int timeout) {
        CHECK(timeout == 1834 && targets.size() == 5);
        CHECK(targets.contains("udp") && !targets.contains("retired") && !targets.contains("private"));
        measurement::Samples samples;
        for (const auto& [id, path] : targets) {
            CHECK(path == std::vector{id});
            samples[id] = {{SpeedStatus::pending}, timeout, std::make_shared<SpeedMailbox>(SpeedResult{SpeedStatus::pending})};
        }
        return samples;
    });
    CHECK(https.proxy && https.running());
    CHECK(https.samples.at("fast").ticket != https.samples.at("duplicate").ticket);
    for (auto& [id, sample] : https.samples)
        sample.ticket->store(id == "udp" ? SpeedResult{SpeedStatus::ok, 38} : SpeedResult{SpeedStatus::failed});
    https.poll();
    CHECK(!https.running() && !https.success());
    CHECK(directory.rows(0, true, false, {}, https).front().endpoint.id == "udp");

    std::vector<SpeedTarget> requests;
    auto submit = [&](SpeedTarget t) {
        requests.push_back(t);
        return std::make_shared<SpeedMailbox>(SpeedResult{SpeedStatus::pending});
    };
    auto sweep = directory.start_sweep(0, 2456, submit);
    CHECK(sweep.running() && sweep.samples.size() == 4 && requests.size() == 3);
    CHECK(requests[0].host == "2606:4700:4700::1111" && requests[1].host == "alpha.example.org");
    CHECK(requests[1].port == 443 && requests[2].port == 8443);
    for (const auto& target : requests)
        CHECK(target.kind == SpeedTarget::Kind::subscription_tcp && !target.route && target.timeout_ms == 2456);
    CHECK(sweep.samples.at("fast").ticket == sweep.samples.at("duplicate").ticket);
    sweep.samples.at("fast").ticket->store({SpeedStatus::ok, 20});
    sweep.poll();
    CHECK(sweep.running() && sweep.result(rows[2].endpoint).ms == 20);
    CHECK(directory.rows(0, true, false, {}, sweep).front().endpoint.id == "slow");
    sweep.samples.at("slow").ticket->store({SpeedStatus::ok, 60});
    sweep.samples.at("failure").ticket->store({SpeedStatus::timeout});
    sweep.poll();
    CHECK(!sweep.running() && !sweep.success());
    auto sorted = directory.rows(0, true, false, {}, sweep);
    CHECK(sorted[0].endpoint.id == "fast" && sorted[1].endpoint.id == "duplicate");
    CHECK(sorted[2].endpoint.id == "slow" && sorted[3].endpoint.id == "failure");
    CHECK(sweep.result(rows.back().endpoint).status == SpeedStatus::unsupported);

    // Refresh can reuse stable IDs for changed addresses. Never display or
    // publish an old result after the catalog revision changes.
    const NodeDirectory changed(4, 0, feed);
    CHECK(sweep.stale(changed.revision));
    CHECK(sweep.result(rows[1].endpoint, changed.revision).status == SpeedStatus::idle);
    CHECK(changed.rows(0, true, false, {}, sweep).front().endpoint.id == "slow");
    Home stale;
    stale.catalog_revision = 4;
    CHECK(!record_sweep(stale, sweep));
    feed.front().delay = 32;
    const NodeDirectory revisited(4, 1, feed);
    CHECK(revisited.rows(0, true).front().endpoint.id == "fast");
    CHECK(NodeSweep{}.result(feed.front()).ms == 32);
    auto dropped = directory.start_sweep(0, 100, submit);
    auto token = dropped.samples.at("slow").ticket->cancellation().get_token();
    dropped = {};
    CHECK(token.stop_requested());
}

static void check_large_subscription() {
    std::vector<Endpoint> nodes;
    for (int i = 0; i < 2048; ++i) {
        auto& entry = nodes.emplace_back(Endpoint{std::to_string(i), "Feed", "JP", "Trojan", 2048 - i, 0});
        entry.subscription_node = true;
        entry.feed_order = i;
    }
    NodeDirectory directory(1, 1, nodes);
    constexpr float pitch = 48.f;
    for (int begin : {0, 11, 978, 2038}) {
        const auto original = directory.rows(0, false, false, {}, {}, pitch * begin, pitch * 10, pitch);
        const auto sorted = directory.rows(0, true, false, {}, {}, pitch * begin, pitch * 10, pitch);
        CHECK(original.size() <= 36 && original.size() == sorted.size());
        for (int row = begin; row < begin + 10; ++row) {
            const auto a = std::ranges::find(original, row, &NodeItem::row);
            const auto b = std::ranges::find(sorted, row, &NodeItem::row);
            CHECK(a != original.end() && a->endpoint.id == std::to_string(row));
            CHECK(b != sorted.end() && b->endpoint.id == std::to_string(2047 - row));
        }
        for (const auto& old : original)
            CHECK(std::ranges::find(sorted, old.endpoint, &NodeItem::endpoint) != sorted.end());
    }
    const auto crossing = directory.rows(0, true, true, "2047", {}, 0, 0, pitch);
    CHECK(crossing.back().endpoint.id == "2047" && crossing.back().row == 0);
    const auto clamped = directory.rows(0, true, false, {}, {}, pitch * 3000, pitch * 10, pitch);
    CHECK(clamped.back().row == 2047);
}

static void check_workers() {
    std::atomic<int> calls{};
    std::atomic<bool> release{};
    SpeedQueue queue([&](const SpeedTarget& target, std::stop_token stop) {
        ++calls;
        while (!release && !stop.stop_requested()) std::this_thread::sleep_for(1ms);
        if (target.timeout_ms == 9) throw std::runtime_error("injected failure");
        return SpeedResult{SpeedStatus::ok, 4};
    });
    auto submit = [&](SpeedTarget target) { return queue.submit(std::move(target)); };
    SpeedTarget target{SpeedTarget::Kind::node_tcp, "test.invalid", 1, 8, {}};
    auto run = [&] { return measure(target, submit); };
    std::vector<SpeedSample> samples;
    for (int i = 0; i < 4; ++i) samples.push_back(run());
    auto wait = [](auto ready) {
        const auto end = std::chrono::steady_clock::now() + 3s;
        while (!ready()) {
            CHECK(std::chrono::steady_clock::now() < end);
            std::this_thread::sleep_for(1ms);
        }
    };
    wait([&] { return calls == 4; });
    run(); // Unowned before any worker can take it.
    target.timeout_ms = 9;
    auto failure = run();
    CHECK(failure.result.waiting());
    release = true;
    wait([&] {
        failure.poll();
        for (auto& sample : samples) sample.poll();
        return !failure.result.waiting() && std::ranges::all_of(samples, [](auto& s) { return s.result.success(); });
    });
    CHECK(failure.result.status == SpeedStatus::failed && calls == 5);

    auto monitor = target;
    monitor.monitor = true;
    CHECK(!monitor.monitoring() && monitor.local_failure().status == SpeedStatus::failed);
    monitor.kind = SpeedTarget::Kind::managed_https;
    monitor.route = SpeedRoute{777, 17891, 1, 2};
    monitor.port = 443;
    CHECK(monitor.monitoring() && monitor.local_failure().status == SpeedStatus::unsupported);
    auto unknown = measure(monitor, submit);
    wait([&] { unknown.poll(); return !unknown.result.waiting(); });
    CHECK(unknown.result.status == SpeedStatus::unsupported && calls == 6);
    monitor.timeout_ms = 0;
    CHECK(measure(monitor, submit).result.status == SpeedStatus::unsupported && calls == 6);
    for (int status : {200, 301, 401, 403, 405, 429, 500, 503, 599})
        CHECK(monitor_response(status, 18) == SpeedResult{SpeedStatus::ok, 18});
    for (int status : {0, 100, 199, 407, 600})
        CHECK(monitor_response(status, 18).status == SpeedStatus::unsupported);

    std::atomic<int> running{}, cancelled{};
    SpeedTicket held;
    {
        SpeedQueue cancellable([&](const SpeedTarget&, std::stop_token stop) {
            ++running;
            while (!stop.stop_requested()) std::this_thread::sleep_for(1ms);
            ++cancelled;
            return SpeedResult{SpeedStatus::failed};
        });
        auto dropped = cancellable.submit(target);
        held = cancellable.submit(target);
        wait([&] { return running == 2; });
        dropped.reset(); // owner gone
        wait([&] { return cancelled == 1; });
    } // queue shutdown stops the other job even though its owner survives
    CHECK(cancelled == 2 && held->load().status == SpeedStatus::failed);
}

int main() try {
    CHECK(SetEnvironmentVariableW(L"LOCALAPPDATA", nullptr) || GetLastError() == ERROR_ENVVAR_NOT_FOUND);
    check_services();
    check_route_changes();
    check_nodes();
    check_addresses();
    check_subscription_nodes();
    check_large_subscription();
    check_workers();
    std::cout << "PASS offline HTTPS routing, TCP node eligibility, sorting and worker lifecycle\n";
} catch (const std::exception& error) {
    std::cerr << error.what() << '\n';
    return 1;
}
