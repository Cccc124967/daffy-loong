// Offline only. Synthetic tracker rows and helper protocol records, with
// neither a controller, a network transport nor a child process linked.
#include "diagnostic_evidence.h"
#include "diagnostic_labels.h"
#include "diagnostic_listener.h"
#include "diagnostic_request.h"
#include <chrono>
#include <iostream>
#include <stdexcept>
#include <utility>

#define CHECK(...) do { if (!(__VA_ARGS__)) throw std::runtime_error( \
    "diagnostic_evidence.cpp " + std::to_string(__LINE__) + ": " #__VA_ARGS__); } while (false)

namespace {
using namespace std::chrono_literals;
using namespace fc::diag;
using fc::core::TraceFrame;
using fc::core::TraceRow;

constexpr fc::SpeedRoute route{1024, 17891, 6, 78};
const auto start = Clock::time_point{} + 12s;
const auto now = start + 250ms;
constexpr auto ok = "DL1 41002 200 184 1.1.1.1 ok\n";

TraceRow row() {
    TraceRow r;
    r.id = "test-connection-id";
    r.host = "www.cloudflare.com";
    r.process = "daffy-probe";
    r.network = "tcp";
    r.inbound = "HTTPS";
    r.source_ip = "127.0.0.1";
    r.source_port = 41002;
    r.destination_port = 443;
    r.rule = "DomainSuffix";
    r.payload = "cloudflare.com";
    r.chains = {"新加坡 01", "香港跳板", "默认代理"};
    return r;
}

TraceFrame frame() {
    TraceFrame f;
    f.valid = true;
    f.instance = route.instance;
    f.applied = route.applied;
    f.sampled = start + 100ms;
    f.rows.push_back(row());
    return f;
}

Evidence run(int site = 0, Path path = Path::mixed) { return {route, site, start, path}; }

void configured_names() {
    const fc::mihomo::RouteLabels labels{{"a", "香港 01", ""}, {"b", "日本 02", "a"}};
    auto view = display(row());
    view.outbound = "b";
    const auto observed = view.chain;
    PathLabels(&labels).annotate(view);
    CHECK(view.configured == "香港 01 → 日本 02" && view.matches("日本"));
    CHECK(view.chain == observed);
    for (const auto& bad : std::vector<fc::mihomo::RouteLabels>{
             {{"a","missing",""}}, {{"b","exit","missing"}}, {{"b","loop","b"}},
             {{"b","one",""},{"b","two",""}}, {{"b","https://example.invalid/private",""}}}) {
        view.configured.clear();
        PathLabels(&bad).annotate(view);
        CHECK(view.configured.empty() && view.chain == observed);
    }
}

void search() {
    const auto original = row();
    auto item = display(original);
    CHECK(item.id == original.id && item.process == "daffy-probe");
    CHECK(item.rule == "DomainSuffix · cloudflare.com");
    CHECK(item.chain == "新加坡 01 ← 香港跳板 ← 默认代理");
    for (const auto* filter : {"", "WWW.CLOUDFLARE", "DAFFY-Probe", "香港", "默认代",
                               "DomainSUFFIX", "cloudflare.COM", "Https", "TCP", "41002", "443"})
        CHECK(item.matches(filter));
    CHECK(!item.matches("香港 02") && !item.matches(original.id));
    auto second = original;
    second.host = "chatgpt.com";
    second.id = "other";
    second.payload.clear();
    second.rule = "Match";
    second.chains = {"DIRECT"};
    second.process = "浏览器";
    View v;
    v.rows = {item, display(second)};
    CHECK(v.rows.back().rule == "Match" && v.rows.back().chain == "DIRECT");
    CHECK(v.filtered("") == v.rows && v.filtered("unrelated").empty());
    CHECK(v.filtered("跳板") == std::vector<Row>{item});
    CHECK(v.filtered("direct") == v.filtered("浏览器") && v.filtered("浏览器").size() == 1);
    CHECK(v.filtered("tcp").size() == 2);
}

void association() {
    auto evidence = run();
    auto f = frame();
    auto unrelated = row();
    unrelated.id = "concurrent";
    unrelated.source_port = 41001;
    f.rows.insert(f.rows.begin(), unrelated);
    evidence.observe(f, now);
    f.sampled = now + 1ms;
    f.rows.back().upload = 100;
    evidence.observe(f, now + 10ms);
    CHECK(evidence.candidates.size() == 2 && !evidence.incomplete);
    auto result = evidence.finish(ok);
    CHECK(result.associated && result.has_result && result.issue.empty() && result.site == 0);
    CHECK(result.match == display(row()) && result.ms == 184 && result.source_port == 41002);
    CHECK(result.address == "1.1.1.1" && result.masked_address == "1.1.*.*" && result.http == 200);

    auto missing = run().finish(ok);
    CHECK(!missing.associated && missing.has_result && missing.address == result.address);
    CHECK(!evidence.finish("DL1 41003 200 17 9.9.9.9 ok\n").associated);
    CHECK(!evidence.finish("DL1 41002 0 0 - owner\n").associated);

    // Some platforms omit process metadata. The candidate must still match
    // the observed port, destination, network, inlet and sample window.
    auto chat = run(1);
    auto c = frame();
    auto& r = c.rows.front();
    r.host = "ChatGPT.COM";
    r.process.clear();
    r.inbound = "HTTPConnect";
    r.network = "TCP";
    r.source_ip = "::ffff:127.0.0.1";
    r.chains = {"东京 01"};
    chat.observe(c, now);
    result = chat.finish("DL1 41002 200 102 2606:4700:4700:0:0:0:0:1111 ok\r\n");
    CHECK(result.associated && result.site == 1 && result.match.process.empty());
    CHECK(result.address == "2606:4700:4700::1111" && result.masked_address == "2606:4700:…");
    CHECK(result.match.chain == "东京 01");
    auto win = run(1);
    r.process = "DAFFY-probe.ExE";
    r.inbound = "HTTP";
    win.observe(c, now);
    CHECK(win.finish(ok).associated);
}

void lan_listener() {
    constexpr Listener local{17891,4,Listener::tcp,{127,0,0,1}};
    constexpr Listener fixed{17891,4,Listener::tcp,{192,168,10,2}};
    constexpr Listener any4{17891,4,Listener::tcp,{}};
    constexpr Listener any6{17891,6,Listener::tcp,{}};
    constexpr Listener mapped{17891,6,Listener::tcp,{0,0,0,0,0,0,0,0,0,0,255,255,127,0,0,1}};
    CHECK(!loopback_listener({fixed}, 17891, true));
    CHECK(loopback_listener({local, fixed}, 17891, true));
    CHECK(!loopback_listener({local, fixed}, 17891));
    for (auto wildcard : {any4, any6, mapped}) {
        CHECK(!loopback_listener({wildcard}, 17891));
        CHECK(loopback_listener({wildcard}, 17891, true));
        LoopbackClaim owned{1024, 17891, true};
        owned.observe(fixed, 1024);
        CHECK(!owned.valid());
        owned.observe(wildcard, 1024);
        owned.observe({17892,4,Listener::tcp,{}}, 1050);
        owned.observe({17891,4,Listener::udp,{}}, 1050);
        CHECK(owned.valid());
        owned.observe(local, 1050);
        CHECK(!owned.valid());
        LoopbackClaim contested{1024, 17891, true};
        contested.observe(wildcard, 1050);
        contested.observe(local, 1024);
        CHECK(!contested.valid());
        LoopbackClaim strict{1024, 17891, false};
        strict.observe(local, 1024);
        CHECK(strict.valid());
        strict.observe(wildcard, 1024);
        CHECK(!strict.valid());
    }
    for (unsigned path : {0u, 1u, 2u, 3u}) {
        for (bool lan : {false, true}) {
            ProbeRequest request{17891, 3000, 1, 1024, path, lan};
            CHECK(request.header().starts_with(lan ? "DL3 " : path ? "DL2 " : "DL1 "));
            CHECK(ProbeRequest::parse(request.header()) == request);
        }
    }
    for (auto invalid : {"DL1 17891 3000 1 1024 1", "DL2 17891 3000 1 1024 0",
                         "DL3 17891 3000 1 1024 1", "DL3 17891 3000 1 1024 0 0",
                         "DL3 17891 3000 1 1024 4 1", "DL3 17891 3000 1 1024 0 1 extra",
                         "DL3 17891 3000 2 1024 0 1", "DL3 17891 3000 1 0 0 1",
                         "DL3 17891 70000 1 1024 0 1", "DL3 65536 3000 1 1024 0 1"})
        CHECK(!ProbeRequest::parse(invalid));
}

void takeover() {
    Listeners local{{17891,4,Listener::tcp,{127,0,0,1}}, {17891,4,Listener::udp,{127,0,0,1}}};
    const auto payload = encode_listeners(1024, local);
    auto rows = decode_listeners(payload, 1024);
    CHECK(rows && rows->size() == 2 && loopback_listener(*rows, 17891));
    CHECK(!loopback_listener(*rows, 17892));
    CHECK(!decode_listeners(payload, 10240));
    CHECK(!decode_listeners(payload + "x", 1024));
    CHECK(!decode_listeners(payload.substr(0, payload.size()-sizeof(Listener)), 1024));
    CHECK(!decode_listeners("", 1024));
    local.push_back({17891,6,Listener::tcp,{}});
    CHECK(!loopback_listener(local,17891));
    local.back().family = 4;
    CHECK(!loopback_listener(local,17891));
    local.back().protocol = 0;
    CHECK(!decode_listeners(encode_listeners(1024,local),1024));
    constexpr auto system_ok = "DL2 41002 200 184 1.1.1.1 ok 127.0.0.1 127.0.0.1\n";
    constexpr auto ipv4_ok = "DL2 41002 200 184 1.1.1.1 ok 198.18.0.1 198.18.0.2\n";
    // The proxy can use a different IP family for the final leg.
    constexpr auto ipv6_ok = "DL2 41002 200 184 1.1.1.1 ok fd00::1 2606:4700::1111\n";
    auto system = run(0, Path::system);
    auto f = frame();
    system.observe(f, now);
    CHECK(system.finish(system_ok).associated && system.finish(system_ok).path == Path::system);
    CHECK(system.finish("DL2 0 0 0 - system - -\n").issue == "diag.error.system");
    CHECK(system.finish("DL1 0 0 0 - owner\n").issue == "diag.error.owner");
    for (const auto* bad : {ok, ipv4_ok, ipv6_ok, "DL2 41002 200 2 1.1.1.1 ok 127.0.0.1 1.1.1.1\n",
                             "DL2 41002 200 2 1.1.1.1 ok 10.0.0.1 127.0.0.1\n"}) {
        const auto failed = system.finish(bad);
        CHECK(failed.issue == "diag.error.protocol" && !failed.associated && failed.address.empty());
    }
    CHECK(run().finish(system_ok).issue == "diag.error.protocol");

    auto tun = run(0, Path::tun4);
    tun.observe(f, now); // HTTPS entry, same port and domain
    CHECK(!tun.finish(ipv4_ok).associated);
    auto& r = f.rows.front();
    r.inbound = "Tun";
    r.process.clear();
    r.source_ip = "198.18.0.1";
    auto wrong = run(0, Path::system);
    wrong.observe(f, now);
    CHECK(!wrong.finish(system_ok).associated);
    auto unrelated = r;
    unrelated.id = "same-port";
    unrelated.source_ip = "198.18.0.9";
    f.rows.push_back(unrelated);
    tun.observe(f, now);
    const auto hit = tun.finish(ipv4_ok);
    CHECK(hit.associated && hit.path == Path::tun4 && hit.match == display(f.rows.front()));
    CHECK(!hit.match.matches("198.18.0.1") && hit.address == "1.1.1.1");
    auto numeric = frame();
    numeric.rows.front() = f.rows.front();
    numeric.rows.front().host = "198.18.0.2";
    auto ip_only = run(0, Path::tun4);
    ip_only.observe(numeric, now);
    CHECK(ip_only.finish(ipv4_ok).associated);
    CHECK(!ip_only.finish("DL2 41002 200 184 1.1.1.1 ok 198.18.0.1 198.18.0.3\n").associated);
    numeric.rows.front().host = "chatgpt.com";
    auto wrong_domain = run(0, Path::tun4);
    wrong_domain.observe(numeric, now);
    CHECK(!wrong_domain.finish(ipv4_ok).associated);
    CHECK(!tun.finish("DL2 41002 200 8 1.1.1.1 ok 198.18.0.8 198.18.0.2\n").associated);
    CHECK(!tun.finish("DL2 41001 200 8 1.1.1.1 ok 198.18.0.1 198.18.0.2\n").associated);
    const auto denied = tun.finish("DL2 41002 403 8 - error 198.18.0.1 198.18.0.2\n");
    CHECK(denied.associated && denied.address.empty() && denied.issue == "diag.error.request");
    CHECK(tun.finish("DL2 0 0 0 - family - -\n").issue == "diag.error.family");
    for (const auto* bad : {ok, system_ok, ipv6_ok, "DL2 41002 200 2 1.1.1.1 ok 198.18.0.1 ::1\n",
                             "DL2 41002 200 2 1.1.1.1 ok 198.18.0.1 -\n",
                             "DL2 41002 200 2 1.1.1.1 ok 198.18.0.1 10.0.0.1 extra\n",
                             "DL2 41002 200 2 1.1.1.1 ok invalid 10.0.0.1\n",
                             "DL2 0 0 0 - family 198.18.0.1 -\n"}) {
        const auto failed = tun.finish(bad);
        CHECK(failed.issue == "diag.error.protocol" && !failed.associated && failed.address.empty());
    }
    f.rows.back().source_ip = "198.18.0.1";
    auto ambiguous = run(0, Path::tun4);
    ambiguous.observe(f, now);
    CHECK(!ambiguous.finish(ipv4_ok).associated);
    tun.observe(f, now); // Same connection ID changed its local endpoint.
    CHECK(tun.incomplete && !tun.finish(ipv4_ok).associated);

    auto v6 = run(0, Path::tun6);
    f.rows.resize(1);
    f.rows.front().source_ip = "FD00:0:0:0:0:0:0:1";
    f.rows.front().inbound = "TUN";
    v6.observe(f, now);
    CHECK(v6.finish(ipv6_ok).associated && v6.finish(ipv6_ok).path == Path::tun6);
    CHECK(!v6.finish("DL2 41002 200 2 1.1.1.1 ok fd00::2 2606:4700::1111\n").associated);
    for (const auto* bad : {ipv4_ok, "DL2 41002 200 2 1.1.1.1 ok fd00::1 ::ffff:1.1.1.1\n",
                             "DL2 41002 200 2 1.1.1.1 ok ::1 fd00::1\n",
                             "DL2 41002 200 2 1.1.1.1 ok fd00::1 198.18.0.2\n"})
        CHECK(v6.finish(bad).issue == "diag.error.protocol");
}

void reject_unrelated() {
    auto rejects = [](auto edit) {
        auto f = frame();
        edit(f.rows.front());
        auto e = run();
        e.observe(f, now);
        CHECK(!e.finish(ok).associated);
    };
    rejects([](auto& r){ r.source_port = 0; });
    rejects([](auto& r){ r.source_port = 41001; });
    rejects([](auto& r){ r.source_ip = "192.168.1.7"; });
    rejects([](auto& r){ r.destination_port = 80; });
    rejects([](auto& r){ r.network = "udp"; });
    rejects([](auto& r){ r.inbound = "TUN"; });
    rejects([](auto& r){ r.inbound = "SOCKS"; });
    rejects([](auto& r){ r.host = "chatgpt.com"; });
    rejects([](auto& r){ r.host = "www.cloudflare.com.invalid"; });
    rejects([](auto& r){ r.host.clear(); });
    rejects([](auto& r){ r.id.clear(); });
    rejects([](auto& r){ r.process = "another-daffy-probe.exe"; });
    rejects([](auto& r){ r.process = "Safari"; });
}

void lifetime() {
    auto f = frame();
    CHECK(current(f, route, now));
    for (int invalid : {-1, 2}) {
        auto probe = run(invalid);
        probe.observe(f, now);
        CHECK(!probe.finish(ok).associated);
    }
    auto stopped = route;
    stopped.pid = 0;
    CHECK(!current(f, stopped, now));
    stopped = route;
    stopped.port = 0;
    CHECK(!current(f, stopped, now));
    auto uncommitted = f;
    uncommitted.instance = uncommitted.applied = 0;
    CHECK(!current(uncommitted, fc::SpeedRoute{1024, 17891, 0, 0}, now));
    auto old_child = route;
    ++old_child.instance;
    CHECK(!current(f, old_child, now));
    auto changed = route;
    ++changed.port;
    ++changed.applied;
    CHECK(!current(f, changed, now));
    auto e = run();
    auto ignore = [&](TraceFrame other) {
        e.observe(other, now);
        CHECK(e.candidates.empty() && !e.finish(ok).associated);
    };
    f.sampled = start - 1ms; // fresh for live view but predates this probe
    CHECK(current(f, route, now));
    ignore(f);
    f.sampled = now - 2001ms;
    CHECK(!current(f, route, now));
    ignore(f);
    f.sampled = now + 1ms;
    CHECK(!current(f, route, now));
    ignore(f);
    f = frame();
    f.valid = false; // controller stopped or sample failed
    ignore(f);
    f = frame();
    ++f.instance;
    ignore(f);
    f = frame();
    ++f.applied;
    ignore(f);
    f = frame();
    f.sampled = start;
    e.observe(f, now);
    CHECK(e.finish(ok).associated);
}

void ambiguity() {
    auto conflict = [](auto change) {
        auto e = run();
        auto f = frame();
        e.observe(f, now);
        change(f.rows.front());
        f.sampled = now;
        e.observe(f, now);
        const auto result = e.finish(ok);
        CHECK(result.has_result && !result.associated && result.match.id.empty());
    };
    conflict([](auto& r){ r.id = "different-connection-same-port"; });
    conflict([](auto& r){ ++r.source_port; });
    conflict([](auto& r){ r.chains = {"DIRECT"}; });
    conflict([](auto& r){ r.rule = "Match"; r.payload.clear(); });

    auto truncated = run();
    auto f = frame();
    truncated.observe(f, now);
    f.truncated = true;
    truncated.observe(f, now);
    CHECK(truncated.incomplete && !truncated.finish(ok).associated);
    auto busy = run();
    f = frame();
    for (int i = 0; i < 64; ++i) {
        auto extra = row();
        extra.id = "concurrent-" + std::to_string(i);
        extra.source_port = static_cast<std::uint16_t>(42000 + i);
        f.rows.push_back(extra);
    }
    busy.observe(f, now);
    CHECK(busy.incomplete && !busy.finish(ok).associated);
}

void protocol() {
    auto e = run();
    e.observe(frame(), now);
    auto reject = [&](std::string_view bad) {
        const auto result = e.finish(bad);
        CHECK(result.issue == "diag.error.protocol" && result.has_result && !result.associated);
        CHECK(result.match.id.empty() && result.address.empty() && result.masked_address.empty());
        CHECK(!result.http && !result.ms && !result.source_port);
    };
    for (auto* bad : {"", "\n", "DL2 41002 200 1 1.1.1.1 ok\n", "DL1 41002 200 1 1.1.1.1 ok",
                     "DL1  41002 200 1 1.1.1.1 ok\n", "DL1 41002 200 1 1.1.1.1 ok more\n",
                     "DL1 41002 200 1 1.1.1.1 ok\nDL1 41002 200 1 9.9.9.9 ok\n",
                     "DL1 41002 200 1 1.1.1.1\n ok\n", "DL1 41002 200 1 \t1.1.1.1 ok\n",
                     "DL1 0 200 1 1.1.1.1 ok\n", "DL1 65536 200 1 1.1.1.1 ok\n",
                     "DL1 41002 403 1 1.1.1.1 ok\n", "DL1 41002 600 1 - error\n",
                     "DL1 41002 -1 1 - error\n", "DL1 41002 99 0 - timeout\n",
                     "DL1 41002 200 -1 1.1.1.1 ok\n", "DL1 41002 200 120001 1.1.1.1 ok\n",
                     "DL1 41002 200 2 127.0.0.1 ok\n", "DL1 41002 200 2 ::1 ok\n",
                     "DL1 41002 200 2 10.0.0.1 ok\n", "DL1 41002 200 2 not-an-ip ok\n",
                     "DL1 41002 200 2 - ok\n", "DL1 41002 0 0 - other\n",
                     "DL1 41002 0 0 arbitrary error\n"}) reject(bad);
    reject(std::string(194, 'a') + "\n");
    auto embedded = std::string(ok);
    embedded.insert(embedded.find("1.1.1.1"), 1, '\0');
    reject(embedded);

    CHECK(e.finish("DL1 0 0 0 - owner\n").issue == "diag.error.owner");
    CHECK(e.finish("DL1 0 0 1200 - timeout\n").issue == "diag.error.timeout");
    CHECK(e.finish("DL1 41002 200 100 - invalid\n").issue == "diag.error.echo");
    const auto denied = e.finish("DL1 41002 403 200 - error\n");
    CHECK(denied.issue == "diag.error.request" && denied.http == 403 && denied.address.empty());
}
} // namespace

int main() try {
    configured_names();
    search();
    association();
    lan_listener();
    takeover();
    reject_unrelated();
    lifetime();
    ambiguity();
    protocol();
    std::cout << "PASS offline diagnostic attribution, conflicts, filtering and helper protocol\n";
    return 0;
} catch (const std::exception& error) {
    std::cerr << error.what() << '\n';
    return 1;
}
