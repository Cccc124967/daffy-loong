#include "ip_session.h"
#include "local_ini.h"
#include <cstdlib>
#include <iostream>
#include <stdexcept>

#define CHECK(...) do { if (!(__VA_ARGS__)) throw std::runtime_error( \
    "ip_session.cpp " + std::to_string(__LINE__) + ": " #__VA_ARGS__); } while (false)

using namespace fc;
namespace probe = fc::ip;

// No Windows transport, controller, resolver or process launcher linked here.
// Public literals are input to the numeric parser only.
probe::Response fixture(const probe::Target& t) {
    if (t.host == "bash.ws") {
        if (t.path == "/id") return {200, 5, "1234\n"};
        if (t.path == "/dnsleak/test/1234?json=2") return {200, 10, R"([
            {"type":"ip","ip":"8.8.8.8","country_name":"Japan","country_code":"jp"},
            {"type":"dns","ip":"1.1.1.1","country_name":"Japan","asn":"Example"},
            {"type":"dns","ip":"1.1.1.1"},
            {"type":"conclusion","ip":"no leak"}
        ])"};
    }
    if (t.host == "myip4.ipip.net") return {200, 1, "当前 IP：8.8.8.8  来自于：Test"};
    if (t.path == "/cdn-cgi/trace") return {200, 3, t.host == "chatgpt.com" ?
        "fl=test\nip=9.9.9.9\nloc=JP\n" : "ip=8.8.8.8\r\n"};
    if (t.host == "api.ipquery.io" && t.path == "/9.9.9.9?format=json")
        return {200, 3, R"({"ip":"9.9.9.9","location":{"country":"Japan","city":"Tokyo","country_code":"JP"},
            "isp":{"asn":"AS65550","isp":"Network"},"risk":{"is_vpn":true,"is_proxy":false,"is_tor":false,"risk_score":21}})"};
    if (t.host == "api.ipapi.is" && t.path == "/?q=9.9.9.9")
        return {200, 3, R"({"ip":"9.9.9.9","is_abuser":false,"hostname":"test.example","asn":{"created":"2012-01-02","route":"9.9.9.0/24"}})"};
    if (t.host == "api.openai.com" && t.headers_only) return {401, 33};
    if (t.host == "chatgpt.com" && t.headers_only) return {403, 123};
    return {};
}
#include "ip_services.inl"
#include "ip_dns.inl"

void diagnostics() {
    for (const auto& ip : {"", "not-ip", "localhost", "::1", "127.1", "127.0.0.1", "0.0.0.0", "169.254.1.1",
         "192.168.1.2", "10.0.0.1", "172.16.0.1", "198.18.0.1", "2001:db8::1", "::ffff:10.1.2.3", "1.1.1.1/24",
         "8.8.8.8?foo=1", "1.1.1.1\r\nx:1", "fe80::1%3"}) {
        int calls = 0;
        CHECK(!probe::measure({probe::Mode::lookup,ip}, [&](const auto& t){ ++calls; return fixture(t); }, {}).success);
        CHECK(!calls);
    }
    CHECK(probe::public_ip(std::string_view("1.2.3.4\0x", 9)).empty());
    CHECK(probe::public_ip(" 2606:4700:4700:0000:0000:0000:0000:1111 ") == "2606:4700:4700::1111");
    CHECK(probe::masked("8.8.8.8") == "8.8.*.*");
    CHECK(probe::masked("2606:4700::1111") == "2606:4700:…");
    for (int risk = 0; risk <= 100; ++risk) {
        auto sample = probe::measure({probe::Mode::lookup, "9.9.9.9"}, [risk](const auto& target) {
            if (target.host != "api.ipquery.io") return probe::Response{};
            auto r = fixture(target);
            r.body.replace(r.body.find("21}"), 2, std::to_string(risk));
            return r;
        }, {});
        CHECK(sample.success && sample.reading.score == 100 - risk);
        const char* key = risk <= 5 ? "ip.excellent" : risk <= 20 ? "ip.low" : risk <= 40 ? "ip.caution" : "ip.high";
        CHECK(sample.reading.localized(Language::zh).grade == tr(Language::zh, key));
        CHECK(sample.reading.localized(Language::en).grade == tr(Language::en, key));
        CHECK(sample.reading.prefix.empty() && sample.reading.registered.empty());
    }
    const auto report = probe::measure({}, fixture, {});
    CHECK(report.success && report.issue == "ip.partial");
    auto r = report.reading;
    CHECK(r.exit_count() == 3 && !r.same() && r.source() == "ChatGPT" && r.address == "9.9.9.9");
    CHECK(r.score == 79 && r.iso == "JP" && r.provider == "Network" && r.asn == "AS65550");
    CHECK(r.localized(Language::en).location == "Japan · Tokyo");
    CHECK(r.localized(Language::zh).location == "日本 · 东京");
    CHECK(r.prefix == "9.9.9.0/24" && r.registered == "2012-01-02" && r.hostname == "test.example");
    CHECK(r.risk_hits() == 1 && r.known() == 4 && !r.risks[3] && r.risks[4] == false);
    CHECK(r.connected() && r.services[1].reached() && r.services[1].ms == 33);
    CHECK(r.dns.resolvers.size() == 1 && r.dns.comparable() && !r.dns.divergent());
    r.dns.resolvers.push_back({"9.9.9.9","","","US"});
    CHECK(r.dns.divergent());
    r.dns.resolvers.clear();
    CHECK(!r.dns.comparable() && !r.dns.divergent());
    std::atomic<int> calls = 0;
    const auto lookup = probe::measure({probe::Mode::lookup,"9.9.9.9"}, [&](const auto& t){
        ++calls;
        return fixture(t);
    }, {});
    CHECK(lookup.success && calls == 2 && !lookup.reading.exit_count() && lookup.reading.dns.resolvers.empty());
    calls = 0;
    auto retry = probe::measure({probe::Mode::connectivity}, [&](const auto& t) {
        ++calls;
        return fixture(t);
    }, {});
    CHECK(retry.success && calls == 2 && retry.reading.services == r.services);
    auto partial = probe::measure({}, [](const probe::Target& t)->probe::Response {
        if (t.host == "chatgpt.com") return {200,2,"ip=127.0.0.1\n"};
        if (t.host == "myip4.ipip.net") return {403};
        if (t.host == "api.ipquery.io") return {200, 2, R"({"ip":"8.8.8.8","risk":{"risk_score":101,"is_proxy":"false"}})"};
        if (t.host == "api.ipapi.is") return {200, 5, R"({"ip":"1.1.1.1","hostname":"wrong.example"})"};
        if (t.host == "bash.ws") return {200, 2, "bad.host/path"};
        return fixture(t);
    }, {});
    CHECK(partial.success && partial.issue == "ip.partial" && partial.reading.source() == "Cloudflare");
    CHECK(!partial.reading.same() && partial.reading.exit_count() == 1 && partial.reading.hostname.empty());
    CHECK(partial.reading.score == -1 && !partial.reading.known() && partial.reading.dns.resolvers.empty());
    auto without_echo = [](bool dns, bool ai) {
        std::atomic<int> lookups{};
        auto result = probe::measure({}, [&](const probe::Target& t){
            if (t.host == "api.ipquery.io" || t.host == "api.ipapi.is") ++lookups;
            if (dns && t.host == "bash.ws") return fixture(t);
            if (ai && t.headers_only && t.host == "chatgpt.com") return fixture(t);
            return probe::Response{};
        }, {});
        CHECK(lookups == 0 && !result.reading.ready() && result.reading.score == -1);
        return result;
    };
    CHECK(!without_echo(false, false).success);
    auto dns_only = without_echo(true, false);
    CHECK(dns_only.success && dns_only.issue == "ip.partial" && dns_only.reading.dns.resolvers.size() == 1);
    auto ai_only = without_echo(false, true);
    CHECK(ai_only.success && ai_only.issue == "ip.partial" && ai_only.reading.services[0].status == 403);
    auto html = probe::measure({}, [](const auto& t) {
        return t.headers_only ? probe::Response{} : probe::Response{200, 20, "<html>"};
    }, {});
    CHECK(!html.success);
    std::stop_source stopped;
    stopped.request_stop();
    calls = 0;
    CHECK(!probe::measure({}, [&](const auto& t){ ++calls; return fixture(t); }, stopped.get_token()).success && !calls);
}
void lifecycle() {
    Home home;
    home.selected = 0;
    home.system_proxy = true;
    IpSession session;
    TitleFeedback feedback;
    probe::Ticket sent;
    int count = 0;
    auto submit = [&](const probe::Request& request) {
        CHECK(request.route.has_value());
        ++count;
        return sent = std::make_shared<probe::Mailbox>();
    };
    SpeedRoute path{42,17891,1,1};
    session.sync(home, {}, submit);
    CHECK(!session.begin(probe::Mode::lookup, "8.8.8.8", home, submit) && !count);
    session.sync(home, path, submit);
    CHECK(count == 1 && session.busy() && !session.poll(feedback));
    sent->result = probe::measure({}, fixture, {});
    CHECK(session.poll(feedback, 20) && session.revision == 1 && session.checked_at() == 20);
    home.yaml_target = "YAML-only route";
    session.sync(home, path, submit);
    CHECK(count == 1 && session.stale(home));
    home.yaml_target.clear();
    session.sync(home, path, submit);
    CHECK(count == 1 && !session.stale(home));
    home.tun = true;
    session.sync(home, path, submit);
    home.selected = 1;
    session.sync(home, path, submit);
    CHECK(count == 1 && session.stale(home));
    CHECK(session.begin(probe::Mode::lookup, " 9.9.9.9 ", home, submit));
    sent->result = probe::measure({probe::Mode::lookup, "9.9.9.9"}, fixture, {});
    CHECK(session.poll(feedback, 30) && session.lookup && session.query == "9.9.9.9");
    session.edit("");
    CHECK(!session.lookup && session.checked_at() == 20 && session.stale(home));
    CHECK(!session.begin(probe::Mode::connectivity, "", home, submit));
    home.selected = 0;
    CHECK(session.begin(probe::Mode::connectivity, "", home, submit));
    sent->result = probe::measure({probe::Mode::connectivity},fixture,{});
    CHECK(session.poll(feedback, 33) && session.revision == 2 && session.checked_at() == 20);
    CHECK(session.begin(probe::Mode::lookup, "8.8.8.8", home, submit));
    session.edit("");
    CHECK(sent->cancel.stop_requested() && !session.busy());
    CHECK(session.begin(probe::Mode::exit, "", home, submit));
    ++path.applied;
    session.sync(home, path, submit);
    CHECK(!session.busy() && sent->cancel.stop_requested() && session.revision == 2);
    home.system_proxy = home.tun = false;
    session.sync(home, path, submit);
    home.tun = true;
    session.sync(home, path, submit);
    CHECK(!session.busy() && count == 5);
    home.system_proxy = true;
    session.sync(home, path, submit);
    CHECK(session.busy() && count == 6);
    sent->result = probe::Result{{}, "ip.unavailable"};
    CHECK(session.poll(feedback) && session.checked_at() == 20 && session.revision == 2);
    session.sync(home, {}, submit);
    CHECK(!session.can_check() && count == 6);
    ++path.instance;
    session.sync(home, path, submit);
    CHECK(!session.busy() && count == 6);
    home.system_proxy = home.tun = false;
    session.sync(home, path, submit);
    home.system_proxy = true;
    session.sync(home, path, submit);
    CHECK(session.busy() && count == 7);
    home.system_proxy = false;
    session.sync(home, path, submit);
    CHECK(!session.busy() && sent->cancel.stop_requested());
    CHECK(session.begin(probe::Mode::exit, "", home, submit));
    session.sync(home, path, submit);
    CHECK(session.busy() && !sent->cancel.stop_requested());
}

void tun_lifecycle() {
    struct Core {
        struct Tunnel { std::uint64_t instance = 1; };
        struct State {
            std::uint32_t pid = 42;
            std::uint64_t instance = 1, applied = 1;
            bool tun_known = false;
            std::optional<Tunnel> tun;
        } state;
        std::optional<SpeedRoute> route = SpeedRoute{42,17891,1,1};
        auto speed_route() const { return route; }
        auto snapshot() const { return state; }
    } core;
    Home home;
    home.tun = true;
    IpSession session;
    TitleFeedback feedback;
    int count = 0;
    probe::Ticket sent;
    auto tick = [&] {
        session.update(home, core, 3141, [&](const probe::Request& request) {
            CHECK(request.route && request.route == core.route && request.timeout_ms == 3141);
            CHECK(request.mode == probe::Mode::exit);
            ++count;
            return sent = std::make_shared<probe::Mailbox>();
        });
    };
    tick(); // Saved preference, no confirmed adapter.
    core.state.tun = Core::Tunnel{};
    tick(); // Unknown adapter state.
    core.state.tun_known = true;
    core.state.tun->instance = 2;
    tick(); // Adapter from a different child.
    core.state.tun->instance = 1;
    ++core.state.applied;
    tick(); // Child changed configuration between route and TUN snapshots.
    CHECK(count == 0 && !session.can_check());
    ++core.route->applied;
    tick();
    CHECK(count == 1 && session.busy());
    sent->result = probe::measure({}, fixture, {});
    CHECK(session.poll(feedback, 10) && !session.stale(home));

    // Remount, overlapping switches and reload all share one activation.
    tick();
    home.system_proxy = true;
    tick();
    home.tun = false;
    core.state.tun.reset();
    tick();
    core.route.reset();
    tick();
    core.route = SpeedRoute{43,17891,2,3};
    core.state = {43, 2, 3, true, Core::Tunnel{2}};
    home.tun = true;
    tick();
    home.system_proxy = false;
    tick();
    CHECK(count == 1 && session.stale(home) && !session.busy());
    auto manual = [&](const probe::Request&) { return sent = std::make_shared<probe::Mailbox>(); };
    CHECK(!session.begin(probe::Mode::connectivity, "", home, manual));
    CHECK(session.begin(probe::Mode::exit, "", home, manual));
    sent->result = probe::measure({}, fixture, {});
    CHECK(session.poll(feedback, 20) && !session.stale(home));
    CHECK(session.begin(probe::Mode::connectivity, "", home, manual));
    sent->result = probe::measure({probe::Mode::connectivity}, fixture, {});
    ++core.state.applied;
    ++core.route->applied;
    tick();
    CHECK(sent->cancel.stop_requested() && !session.poll(feedback) && session.stale(home) && count == 1);

    home.tun = false;
    core.state.tun.reset();
    tick();
    home.tun = true;
    core.state.tun = Core::Tunnel{2};
    tick();
    CHECK(count == 2 && session.busy());
    session.cancel();
    tick();
    CHECK(count == 2 && !session.busy() && sent->cancel.stop_requested());
    home.tun = false;
    core.state.tun.reset();
    tick();
    CHECK(session.begin(probe::Mode::lookup, "9.9.9.9", home, manual));
    home.tun = true;
    core.state.tun = Core::Tunnel{2};
    tick();
    CHECK(count == 2 && !sent->cancel.stop_requested());
    sent->result = probe::measure({probe::Mode::lookup, "9.9.9.9"}, fixture, {});
    CHECK(session.poll(feedback, 30) && session.lookup);
    tick();
    CHECK(count == 3 && session.busy());
    home.tun = false;
    core.state.tun.reset();
    tick();
    CHECK(!session.busy() && sent->cancel.stop_requested() && session.lookup);
}

int main() try {
    namespace fs = std::filesystem;
#ifdef __APPLE__
    auto tmp = (fs::canonical(fs::temp_directory_path()) / "daffy-ip.XXXXXX").string();
    CHECK(::mkdtemp(tmp.data()));
    const fs::path root(tmp);
    CHECK(::setenv("DAFFY_LOONG_DATA_DIR", root.c_str(), 1) == 0);
    CHECK(ini::path(ini::File::ip) == root / "ip.ini");
#else
    const auto root = fs::temp_directory_path() / (L"fc-ip-offline-" + std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64()));
    CHECK(fs::create_directory(root) && SetEnvironmentVariableW(L"LOCALAPPDATA", root.c_str()));
#endif
    diagnostics();
    service_diagnostics();
    dns_diagnostics();
    lifecycle();
    tun_lifecycle();
    const std::string key = "ro_example_12345";
    CHECK(!probe::has_key() && !probe::save_key("x\r\nHeader"));
    CHECK(probe::save_key(key) && probe::has_key());
    CHECK(ini::read(ini::File::ip)->at("key").find(key) == std::string::npos);
    CHECK(probe::save_key("") && !probe::has_key());
    fs::remove(ini::path(ini::File::ip));
#ifdef __APPLE__
    fs::remove(root / ".development-key");
    fs::remove(root / ".key-policy");
#else
    fs::remove(root / "FuckingClash");
#endif
    fs::remove(root);
    std::cout << "PASS offline IP reports, activation, stale results, DNS, retries and private key storage\n";
    return 0;
} catch (const std::exception& error) {
    std::cerr << error.what() << '\n';
    return 1;
}
