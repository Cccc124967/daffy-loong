#include "desktop_core.h"
#include "conflict_view.h"
#include "disconnect_watch.h"
#include "core_updates.h"
#include "home_proxy.h"
#include "service_model.h"
#include "protected_yaml.h"
#include <fc/hotspot_preview.h>

#include <atomic>
#include <iostream>
#include <source_location>
#include <stdexcept>
#include <thread>
#include <wininet.h>

namespace {
namespace c = fc::core;
namespace cf = fc::core::conflict;
namespace hs = fc::hotspot;
using namespace std::chrono_literals;
using Ms = std::chrono::milliseconds;
using fc::Language;

#define CHECK(expr) do { if (!(expr)) throw std::runtime_error(std::to_string(__LINE__) + " " #expr); } while (false)

const c::update::Installed original_image{"v1.2.3", std::string(64, 'a'), LR"(C:\test\mihomo.exe)"};
const c::update::Installed newer_image{"v1.2.4", std::string(64, 'd'), LR"(C:\test\mihomo-v124.exe)"};
constexpr auto service_path = LR"(C:\ProgramData\FuckingClash\TunService\core\mihomo.exe)";

struct Catalog final : c::update::Catalog {
    c::update::Installed current = original_image;
    mutable std::atomic<unsigned> selections = 0;
    c::update::Result<c::update::Installed> selected() const override {
        ++selections;
        return {{}, current};
    }
};

namespace st = fc::strict;
constexpr std::uint64_t uplink = 24;
const std::vector<st::ProxyEndpoint> peers{{"192.0.2.8", 1080, st::Transport::tcp}};
struct Protection {
    std::atomic<bool> expect_tun{true};
    std::atomic<bool> deny_preflight{}, bad_delay{}, base{}, permitted{}, direct{};
    std::atomic<bool> pause_start{}, between_children{};
    std::atomic<unsigned> preflights{}, validations{}, arms{}, removals{}, probes{}, routes{};
};

struct OfflineFirewall final : st::Firewall {
    Protection& state;
    explicit OfflineFirewall(Protection& p) : state(p) {}
    st::Status preflight(const st::Policy& p) const override {
        ++state.preflights;
        if (p.core_path != (state.expect_tun ? service_path : original_image.path))
            return {st::Error::invalid_policy};
        if (p.create_tun != state.expect_tun || p.uplink_luid != uplink || p.first_hops != peers ||
            p.controller_port != fc::DesktopCore::controller_port) return {st::Error::invalid_policy};
        if (state.deny_preflight) return {st::Error::access_denied};
        return {};
    }
    st::Result<bool> present() override { return {{}, state.base.load()}; }
    st::Status ensure_base() override { ++state.arms; state.base = true; return {}; }
    st::Status close() override { state.permitted = state.direct = false; return {}; }
    st::Status install(const st::Plan& plan) override {
        if (!state.base) return {st::Error::not_armed};
        if (plan.core_path != (state.expect_tun ? service_path : original_image.path))
            return {st::Error::invalid_policy};
        state.permitted = !plan.permits.empty();
        state.direct = std::ranges::any_of(plan.permits, [](const auto& grant) {
            return grant.match == st::Match::direct;
        });
        return {};
    }
    st::Status audit() override { return {}; }
    st::Status remove_base() override {
        if (state.permitted) return {st::Error::busy};
        ++state.removals;
        state.base = false;
        return {};
    }
};

struct State {
    Protection* guard = nullptr;
    c::update::Installed image = original_image;
    std::atomic<bool> service_busy = false, reject_service_copy = false;
    std::atomic<unsigned> service_pins = 0;
    std::weak_ptr<hs::preview::Controls> hotspot;
    std::atomic<bool> other_proxy = false, same_port = false, running = false, stop_error = false;
    std::atomic<bool> own_proxy = false;
    std::atomic<bool> lost_tunnel = false;
    std::atomic<bool> allow_tun = false;
    bool test_lan = false;
    std::atomic<bool> wrong_acl = false;
    std::atomic<unsigned> starts = 0, stops = 0, faults = 0;
    std::atomic<unsigned> proxy_scans = 0, cold_checks = 0, validations = 0, puts = 0, document_puts = 0, secrets = 0;
    std::atomic<c::Error> validation = c::Error::none;
    std::atomic<unsigned> fail_puts = 0;
    std::atomic<bool> unsent = false, lost_reply = false;
    std::atomic<bool> reject = false, mismatch = false, conflict_after_test = false;
    std::atomic<bool> port_busy = false, stall = false, lose_child = false;
    std::uint16_t port = 17891;
    std::string expected_body, mode = "rule";
};

struct Mock final : c::Platform {
    State& s;
    std::string secret_used, active, validated, rollback;
    std::string tun_name;
    bool tun_enabled = false;
    bool shared = false, bad_acl = false;
    bool wrong_version = false;
    explicit Mock(State& state) : s(state) {}
    cf::Observation inspect(const cf::Target& t) override {
        if (t.inspect_proxy) ++s.proxy_scans;
        cf::Observation o;
        if ((t.allow_lan && (!s.test_lan || t.protection)) || t.lan_tcp_only != t.allow_lan ||
            (t.tun && !s.allow_tun) || (t.protection && !s.guard) ||
            t.bind_address != (t.allow_lan ? "192.168.9.2" : "127.0.0.1")) ++s.faults;
        o.tcp_known = o.udp_known = o.proxy_known = o.routes.known = o.routes.dns_known = true;
        if (s.other_proxy) {
            o.proxy = cf::parse_proxy(L"127.0.0.1:7890", false, false);
            o.bindings.push_back({cf::Protocol::tcp, {"127.0.0.1", 7890}, 5, "other.exe"});
        }
        if (s.same_port) o.proxy = cf::parse_proxy(L"localhost:17891", false, false);
        if (s.own_proxy) o.proxy = cf::parse_proxy(L"127.0.0.1:17891", false, false);
        if (s.port_busy) o.bindings.push_back({cf::Protocol::tcp, {"127.0.0.1", 18401}, 88});
        if (s.running) {
            o.bindings.push_back({cf::Protocol::tcp, {"127.0.0.1", 17892}, pid()});
            o.bindings.push_back({cf::Protocol::tcp, {"127.0.0.1", s.port}, pid()});
            if (shared) o.bindings.push_back({cf::Protocol::tcp, {"192.168.9.2", s.port}, pid()});
            else o.bindings.push_back({cf::Protocol::udp, {"127.0.0.1", s.port}, pid()});
            for (auto port : t.extra_tcp) o.bindings.push_back({cf::Protocol::tcp, {"127.0.0.1", port}, pid()});
            for (auto port : t.extra_udp) o.bindings.push_back({cf::Protocol::udp, {"127.0.0.1", port}, pid()});
        }
        return o;
    }
    c::Result<std::wstring> runtime_executable(const c::Launch& launch, Ms budget) override {
        if (!launch.tun || launch.executable != s.image.path || launch.expected_sha256 != s.image.sha256 ||
            budget <= 0ms) ++s.faults;
        if (s.service_busy) return {{c::Error::busy}};
        return {{}, service_path};
    }
    c::Result<std::unique_ptr<c::ImagePin>> pin_image(const std::wstring& path, std::string_view digest, Ms) override {
        if (s.lose_child.exchange(false)) s.running = false;
        if (digest != s.image.sha256 || (path != s.image.path && path != service_path)) ++s.faults;
        if (path == service_path) {
            ++s.service_pins;
            if (s.reject_service_copy) return {{c::Error::image_mismatch}};
        }
        return {{}, std::make_unique<c::ImagePin>()};
    }
    c::Result<std::string> secret() override {
        return {{}, std::string(64, "bcdef"[s.secrets++ % 5])};
    }
    void check_launch(const c::Launch& launch) {
        const auto controller = "\nexternal-controller: \"127.0.0.1:17892\"\nsecret: \"" + secret_used + "\"\n";
        if ((launch.tun && (!s.allow_tun || launch.tun_name.empty())) ||
            launch.expected_sha256 != s.image.sha256 || launch.controller_port != 17892 ||
            launch.executable != (launch.tun ? service_path : s.image.path) || launch.home != LR"(C:\test\home)" ||
            launch.secret != secret_used || secret_used.size() != 64 || launch.yaml.find(controller) == launch.yaml.npos)
            ++s.faults;
    }
    void install(std::string_view yaml) {
        active = yaml;
        shared = yaml.find("allow-lan: true") != yaml.npos;
        bad_acl = shared && s.wrong_acl.exchange(false);
        if (shared) {
            if (!s.test_lan || yaml.find("mixed-port: 0\n") == yaml.npos ||
                yaml.find("name: daffy-lan") == yaml.npos || yaml.find("name: daffy-local") == yaml.npos ||
                yaml.find("listen: \"192.168.9.2\"") == yaml.npos || yaml.find("listen: \"127.0.0.1\"") == yaml.npos ||
                yaml.find("udp: true") != yaml.npos || yaml.find("127.0.0.1/32") == yaml.npos ||
                yaml.find("192.168.9.0/24") == yaml.npos || yaml.find("192.168.9.17/32") == yaml.npos)
                ++s.faults;
            s.port = yaml.find("    port: 18401") != yaml.npos ? 18401 : 17891;
            s.mode = yaml.find("mode: direct") != yaml.npos ? "direct" : "rule";
            return;
        }
        if (yaml.find(".invalid") != yaml.npos) ++s.faults;
        if (s.guard && yaml.find("#FC-DNS") != yaml.npos) {
            if (!s.guard->base || !s.guard->permitted ||
                (yaml.find("strict-route: true") != yaml.npos) != s.guard->expect_tun ||
                (yaml.find("dns-hijack:") != yaml.npos) != s.guard->expect_tun || yaml.find("mixed-port: 18401") == yaml.npos ||
                yaml.find("MATCH,REJECT") == yaml.npos) ++s.faults;
            s.port = 18401;
            return;
        }
        if (!s.expected_body.empty() && yaml.starts_with(s.expected_body)) {
            s.port = 18401;
            const auto expected = s.expected_body + "\nexternal-controller: \"127.0.0.1:17892\"\nsecret: \"" +
                                  secret_used + "\"\n";
            if (!yaml.starts_with(expected) || (!s.allow_tun && yaml != expected)) ++s.faults;
        } else {
            s.port = yaml.find("mixed-port: 18401") != yaml.npos ? 18401 : 17891;
            if (yaml.find("mode: direct") != yaml.npos) {
                s.mode = "direct";
                if (yaml.find("allow-lan: false") == yaml.npos || yaml.find("MATCH,DIRECT") == yaml.npos ||
                    (yaml.find("tun:") != yaml.npos) != tun_enabled) ++s.faults;
            } else {
                s.mode = "rule";
                if (yaml.find("allow-lan: false") == yaml.npos ||
                    yaml.find("NETWORK,TCP,FC-SOCKS5") == yaml.npos || yaml.find("MATCH,REJECT") == yaml.npos ||
                    yaml.find("DIRECT") != yaml.npos || (!s.allow_tun && yaml.find("tun:") != yaml.npos)) ++s.faults;
                if (s.port == 18401 && (yaml.find("next.example") == yaml.npos ||
                                        yaml.find("dns:\n  enable: true") == yaml.npos)) ++s.faults;
                if (s.port == 17891 && yaml.find("dns:\n  enable: false") == yaml.npos) ++s.faults;
            }
        }
    }
    c::Status start(const c::Launch& launch, Ms) override {
        if (s.guard && s.guard->pause_start) {
            const auto until = std::chrono::steady_clock::now() + 2s;
            s.guard->between_children = true;
            while (s.guard->pause_start && std::chrono::steady_clock::now() < until)
                std::this_thread::sleep_for(1ms);
            s.guard->between_children = false;
            if (s.guard->pause_start) return {c::Error::timeout};
        }
        secret_used = launch.secret;
        check_launch(launch);
        if (launch.tun && (launch.yaml.find("tun:\n  enable: true\n  device: \"" + launch.tun_name) == std::string::npos ||
                           launch.yaml.find("auto-route: true") == std::string::npos)) ++s.faults;
        tun_enabled = launch.tun;
        if (launch.tun && launch.yaml.find("authentication:") != launch.yaml.npos) {
            if (launch.yaml.find("\ntun:") != launch.yaml.rfind("\ntun:") ||
                launch.yaml.find("stack: mixed") == launch.yaml.npos ||
                launch.yaml.find("mtu: 1400") == launch.yaml.npos ||
                launch.yaml.find("192.0.2.0/24") == launch.yaml.npos ||
                launch.yaml.find("device: old") != launch.yaml.npos) ++s.faults;
        }
        tun_name = launch.tun_name;
        if (s.guard && launch.yaml.find("#FC-DNS") != launch.yaml.npos && launch.yaml != validated) ++s.faults;
        rollback.clear();
        validated.clear();
        wrong_version = false;
        install(launch.yaml);
        ++s.starts;
        s.running = true;
        return {};
    }
    c::Status validate_replacement(const c::Launch& launch, Ms budget) override {
        if (s.test_lan && !s.guard) {
            if (budget <= 0ms || !s.running || launch.secret == secret_used) ++s.faults;
            ++s.validations;
            return {s.validation.exchange(c::Error::none)};
        }
        if (!s.guard) return {c::Error::invalid_request};
        ++s.guard->validations;
        if (launch.executable != (launch.tun ? service_path : s.image.path) ||
            launch.expected_sha256 != s.image.sha256) ++s.faults;
        if (!s.running || s.guard->base || budget <= 0ms || launch.secret == secret_used ||
            launch.yaml.find("#FC-DNS") == launch.yaml.npos) ++s.faults;
        const auto status = s.validation.exchange(c::Error::none);
        if (status != c::Error::none) return {status};
        validated = launch.yaml;
        return {};
    }
    c::Status validate_config(const c::Launch& launch, Ms budget) override {
        if (!s.running) secret_used = launch.secret;
        check_launch(launch);
        if (budget <= 0ms) ++s.faults;
        if (s.running) ++s.validations;
        else ++s.cold_checks;
        const auto until = std::chrono::steady_clock::now() + 2s;
        while (s.stall && std::chrono::steady_clock::now() < until) std::this_thread::sleep_for(1ms);
        if (s.conflict_after_test.exchange(false)) s.port_busy = true;
        validated.clear();
        const auto outcome = s.validation.exchange(c::Error::none);
        if (outcome != c::Error::none) return {outcome};
        validated = launch.yaml;
        return {};
    }
    c::Status reload_config(std::string_view yaml, Ms budget) override {
        if (!s.running || budget <= 0ms) ++s.faults;
        // Each PUT must exactly match either the last native test or the
        // byte-for-byte previous launch in the case of automatic rollback.
        const auto& expected = rollback.empty() ? validated : rollback;
        if (expected.empty() || yaml != expected) ++s.faults;
        validated.clear();
        rollback.clear();
        if (s.unsent.exchange(false)) return {c::Error::reload_unsent};
        ++s.puts;
        if (!s.expected_body.empty() && yaml.starts_with(s.expected_body)) ++s.document_puts;
        if (s.reject.exchange(false)) return {c::Error::controller_http, 400};
        wrong_version = s.mismatch.exchange(false);
        if (s.fail_puts || wrong_version) rollback = active;
        install(yaml);
        if (s.lost_reply.exchange(false)) return {c::Error::timeout};
        if (s.fail_puts) {
            --s.fail_puts;
            return {c::Error::controller_http, 500};
        }
        return {};
    }
    c::Result<c::ProcessState> poll() override { return {{}, {s.running.load(), 0}}; }
    std::uint32_t pid() const noexcept override { return 777; }
    c::Result<std::string> get(std::string_view path, Ms) override {
        if (path == "/version" && wrong_version) return {{}, R"({"meta":true,"version":"v1.2.4"})"};
        if (path == "/version") return {{}, R"({"meta":true,"version":")" + s.image.version + R"("})"};
        if (path == "/configs") {
            const auto tun = tun_enabled ? R"({"enable":true,"device":")" + tun_name +
                (s.guard && active.find("strict-route: true") != active.npos
                    ? R"(","auto-route":true,"strict-route":true})" : R"(","auto-route":true})")
                : R"({"enable":false})";
            if (shared) return {{}, R"({"mode":")" + s.mode +
                R"(","allow-lan":true,"mixed-port":0,"bind-address":"192.168.9.2",)" +
                R"("lan-allowed-ips":["192.168.9.0/24","127.0.0.1/32"],"lan-disallowed-ips":)" +
                (bad_acl ? "[]" : R"(["192.168.9.17/32"])") + R"(,"tun":)" + tun + "}"};
            return {{}, R"({"mode":")" + s.mode + R"(","allow-lan":false,"mixed-port":)" +
                std::to_string(s.port) + R"(,"tun":)" + tun + "}"};
        }
        if (path == "/connections") return {{}, R"({"uploadTotal":23,"downloadTotal":56,"connections":[{}]})"};
        if (s.guard && path.starts_with("/proxies/Exit/delay?url=https%3A%2F%2F") && path.ends_with("&expected=204")) {
            ++s.guard->probes;
            return {{}, s.guard->bad_delay ? R"({"delay":0})" : R"({"delay":57})"};
        }
        ++s.faults;
        return {{c::Error::invalid_request}};
    }
    bool supports_metrics() const noexcept override { return true; }
    std::optional<std::uint64_t> working_set() const noexcept override { return 2000000; }
    c::Result<std::optional<c::Adapter>> tunnel() override {
        if (!tun_enabled || s.lost_tunnel) return {};
        return {{}, c::Adapter{hs::preview::tunnel, 1002}};
    }
    c::Status verify_routes(const c::Adapter& adapter, bool ipv6, std::uint64_t link,
                            const std::vector<fc::strict::ProxyEndpoint>& first_hops) override {
        if (s.guard && tun_enabled && !ipv6 && adapter.luid == 1002 && link == uplink && first_hops == peers) {
            ++s.guard->routes;
            return {};
        }
        ++s.faults;
        return {c::Error::invalid_request};
    }
    c::Status stop(Ms) override {
        // The service owns the only durable reference to its simulated AP.
        // It must be fully retired before the old TUN child is stopped.
        if (!s.hotspot.expired()) ++s.faults;
        if (s.stop_error) return {c::Error::stop_failed};
        ++s.stops;
        s.running = false;
        return {};
    }
};

template<class F> void wait(F condition, const std::source_location site = std::source_location::current()) {
    const auto until = std::chrono::steady_clock::now() + 4s;
    while (!condition()) {
        if (std::chrono::steady_clock::now() >= until)
            throw std::runtime_error("Timed out at line " + std::to_string(site.line()));
        std::this_thread::sleep_for(2ms);
    }
}

constexpr std::string_view extended =
    "# Original user text\n"
    "mixed-port: 18401\n"
    "mode: rule\n"
    "proxies: [{name: Next, type: trojan, server: next.example, port: 443, password: synthetic}]\n"
    "rules: ['MATCH,Next']\n";

fc::ConflictView scan_conflicts(fc::DesktopCore& core, bool tun) {
    const auto before = core.conflicts();
    CHECK(before.can_scan());
    const auto scan = core.diagnose(before.staged, tun);
    CHECK(scan.waiting() && scan.previous == before.preflight.id && scan.staged == before.staged && scan.tun == tun);
    fc::ConflictView result;
    wait([&] {
        result = core.conflicts();
        return !scan.poll(result).waiting();
    });
    CHECK(scan.poll(result).status == fc::ConflictScan::Status::complete);
    const auto& report = result.preflight;
    CHECK(report.kind == fc::ConflictReport::Kind::diagnostic && report.id > before.preflight.id);
    CHECK(result.staged == before.staged && report.revision == result.staged && !report.stale);
    CHECK(report.tun == tun && !report.protection && report.sampled > 0);
    return result;
}

void check_disconnect_events() {
    using fc::hook_detail::DisconnectWatch, fc::hook_detail::Loss;
    using Op = fc::network::Operation;
    fc::network::Snapshot net;
    c::Snapshot live;
    live.phase = c::Phase::running;
    live.last_verified = live.applied = 3;
    live.instance = 8;
    DisconnectWatch watch;
    const auto path = [&](std::optional<bool> online) {
        return watch.sample(online, nullptr, {}, {});
    };
    // Warm core only. A saved TUN preference and a startup failure don't arm it.
    CHECK(watch.observe(live, net, false, false) == Loss::none && !watch.armed());
    CHECK(path(true) == Loss::none && path(false) == Loss::none);
    auto failed = live;
    failed.phase = c::Phase::failed;
    failed.result.error = c::Error::process_exited;
    failed.applied = 0;
    CHECK(watch.observe(failed, net, false, false) == Loss::none);
    CHECK(watch.observe(live, net, true, false) == Loss::none && watch.armed());
    CHECK(path(false) == Loss::none && path(true) == Loss::none && path({}) == Loss::none);
    CHECK(path(false) == Loss::network && path(false) == Loss::none);
    CHECK(path(true) == Loss::none && path(false) == Loss::network);
    failed.last_fault = {8, 3, c::Error::process_exited};
    CHECK(watch.observe(failed, net, false, false) == Loss::none); // Same outage.
    CHECK(watch.observe(live, net, true, false) == Loss::none);
    CHECK(watch.observe(failed, net, false, false) == Loss::core);
    CHECK(watch.observe(failed, net, false, false) == Loss::none);

    // TUN-only sessions are eligible, even after cleanup drops the adapter.
    live.tun = fc::network::Tunnel{"test", 17, 8};
    CHECK(watch.observe(live, net, false, false) == Loss::none && watch.armed());
    CHECK(path(true) == Loss::none && path(false) == Loss::network);
    CHECK(path(true) == Loss::none);
    failed.last_fault = {8, 3, c::Error::tunnel_changed, true, true};
    CHECK(watch.observe(failed, net, false, false) == Loss::tunnel);
    CHECK(watch.observe(failed, net, false, false) == Loss::none);
    CHECK(watch.observe(live, net, false, false) == Loss::none);
    failed.last_fault = {8, 3, c::Error::probe_failed, true};
    CHECK(watch.observe(failed, net, false, false) == Loss::protection_probe);

    for (auto op : {Op::tun_off, Op::tun_on, Op::core_start, Op::core_stop, Op::core_reload,
                    Op::core_restart, Op::repair, Op::protection_on, Op::protection_off}) {
        CHECK(watch.observe(live, net, true, false) == Loss::none && watch.armed());
        CHECK(path(true) == Loss::none);
        net.pending = op;
        CHECK(watch.observe(failed, net, false, false) == Loss::none && !watch.armed());
        net.pending = Op::none;
        CHECK(path(false) == Loss::none && watch.observe(failed, net, false, false) == Loss::none);
    }
    CHECK(watch.observe(live, net, true, false) == Loss::none);
    CHECK(watch.observe(live, net, true, true) == Loss::none && !watch.armed());
    CHECK(watch.observe(live, net, true, false) == Loss::none);
    net.pending = Op::diagnose;
    CHECK(watch.observe(live, net, true, false) == Loss::none && watch.armed());
    failed.last_fault.instance = 7;
    CHECK(watch.observe(failed, net, false, false) == Loss::none);
    CHECK(watch.observe(live, net, true, false) == Loss::none);
    failed.last_fault.instance = 8;
    failed.last_fault.applied = 2;
    CHECK(watch.observe(failed, net, false, false) == Loss::none);
}

void check_disconnect_probes() {
    using fc::hook_detail::DisconnectWatch, fc::hook_detail::Loss, fc::hook_detail::RouteWatch;
    using S = fc::SpeedStatus;
    DisconnectWatch watch;
    c::Snapshot live;
    live.phase = c::Phase::running;
    live.last_verified = live.applied = 9;
    live.instance = 12;
    live.tun = fc::network::Tunnel{"test", 17, 12};
    CHECK(watch.observe(live, {}, false, false) == Loss::none && watch.armed());
    fc::ServiceRoute route{{}, fc::SpeedRoute{70, 7890, 12, 9}};
    auto now = RouteWatch::Clock::time_point{};
    std::array<S, 3> responses{S::timeout, S::timeout, S::failed};
    std::vector<fc::SpeedTarget> submitted;
    std::vector<fc::SpeedTicket> tickets;
    const auto submit = [&](fc::SpeedTarget target) {
        const auto status = responses[submitted.size() % responses.size()];
        submitted.push_back(target);
        tickets.push_back(std::make_shared<fc::SpeedMailbox>(fc::SpeedResult{status}));
        return tickets.back();
    };
    const auto poll = [&] { return watch.sample(true, &route, now, submit); };
    const auto round = [&](S first) {
        now += 60s;
        responses[0] = first;
        return poll();
    };
    CHECK(watch.sample(true, nullptr, now, submit) == Loss::none && submitted.empty());
    route.selection.mode = fc::ProxyMode::direct;
    CHECK(poll() == Loss::none && submitted.empty());
    route.selection.mode = fc::ProxyMode::global;
    CHECK(poll() == Loss::none && submitted.size() == 3);
    CHECK(submitted[0].host == "www.google.com" && submitted[1].host == "github.com" &&
          submitted[2].host == "www.cloudflare.com");
    for (const auto& target : submitted)
        CHECK(target.monitoring() && target.route == route.listener && target.port == 443);
    CHECK(poll() == Loss::none && submitted.size() == 3);
    CHECK(round(S::failed) == Loss::none); // No prior successful round.
    CHECK(round(S::ok) == Loss::none && round(S::timeout) == Loss::none);
    CHECK(round(S::unsupported) == Loss::none && round(S::failed) == Loss::none);
    CHECK(round(S::offline) == Loss::none && round(S::timeout) == Loss::none);
    CHECK(round(S::timeout) == Loss::route && round(S::timeout) == Loss::none);
    CHECK(watch.sample(false, &route, now, submit) == Loss::none); // Deduplicate OS notification.
    const auto offline_count = submitted.size();
    CHECK(watch.sample({}, &route, now, submit) == Loss::none && submitted.size() == offline_count);
    CHECK(round(S::ok) == Loss::none && round(S::timeout) == Loss::none);
    CHECK(round(S::ok) == Loss::none && round(S::failed) == Loss::none);
    CHECK(round(S::pending) == Loss::none);
    const auto old = tickets[tickets.size() - 3];
    route.selection.group = "switched";
    responses[0] = S::timeout;
    CHECK(poll() == Loss::none && old->cancellation().stop_requested());
    old->store({S::ok, 5});
    CHECK(round(S::failed) == Loss::none && round(S::timeout) == Loss::none);
    CHECK(round(S::ok) == Loss::none && round(S::pending) == Loss::none);
    now += 16s;
    CHECK(poll() == Loss::none && tickets.back()->cancellation().stop_requested());
    CHECK(round(S::failed) == Loss::none && round(S::pending) == Loss::none);
    const auto count = submitted.size();
    route.listener->applied++;
    CHECK(poll() == Loss::none && tickets.back()->cancellation().stop_requested() && submitted.size() == count);
    route.listener->applied--;
    CHECK(poll() == Loss::none && !tickets.back()->cancellation().stop_requested());
    watch.reset();
    CHECK(tickets.back()->cancellation().stop_requested() && !watch.armed());
}

void check_conflict_reports() {
    using Status = fc::ConflictScan::Status;
    using Kind = fc::ConflictReport::Kind;
    using cf::Issue, cf::Level;
    const cf::Binding owner{cf::Protocol::udp, {"::1", 18401}, 88, R"(C:\private\other.exe)"};
    for (int i = 0; i <= int(Issue::proxy_loop); ++i) {
        const auto row = fc::ConflictFinding::from({Issue(i), Level::warning}, i);
        CHECK(row.title(Language::zh) != row.title(Language::en));
        CHECK(row.help(Language::zh) != row.help(Language::en));
        CHECK(row.evidence(Language::zh).empty());
    }
    auto bad = owner;
    bad.local.address = "sensitive.example";
    bad.process = "unsafe\ntext";
    bad.pid = 0;
    const auto filtered = fc::ConflictFinding::from({Issue::mixed_busy, Level::blocked, bad}, 0);
    CHECK(filtered.evidence(Language::en) == "UDP  18401");

    c::Snapshot state;
    state.staged = 14;
    state.applied = 12;
    state.phase = c::Phase::running;
    state.instance = 27;
    auto& check = state.preflight.emplace();
    check.settings_revision = state.staged;
    check.id = 89;
    check.diagnostic = true;
    check.target.tun = true;
    check.target.mixed_port = 18401;
    check.target.controller_port = 18402;
    check.report = {cf::Decision::block, {{Issue::autodetect, Level::notice},
        {Issue::proxy_remote, Level::warning, owner}, {Issue::mixed_busy, Level::blocked, owner},
        {Issue::controller_busy, Level::blocked}}, 18403, 18404};
    state.observed.emplace().findings.push_back({Issue::autodetect, Level::notice});
    auto& ctx = state.observed_context;
    ctx.settings_revision = state.applied;
    ctx.instance = state.instance;
    ctx.target.running = true;
    ctx.target.inspect_proxy = false;
    auto view = fc::ConflictView::from(state, {}, false);
    const auto& rows = view.preflight.rows;
    CHECK(rows.size() == 4 && rows[0].index == 2 && rows[1].index == 3 && rows[2].index == 1);
    CHECK(rows[0].endpoint == "UDP  [::1]:18401" && rows[0].process == "other.exe" && rows[0].pid == 88);
    CHECK(rows[2].evidence(Language::en).empty());
    CHECK(view.preflight.level() == 2 && !view.preflight.stale && view.preflight.tun);
    const auto suggestions = view.preflight.suggestions(Language::zh);
    CHECK(suggestions.find("18403") != suggestions.npos && suggestions.find("18404") != suggestions.npos);
    CHECK(view.observed.kind == Kind::running && !view.observed.tun && view.observed.revision == 12);
    CHECK(view.observed.decision_label(Language::en) == fc::tr(Language::en, "conflict.notice"));
    CHECK(view.observed.scope(Language::zh).find(fc::tr(Language::zh, "conflict.proxySkipped")) != std::string::npos);

    fc::ConflictScan receipt{Status::pending, 88, 14, true};
    CHECK(receipt.poll(view).status == Status::complete);
    const auto note = receipt.poll(view).note(Language::zh, view);
    CHECK(note.find("#89") != note.npos && note.find(view.preflight.decision_label(Language::zh)) != note.npos);
    CHECK(fc::ConflictScan{Status::busy}.note(Language::en, view) == fc::ConflictScan{}.note(Language::en, view));
    view.scanning = view.busy = true;
    CHECK(receipt.poll(view).waiting());
    view.scanning = false;
    CHECK(receipt.poll(view).status == Status::changed);
    view.busy = false;
    view.failed = true;
    CHECK(receipt.poll(view).status == Status::failed);
    view.failed = false;
    view.preflight.tun = false;
    CHECK(receipt.poll(view).status == Status::changed);
    view.preflight.tun = true;
    view.preflight.id = receipt.previous;
    CHECK(receipt.poll(view).status == Status::changed);

    ++state.staged;
    ++state.instance;
    auto old = fc::ConflictView::from(state, {}, false);
    CHECK(old.preflight.stale && old.preflight.suggestions(Language::zh).empty());
    CHECK(old.preflight.heading(Language::zh) == fc::tr(Language::zh, "diag.stale"));
    CHECK(old.observed.kind == Kind::history && receipt.poll(old).status == Status::changed);
    check.settings_revision = state.applied;
    CHECK(fc::ConflictView::from(state, {}, false).preflight.stale);
    check.diagnostic = false;
    CHECK(!fc::ConflictView::from(state, {}, false).preflight.stale);
}

void check_conflict_diagnosis() {
    using Status = fc::ConflictScan::Status;
    using Kind = fc::ConflictReport::Kind;
    State s;
    s.allow_tun = true;
    auto catalog = std::make_shared<Catalog>();
    int factories = 0;
    fc::DesktopCore core([&] {
        ++factories;
        return fc::DesktopCoreEnvironment{catalog, LR"(C:\test\home)", std::make_unique<Mock>(s)};
    });
    CHECK(core.conflicts().empty() && !core.conflicts().can_scan());
    CHECK(core.diagnose(0, false).status == Status::unavailable);
    CHECK(core.diagnose(1, true).status == Status::unavailable);
    CHECK(!factories && !core.network_controller() && !catalog->selections);

    const auto doc = fc::mihomo::compile_client_yaml(extended, fc::DesktopCore::controller_port, true);
    CHECK(doc && core.prepare_home(doc));
    auto* controller = core.network_controller();
    CHECK(controller && core.conflicts().empty() && core.conflicts().can_scan() && !s.proxy_scans);
    s.other_proxy = true;
    const auto normal = scan_conflicts(core, false);
    CHECK(!normal.observed.present() && normal.preflight.decision == cf::Decision::confirm);
    CHECK(normal.preflight.rows.size() == 1 && normal.preflight.rows.front().process == "other.exe");
    CHECK(s.proxy_scans == 1 && !s.starts && !s.secrets && core.snapshot().phase == c::Phase::stopped);

    // A diagnostic never grants consent. An explicit start still has to ask.
    CHECK(controller->request_core(true) == fc::network::Error::none);
    wait([&] { return controller->snapshot().ready(); });
    const auto refused = core.conflicts();
    CHECK(refused.failed && refused.preflight.kind == Kind::preflight && refused.preflight.id > normal.preflight.id);
    CHECK(refused.preflight.decision == cf::Decision::confirm && core.snapshot().result.error == c::Error::confirmation_required);
    CHECK(core.error_key() == "host.otherProxy");
    s.other_proxy = false;
    s.port_busy = true;
    const auto blocked = scan_conflicts(core, true);
    CHECK(!blocked.failed && !blocked.observed.present() && blocked.preflight.decision == cf::Decision::block);
    CHECK(blocked.preflight.mixed == 18401 && blocked.preflight.rows.size() == 1 &&
          blocked.preflight.rows.front().pid == 88);
    CHECK(core.snapshot().result.error == c::Error::confirmation_required && !controller->snapshot().tun);
    CHECK(core.error_key() != "host.port" && core.startup_port_conflict().empty());
    CHECK(!s.starts && !s.stops && !s.secrets && !s.service_pins && !s.cold_checks && !s.puts && !s.faults);
    CHECK(factories == 1 && catalog->selections == 1);

    CHECK(core.prepare_home(doc));
    const auto restaged = core.conflicts();
    CHECK(restaged.staged != blocked.staged && restaged.preflight.stale);
    CHECK(core.diagnose(blocked.staged, true).status == Status::changed);
    CHECK(core.conflicts() == restaged && controller->snapshot().ready());
    CHECK(s.proxy_scans == 3 && !s.starts && !s.faults);
}

void check_document_guards(const std::shared_ptr<const fc::mihomo::ClientYaml>& document) {
    namespace st = fc::strict;
    struct Inert final : st::Firewall {
        st::Result<bool> present() override { return {{}, false}; }
        st::Status close() override { return {}; }
        st::Status ensure_base() override { return {st::Error::unavailable}; }
        st::Status install(const st::Plan&) override { return {st::Error::unavailable}; }
        st::Status audit() override { return {st::Error::unavailable}; }
        st::Status remove_base() override { return {st::Error::unavailable}; }
    };
    State s;
    auto lock = std::make_shared<st::NetworkLock>(std::make_unique<Inert>());
    c::Options options;
    options.home = LR"(C:\test\home)";
    options.controller_port = fc::DesktopCore::controller_port;
    options.catalog = std::make_shared<Catalog>();
    c::Settings settings;
    settings.profile = document->profile();
    settings.client_yaml = document;
    c::Manager general(options, lock, std::make_unique<Mock>(s));
    CHECK(general.stage(settings).error == c::Error::invalid_profile);
    options.independent_proxy = true;
    c::Manager local(options, lock, std::make_unique<Mock>(s));
    CHECK(local.stage(settings).ok());
    auto altered = settings;
    ++altered.profile.mixed_port;
    CHECK(local.stage(altered).error == c::Error::invalid_profile);
    altered = settings;
    altered.nodes["extra"].port = 443;
    CHECK(local.stage(altered).error == c::Error::invalid_profile);
    CHECK(local.snapshot().staged == 1);
    fc::network::Runtime& runtime = local;
    fc::network::Transition change;
    change.core = fc::network::CoreAction::restart;
    std::unique_ptr<fc::network::RestartGuard> guard;
    change.protection = true;
    CHECK(!runtime.prepare_change(change, guard) && !guard);
    CHECK(s.starts == 0 && s.faults == 0);
}

void check_hotspot_factory() {
    using E = fc::network::Error;
    const auto document = fc::mihomo::compile_client_yaml(std::string(extended),
        fc::DesktopCore::controller_port, true);
    CHECK(document);
    State s;
    s.allow_tun = true;
    s.expected_body = document->body();
    std::atomic<unsigned> factories = 0;
    fc::DesktopCore core([&] {
        return fc::DesktopCoreEnvironment{std::make_shared<Catalog>(), LR"(C:\test\home)",
            std::make_unique<Mock>(s), [&](hs::TunGuard guard, std::shared_ptr<hs::ForwardGuard> forward) {
                ++factories;
                if (!guard || !guard(hs::preview::tunnel) || guard("other") || forward) ++s.faults;
                auto ap = std::make_shared<hs::preview::Controls>();
                ap->clients = 2;
                s.hotspot = ap;
                return hs::preview::make_service(std::move(ap), std::move(forward), std::move(guard));
            }};
    });
    CHECK(core.prepare_home(document));
    auto* controller = core.network_controller();
    CHECK(controller && !factories);
    auto done = [&](E submitted, E expected = E::none) {
        CHECK(submitted == E::none);
        wait([&] { return controller->snapshot().ready(); });
        auto state = controller->snapshot();
        CHECK(state.result == expected && !s.faults);
        return state;
    };
    done(controller->request_hotspot(true), E::tun_required);
    CHECK(!factories && !s.starts);
    const auto owner = done(controller->request_tun(true)).tun;
    CHECK(owner && !factories && s.starts == 1);
    auto active = done(controller->request_hotspot(true, hs::AccessPoint{"Offline AP", "offline-only"}));
    CHECK(factories == 1 && active.sharing() && active.hotspot_owner == owner);
    const auto& session = active.hotspot.session;
    CHECK(session.clients_available && session.client_count == 2 && session.clients.size() == 2);
    CHECK(!session.clients.front().mac.empty() && !session.clients.front().addresses.empty());
    CHECK(!s.hotspot.expired());
    const auto idle = done(controller->request_hotspot(false));
    CHECK(idle.tun == owner && !idle.hotspot_owner && !idle.sharing() && idle.hotspot.session.stopped_confirmed);
    CHECK(idle.hotspot.session.clients.empty() && s.hotspot.expired() && !s.stops);

    CHECK(done(controller->request_hotspot(true)).sharing() && factories == 2);
    const auto off = done(controller->request_tun(false));
    CHECK(off.tun_known && !off.tun && !off.hotspot_owner && !off.sharing());
    CHECK(off.hotspot.session.stopped_confirmed && s.hotspot.expired());
    CHECK(s.running && s.starts == 2 && s.stops == 1);
    core.shutdown();
    CHECK(!s.running && s.stops == 2 && !s.faults);
}

void check_tun_start() {
    using fc::mihomo::compile_client_yaml;
    const auto document = compile_client_yaml(std::string(extended) +
        "port: 18402\nsocks-port: 18403\nauthentication: ['alice:demo']\n"
        "tun: {enable: true, device: old, stack: mixed, mtu: 1400, route-exclude-address: ['192.0.2.0/24']}\n",
        fc::DesktopCore::controller_port, true);
    CHECK(document);
    State s;
    s.allow_tun = true;
    s.expected_body = document->without_tun();
    auto catalog = std::make_shared<Catalog>();
    fc::DesktopCore core([&] {
        return fc::DesktopCoreEnvironment{catalog, LR"(C:\test\home)", std::make_unique<Mock>(s)};
    });
    CHECK(!core.tun_image());
    CHECK(core.prepare_home(document));
    catalog->current = newer_image;
    CHECK(core.tun_image() == original_image && catalog->selections == 1);
    auto* controller = core.network_controller();
    CHECK(controller && controller->snapshot().ready());
    CHECK(controller->request_tun(true) == fc::network::Error::none);
    wait([&] { return controller->snapshot().ready(); });
    const auto started_snapshot = controller->snapshot();
    CHECK(started_snapshot.tun_known && started_snapshot.tun.has_value());
    CHECK(core.view(Language::en).running && s.starts == 1 && s.faults == 0);

    using A = fc::CoreApply;
    const auto first_route = core.speed_route();
    CHECK(first_route && first_route->instance == started_snapshot.tun->instance);
    CHECK(core.proxy_auth(*first_route) == "alice:demo");
    const auto live = scan_conflicts(core, false);
    CHECK(live.observed.kind == fc::ConflictReport::Kind::running && live.observed.tun && !live.preflight.tun);
    CHECK(controller->snapshot().tun == started_snapshot.tun && core.speed_route() == first_route);
    CHECK(s.starts == 1 && !s.stops && !s.puts && !s.faults);
    auto stale = *first_route;
    ++stale.instance;
    CHECK(core.proxy_auth(stale).empty());
    auto renamed = [](std::string text, std::string_view from, std::string_view to) {
        for (auto at = text.find(from); at != text.npos; at = text.find(from, at + to.size()))
            text.replace(at, from.size(), to);
        return text;
    };
    const auto second_text = renamed(std::string(extended), "Next", "Second");
    const auto second = compile_client_yaml(second_text, fc::DesktopCore::controller_port);
    CHECK(second && second->body() != document->body());
    s.expected_body = second->body();
    CHECK(core.begin_apply_yaml(second) == A::pending);
    auto status = A::pending;
    wait([&] { return (status = core.poll_apply()) != A::pending; });
    CHECK(status == A::ready);
    // The network worker is idle but the edit is still waiting for a save.
    const auto applying = core.conflicts();
    CHECK(controller->snapshot().ready() && applying.busy && !applying.can_scan());
    CHECK(core.diagnose(applying.staged, false).status == fc::ConflictScan::Status::busy);
    CHECK(core.finish_apply(true) == A::committed);
    CHECK(core.current_yaml() == second_text && core.view(Language::en).running);
    CHECK(s.starts == 2 && s.faults == 0);
    const auto second_route = core.speed_route();
    CHECK(second_route && second_route->instance != first_route->instance);
    CHECK(controller->snapshot().tun.has_value());

    const auto third_text = renamed(std::string(extended), "Next", "Third");
    const auto third = compile_client_yaml(third_text, fc::DesktopCore::controller_port);
    CHECK(third);
    s.expected_body = third->body();
    CHECK(core.begin_apply_yaml(third) == A::pending);
    wait([&] { return (status = core.poll_apply()) != A::pending; });
    CHECK(status == A::ready);
    s.expected_body = second->body();
    CHECK(core.finish_apply(false) == A::pending);
    wait([&] { return (status = core.poll_apply()) != A::pending; });
    CHECK(status == A::restored);
    CHECK(core.current_yaml() == second_text && core.view(Language::en).running);
    CHECK(controller->snapshot().tun.has_value());
    CHECK(s.faults == 0 && s.starts == 4);

    CHECK(controller->request_tun(false) == fc::network::Error::none);
    wait([&] {
        const auto snapshot = controller->snapshot();
        return snapshot.ready() && snapshot.tun_known && !snapshot.tun.has_value();
    });
    CHECK(core.view(Language::en).running && s.starts == 5 && s.faults == 0);
    CHECK(core.tun_image() == original_image && catalog->selections == 1);
    CHECK(controller->request_tun(true) == fc::network::Error::none);
    wait([&] { return controller->snapshot().ready(); });
    CHECK(controller->snapshot().tun && core.tun_image() == original_image && s.starts == 6 && !s.faults);

    // An explicit new session takes the updated image. A later rollback
    // changes the next selection, never the one used by the running TUN.
    for (const auto& image : {newer_image, original_image}) {
        CHECK(core.stop());
        wait([&] { return controller->snapshot().ready(); });
        CHECK(!s.running);
        const auto stopped = core.conflicts().observed;
        CHECK(stopped.kind == fc::ConflictReport::Kind::stopped);
        CHECK(scan_conflicts(core, true).observed == stopped && !s.running && !controller->snapshot().tun);
        s.image = image;
        s.expected_body = document->without_tun();
        CHECK(core.prepare_home(document));
        CHECK(core.tun_image() == image);
        CHECK(controller->request_tun(true) == fc::network::Error::none);
        wait([&] { return controller->snapshot().ready(); });
        catalog->current = original_image;
        CHECK(controller->snapshot().tun && s.running && !s.faults);
        CHECK(core.snapshot().managed_version == image.version && core.tun_image() == image);
    }
    CHECK(catalog->selections == 3);
    core.shutdown();
    CHECK(!core.tun_image());
}

void check_yaml_reload() {
    using A = fc::CoreApply;
    using fc::mihomo::compile_client_yaml;
    const auto document = compile_client_yaml(extended, fc::DesktopCore::controller_port);
    CHECK(document && document->source() == extended);
    CHECK(document->body().find("synthetic") != std::string::npos);
    CHECK(document->body().find("trojan") != std::string::npos);
    CHECK(document->body().find("external-controller") == std::string::npos);
    CHECK(document->body().find("secret:") == std::string::npos);
    check_document_guards(document);
    State s;
    s.expected_body = document->body();
    auto catalog = std::make_shared<Catalog>();
    fc::DesktopCore core([&] {
        return fc::DesktopCoreEnvironment{catalog, LR"(C:\test\home)", std::make_unique<Mock>(s)};
    });
    auto poll = [&] {
        auto status = A::pending;
        wait([&] { return (status = core.poll_apply()) != A::pending; });
        return status;
    };
    CHECK(!core.speed_route());
    CHECK(!core.current_yaml() && core.begin_apply_yaml(document) == A::unavailable);
    CHECK(core.start("up.example:1080"));
    wait([&] { return core.view(Language::en).running; });
    const auto original = core.snapshot();
    const auto route = core.speed_route();
    CHECK(route && route->pid == 777 && route->port == 17891);
    CHECK(route->instance == original.instance && route->applied == original.applied);
    const auto before = core.current_profile().value();
    CHECK(core.current_yaml() == fc::mihomo::yaml(before));
    CHECK(core.begin_apply_yaml(nullptr) == A::invalid);
    const auto wrong_controller = compile_client_yaml(extended, 12345);
    CHECK(wrong_controller && core.begin_apply_yaml(wrong_controller) == A::invalid);
    s.port_busy = true;
    CHECK(core.begin_apply_yaml(document) == A::pending && poll() == A::conflict);
    CHECK(s.starts == 1 && s.stops == 0 && core.current_profile() == before);
    CHECK(s.validations == 0 && s.puts == 0);
    s.port_busy = false;

    s.validation = c::Error::invalid_profile;
    CHECK(core.begin_apply_yaml(document) == A::pending && poll() == A::precheck_failed);
    CHECK(core.current_profile() == before && s.validations == 1 && s.puts == 0);
    // Simulate a controller error after changing listeners. The exact typed
    // launch must be restored without starting a fresh process.
    s.fail_puts = 1;
    CHECK(core.begin_apply_yaml(document) == A::pending && poll() == A::restored);
    CHECK(core.current_profile() == before && s.document_puts == 1 && s.puts == 2 && s.validations == 2);
    CHECK(core.snapshot().instance == original.instance && core.snapshot().applied == original.applied);
    CHECK(core.begin_apply_yaml(document) == A::pending);
    CHECK(!core.speed_route());
    CHECK(core.begin_apply(before) == A::busy);
    CHECK(poll() == A::ready && !core.current_profile() && core.current_yaml() == extended);
    CHECK(core.finish_apply(true) == A::committed);
    CHECK(core.speed_route() && core.speed_route() != route && core.speed_route()->port == 18401);
    CHECK(s.document_puts == 2 && core.view(Language::en).address == "127.0.0.1:18401");
    // A failed file commit in the opposite direction must restore all the
    // extended YAML, including the private fields the form cannot represent.
    CHECK(core.begin_apply(before) == A::pending && poll() == A::ready);
    CHECK(core.finish_apply(false) == A::pending && poll() == A::restored);
    CHECK(!core.current_profile() && core.current_yaml() == extended);
    CHECK(core.snapshot().instance == original.instance && core.snapshot().pid == original.pid);
    CHECK(s.document_puts == 3 && s.validations == 5 && s.puts == 5);
    CHECK(s.starts == 1 && s.stops == 0 && s.secrets == 1 && s.faults == 0 && catalog->selections == 1);
    CHECK(core.stop());
    wait([&] { return core.snapshot().phase == c::Phase::stopped; });
    CHECK(!core.current_yaml() && !s.running && !core.speed_route());
}

void check_reload() {
    using A = fc::CoreApply;
    State s;
    auto catalog = std::make_shared<Catalog>();
    fc::DesktopCore core([&] {
        return fc::DesktopCoreEnvironment{catalog, LR"(C:\test\home)", std::make_unique<Mock>(s)};
    });
    const auto poll = [&] {
        auto status = A::pending;
        wait([&] { return (status = core.poll_apply()) != A::pending; });
        return status;
    };
    CHECK(!core.current_profile());
    CHECK(core.begin_apply({}) == A::unavailable);
    CHECK(s.starts == 0);
    CHECK(core.start("up.example:1080"));
    wait([&] { return core.view(Language::en).running; });
    const auto first = core.snapshot();
    const auto initial = core.current_profile().value();
    CHECK(initial.mixed_port == 17891 && initial.nodes.front().server == "up.example");
    auto next = initial;
    next.nodes.front().server = "next.example";
    next.mixed_port = 18401;
    next.dns_enabled = true;
    next.dns = {"system"};
    auto invalid = next;
    invalid.nodes.front().server = "editor.Example.InVaLiD.";
    CHECK(core.begin_apply(invalid) == A::placeholder);
    invalid = next;
    invalid.dns = {"https://dns.invalid:443/dns-query"};
    CHECK(core.begin_apply(invalid) == A::placeholder);
    invalid = next;
    invalid.allow_lan = true;
    invalid.lan_allowed_ips.clear();
    CHECK(core.begin_apply(invalid) == A::invalid);
    invalid = next;
    invalid.nodes.front().server = "127.0.0.1";
    invalid.nodes.front().port = next.mixed_port;
    CHECK(core.begin_apply(invalid) == A::conflict);
    invalid = next;
    invalid.mixed_port = 17892;
    CHECK(core.begin_apply(invalid) == A::conflict);
    invalid = next;
    invalid.groups = {{"auto", "Auto", "url-test", {"upstream"}, "https://check.example.invalid/204", 300}};
    CHECK(core.begin_apply(invalid) == A::placeholder);
    invalid = next;
    invalid.routes = {{"route", "Home", {{"hop", "Exit", "socks5", "home-1.example.invalid", 1080}}}};
    const auto with_hidden_route = invalid;
    invalid.groups = {{"chosen", "Chosen", "select", {"route"}}};
    CHECK(core.begin_apply(invalid) == A::placeholder);
    invalid.routes.front().hops.front() = {"upstream", "Exit", "socks5", "wrong.example", 1080};
    CHECK(core.begin_apply(invalid) == A::invalid);
    CHECK(s.starts == 1 && s.stops == 0 && core.current_profile() == initial);
    s.port_busy = true;
    const auto dns_conflict = fc::mihomo::compile_client_yaml(
        "mixed-port: 17891\ndns: {enable: true, listen: '127.0.0.1:18401', nameserver: [system]}\n",
        fc::DesktopCore::controller_port);
    CHECK(dns_conflict && core.begin_apply_yaml(dns_conflict) == A::pending);
    CHECK(poll() == A::conflict && core.apply_port_conflict() == "dns.listen");
    CHECK(core.begin_apply(next) == A::pending);
    CHECK(poll() == A::conflict);
    CHECK(core.apply_port_conflict() == "mixed-port");
    CHECK(core.current_profile() == initial && core.snapshot().instance == first.instance);
    CHECK(s.starts == 1 && s.stops == 0 && s.validations == 0 && s.puts == 0);
    s.port_busy = false;

    s.validation = c::Error::timeout;
    CHECK(core.begin_apply(next) == A::pending && poll() == A::precheck_timeout);
    CHECK(core.current_profile() == initial && s.validations == 1 && s.puts == 0);
    // A competing listener can arrive while the validator is running.
    s.conflict_after_test = true;
    CHECK(core.begin_apply(next) == A::pending && poll() == A::conflict);
    CHECK(s.validations == 2 && s.puts == 0 && s.running);
    s.port_busy = false;
    // An explicit parser rejection is conclusive. No rollback PUT needed.
    s.reject = true;
    CHECK(core.begin_apply(next) == A::pending && poll() == A::failed);
    CHECK(core.current_profile() == initial && s.validations == 3 && s.puts == 1);
    CHECK(core.snapshot().instance == first.instance && core.snapshot().applied == first.applied);
    // A 204 alone is insufficient. A failed readback must restore the prior
    // settings and verify them before reporting recovery.
    s.mismatch = true;
    CHECK(core.begin_apply(next) == A::pending);
    CHECK(core.begin_apply(next) == A::busy);
    CHECK(poll() == A::restored);
    CHECK(core.current_profile() == initial && s.puts == 3 && s.validations == 4);
    CHECK(core.snapshot().instance == first.instance && core.snapshot().applied == first.applied);
    CHECK(core.begin_apply(with_hidden_route) == A::pending);
    CHECK(poll() == A::ready);
    CHECK(core.current_profile() == next);
    CHECK(core.view(Language::en).address == "127.0.0.1:18401");
    CHECK(core.finish_apply(false) == A::pending);
    CHECK(poll() == A::restored && core.current_profile() == initial);
    CHECK(core.begin_apply(next) == A::pending);
    CHECK(poll() == A::ready && core.finish_apply(true) == A::committed);
    CHECK(core.poll_apply() == A::idle && core.current_profile() == next);
    CHECK(core.snapshot().instance == first.instance && core.snapshot().pid == first.pid);
    CHECK(core.snapshot().applied > first.applied && s.starts == 1 && s.stops == 0 && s.secrets == 1);
    CHECK(s.validations == 7 && s.puts == 6 && s.faults == 0);
    CHECK(catalog->selections == 1);

    // If even the rollback PUT fails, use the last committed settings for
    // one guarded process recovery, retaining the session's pinned release.
    s.fail_puts = 2;
    CHECK(core.begin_apply(initial) == A::pending && poll() == A::restored);
    CHECK(core.current_profile() == next && core.snapshot().instance != first.instance);
    CHECK(s.starts == 2 && s.stops == 1 && s.puts == 8 && s.validations == 8 && s.faults == 0);
    CHECK(catalog->selections == 1);

    // A failure before transmission cannot change the live configuration.
    const auto current = core.snapshot().instance;
    s.unsent = true;
    CHECK(core.begin_apply(initial) == A::pending && poll() == A::failed);
    CHECK(core.snapshot().instance == current && core.current_profile() == next);
    CHECK(s.starts == 2 && s.stops == 1 && s.puts == 8);
    // If the request was sent but timed out, a late completion could undo
    // an in-place rollback. Do not send a second PUT to that process.
    s.lost_reply = true;
    CHECK(core.begin_apply(initial) == A::pending && poll() == A::restored);
    CHECK(core.snapshot().instance != current && core.current_profile() == next);
    CHECK(s.starts == 3 && s.stops == 2 && s.puts == 9 && s.faults == 0);
    // Failed file commit followed by a failed rollback must never send the
    // uncommitted candidate again, even as an intermediate recovery step.
    CHECK(core.begin_apply(initial) == A::pending && poll() == A::ready);
    s.fail_puts = 1;
    CHECK(core.finish_apply(false) == A::pending && poll() == A::restored);
    CHECK(core.current_profile() == next && s.puts == 11 && s.starts == 4 && s.stops == 3);
    // The child can die after verification but before the UI polls the worker.
    const auto old_revision = core.snapshot().applied;
    CHECK(core.begin_apply(initial) == A::pending);
    wait([&] { return core.snapshot().applied > old_revision; });
    s.running = false;
    wait([&] { return core.snapshot().phase == c::Phase::failed; });
    CHECK(poll() == A::restored && core.current_profile() == next);
    CHECK(s.starts == 5 && s.stops == 4 && s.faults == 0 && catalog->selections == 1);

    // A failed file commit cannot leave an uncommitted child in use. Even
    // recovery must respect a new system proxy appearing in the meantime.
    CHECK(core.begin_apply(initial) == A::pending);
    CHECK(poll() == A::ready);
    s.other_proxy = true;
    CHECK(core.finish_apply(false) == A::pending);
    CHECK(poll() == A::restore_failed);
    CHECK(!core.current_profile() && !s.running);
    s.other_proxy = false;
    CHECK(core.start("up.example:1080"));
    wait([&] { return core.view(Language::en).running; });
    CHECK(catalog->selections == 2);
    s.stall = true;
    const auto before = s.starts.load();
    const auto attempts = s.validations.load(), puts = s.puts.load();
    CHECK(core.begin_apply(next) == A::pending);
    wait([&] { return s.validations > attempts; });
    CHECK(core.stop());
    s.stall = false;
    CHECK(core.poll_apply() == A::cancelled);
    wait([&] { return core.snapshot().phase == c::Phase::stopped; });
    CHECK(core.poll_apply() == A::idle && !s.running && s.starts == before && s.puts == puts && s.faults == 0);
    // Delayed work cannot create a new session after the target dies
    // between preflight and image verification.
    CHECK(core.start("up.example:1080"));
    wait([&] { return core.view(Language::en).running; });
    const auto launches = s.starts.load();
    s.lose_child = true;
    CHECK(core.begin_apply(next) == A::pending);
    CHECK(poll() == A::failed);
    wait([&] { return core.snapshot().phase == c::Phase::failed; });
    CHECK(!s.running && s.starts == launches && s.faults == 0);
}

struct FakeSystemProxyPlatform final : fc::proxy_detail::Platform {
    using Settings = fc::proxy_detail::Settings;
    using Record = fc::proxy_detail::Record;
    Settings current{PROXY_TYPE_DIRECT | PROXY_TYPE_AUTO_DETECT, L"", L"", L""};
    std::optional<Record> journal;
    bool listener = true, guard = false, reject_write = false;
    std::uint16_t port = 17891;
    std::uint64_t watched_instance = 0;
    int writes = 0;
    std::optional<Settings> read() override { return current; }
    bool write(const Settings& value) override {
        if (!journal || reject_write) return false;
        ++writes;
        current = value;
        return true;
    }
    bool load(std::optional<Record>& saved) override {
        saved = journal;
        return true;
    }
    bool save(const Record& record) override {
        if (journal) return false;
        journal = record;
        return true;
    }
    bool clear() override {
        journal.reset();
        guard = false;
        return true;
    }
    bool watch(const fc::SpeedRoute& route) override {
        guard = listener && route.pid == 777 && route.port == port;
        watched_instance = route.instance;
        return guard;
    }
    bool watching() override { return guard; }
    bool owns(const fc::SpeedRoute& route, bool) override {
        return listener && route.pid == 777 && route.port == port;
    }
};

fc::ConfigDemo direct_plan(int port, std::string level) {
    fc::ConfigDemo plans;
    const auto text = "mixed-port: " + std::to_string(port) +
        "\nmode: direct\nallow-lan: false\nlog-level: " + level + "\nrules: ['MATCH,DIRECT']\n";
    const auto parsed = fc::mihomo::import_yaml(text, plans.profile());
    CHECK(parsed.ok());
    plans.profiles[plans.selected] = parsed.profile;
    plans.documents[plans.selected] = {text, parsed.profile, parsed.coverage};
    plans.select(plans.selected);
    CHECK(plans.stored() && !plans.modified() && plans.profile().mixed_port == port);
    return plans;
}

constexpr auto lan_fields = "allow-lan: true\nbind-address: '192.168.9.2'\n"
    "lan-allowed-ips: [192.168.9.0/24]\nlan-disallowed-ips: [192.168.9.17/32]\n";

// Exercise Home -> compiled YAML -> in-memory host -> check mailboxes.
// The display names, PID and port intentionally stay the same across A/B.
void check_service_switch() {
    using namespace fc;
    State s;
    DesktopCore core([&] {
        return DesktopCoreEnvironment{std::make_shared<Catalog>(), LR"(C:\test\home)", std::make_unique<Mock>(s)};
    });
    FakeSystemProxyPlatform os;
    SystemProxy system(os);
    const ResolveHops resolve = [](const std::vector<RouteHop>& hops) {
        const auto& exit = hops.at(0);
        return std::vector<std::string>{"{name: " + exit.name + ", type: socks5, server: " +
                                        exit.id + ".example, port: 1080}"};
    };
    HomeProxy proxy(core, system, resolve, 2s);
    std::vector<Endpoint> nodes{{"a", "Same", "ZZ", "SOCKS5"}, {"b", "Same", "ZZ", "SOCKS5"}};
    Home first;
    first.selected = 0;
    DesktopPreview session(first, nodes);
    auto& plans = session.config;
    const std::string text = "mixed-port: 18401\nmode: rule\nallow-lan: false\nrules: ['MATCH,DIRECT']\n";
    const auto parsed = mihomo::import_yaml(text, plans.profile());
    CHECK(parsed.ok());
    plans.profiles[plans.selected] = parsed.profile;
    plans.documents[plans.selected] = {text, parsed.profile, parsed.coverage};
    plans.select(plans.selected);
    auto expect = [&] {
        const auto yaml = profile_document(session.home, plans, nodes, 18401, resolve, true);
        CHECK(yaml.document);
        s.expected_body = yaml.document->body();
        CHECK(s.expected_body.find(nodes[session.home.selected].id + ".example") != std::string::npos);
    };
    expect();
    TitleFeedback feedback;
    proxy.begin_prepare();
    wait([&] {
        proxy.poll(session, nodes, feedback);
        return proxy.activity().prepare != PreparePhase::preparing;
    });
    auto current = [&] { return proxy.service_route(session.home, nodes); };
    const auto a = current();
    CHECK(a.listener && a.listener == core.speed_route());
    int submitted = 0;
    auto submit = [&](SpeedTarget target) {
        CHECK(target.route == current().listener);
        ++submitted;
        return std::make_shared<SpeedMailbox>(SpeedResult{SpeedStatus::pending});
    };
    const auto batch = Checks{}.start(0, 5000, a, submit).start(1, 5000, a, submit);
    batch.samples[0].ticket->store({SpeedStatus::ok, 40});
    const auto partial = batch.tick(current());
    CHECK(partial.samples[0].result.ms == 40 && partial.busy());
    session.home.selected = 1;
    CHECK(!current().listener && core.speed_route() == a.listener);
    const auto waiting = partial.start(2, 5000, current(), submit);
    CHECK(submitted == 2 && partial.samples[1].ticket->cancellation().stop_requested());
    CHECK(waiting.tick(current()).unavailable);
    expect();
    CHECK(proxy.begin_profile(session.home, plans, nodes, true) == CoreApply::pending);
    CHECK(!current().listener);
    CoreApply result;
    wait([&] { return (result = core.poll_apply()) != CoreApply::pending; });
    CHECK(result == CoreApply::ready && core.finish_apply(true) == CoreApply::committed);
    CHECK(!current().listener);
    proxy.finish_profile(&plans);
    const auto b = current();
    CHECK(b.listener && b.listener->pid == a.listener->pid && b.listener->port == a.listener->port);
    CHECK(b.listener->applied != a.listener->applied && !proxy.service_route(first, nodes).listener);
    const auto retry = waiting.start(1, 5000, b, submit);
    partial.samples[1].ticket->store({SpeedStatus::ok, 999});
    CHECK(retry.tick(current()).busy());
    retry.samples[1].ticket->store({SpeedStatus::ok, 25});
    const auto done = retry.tick(current());
    CHECK(submitted == 3 && !done.busy() && done.samples[1].result.ms == 25);
    CHECK(done.samples[0].result.status == SpeedStatus::idle && done.samples[2].result.status == SpeedStatus::idle);
    nodes[1].credential_version = "rotated";
    CHECK(!current().listener && done.stale(current()));
    CHECK(!os.writes && !os.journal && !s.faults);
    proxy.shutdown();
    core.shutdown();
}

void check_explicit_lan() {
    using A = fc::CoreApply;
    State s;
    s.test_lan = true;
    auto platform = std::make_unique<Mock>(s);
    const auto* runtime = platform.get();
    fc::DesktopCore core([&] {
        return fc::DesktopCoreEnvironment{std::make_shared<Catalog>(), LR"(C:\test\home)", std::move(platform)};
    });
    FakeSystemProxyPlatform os;
    fc::SystemProxy system(os);
    fc::HomeProxy proxy(core, system, {}, 2s);
    const std::vector<fc::Endpoint> nodes;
    fc::DesktopPreview session(fc::Home{}, nodes);
    session.home.mode = fc::ProxyMode::direct;
    session.home.saved = true;
    fc::TitleFeedback feedback;
    auto& plans = session.config;
    const auto text = std::string(lan_fields) + "mixed-port: 17891\nmode: direct\nrules: ['MATCH,DIRECT']\n";
    const auto parsed = fc::mihomo::import_yaml(text, plans.profile());
    CHECK(parsed.ok() && parsed.profile.allow_lan);
    plans.profiles[plans.selected] = parsed.profile;
    plans.documents[plans.selected] = {text, parsed.profile, parsed.coverage};
    plans.select(plans.selected);
    proxy.begin_prepare();
    wait([&] {
        proxy.poll(session, nodes, feedback);
        return proxy.activity().prepare != fc::PreparePhase::preparing;
    });
    CHECK(proxy.activity().prepare == fc::PreparePhase::ready && !core.lan_listener());
    CHECK(!runtime->shared && plans.yaml == text && !s.faults);
    const auto initial_route = proxy.service_route(session.home, nodes);
    CHECK(initial_route.listener && initial_route.listener == core.speed_route());
    auto poll = [&] {
        auto result = A::pending;
        wait([&] { return (result = core.poll_apply()) != A::pending; });
        return result;
    };
    auto apply = [&](bool consent, bool save = true) {
        CHECK(proxy.begin_profile(session.home, plans, nodes, true, consent) == A::pending);
        CHECK(!proxy.service_route(session.home, nodes).listener);
        CHECK(!core.lan_listener());
        auto result = poll();
        if (result == A::ready) {
            result = core.finish_apply(save);
            if (result == A::pending) result = poll();
        }
        proxy.finish_profile(result == A::committed ? &plans : nullptr);
        return result;
    };
    // A file refresh, startup and Home changes cannot grant LAN access.
    CHECK(apply(false) == A::committed && !runtime->shared);
    const auto edited = proxy.service_route(session.home, nodes);
    CHECK(edited.listener && edited.listener->applied != initial_route.listener->applied);
    s.validation = c::Error::precheck_failed;
    CHECK(apply(true) == A::precheck_failed && !runtime->shared && !s.stops);
    // If the controller omits a deny rule, discard the replacement.
    s.wrong_acl = true;
    CHECK(apply(true) == A::restored && !runtime->shared && !core.lan_listener());
    CHECK(apply(true, false) == A::restored && !runtime->shared);
    CHECK(apply(true) == A::committed && runtime->shared && core.speed_route()->lan);
    CHECK(proxy.service_route(session.home, nodes).listener == core.speed_route());
    const auto active = core.lan_listener();
    CHECK(active && active->port == 17891 && active->pid == 777 && active->bind_address == "192.168.9.2");
    CHECK(active->allowed == parsed.profile.lan_allowed_ips && active->denied == parsed.profile.lan_disallowed_ips);
    CHECK(apply(false) == A::committed && runtime->shared);
    CHECK(core.lan_listener()->instance != active->instance);
    plans = direct_plan(17891, "info");
    CHECK(apply(true) == A::committed && !core.lan_listener() && !core.speed_route()->lan);
    CHECK(!runtime->shared && runtime->active.find("daffy-lan") == std::string::npos);
    CHECK(!os.journal && !os.writes && !s.faults);
    proxy.shutdown();
    core.shutdown();
}

void check_home_protection(bool lan = false) {
    using E = fc::network::Error;
    Protection guard;
    State s;
    s.allow_tun = true;
    s.guard = &guard;
    s.test_lan = lan;
    const auto doc = fc::mihomo::compile_client_yaml(
        std::string(lan ? lan_fields : "") + "mixed-port: 18401\nmode: rule\n"
        "proxies:\n"
        "  - {name: Relay, type: socks5, server: 192.0.2.8, port: 1080}\n"
        "  - {name: Exit, type: http, server: 192.0.2.9, port: 9443, dialer-proxy: Relay}\n"
        "rules: ['DOMAIN,local.example,DIRECT', 'MATCH,Exit']\n",
        fc::DesktopCore::controller_port, true, nullptr,
        {{"Relay", "First", ""}, {"Exit", "Last", "Relay"}});
    CHECK(doc);
    s.expected_body = doc->managed_body(true);
    Mock* runtime = nullptr;
    fc::DesktopCore core([&] {
        auto platform = std::make_unique<Mock>(s);
        runtime = platform.get();
        fc::DesktopCoreEnvironment env{std::make_shared<Catalog>(), LR"(C:\test\home)", std::move(platform)};
        env.firewall = std::make_unique<OfflineFirewall>(guard);
        env.protect_home = [&](const auto& live, bool smart, std::uint32_t pid) -> c::ProtectedHome {
            if (&live != doc.get() || pid != 777 || guard.base) ++s.faults;
            auto result = fc::mihomo::compile_protected_yaml(live, smart ?
                fc::ProtectionMode::smart : fc::ProtectionMode::strict);
            if (!result.ok() || result.allow_direct != smart || result.probe_target != "Exit" ||
                result.first_hops != peers) ++s.faults;
            return {std::move(result.yaml), std::move(result.probe_target),
                    std::move(result.first_hops), uplink, result.allow_direct};
        };
        return env;
    });
    CHECK(core.prepare_home(doc));
    auto* controller = core.network_controller();
    CHECK(controller && runtime);
    auto done = [&](E submitted, E expected = E::none) {
        CHECK(submitted == E::none);
        wait([&] { return controller->snapshot().ready(); });
        auto snapshot = controller->snapshot();
        CHECK(snapshot.result == expected && !s.faults);
        return snapshot;
    };
    const auto initial = done(controller->request_tun(true));
    CHECK(initial.tun && s.running && s.starts == 1 && !s.stops && !guard.base);
    CHECK(core.lan_listener().has_value() == lan);
    CHECK(s.service_pins == 1);
    // Mismatching service bytes must fail before any firewall preflight,
    // lock installation, or replacement of the unprotected child.
    s.reject_service_copy = true;
    for (bool smart : {true, false}) {
        auto refused = done(controller->request_protection(true, 0, smart), E::invalid_request);
        CHECK(!refused.protection && refused.tun == initial.tun && refused.lock.phase == st::Phase::off);
        CHECK(!guard.preflights && !guard.validations && !guard.arms && s.starts == 1 && !s.stops);
    }
    CHECK(s.service_pins == 3);
    s.reject_service_copy = false;
    // Both denial paths must return before arming or replacing the original child.
    guard.deny_preflight = true;
    auto rejected = done(controller->request_protection(true, 0, true), E::invalid_request);
    CHECK(!rejected.protection && rejected.tun == initial.tun && rejected.lock.phase == st::Phase::off);
    CHECK(guard.preflights == 1 && !guard.validations && !guard.arms && !guard.base);
    guard.deny_preflight = false;
    s.validation = c::Error::precheck_failed;
    rejected = done(controller->request_protection(true, 0, true), E::invalid_request);
    CHECK(!rejected.protection && rejected.tun == initial.tun && rejected.lock.phase == st::Phase::off);
    CHECK(guard.validations == 1 && !guard.arms && !guard.base && s.starts == 1 && !s.stops);
    CHECK(runtime->active.starts_with(s.expected_body));

    FakeSystemProxyPlatform os;
    os.port = 18401;
    fc::SystemProxy system(os);
    fc::HomeProxy proxy(core, system, fc::ResolveHops{});
    const std::vector<fc::Endpoint> nodes;
    fc::DesktopPreview session(fc::Home{}, nodes);
    fc::TitleFeedback feedback;
    session.config = direct_plan(os.port, "info");
    proxy.begin_prepare();
    auto poll = [&] { proxy.poll(session, nodes, feedback); };
    wait([&] { poll(); return proxy.activity().prepare == fc::PreparePhase::ready; });
    const auto route = core.speed_route();
    CHECK(route && system.enable(*route).empty());
    core.proxy_instance(route->instance);
    const auto applied = os.current;
    const auto journal = os.journal;
    CHECK(proxy.active() && os.writes == 1 && journal && os.watched_instance == route->instance);
    auto replace = [&](bool enable) {
        guard.pause_start = true;
        CHECK(controller->request_protection(enable, 0, enable) == E::none);
        wait([&] { return guard.between_children || controller->snapshot().ready(); });
        CHECK(guard.between_children && !s.running && !core.speed_route());
        CHECK(core.begin_apply_yaml(doc) == fc::CoreApply::busy);
        poll();
        CHECK(!proxy.activity().checking && proxy.active() && !proxy.restoring());
        guard.pause_start = false;
        auto result = done(E::none);
        wait([&] { poll(); return !proxy.activity().checking; });
        CHECK(proxy.active() && !proxy.restoring() && os.journal == journal && os.current == applied && os.writes == 1);
        CHECK(result.tun && os.watched_instance == result.tun->instance && core.owns_system_proxy(result.tun->instance));
        return result;
    };
    const auto smart_pins = s.service_pins.load();
    const auto smart = replace(true);
    CHECK(s.service_pins == smart_pins + 1);
    CHECK(smart.tun && smart.tun != initial.tun && smart.protection && smart.smart && smart.lock.online());
    CHECK(guard.base && guard.permitted && guard.direct && guard.probes && guard.routes);
    CHECK(proxy.update_network().protected_session && !proxy.stop_for_update(feedback));
    CHECK(proxy.active() && s.running && controller->snapshot().lock.online() && !guard.removals);
    CHECK(core.snapshot().delay_ms == 57u && core.snapshot().protection && smart.lock.tun_luid == smart.tun->luid);
    CHECK(runtime->active.find("DOMAIN,local.example,DIRECT") != std::string::npos);
    CHECK(!runtime->shared && !core.lan_listener() && !core.speed_route()->lan);
    CHECK(core.begin_apply_yaml(doc) == fc::CoreApply::busy);
    const auto normal = replace(false);
    CHECK(normal.tun && !normal.protection && normal.lock.phase == st::Phase::off);
    CHECK(!guard.base && !guard.permitted && !guard.direct && guard.removals == 1);
    CHECK(s.running && !core.snapshot().protection && runtime->active.starts_with(s.expected_body));
    CHECK(system.disable().empty() && !proxy.active() && !os.journal);
    core.proxy_instance(0);

    const auto strict_pins = s.service_pins.load();
    const auto strict = done(controller->request_protection(true, 0, false));
    CHECK(s.service_pins == strict_pins + 1);
    CHECK(strict.tun && strict.protection && !strict.smart && strict.lock.online());
    CHECK(guard.base && guard.permitted && !guard.direct && guard.routes >= 2 && guard.probes >= 2);
    CHECK(runtime->active.find("DOMAIN,local.example,REJECT") != std::string::npos);
    CHECK(runtime->active.find("DIRECT") == std::string::npos && doc->managed_body(true) == s.expected_body);
    CHECK(!runtime->shared && !core.lan_listener() && runtime->active.find("daffy-lan") == std::string::npos);
    CHECK(core.begin_apply_yaml(doc) == fc::CoreApply::busy);
    // A failed heartbeat revokes temporary permissions. Only an explicit
    // repair may remove the retained block. Repair never starts a new child.
    guard.bad_delay = true;
    wait([&] {
        const auto state = controller->snapshot();
        return state.ready() && state.lock.blocked() && state.tun_known && !state.tun && !s.running;
    });
    CHECK(guard.base && !guard.permitted && guard.removals == 1);
    CHECK(core.snapshot().result.error == c::Error::probe_failed);
    const auto before = s.starts.load();
    const auto repaired = done(controller->request_repair());
    CHECK(!repaired.protection && repaired.lock.phase == st::Phase::off && !repaired.tun);
    CHECK(!guard.base && !guard.permitted && guard.removals == 2);
    CHECK(s.starts == before && !s.running && !s.faults);

    // Warm-up alone does not authorize a physical lock. Explicit, owned
    // system proxy without a TUN must use a local-only policy and retain
    // the claim through both protected and ordinary launches.
    guard.bad_delay = guard.expect_tun = false;
    const auto ordinary = done(controller->request_core(true));
    CHECK(!ordinary.tun && !ordinary.protection && s.running);
    const auto initial_arms = guard.arms.load();
    done(controller->request_protection(true), E::invalid_request);
    CHECK(guard.arms == initial_arms && !guard.base);
    const auto attached = core.speed_route();
    CHECK(attached && system.enable(*attached).empty());
    core.proxy_instance(attached->instance);
    const auto local = done(controller->request_protection(true));
    CHECK(local.protection && !local.tun && local.lock.online() && !local.lock.tun_luid);
    CHECK(!core.lan_listener() && !core.speed_route()->lan && !runtime->shared);
    CHECK(core.owns_system_proxy(core.snapshot().instance));
    const auto restored = done(controller->request_protection(false));
    CHECK(!restored.protection && !restored.tun && !guard.base && s.running);
    CHECK(core.lan_listener().has_value() == lan && runtime->shared == lan);
    CHECK(core.owns_system_proxy(core.snapshot().instance));
    CHECK(system.disable().empty());
    core.proxy_instance(0);
    core.shutdown();
}

void check_disconnect_lifecycle(bool tunnel) {
    using fc::hook_detail::Loss;
    State s;
    s.allow_tun = tunnel;
    auto catalog = std::make_shared<Catalog>();
    fc::DesktopCore core([&] {
        return fc::DesktopCoreEnvironment{catalog, LR"(C:\test\home)", std::make_unique<Mock>(s)};
    });
    FakeSystemProxyPlatform os;
    fc::SystemProxy system(os);
    fc::HomeProxy proxy(core, system, fc::ResolveHops{});
    fc::Home initial;
    initial.mode = fc::ProxyMode::direct;
    initial.saved = true;
    const std::vector<fc::Endpoint> nodes;
    fc::DesktopPreview session(initial, nodes);
    session.config = direct_plan(17891, "info");
    fc::TitleFeedback feedback;
    fc::hook_detail::DisconnectWatch watch;
    std::vector<Loss> fired;
    // Same ordering as the foreground and tray poll. No native monitor,
    // script dispatcher, proxy platform or HTTP worker is involved.
    auto poll = [&] {
        proxy.poll(session, nodes, feedback);
        auto loss = watch.observe(core, proxy);
        if (loss != Loss::none) fired.push_back(loss);
        if (auto actual = proxy.take_tun_result()) session.home.tun = *actual;
        session.home.system_proxy = proxy.active();
    };
    proxy.begin_prepare();
    wait([&] { poll(); return proxy.activity().prepare == fc::PreparePhase::ready; });
    CHECK(!watch.armed() && fired.empty());
    const auto before = session.home;
    session.home.tun = tunnel;
    session.home.proxy_request = session.home.system_proxy = !tunnel;
    CHECK(proxy.change(before, session, nodes, feedback));
    wait([&] { poll(); return !proxy.activity().pending; });
    CHECK(watch.armed() && fired.empty() && proxy.active() == !tunnel);
    CHECK(core.snapshot().tun.has_value() == tunnel);
    CHECK(!s.faults);
    // Fail immediately after attachment and don't poll again until the
    // controller has already cleaned up the process and adapter.
    if (tunnel) s.lost_tunnel = true;
    else s.running = false;
    wait([&] { return core.snapshot().phase == c::Phase::failed; });
    poll();
    CHECK(fired.size() == 1 && fired[0] == (tunnel ? Loss::tunnel : Loss::core));
    for (int i = 0; i < 10; ++i) poll();
    CHECK(fired.size() == 1 && !watch.armed());
    CHECK(!s.faults);
    if (tunnel) CHECK(!os.writes && !os.journal);
    proxy.shutdown();
    core.shutdown();
}

// The updater must use the same verified listener and ownership journal as
// a normal Home request. No installer or native networking is linked here.
struct UpdateSession {
    State state;
    fc::DesktopCore core{[this] {
        return fc::DesktopCoreEnvironment{std::make_shared<Catalog>(), LR"(C:\test\home)", std::make_unique<Mock>(state)};
    }};
    FakeSystemProxyPlatform os;
    fc::SystemProxy system{os};
    fc::HomeProxy proxy{core, system, {}, 2s};
    const std::vector<fc::Endpoint> nodes;
    fc::DesktopPreview session{fc::Home{}, nodes};
    fc::TitleFeedback feedback;
    std::vector<std::string> notices;

    UpdateSession() {
        session.home.mode = fc::ProxyMode::direct;
        session.config = direct_plan(17891, "info");
        feedback.listen([this](fc::TitleNotice msg) { notices.push_back(std::move(msg.key)); });
    }
    ~UpdateSession() { proxy.shutdown(); }

    bool poll() {
        proxy.poll(session, nodes, feedback);
        session.home.system_proxy = proxy.active();
        const auto view = proxy.update_network();
        return !view.busy && !view.checking;
    }
    void expect_running(bool system_on, bool tunnel) {
        wait([&] {
            return poll() && proxy.activity().prepare == fc::PreparePhase::ready &&
                   proxy.active() == system_on && core.snapshot().tun.has_value() == tunnel;
        });
        CHECK(state.running && !state.faults && os.journal.has_value() == system_on);
        CHECK(os.guard == system_on && !proxy.restoring());
        if (system_on) CHECK(core.owns_system_proxy(core.snapshot().instance));
    }
};

void check_update_handoff(bool system_on, bool tunnel) {
    UpdateSession f;
    const auto original = f.os.current;
    f.proxy.recover(f.feedback);
    f.session.home.tun = tunnel;
    f.state.allow_tun = tunnel;
    f.proxy.restore_after_update(system_on, tunnel);
    f.expect_running(system_on, tunnel);
    const auto before = f.proxy.update_network();
    const fc::UpdateNetworkState expected{true, system_on, tunnel};
    CHECK(before.live == expected && !before.blocker() && !before.checking);
    CHECK(f.os.writes == int(system_on));
    CHECK(f.proxy.stop_for_update(f.feedback));
    wait([&] { return f.poll() && f.core.snapshot().phase == c::Phase::stopped; });
    CHECK(!f.proxy.update_stop_failed() && !f.proxy.active() && !f.proxy.restoring());
    CHECK(f.proxy.update_network().live == fc::UpdateNetworkState{});
    CHECK(!f.state.running && !f.core.snapshot().tun && !f.os.journal && !f.os.guard);
    CHECK(f.os.current == original && f.os.writes == 2 * int(system_on));
    // The saved TUN preference survives the handoff. It must not rearm
    // the old process while the installation is pending.
    const auto launches = f.state.starts.load();
    for (int i = 0; i < 12; ++i) f.poll();
    CHECK(f.state.starts == launches && !f.state.running && !f.proxy.active());

    // An aborted handoff can resume in this process. The request must then
    // be spent: a later explicit stop cannot accidentally trigger it again.
    f.proxy.cancel_update_stop(before.live);
    f.expect_running(system_on, tunnel);
    CHECK(f.os.writes == 3 * int(system_on));
    CHECK(f.proxy.stop(f.feedback));
    wait([&] { return f.poll() && f.core.snapshot().phase == c::Phase::stopped; });
    for (int i = 0; i < 12; ++i) f.poll();
    CHECK(!f.state.running && !f.proxy.active() && !f.state.faults);
    CHECK(f.os.current == original && f.os.writes == 4 * int(system_on));
}

void check_update_boundaries() {
    {
        UpdateSession f;
        f.proxy.restore_after_update(true, false);
        f.expect_running(true, false);
        // Someone else took ownership between the last successful poll
        // and the wizard confirmation. Do not restore over that change.
        f.os.current = {PROXY_TYPE_DIRECT | PROXY_TYPE_PROXY, L"127.0.0.1:7890", L"", L""};
        const auto external = f.os.current;
        CHECK(f.proxy.stop_for_update(f.feedback));
        wait([&] { return f.poll() && f.proxy.update_stop_failed(); });
        f.proxy.cancel_update_stop({true, true, false});
        for (int i = 0; i < 8; ++i) f.poll();
        CHECK(!f.proxy.active() && f.os.current == external && f.os.writes == 1 && !f.os.journal);
        CHECK(f.state.running && !f.state.stops);
    }
    {
        UpdateSession f;
        // A subsequent change of intent must not start a new tunnel using
        // permission that was only granted for the system proxy.
        f.session.home.tun = f.state.allow_tun = true;
        f.proxy.restore_after_update(true, false);
        for (int i = 0; i < 8; ++i) f.poll();
        CHECK(!f.state.starts && !f.os.writes && !f.core.network_controller());
    }
    {
        UpdateSession f;
        f.proxy.recover(f.feedback);
        f.proxy.idle_after_update();
        wait([&] { return f.poll(); });
        for (int i = 0; i < 12; ++i) f.poll();
        CHECK(f.proxy.activity().prepare == fc::PreparePhase::stopped);
        CHECK(!f.state.starts && !f.os.writes && !f.proxy.active() && !f.core.network_controller());
    }
    {
        UpdateSession f;
        f.proxy.restore_after_update(true, false);
        f.expect_running(true, false);
        const auto applied = f.os.current;
        f.os.reject_write = true;
        CHECK(f.proxy.stop_for_update(f.feedback));
        wait([&] { return f.poll() && f.proxy.update_stop_failed(); });
        CHECK(f.proxy.active() && f.state.running && !f.state.stops);
        CHECK(f.os.current == applied && f.os.guard && f.os.journal);
        f.os.reject_write = false;
    }
    {
        UpdateSession f;
        // Declining the service elevation must not downgrade a combined
        // session into an automatic system-proxy-only connection.
        f.session.home.tun = f.state.allow_tun = true;
        fc::set_tun_service_provider([](fc::DesktopCore&) { return fc::TunServiceResult::cancelled; });
        f.proxy.restore_after_update(true, true);
        wait([&] {
            return f.poll() && std::ranges::find(f.notices, "notice.tun_service_cancelled") != f.notices.end();
        });
        fc::set_tun_service_provider({});
        CHECK(f.proxy.take_tun_result() == false);
        f.session.home.tun = false;
        for (int i = 0; i < 12; ++i) CHECK(f.poll());
        CHECK(!f.core.snapshot().tun && !f.os.writes && !f.proxy.active() && !f.state.faults);
    }
    {
        UpdateSession f;
        // A failed cold start spends the grant. Retrying the core later is
        // not permission to enable the system proxy on that later attempt.
        f.state.same_port = true;
        f.proxy.restore_after_update(true, false);
        wait([&] { return f.poll() && f.proxy.activity().prepare == fc::PreparePhase::failed; });
        CHECK(!f.state.starts && !f.os.writes && !f.proxy.active());
        f.state.same_port = false;
        f.proxy.begin_prepare();
        f.expect_running(false, false);
        for (int i = 0; i < 12; ++i) CHECK(f.poll());
        CHECK(!f.os.writes && !f.proxy.active());
    }
    {
        UpdateSession f;
        const auto original = f.os.current;
        f.os.current = {PROXY_TYPE_DIRECT | PROXY_TYPE_PROXY, L"127.0.0.1:7890", L"", L""};
        const auto external = f.os.current;
        f.proxy.recover(f.feedback);
        f.proxy.restore_after_update(true, false);
        wait([&] {
            return f.poll() && std::ranges::find(f.notices, "sysproxy.conflict") != f.notices.end();
        });
        CHECK(!f.proxy.active() && f.os.current == external && !f.os.journal && !f.os.writes);
        // If the other client goes away later, do not steal the system proxy.
        f.os.current = original;
        for (int i = 0; i < 12; ++i) CHECK(f.poll());
        CHECK(!f.proxy.active() && !f.os.writes && !f.state.faults);
    }
}

void check_home_proxy_system_start() {
    State s;
    auto catalog = std::make_shared<Catalog>();
    fc::DesktopCore core([&] {
        return fc::DesktopCoreEnvironment{catalog, LR"(C:\test\home)", std::make_unique<Mock>(s)};
    });
    FakeSystemProxyPlatform os;
    fc::SystemProxy system(os);
    fc::HomeProxy proxy(core, system, fc::ResolveHops{});
    fc::Home initial;
    initial.mode = fc::ProxyMode::direct;
    initial.saved = true;
    const std::vector<fc::Endpoint> nodes;
    fc::DesktopPreview session(initial, nodes);
    fc::TitleFeedback feedback;
    std::vector<std::string> notices;
    feedback.listen([&](fc::TitleNotice notice) { notices.push_back(std::move(notice.key)); });
    session.config = direct_plan(17891, "info");
    auto poll = [&] { proxy.poll(session, nodes, feedback); };
    auto switch_on = [&] {
        const auto before = session.home;
        auto next = before;
        next.proxy_request = true;
        next.system_proxy = true;
        session.update_home(next, nodes);
        CHECK(proxy.change(before, session, nodes, feedback));
        wait([&] {
            proxy.poll(session, nodes, feedback);
            return proxy.active();
        });
        CHECK(!proxy.activity().pending && !proxy.activity().mismatch);
        CHECK(session.home.system_proxy == false);
        CHECK(os.journal && os.guard && os.current.flags == (PROXY_TYPE_DIRECT | PROXY_TYPE_PROXY));
        CHECK(os.current.server == L"127.0.0.1:17891");
        CHECK(notices.back() == "notice.proxy_on");
    };
    auto switch_off = [&] {
        auto before = session.home;
        before.system_proxy = proxy.active();
        session.update_home(before, nodes);
        auto next = before;
        next.proxy_request = true;
        next.system_proxy = false;
        session.update_home(next, nodes);
        CHECK(proxy.change(before, session, nodes, feedback));
        CHECK(proxy.activity().pending);
        wait([&] { poll(); return !proxy.activity().pending; });
        CHECK(!proxy.active() && core.view(Language::en).running && s.running);
        session.home.system_proxy = proxy.active(); // GUI publishes the asynchronous result.
        CHECK(!os.journal && !os.guard);
        CHECK(os.current.flags == (PROXY_TYPE_DIRECT | PROXY_TYPE_AUTO_DETECT) && os.current.server.empty());
        CHECK(notices.back() == "notice.proxy_off");
    };

    proxy.recover(feedback);
    proxy.begin_prepare();
    wait([&] { poll(); return proxy.activity().prepare == fc::PreparePhase::ready; });
    CHECK(s.cold_checks == 1 && s.starts == 1 && s.proxy_scans == 1);
    switch_on();
    {
        const auto claim = os.journal;
        const auto settings = os.current;
        const auto route = core.speed_route();
        const auto writes = os.writes;
        // Explicit checks include the proxy even after a warm launch.
        // Our verified listener is not a conflict, a different owner is.
        s.own_proxy = true;
        const auto own = scan_conflicts(core, false);
        CHECK(own.preflight.inspect_proxy && own.preflight.decision == cf::Decision::clear);
        s.own_proxy = false;
        s.other_proxy = true;
        s.allow_tun = true;
        const auto scan = scan_conflicts(core, true);
        s.allow_tun = false;
        s.other_proxy = false;
        CHECK(scan.observed.kind == fc::ConflictReport::Kind::running && !scan.observed.tun);
        CHECK(!scan.observed.inspect_proxy && scan.preflight.inspect_proxy && s.proxy_scans == 3 && !s.service_pins);
        CHECK(scan.preflight.decision == cf::Decision::confirm && scan.preflight.rows.size() == 1 &&
              scan.preflight.rows.front().process == "other.exe");
        CHECK(route && route == core.speed_route() && core.owns_system_proxy(route->instance));
        CHECK(proxy.active() && os.guard && os.journal == claim && os.current == settings && os.writes == writes);
        CHECK(!core.snapshot().tun && s.starts == 1 && !s.stops && !s.puts && !s.faults);
    }
    // A rejected service handoff must leave the active local session and
    // its simulated system-proxy claim untouched, without retrying on poll.
    catalog->current = newer_image;
    auto reject_handoff = [&](fc::TunServiceResult outcome, bool late = false) {
        const auto writes = os.writes;
        const auto pins = s.service_pins.load();
        s.allow_tun = true;
        // A successful handshake must still be followed by a digest check.
        s.reject_service_copy = late && outcome == fc::TunServiceResult::mismatch;
        s.service_busy = late && outcome == fc::TunServiceResult::busy;
        fc::set_tun_service_provider([outcome, late](fc::DesktopCore& owner) {
            if (owner.tun_image() != original_image) return fc::TunServiceResult::failed;
            return late ? fc::TunServiceResult::ok : outcome;
        });
        session.home.system_proxy = proxy.active();
        const auto before = session.home;
        session.home.tun = true;
        CHECK(proxy.change(before, session, nodes, feedback) && proxy.activity().pending);
        wait([&] { poll(); return !proxy.activity().pending; });
        fc::set_tun_service_provider({});
        CHECK(notices.back() == (outcome == fc::TunServiceResult::busy ?
            "notice.tun_service_busy" : "notice.tun_service_mismatch"));
        poll();
        CHECK(proxy.take_tun_result() == false);
        session.home.tun = false;
        CHECK(core.tun_image() == original_image && catalog->selections == 1);
        CHECK(!proxy.activity().pending && proxy.active() && !core.snapshot().tun);
        CHECK(s.starts == 1 && !s.stops && os.writes == writes && !s.faults);
        CHECK(s.service_pins == pins + (s.reject_service_copy ? 1u : 0u));
        s.allow_tun = s.reject_service_copy = s.service_busy = false;
    };
    reject_handoff(fc::TunServiceResult::mismatch);
    reject_handoff(fc::TunServiceResult::busy);
    switch_off();
    switch_on();
    switch_off();
    CHECK(s.starts == 1 && s.stops == 0 && s.faults == 0 && os.writes == 4);
    CHECK(s.validations == 0 && s.puts == 0);
    // A genuinely changed launch payload must not take the fast path.
    session.config = direct_plan(17891, "debug");
    s.other_proxy = true; // a second app's different port must not evict our warm core
    switch_on();
    CHECK(s.validations == 1 && s.puts == 1 && s.proxy_scans == 3);
    reject_handoff(fc::TunServiceResult::busy, true);
    reject_handoff(fc::TunServiceResult::mismatch, true);
    switch_off();
    CHECK(proxy.stop(feedback));
    wait([&] { return core.snapshot().phase == c::Phase::stopped; });
    CHECK(s.stops == 1 && !s.running);
    core.shutdown();
}

void check_home_proxy_prepare() {
    State s;
    auto catalog = std::make_shared<Catalog>();
    auto platform = std::make_unique<Mock>(s);
    const auto* engine = platform.get();
    fc::DesktopCore core([&] {
        return fc::DesktopCoreEnvironment{catalog, LR"(C:\test\home)", std::move(platform)};
    });
    FakeSystemProxyPlatform os;
    fc::SystemProxy system(os);
    fc::HomeProxy proxy(core, system, fc::ResolveHops{}, 2s);
    fc::Home initial;
    initial.mode = fc::ProxyMode::direct;
    initial.saved = true;
    const std::vector<fc::Endpoint> nodes;
    fc::DesktopPreview session(initial, nodes);
    fc::TitleFeedback feedback;
    proxy.begin_prepare();
    CHECK(proxy.activity().prepare == fc::PreparePhase::preparing);

    // Both network switches must remain inert until the kernel is healthy.
    auto before = session.home;
    auto next = before;
    next.proxy_request = true;
    next.system_proxy = true;
    session.update_home(next, nodes);
    CHECK(proxy.change(before, session, nodes, feedback));
    CHECK(!session.home.system_proxy && !proxy.active());
    CHECK(!os.journal && !os.guard && s.starts == 0);
    before = session.home;
    next = before;
    next.tun = !before.tun;
    session.update_home(next, nodes);
    CHECK(proxy.change(before, session, nodes, feedback));
    CHECK(!session.home.tun && !proxy.activity().pending);
    CHECK(!os.journal && s.starts == 0);

    // Templates alone must never boot a real proxy. Repairing the selected
    // profile immediately resumes preparation without a second app launch.
    proxy.poll(session, nodes, feedback);
    CHECK(proxy.activity().prepare == fc::PreparePhase::missing_config);
    session.config.documents[session.config.selected] = {"broken: [", {}, {}, true};
    proxy.poll(session, nodes, feedback);
    CHECK(proxy.activity().prepare == fc::PreparePhase::invalid_config && s.starts == 0);
    session.config = direct_plan(17891, "error");
    s.validation = c::Error::invalid_profile;
    wait([&] {
        proxy.poll(session, nodes, feedback);
        return proxy.activity().prepare == fc::PreparePhase::invalid_config;
    });
    CHECK(!s.running && !s.starts && !os.journal && s.cold_checks == 1);
    for (int i = 0; i < 10; ++i) proxy.poll(session, nodes, feedback);
    CHECK(s.cold_checks == 1);
    session.config = direct_plan(17891, "info");
    wait([&] {
        proxy.poll(session, nodes, feedback);
        return proxy.activity().prepare != fc::PreparePhase::preparing;
    });
    CHECK(proxy.activity().prepare == fc::PreparePhase::ready);
    CHECK(core.view(Language::en).running && s.running && s.starts == 1 && s.stops == 0 && s.faults == 0);
    CHECK(!os.journal && !proxy.active());
    // The warm mixed port is still owned, but it cannot stand in for
    // another mode or a choice that has not been applied.
    const auto warm = proxy.service_route(session.home, nodes);
    CHECK(warm.listener && warm.listener == core.speed_route());
    auto unbound = session.home;
    unbound.mode = fc::ProxyMode::global;
    CHECK(!proxy.service_route(unbound, nodes).listener);
    unbound = session.home;
    unbound.yaml_target = "DIRECT";
    CHECK(!proxy.service_route(unbound, nodes).listener);
    CHECK(core.speed_route() == warm.listener);

    // Once ready, the system proxy attaches to the already running child.
    before = session.home;
    before.system_proxy = proxy.active();
    session.update_home(before, nodes);
    next = before;
    next.proxy_request = true;
    next.system_proxy = true;
    session.update_home(next, nodes);
    CHECK(proxy.change(before, session, nodes, feedback));
    wait([&] {
        proxy.poll(session, nodes, feedback);
        return proxy.active();
    });
    CHECK(!proxy.activity().pending && proxy.activity().prepare == fc::PreparePhase::ready);
    CHECK(os.journal && os.guard && os.current.flags == (PROXY_TYPE_DIRECT | PROXY_TYPE_PROXY));
    CHECK(os.current.server == L"127.0.0.1:17891");
    CHECK(s.starts == 1 && s.stops == 0 && s.faults == 0);

    // A saved YAML document may be reloaded under the attached proxy, but
    // its live listener must still match the guarded system settings.
    using A = fc::CoreApply;
    auto home = session.home;
    home.system_proxy = true;
    home.yaml_target = "DIRECT";
    const auto settings = os.current;
    const auto journal = os.journal;
    const int writes = os.writes;
    const auto checks = s.validations.load(), puts = s.puts.load();
    auto attached = [&] {
        CHECK(proxy.active() && !proxy.restoring() && !proxy.activity().mismatch);
        CHECK(os.current == settings && os.journal == journal && os.guard && os.writes == writes);
        CHECK(s.running && s.starts == 1 && s.stops == 0 && s.faults == 0);
    };
    auto poll_profile = [&] {
        auto status = A::pending;
        wait([&] {
            proxy.poll(session, nodes, feedback);
            CHECK(proxy.activity().pending);
            attached();
            return (status = core.poll_apply()) != A::pending;
        });
        return status;
    };
    const auto changed_port = direct_plan(18401, "debug");
    CHECK(proxy.begin_profile(home, changed_port, nodes, true) == A::conflict);
    CHECK(!proxy.activity().pending && s.validations == checks && s.puts == puts);
    attached();

    const auto accepted = direct_plan(17891, "info");
    CHECK(proxy.begin_profile(home, accepted, nodes, true) == A::pending);
    CHECK(!proxy.service_route(home, nodes).listener);
    CHECK(proxy.begin_profile(home, accepted, nodes, true) == A::busy);
    CHECK(poll_profile() == A::ready && s.validations == checks + 1 && s.puts == puts + 1);
    CHECK(core.finish_apply(true) == A::committed);
    proxy.finish_profile(&accepted);
    CHECK(!proxy.activity().pending && core.speed_route() && core.speed_route()->port == 17891);
    CHECK(proxy.service_route(home, nodes).listener == core.speed_route());
    CHECK(!proxy.service_route(session.home, nodes).listener);
    const auto saved = engine->active;
    CHECK(saved.find("log-level: info") != saved.npos);
    attached();

    // With port changes suppressed, use the current listener. Simulate a
    // failed disk commit and check that the previous live YAML is restored.
    CHECK(proxy.begin_profile(session.home, changed_port, nodes, false) == A::pending);
    CHECK(poll_profile() == A::ready && engine->active.find("log-level: debug") != std::string::npos);
    CHECK(engine->active.find("mixed-port: 17891") != std::string::npos);
    CHECK(core.finish_apply(false) == A::pending && poll_profile() == A::restored);
    proxy.finish_profile(nullptr);
    CHECK(!proxy.activity().pending && engine->active == saved && !core.stop());
    CHECK(proxy.service_route(home, nodes).listener == core.speed_route());
    CHECK(!proxy.service_route(session.home, nodes).listener);
    attached();

    const auto before_reject = s.puts.load();
    s.validation = c::Error::invalid_profile;
    CHECK(proxy.begin_profile(home, accepted, nodes, true) == A::pending);
    CHECK(poll_profile() == A::precheck_failed && s.puts == before_reject);
    proxy.finish_profile(nullptr);
    CHECK(!proxy.activity().pending && engine->active == saved);
    attached();

    // A controller error after installing the candidate needs a second PUT
    // of the previous bytes, still without releasing the system proxy.
    s.fail_puts = 1;
    CHECK(proxy.begin_profile(home, changed_port, nodes, false) == A::pending);
    CHECK(poll_profile() == A::restored && s.puts == before_reject + 2);
    proxy.finish_profile(nullptr);
    CHECK(!proxy.activity().pending && engine->active == saved);
    attached();

    // Turning the proxy off keeps the prepared kernel warm for the next click.
    before = session.home;
    before.system_proxy = proxy.active();
    session.update_home(before, nodes);
    next = before;
    next.proxy_request = true;
    next.system_proxy = false;
    session.update_home(next, nodes);
    CHECK(proxy.change(before, session, nodes, feedback));
    wait([&] { proxy.poll(session, nodes, feedback); return !proxy.activity().pending; });
    CHECK(!proxy.active() && proxy.activity().prepare == fc::PreparePhase::ready);
    CHECK(core.view(Language::en).running && s.running && s.starts == 1 && s.stops == 0);
    CHECK(!os.journal && !os.guard);
    for (int i = 0; i < 20; ++i) proxy.poll(session, nodes, feedback);
    CHECK(core.view(Language::en).running && s.running && s.stops == 0);

    CHECK(proxy.stop(feedback));
    CHECK(proxy.activity().prepare == fc::PreparePhase::failed);
    wait([&] { return core.snapshot().phase == c::Phase::stopped; });
    CHECK(!s.running && s.stops == 1);
    core.shutdown();
}

void check_home_proxy_missing_image() {
    bool missing = true;
    State s;
    auto catalog = std::make_shared<Catalog>();
    fc::DesktopCore core([&] {
        return fc::DesktopCoreEnvironment{catalog, LR"(C:\test\home)", std::make_unique<Mock>(s)};
    }, [&] { return missing; });
    FakeSystemProxyPlatform os;
    fc::SystemProxy system(os);
    fc::HomeProxy proxy(core, system, fc::ResolveHops{}, 2s);
    fc::Home initial;
    initial.mode = fc::ProxyMode::direct;
    initial.saved = true;
    const std::vector<fc::Endpoint> nodes;
    fc::DesktopPreview session(initial, nodes);
    fc::TitleFeedback feedback;
    session.config = direct_plan(17891, "info");
    proxy.begin_prepare();
    const auto until = std::chrono::steady_clock::now() + 2s;
    while (proxy.activity().prepare == fc::PreparePhase::preparing) {
        proxy.poll(session, nodes, feedback);
        CHECK(std::chrono::steady_clock::now() < until);
        std::this_thread::sleep_for(5ms);
    }
    CHECK(proxy.activity().prepare == fc::PreparePhase::missing_core && proxy.activity().missing_core);
    CHECK(!core.view(Language::en).running && s.starts == 0 && !os.journal);

    auto before = session.home;
    auto next = before;
    next.proxy_request = true;
    next.system_proxy = true;
    session.update_home(next, nodes);
    CHECK(proxy.change(before, session, nodes, feedback));
    CHECK(!session.home.system_proxy && !proxy.active());
    before = session.home;
    next = before;
    next.tun = !before.tun;
    session.update_home(next, nodes);
    CHECK(proxy.change(before, session, nodes, feedback));
    CHECK(!session.home.tun && !proxy.activity().pending);
    CHECK(!os.journal && !os.guard && s.starts == 0);
    missing = false;
    wait([&] {
        proxy.poll(session, nodes, feedback);
        return proxy.activity().prepare == fc::PreparePhase::ready;
    });
    CHECK(!proxy.activity().missing_core && !proxy.active() && !os.writes && !os.guard);
    CHECK(s.starts == 1 && !core.snapshot().tun.has_value());
    core.shutdown();
}
} // namespace

// Use a fixed, idle updater for the HomeProxy warm-up and TUN tests.
namespace fc {
const std::vector<Subscription>& subscriptions() {
    static const std::vector<Subscription> sources;
    return sources;
}
CoreView CoreUpdates::view() const {
    CoreView result;
    result.busy = false;
    return result;
}
CoreUpdates& desktop_updates() {
    static CoreUpdates updates;
    return updates;
}
} // namespace fc

int main() try {
    check_disconnect_events();
    check_disconnect_probes();
    check_disconnect_lifecycle(false);
    check_disconnect_lifecycle(true);
    check_conflict_reports();
    check_conflict_diagnosis();
    check_service_switch();
    check_explicit_lan();
    check_home_protection();
    check_home_protection(true);
    for (bool system_on : {false, true})
        for (bool tunnel : {false, true}) check_update_handoff(system_on, tunnel);
    check_update_boundaries();
    check_yaml_reload();
    check_reload();
    State state;
    int factories = 0;
    fc::DesktopCore service([&] {
        ++factories;
        return fc::DesktopCoreEnvironment{std::make_shared<Catalog>(), LR"(C:\test\home)", std::make_unique<Mock>(state)};
    });
    CHECK(service.snapshot().phase == c::Phase::stopped);
    CHECK(service.view(Language::en).status == "Stopped");
    CHECK(!service.stop());
    for (auto endpoint : {"", "invalid", "node.example.invalid:1080", "host:0", "host:65536", "host:99#test", "host:17891", "[::1]:17892",
                          "a:b@up.example:1080", "host:20\nfoo", "http://host:1234", "foo:34;bar:123",
                          "host:1/path", "host:+22", "::1:1080", "0.0.0.0:1080", "[::]:1080"}) {
        CHECK(!service.start(endpoint));
        CHECK(service.view(Language::en).error);
    }
    CHECK(factories == 0);
    state.other_proxy = true;
    CHECK(service.start("up.example:1080"));
    wait([&] { return service.view(Language::en).error; });
    CHECK(service.snapshot().result.error == c::Error::confirmation_required);
    CHECK(service.view(Language::zh).detail.find("其他代理") != std::string::npos);
    CHECK(state.starts == 0);
    state.other_proxy = false;
    state.same_port = true;
    CHECK(service.start("up.example:1080"));
    wait([&] { return service.view(Language::en).error; });
    CHECK(service.snapshot().result.error == c::Error::conflict);
    CHECK(state.starts == 0);
    state.same_port = false;

    std::jthread reader([&](std::stop_token done) {
        while (!done.stop_requested()) {
            (void)service.snapshot();
            std::this_thread::sleep_for(1ms);
        }
    });
    CHECK(service.start("up.example:1080"));
    wait([&] { return service.snapshot().metrics.has_value(); });
    const auto first = service.snapshot();
    CHECK(first.metrics->upload_total == 23 && first.metrics->download_total == 56 && first.metrics->connections == 1);
    CHECK(first.working_set == 2000000 && first.pid == 777);
    const auto running = service.view(Language::zh);
    CHECK(running.running && running.can_stop && !running.busy && running.version == "v1.2.3");
    CHECK(service.service_listener(false) && service.service_listener(false) == service.speed_route());
    CHECK(!service.start("up.example:1080"));
    state.stop_error = true;
    CHECK(service.stop());
    wait([&] { return service.view(Language::en).error; });
    CHECK(service.view(Language::en).can_stop);
    CHECK(!service.start("up.example:1080"));
    state.stop_error = false;
    CHECK(service.stop());
    wait([&] { return service.snapshot().phase == c::Phase::stopped; });
    CHECK(!service.snapshot().metrics && !service.snapshot().working_set);
    CHECK(service.start("[2001:db8::1234]:1080"));
    wait([&] { return service.snapshot().metrics.has_value(); });
    CHECK(first.instance != service.snapshot().instance);
    service.shutdown();
    CHECK(!service.start("up.example:1080"));
    CHECK(!state.running && state.stops == 2 && state.starts == 2 && state.faults == 0 && factories == 1);
    check_tun_start();
    check_hotspot_factory();
    check_home_proxy_system_start();
    check_home_proxy_prepare();
    check_home_proxy_missing_image();
    std::cout << "PASS managed desktop core lifecycle, reload, recovery, conflicts, metrics and shutdown (memory only)\n";
} catch (const std::exception& e) {
    std::cerr << "FAIL " << e.what() << '\n';
    return 1;
}
