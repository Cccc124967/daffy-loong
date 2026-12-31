#include <fc/core_host.h>
#include <fc/health_timing.h>
#include <fc/hotspot_preview.h>
#include "../../strict/tests/fake_lock.h"

namespace {
namespace core = fc::core;
namespace cf = fc::core::conflict;
namespace net = fc::network;
namespace hs = fc::hotspot;
using E = core::Error;
using P = core::Phase;
using Ms = std::chrono::milliseconds;

core::Options options() {
    return {binding.core_path, LR"(C:\Core\test)", 19090, "https://health.invalid/204?a=b&x=y",
            230ms, 150ms, 150ms, 200ms};
}

core::Settings settings() {
    core::Settings s;
    auto& p = s.profile;
    p.nodes = {{"one", "出口 / A", "socks5", "192.0.2.8", 1080}};
    p.dns = {"https://203.0.113.53/dns-query"};
    p.groups = {{"group", "Manual", "select", {"one", "@direct"}}};
    p.rules = {{"MATCH", "", "group"}};
    p.home_target = "one";
    s.nodes["one"] = {"192.0.2.8", 1080, "socks5", "username", "private-test-password"};
    s.uplink_luid = binding.uplink_luid;
    s.authorized = binding.first_hops;
    return s;
}

enum class Scenario {
    clear, port, proxy, ordinary_proxy, different_owner, stale, strict_unknown, vpn, missing_route, stolen, exception
};

enum class TunCopy { same, ready, absent, invalid_path, bad_hash, null_pin };
constexpr auto service_a = LR"(C:\ProgramData\FC\A\mihomo.exe)";
constexpr auto service_b = LR"(C:\ProgramData\FC\B\mihomo.exe)";
constexpr auto local_a = LR"(C:\Core\mihomo-A.exe)";
constexpr auto local_b = LR"(C:\Core\mihomo-B.exe)";

struct Data {
    Memory firewall;
    std::shared_ptr<NetworkLock> lock = std::make_shared<NetworkLock>(std::make_unique<Simulated>(firewall));
    std::atomic<int> secrets{}, starts{}, stops{}, polls{}, gets{}, probes{}, retries{}, violations{};
    std::atomic<bool> running{}, fail_stop{}, no_adapter{}, moved{}, bad_delay{}, local_only{}, trip{},
                      wrong_port{}, pid_reused{}, throw_start{}, wrong_token{}, forced{}, lost_route{};
    std::atomic<E> start_error{}, get_error{};
    std::mutex mutex;
    core::Launch last;
    Plan handshake;
    std::string probe;
    std::string version = R"({"meta":true,"version":"v1.2.3-test"})";
    std::atomic<bool> wrong_version{}, tampered{};
    std::atomic<int> pins{};
    std::atomic<TunCopy> tun_copy{};
    std::atomic<int> resolutions{}, service_pins{};
    std::atomic<int> inspections{}, listener_delay{};
    std::atomic<int> next_inspect_ms{}, gets_before_delay{-1};
    std::atomic<Scenario> scenario{};
    std::atomic<bool> change_at_launch{}, first_connect_timeout{};
    std::atomic<bool> sampling{}, reading{}, no_memory{}, malformed_sample{}, throw_sample{};
    std::atomic<int> samples{};
    std::atomic<bool> following{};
    std::atomic<int> subscriptions{};
    core::Launch launch() { std::lock_guard guard(mutex); return last; }
};

struct Script final : core::Platform {
    Data& d;
    explicit Script(Data& data) : d(data) {}
    cf::Observation inspect(const cf::Target& target) override {
        ++d.inspections;
        if (const auto delay = d.next_inspect_ms.exchange(0)) {
            d.gets_before_delay = d.gets.load();
            std::this_thread::sleep_for(Ms(delay));
        }
        const auto scenario = d.scenario.load();
        if (scenario == Scenario::exception) throw std::runtime_error("simulated collector failure");
        cf::Observation o;
        o.tcp_known = o.udp_known = o.proxy_known = true;
        o.routes.known = o.routes.dns_known = true;
        o.routes.foreign_tun = scenario == Scenario::vpn;
        o.routes.own_tun_missing = scenario == Scenario::missing_route && target.running;
        if (scenario == Scenario::strict_unknown) o.proxy_known = false;
        using enum cf::Protocol;
        if (d.running) {
            if (target.own_pid != 23 || (target.running && target.tun && target.own_tun_luid != 1002))
                ++d.violations;
            o.bindings = {{tcp, {"127.0.0.1", 19090}, 23}, {tcp, {"127.0.0.1", 7890}, 23}};
            if (target.running && d.listener_delay > 0) --d.listener_delay;
            else o.bindings.push_back({udp, {"127.0.0.1", 7890},
                scenario == Scenario::stolen ? 43u : 23u});
        }
        if (scenario == Scenario::port)
            o.bindings.push_back({tcp, {"0.0.0.0", 7890}, 44, "other.exe"});
        if (scenario == Scenario::proxy || scenario == Scenario::different_owner ||
            (scenario == Scenario::ordinary_proxy && !target.protection)) {
            o.proxy = cf::parse_proxy(L"http=localhost:8888", false, false);
            o.bindings.push_back({tcp, {"127.0.0.1", 8888},
                scenario == Scenario::proxy ? 42u : 45u, "other.exe"});
        }
        if (scenario == Scenario::stale) o.proxy = cf::parse_proxy(L"127.0.0.1:7890", false, false);
        return o;
    }
    core::Result<std::wstring> runtime_executable(const core::Launch& selected, Ms budget) override {
        ++d.resolutions;
        if (!selected.tun || budget <= 0ms || !selected.secret.empty() || !selected.yaml.empty()) ++d.violations;
        if (d.tun_copy == TunCopy::same) return {{}, selected.executable};
        if (!selected.expected_sha256.empty() && (d.pins != 1 ||
            selected.executable != (selected.expected_sha256.front() == 'a' ? local_a : local_b))) ++d.violations;
        if (d.tun_copy == TunCopy::absent) return {{E::image_missing}};
        if (d.tun_copy == TunCopy::invalid_path) return {{}, LR"(C:\FC\..\mihomo.exe)"};
        return {{}, selected.executable == local_b ? service_b : service_a};
    }
    core::Result<std::unique_ptr<core::ImagePin>> pin_image(const std::wstring& path, std::string_view digest, Ms) override {
        struct Guard final : core::ImagePin {
            Data& data;
            explicit Guard(Data& value) : data(value) { ++data.pins; }
            ~Guard() override { --data.pins; }
        };
        if (d.tampered) return {{E::image_mismatch}};
        if (path == service_a || path == service_b) {
            ++d.service_pins;
            if (d.pins != 1 || digest != std::string(64, path == service_a ? 'a' : 'b')) ++d.violations;
            if (d.tun_copy == TunCopy::bad_hash) return {{E::image_mismatch}};
            if (d.tun_copy == TunCopy::null_pin) return {};
        }
        return {{}, std::make_unique<Guard>(d)};
    }
    core::Result<std::string> secret() override {
        int i = ++d.secrets;
        return {{}, d.wrong_token ? "bad\n" : std::string(64, "0123456789abcdef"[i % 16])};
    }
    core::Status start(const core::Launch& launch, Ms budget) override {
        if (!launch.expected_sha256.empty()) {
            const bool copy = launch.tun && d.tun_copy != TunCopy::same;
            if (d.pins != (copy ? 2 : 1)) ++d.violations;
            if (copy && launch.executable != (launch.expected_sha256.front() == 'a' ? service_a : service_b))
                ++d.violations;
        }
        const auto lock = d.lock->snapshot();
        if (budget <= 0ms || d.running || lock.hotspot_allowed || lock.hotspot_reserved) ++d.violations;
        if (lock.phase != Phase::off && lock.phase != Phase::connecting) ++d.violations;
        {
            std::lock_guard guard(d.mutex);
            d.handshake = d.firewall.read();
            d.last = launch;
        }
        d.local_only = lock.control_only;
        d.running = true;
        if (d.change_at_launch.exchange(false)) d.scenario = Scenario::different_owner;
        ++d.starts;
        if (d.throw_start) throw std::runtime_error("never surface a credential");
        return {d.start_error.load()};
    }
    core::Result<core::ProcessState> poll() override {
        ++d.polls;
        return {{}, {d.running, d.running ? 0u : 77u}};
    }
    std::uint32_t pid() const noexcept override { return d.pid_reused ? 24 : 23; }
    bool supports_metrics() const noexcept override { return d.sampling; }
    core::Status stream_logs(std::stop_token stop, const LogSink& sink) override {
        if (!d.running || d.following.exchange(true)) ++d.violations;
        sink(R"({"type":"info","payload":"single reader"})" "\n");
        ++d.subscriptions;
        while (!stop.stop_requested()) std::this_thread::sleep_for(2ms);
        d.following = false;
        return {E::cancelled};
    }
    std::optional<std::uint64_t> working_set() const noexcept override {
        if (!d.running || d.no_memory) return {};
        return 123456789ULL;
    }
    core::Result<std::string> get(std::string_view path, Ms budget) override {
        if (budget <= 0ms || !d.running) ++d.violations;
        if (path == "/connections") {
            if (!d.sampling || budget > 200ms) ++d.violations;
            if (d.reading.exchange(true)) ++d.violations;
            ++d.samples;
            std::this_thread::sleep_for(50ms);
            d.reading = false;
            if (d.throw_sample) throw std::runtime_error("simulated read failure");
            if (d.malformed_sample) return {{}, "{"};
            return {{}, R"({"uploadTotal":65537,"downloadTotal":12345,"connections":[
                {"id":"probe","metadata":{"network":"tcp","sourcePort":"53201","host":"echo.example"}}
            ],"memory":0})"};
        }
        ++d.gets;
        if (path == "/version" && d.first_connect_timeout.exchange(false)) return {{E::timeout}};
        if (d.get_error != E::none) return {{d.get_error.load()}};
        if (d.retries > 0) { --d.retries; return {{E::controller_unavailable}}; }
        if (path == "/version") {
            const auto hash = d.launch().expected_sha256;
            if (hash.empty() || d.wrong_version) return {{}, d.version};
            return {{}, hash.front() == 'a' ? R"({"meta":true,"version":"v1.0.0"})" :
                                               R"({"meta":true,"version":"v1.1.0"})"};
        }
        if (path == "/configs") {
            const auto launch = d.launch();
            std::string tun = R"({"enable":false})";
            if (launch.tun) tun = R"({"enable":true,"auto-route":true,"strict-route":true,"device":")"
                                 + launch.tun_name + "\"}";
            return {{}, R"({"mode":"rule","allow-lan":false,"tun":)" + tun + R"(,"mixed-port":)" +
                        (d.wrong_port ? "7801" : "7890") + R"(,"unknown":[1,2]})"};
        }
        if (!path.starts_with("/proxies/")) ++d.violations;
        { std::lock_guard guard(d.mutex); d.probe = path; }
        ++d.probes;
        if (d.trip) d.lock->trip();
        return {{}, d.bad_delay ? R"({"delay":0})" : R"({"delay":45})"};
    }
    core::Result<std::optional<core::Adapter>> tunnel() override {
        if (d.no_adapter || !d.launch().tun) return {};
        return {{}, core::Adapter{hs::preview::tunnel, d.moved ? 1009u : 1002u}};
    }
    core::Status verify_routes(const core::Adapter& adapter, bool, std::uint64_t uplink,
                               const std::vector<ProxyEndpoint>& peers) override {
        if (adapter.luid != 1002 || uplink != binding.uplink_luid || peers.size() != 1 ||
            peers.front().ip != "192.0.2.8") ++d.violations;
        return {d.lost_route ? E::route_changed : E::none};
    }
    core::Status stop(Ms budget) override {
        const auto current = d.lock->snapshot();
        if (d.reading || d.following) ++d.violations;
        if (budget <= 0ms || current.hotspot_allowed || current.hotspot_reserved || current.online())
            ++d.violations;
        ++d.stops;
        if (d.fail_stop) return {E::stop_failed, 5};
        d.running = false;
        return {E::none, 0, d.forced};
    }
};

template<typename Predicate> void wait_for(Predicate test) {
    const auto end = std::chrono::steady_clock::now() + 4s;
    while (!test()) {
        if (std::chrono::steady_clock::now() > end) throw std::runtime_error("async timeout");
        std::this_thread::sleep_for(2ms);
    }
}

struct Fixture {
    Data data;
    bool fail_ap_init = false;
    std::shared_ptr<hs::preview::Controls> ap = std::make_shared<hs::preview::Controls>();
    std::shared_ptr<core::Manager> manager;
    net::Controller controller;
    explicit Fixture(core::Options opt = options())
        : manager(std::make_shared<core::Manager>(std::move(opt), data.lock, std::make_unique<Script>(data))),
          controller(data.lock, manager, [this](auto guard, auto forward) {
              if (fail_ap_init) {
                  return std::make_unique<hs::Service>([] {
                      std::this_thread::sleep_for(25ms);
                      return std::unique_ptr<hs::Platform>{};
                  }, std::move(guard), std::move(forward));
              }
              return hs::preview::make_service(ap, std::move(forward), std::move(guard));
          }) {}
    net::Snapshot done(net::Error accepted, net::Error expected = net::Error::none) {
        CHECK(accepted == net::Error::none);
        wait_for([&] { return controller.snapshot().ready(); });
        const auto state = controller.snapshot();
        CHECK(state.result == expected);
        CHECK(data.violations == 0);
        return state;
    }
};

void lifecycle() {
    Fixture f;
    auto& d = f.data;
    auto& controller = f.controller;
    CHECK(f.manager->snapshot().phase == P::stopped);
    CHECK(f.manager->stage(settings()).ok());
    CHECK(d.starts == 0 && d.secrets == 0 && d.gets == 0 && d.polls == 0 && d.stops == 0 && !d.firewall.base);
    f.done(controller.request_refresh());
    CHECK(!d.running && !d.firewall.base && !d.gets && !d.inspections);
    f.done(controller.request_reload_core(), net::Error::invalid_request);
    CHECK(!d.running && !d.starts && !d.secrets && !d.inspections);
    d.retries = 2;
    f.done(controller.request_core(true));
    const auto initial = f.manager->snapshot();
    CHECK(initial.phase == P::running && initial.version == "v1.2.3-test" && initial.pid == 23);
    CHECK(initial.applied == 1 && initial.staged == 1 && initial.instance && !initial.tun);
    const auto first = d.launch();
    CHECK(first.yaml.find("private-test-password") != std::string::npos);
    CHECK(first.yaml.find("external-controller: \"127.0.0.1:19090\"") != std::string::npos);
    CHECK(first.yaml.find(first.secret) != std::string::npos && first.secret.size() == 64);
    CHECK(d.probes == 0 && !d.firewall.base);
    f.done(controller.request_core(true));
    CHECK(d.starts == 1);
    auto bad = settings();
    bad.nodes.clear();
    CHECK(f.manager->stage(bad).error == E::invalid_profile);
    CHECK(f.manager->snapshot().staged == 1);
    auto next = settings();
    next.nodes["one"].password = "test-updated";
    CHECK(f.manager->stage(next).ok());
    CHECK(f.manager->snapshot().applied == 1 && f.manager->snapshot().staged == 2);
    // Staging alone does not authorize a hot edit of a general host.
    f.done(controller.request_reload_core(), net::Error::runtime_failed);
    CHECK(d.starts == 1 && !d.stops && f.manager->snapshot().applied == 1);
    CHECK(!f.manager->snapshot().last_fault.instance);
    f.done(controller.request_tun(true));
    CHECK(d.launch().yaml.find("test-updated") == std::string::npos);
    const auto tun = f.manager->tunnel();
    CHECK(tun && tun->luid == 1002 && tun->instance != initial.instance);
    f.done(controller.request_reload_core(), net::Error::invalid_request);
    CHECK(f.manager->tunnel() == tun && d.starts == 2 && d.stops == 1);
    f.done(controller.request_restart_core());
    const auto after = f.manager->snapshot();
    CHECK(after.tun && after.tun->instance != tun->instance && after.tun->id == tun->id);
    CHECK(!after.last_fault.instance);
    CHECK(after.applied == 2 && d.launch().yaml.find("test-updated") != std::string::npos);
    CHECK(d.starts == 3 && d.stops == 2 && d.launch().secret != first.secret);
    d.forced = true;
    f.done(controller.request_core(false));
    f.done(controller.request_core(false));
    CHECK(f.manager->snapshot().phase == P::stopped && f.manager->snapshot().cleanup.forced);
    CHECK(!f.manager->snapshot().last_fault.instance);
    CHECK(!d.running && d.stops == 3 && !f.manager->tunnel());
}

void protection_and_hotspot() {
    Fixture f;
    auto& d = f.data;
    auto& c = f.controller;
    CHECK(f.manager->stage(settings()).ok());
    CHECK(f.done(c.request_protection(true)).lock.blocked());
    CHECK(!d.running && d.starts == 0);
    const auto online = f.done(c.request_core(true));
    CHECK(online.lock.online() && online.lock.tun_luid == 0 && online.protection && !online.tun);
    CHECK(d.handshake.permits.size() == 8 && verified_links(d.handshake).ok());
    CHECK(std::ranges::count(d.handshake.permits, Match::control, &Permit::match) == 5);
    CHECK(d.launch().yaml.find("DIRECT") == std::string::npos);
    CHECK(d.launch().yaml.find("FC-DNS") != std::string::npos);
    {
        std::lock_guard guard(d.mutex);
        CHECK(d.probe.starts_with("/proxies/%E5%87%BA%E5%8F%A3%20%2F%20A/delay?url=https%3A%2F%2F"));
        CHECK(d.probe.find("%3Fa%3Db%26x%3Dy") != std::string::npos);
    }
    const auto snapshot = f.manager->snapshot();
    CHECK(snapshot.delay_ms == 45u && snapshot.generation == online.lock.generation);
    auto current = f.done(c.request_tun(true));
    CHECK(current.tun && current.lock.online() && current.lock.tun_luid == 1002);
    CHECK(d.launch().yaml.find("strict-route: true") != std::string::npos);
    CHECK(f.done(c.request_hotspot(true)).sharing());
    const auto refused = f.done(c.request_reload_core(), net::Error::invalid_request);
    CHECK(refused.sharing() && refused.lock.online() && refused.tun == current.tun);
    f.done(c.request_protection(false), net::Error::stop_hotspot_first);
    current = f.done(c.request_restart_core());
    CHECK(!current.sharing() && current.tun && current.lock.online());
    CHECK(current.hotspot.session.stopped_confirmed && current.lock.tun_luid == 1002);
    CHECK(f.done(c.request_hotspot(true)).sharing());
    current = f.done(c.request_tun(false));
    CHECK(!current.tun && !current.sharing() && current.lock.online() && d.running);
    current = f.done(c.request_protection(false));
    CHECK(current.lock.phase == Phase::off && !current.protection && d.local_only);
    CHECK(d.handshake.permits.size() == 5 && verified_links(d.handshake).ok());
    CHECK(d.running && !f.manager->snapshot().protection && !d.firewall.base);
    CHECK(f.done(c.request_protection(true)).lock.online());
    CHECK(f.done(c.request_core(false)).lock.blocked());
    CHECK(d.firewall.base && !d.running);
    f.done(c.request_protection(false));
    CHECK(!d.firewall.base && !d.running);
}

void failures() {
    {
        Fixture f;
        CHECK(f.manager->stage(settings()).ok());
        f.data.first_connect_timeout = true;
        f.done(f.controller.request_core(true));
        CHECK(f.manager->snapshot().phase == P::running && f.data.starts == 1);
        const auto live = f.manager->snapshot();
        CHECK(f.manager->stage(settings()).ok());
        f.data.get_error = E::timeout;
        wait_for([&] { return f.manager->snapshot().phase == P::failed; });
        CHECK(f.manager->snapshot().result.error == E::timeout);
        const auto failed = f.manager->snapshot();
        CHECK(failed.last_fault.instance == live.instance && failed.last_fault.applied == live.applied);
        CHECK(!failed.applied && failed.staged != live.applied && failed.last_fault.error == E::timeout);
        CHECK(!failed.last_fault.was_tun && !failed.last_fault.tunnel_lost);
    }
    for (const auto error : {E::controller_auth, E::controller_identity, E::controller_http,
                             E::invalid_response, E::controller_unavailable}) {
        Fixture f;
        CHECK(f.manager->stage(settings()).ok());
        f.data.get_error = error;
        f.done(f.controller.request_core(true), net::Error::runtime_failed);
        auto s = f.manager->snapshot();
        CHECK(s.phase == P::failed && s.result.error == (error == E::controller_unavailable ? E::timeout : error));
        CHECK(!s.last_fault.instance && s.last_fault.error == E::none);
        CHECK(!f.data.running && f.data.stops == 1 && !f.data.firewall.base);
    }
    for (const auto* version : {"{}", "{", "{\"meta\":false,\"version\":\"fake\"}",
        "{\"meta\":true,\"version\":\"bad\",\"meta\":true}", "{\"meta\":true,\"version\":1}"}) {
        Fixture f;
        CHECK(f.manager->stage(settings()).ok());
        f.data.version = version;
        f.done(f.controller.request_core(true), net::Error::runtime_failed);
        CHECK(f.manager->snapshot().result.error == E::invalid_response);
    }
    Fixture f;
    auto& d = f.data;
    auto& c = f.controller;
    CHECK(f.manager->stage(settings()).ok());
    d.wrong_token = true;
    f.done(c.request_core(true), net::Error::runtime_failed);
    CHECK(f.manager->snapshot().result.error == E::entropy && d.starts == 0);
    d.wrong_token = false;
    d.throw_start = true;
    f.done(c.request_core(true), net::Error::runtime_failed);
    CHECK(f.manager->snapshot().result.error == E::internal && d.stops == 1);
    d.throw_start = false;
    d.start_error = E::stdin_failed;
    f.done(c.request_core(true), net::Error::runtime_failed);
    CHECK(f.manager->snapshot().result.error == E::stdin_failed && d.stops == 2);
    d.start_error = E::none;
    d.wrong_port = true;
    f.done(c.request_core(true), net::Error::runtime_failed);
    CHECK(f.manager->snapshot().result.error == E::config_mismatch);
    d.wrong_port = false;
    d.no_adapter = true;
    f.done(c.request_tun(true), net::Error::runtime_failed);
    CHECK(f.manager->snapshot().result.error == E::tunnel_unavailable);
    CHECK(!f.manager->snapshot().last_fault.instance);
    d.no_adapter = false;
    f.done(c.request_tun(true));
    d.fail_stop = true;
    f.done(c.request_core(false), net::Error::runtime_failed);
    CHECK(f.manager->snapshot().phase == P::cleanup_required && !f.manager->snapshot().tun_known);
    CHECK(!f.manager->snapshot().last_fault.instance);
    const auto starts = d.starts.load();
    f.done(c.request_core(true), net::Error::tun_unknown);
    CHECK(d.starts == starts && d.running);
    d.fail_stop = false;
    f.done(c.request_core(false));
    CHECK(!d.running && f.manager->snapshot().phase == P::stopped);
}

void health_timings() {
    static std::atomic<int> startups{};
    static std::atomic<bool> failed_check{}, expired_in_inspect{}, invalid{};
    core::health::set_sink([](const core::health::Report& report) noexcept {
        bool version = false, configs = false, final_adapter = false;
        if (!report.count || report.dropped || report.budget_us <= 0) invalid = true;
        for (std::size_t i = 0; i < report.count; ++i) {
            const auto& step = report.steps[i];
            if (step.start_us < 0 || step.end_us < step.start_us || step.end_us > report.elapsed_us)
                invalid = true;
            if (step.name == "version.get") version = true;
            if (step.name == "configs.get") configs = true;
            if (step.name == "adapter.final") final_adapter = true;
            if (report.phase == "monitor" && report.error == E::timeout &&
                step.name == "inspect" && step.start_us < report.budget_us && step.end_us > report.budget_us)
                expired_in_inspect = true;
        }
        if (report.phase == "startup" && report.error == E::none && version && configs && final_adapter)
            ++startups;
        if (report.phase == "monitor" && report.error == E::config_mismatch && version && configs && !final_adapter)
            failed_check = true;
    });
    {
        Fixture f;
        CHECK(f.manager->stage(settings()).ok());
        f.done(f.controller.request_core(true));
        f.data.wrong_port = true;
        wait_for([&] { return f.manager->snapshot().phase == P::failed; });
        CHECK(f.manager->snapshot().result.error == E::config_mismatch);
    }
    // Reproduce the WSM failure with a local fake: checking ports consumes
    // the deadline before the controller can receive even the first GET.
    {
        auto opt = options();
        Fixture f(opt);
        CHECK(f.manager->stage(settings()).ok());
        f.done(f.controller.request_core(true));
        f.data.next_inspect_ms = static_cast<int>(opt.request.count()) + 10;
        wait_for([&] { return f.manager->snapshot().phase == P::failed; });
        CHECK(f.manager->snapshot().result.error == E::timeout);
        CHECK(f.data.gets_before_delay >= 0 && f.data.gets == f.data.gets_before_delay.load());
    }
    core::health::set_sink(nullptr);
    CHECK(startups == 2 && failed_check && expired_in_inspect && !invalid);
    Fixture quiet;
    CHECK(quiet.manager->stage(settings()).ok());
    quiet.done(quiet.controller.request_core(true));
    CHECK(startups == 2);
}

void watchdog() {
    for (const auto error : {E::process_exited, E::controller_identity, E::tunnel_changed,
                             E::config_mismatch, E::probe_failed, E::route_changed, E::protection_failed}) {
        Fixture f;
        auto& d = f.data;
        auto& c = f.controller;
        CHECK(f.manager->stage(settings()).ok());
        CHECK(f.done(c.request_tun(true)).tun);
        CHECK(f.done(c.request_protection(true)).lock.online());
        if (error == E::probe_failed || error == E::process_exited)
            CHECK(f.done(c.request_hotspot(true)).sharing());
        const auto live = f.manager->snapshot();
        switch (error) {
        case E::process_exited: d.running = false; break;
        case E::controller_identity: d.pid_reused = true; break;
        case E::tunnel_changed: d.moved = true; break;
        case E::config_mismatch: d.wrong_port = true; break;
        case E::probe_failed: d.bad_delay = true; break;
        case E::route_changed: d.lost_route = true; break;
        default: d.trip = true; break; // Race with an outstanding positive response.
        }
        wait_for([&] { return f.manager->snapshot().phase == P::failed; });
        const auto failed = f.manager->snapshot();
        CHECK(failed.result.error == error && failed.tun_known && !failed.tun);
        CHECK(failed.last_fault.instance == live.instance && failed.last_fault.applied == live.applied);
        CHECK(failed.last_fault.was_tun && failed.last_fault.error == error);
        CHECK(failed.last_fault.tunnel_lost == (error == E::tunnel_changed || error == E::route_changed));
        if (error == E::process_exited) CHECK(failed.exit_code == 77u);
        CHECK(!d.running && d.violations == 0 && d.stops == 2);
        CHECK(d.lock->snapshot().blocked() && !d.lock->snapshot().hotspot_reserved);
        CHECK(d.firewall.read().permits.empty() && d.firewall.base);
        d.bad_delay = d.wrong_port = d.moved = d.lost_route = d.trip = d.pid_reused = false;
        CHECK(f.done(c.request_refresh()).lock.blocked());
        CHECK(d.starts == 2 && !d.running);
        CHECK(f.manager->snapshot().last_fault.instance == live.instance);
        CHECK(f.done(c.request_tun(true), net::Error::runtime_failed).lock.blocked());
        CHECK(d.starts == 2 && f.done(c.request_core(true)).lock.online());
        CHECK(d.starts == 3 && !f.manager->snapshot().tun);
        CHECK(!f.manager->snapshot().last_fault.instance);
        CHECK(f.done(c.request_core(false)).lock.blocked());
    }
}

void rejection() {
    for (auto path : {L"mihomo.exe", LR"(\\host\dir\mihomo.exe)", LR"(D:\..\mihomo.exe)",
                      LR"(C:\Core\not-mihomo.exe)", LR"(C:\Core\mihomo.exe -f test)"}) {
        auto opt = options();
        opt.executable = path;
        Fixture f(opt);
        CHECK(f.manager->stage(settings()).error == E::invalid_path);
        CHECK(f.data.starts == 0 && !f.data.firewall.base);
    }
    auto opt = options();
    opt.controller_port = 7890;
    Fixture collision(opt);
    CHECK(collision.manager->stage(settings()).error == E::invalid_options);
    for (auto url : {"", "http://probe.invalid", "https://host@target", "https://test/\r\n#x"}) {
        opt = options();
        opt.probe_url = url;
        Fixture f(opt);
        CHECK(f.manager->stage(settings()).ok());
        f.done(f.controller.request_protection(true));
        CHECK(f.done(f.controller.request_core(true), net::Error::runtime_failed).lock.blocked());
        CHECK(f.manager->snapshot().result.error == E::invalid_options && !f.data.starts);
    }
    Fixture f;
    auto& d = f.data;
    auto& c = f.controller;
    auto missing = settings();
    missing.authorized.clear();
    CHECK(f.manager->stage(missing).ok());
    CHECK(f.done(c.request_protection(true)).lock.blocked());
    CHECK(f.done(c.request_core(true), net::Error::runtime_failed).lock.blocked());
    CHECK(!d.starts && d.firewall.installs == 0);
    CHECK(f.manager->stage(settings()).ok());
    d.firewall.fail_install = true;
    CHECK(f.done(c.request_core(true), net::Error::runtime_failed).lock.blocked());
    CHECK(!d.starts && d.firewall.read().permits.empty());
    d.firewall.fail_install = false;
    d.bad_delay = true;
    CHECK(f.done(c.request_core(true), net::Error::runtime_failed).lock.blocked());
    CHECK(!d.running && d.starts == 1 && d.stops == 1);
    d.bad_delay = false;
    CHECK(f.done(c.request_core(true)).lock.online());
    d.get_error = E::controller_auth;
    CHECK(f.done(c.request_protection(false), net::Error::runtime_failed).lock.blocked());
    CHECK(d.local_only && d.firewall.removals == 0 && !d.running);
}

void cancellation() {
    auto opt = options();
    opt.startup = 2s;
    Fixture f(opt);
    CHECK(f.manager->stage(settings()).ok());
    f.data.retries = 500;
    CHECK(f.controller.request_core(true) == net::Error::none);
    wait_for([&] { return f.data.gets.load() > 0; });
    CHECK(f.manager->snapshot().phase == P::starting);
    CHECK(f.controller.request_restart_core() == net::Error::busy);
    f.done(f.controller.request_core(false));
    CHECK(!f.data.running && f.data.stops == 1 && f.data.starts == 1);
    CHECK(f.manager->snapshot().phase == P::stopped);
}

namespace update = fc::core::update;
struct Catalog final : update::Catalog {
    std::atomic<int> selection{};
    update::Result<update::Installed> selected() const override {
        switch (selection.load()) {
        case 1: return {{}, {"v1.0.0", std::string(64, 'a'), local_a}};
        case 2: return {{}, {"v1.1.0", std::string(64, 'b'), local_b}};
        default: return {{update::Error::not_installed}};
        }
    }
};

void managed_switch() {
    auto catalog = std::make_shared<Catalog>();
    auto opts = options();
    opts.catalog = catalog;
    Fixture ambiguous(opts);
    CHECK(ambiguous.manager->stage(settings()).error == E::invalid_options);
    opts.executable.clear();
    Fixture f(opts);
    auto& c = f.controller;
    auto& d = f.data;
    CHECK(f.manager->stage(settings()).ok());
    f.done(c.request_core(true), net::Error::runtime_failed);
    CHECK(!d.starts && f.manager->snapshot().result.error == E::image_missing);
    catalog->selection = 1;
    f.done(c.request_core(true));
    CHECK(f.manager->snapshot().managed_version == "v1.0.0");
    const auto first = d.launch();
    CHECK(first.executable == LR"(C:\Core\mihomo-A.exe)" && first.expected_sha256 == std::string(64, 'a'));
    catalog->selection = 2;
    CHECK(f.done(c.request_refresh()).core_running == true && d.starts == 1 && !d.stops);
    CHECK(f.done(c.request_protection(true)).lock.online());
    CHECK(d.launch().executable == first.executable && d.firewall.read().core_path == first.executable);
    CHECK(f.done(c.request_tun(true)).tun);
    CHECK(f.done(c.request_hotspot(true)).sharing());
    CHECK(d.launch().executable == first.executable && f.manager->snapshot().managed_version == "v1.0.0");
    d.tampered = true;
    const int stops = d.stops;
    auto refused = f.done(c.request_restart_core(), net::Error::runtime_failed);
    CHECK(refused.sharing() && refused.lock.online() && d.stops == stops && d.running);
    CHECK(f.manager->snapshot().result.error == E::image_mismatch);
    d.tampered = false;
    const auto after = f.done(c.request_restart_core());
    CHECK(!after.sharing() && after.tun && after.lock.online());
    CHECK(f.manager->snapshot().managed_version == "v1.1.0");
    CHECK(d.launch().expected_sha256 == std::string(64, 'b'));
    CHECK(d.firewall.read().core_path == LR"(C:\Core\mihomo-B.exe)");
    catalog->selection = 1;
    CHECK(f.done(c.request_protection(false)).lock.phase == Phase::off);
    CHECK(d.handshake.core_path == LR"(C:\Core\mihomo-B.exe)");
    f.done(c.request_core(false));
    f.done(c.request_protection(true));
    d.wrong_version = true;
    CHECK(f.done(c.request_core(true), net::Error::runtime_failed).lock.blocked());
    CHECK(!d.running && f.manager->snapshot().result.error == E::image_mismatch);
}

void service_image_binding() {
    auto catalog = std::make_shared<Catalog>();
    catalog->selection = 1;
    auto opt = options();
    opt.executable.clear();
    opt.catalog = catalog;
    Fixture f(opt);
    auto& c = f.controller;
    auto& d = f.data;
    CHECK(f.manager->stage(settings()).ok());
    d.tun_copy = TunCopy::ready;
    f.done(c.request_core(true));
    CHECK(d.launch().executable == local_a && !d.resolutions && !d.service_pins);
    const auto original = f.manager->snapshot().instance;
    for (auto failure : {TunCopy::absent, TunCopy::invalid_path, TunCopy::bad_hash, TunCopy::null_pin}) {
        d.tun_copy = failure;
        const auto refused = f.done(c.request_tun(true), net::Error::runtime_failed);
        CHECK(!refused.tun && !refused.protection && refused.lock.phase == Phase::off);
        CHECK(d.starts == 1 && !d.stops && d.running && !d.pins);
        const auto current = f.manager->snapshot();
        CHECK(current.instance == original && current.result.error ==
              (failure == TunCopy::absent ? E::image_missing :
               failure == TunCopy::invalid_path ? E::invalid_path : E::image_mismatch));
    }
    CHECK(d.service_pins == 2 && d.resolutions == 4);
    d.tun_copy = TunCopy::ready;
    CHECK(f.done(c.request_tun(true)).tun);
    CHECK(d.launch().executable == service_a && d.service_pins == 3 && !d.pins);
    catalog->selection = 2; // An available desktop update does not upgrade the live session.
    d.tun_copy = TunCopy::bad_hash;
    const auto unarmed = f.done(c.request_protection(true), net::Error::invalid_request);
    CHECK(!unarmed.protection && unarmed.lock.phase == Phase::off && !d.firewall.base);
    CHECK(d.running && d.starts == 2 && d.stops == 1 && !d.pins);
    d.tun_copy = TunCopy::ready;
    CHECK(f.done(c.request_protection(true)).lock.online());
    CHECK(d.launch().executable == service_a && d.handshake.core_path == service_a);
    CHECK(d.firewall.read().core_path == service_a && d.launch().expected_sha256 == std::string(64, 'a'));
    d.tun_copy = TunCopy::bad_hash;
    const auto kept = f.done(c.request_restart_core(), net::Error::runtime_failed);
    CHECK(kept.tun && kept.lock.online() && d.running && d.starts == 3 && d.stops == 2);
    CHECK(d.firewall.read().core_path == service_a && !d.pins);
    d.tun_copy = TunCopy::ready;
    CHECK(f.done(c.request_restart_core()).lock.online());
    CHECK(d.launch().executable == service_b && d.firewall.read().core_path == service_b);
    CHECK(f.manager->snapshot().managed_version == "v1.1.0");
    catalog->selection = 1;
    CHECK(f.done(c.request_protection(false)).lock.phase == Phase::off);
    CHECK(d.local_only && d.handshake.core_path == service_b && d.launch().executable == service_b);
    CHECK(!f.done(c.request_tun(false)).tun);
    CHECK(d.launch().executable == local_b && !d.pins);
    CHECK(f.done(c.request_tun(true)).tun && d.launch().executable == service_b);
    CHECK(f.done(c.request_restart_core()).tun && d.launch().executable == service_a);
    CHECK(f.manager->snapshot().managed_version == "v1.0.0");
    f.done(c.request_core(false));

    // A fixed executable cannot authenticate a second file without a catalog.
    Fixture fixed;
    fixed.data.tun_copy = TunCopy::ready;
    CHECK(fixed.manager->stage(settings()).ok());
    fixed.done(fixed.controller.request_tun(true), net::Error::runtime_failed);
    CHECK(!fixed.data.starts && !fixed.data.service_pins);
    CHECK(fixed.manager->snapshot().result.error == E::image_mismatch);
}

void destruction() {
    Data d;
    {
        auto manager = std::make_shared<core::Manager>(options(), d.lock, std::make_unique<Script>(d));
        CHECK(manager->stage(settings()).ok());
        net::Controller c(d.lock, manager, [](auto, auto) { return std::unique_ptr<hs::Service>{}; });
        CHECK(c.request_protection(true) == net::Error::none);
        wait_for([&] { return c.snapshot().ready(); });
        CHECK(c.request_core(true) == net::Error::none);
        wait_for([&] { return c.snapshot().ready(); });
        CHECK(c.snapshot().lock.online() && d.running);
    }
    CHECK(!d.running && d.starts == 1 && d.stops == 1 && !d.violations);
    CHECK(d.lock->snapshot().blocked() && d.firewall.removals == 0);
}

void host_facade() {
    Data d;
    // The facade creates its own NetworkLock. The script only observes the
    // same unarmed fake firewall in this ordinary-mode smoke test.
    CHECK(d.lock->inspect().phase == Phase::off);
    core::Host host(options(), std::make_unique<Simulated>(d.firewall), std::make_unique<Script>(d),
        [](auto, auto) { return std::unique_ptr<hs::Service>{}; });
    CHECK(host.stage(settings()).ok() && !d.starts);
    CHECK(host.network().request_core(true) == net::Error::none);
    wait_for([&] { return host.network().snapshot().ready(); });
    CHECK(host.snapshot().phase == P::running && d.starts == 1);
    CHECK(host.network().request_core(false) == net::Error::none);
    wait_for([&] { return host.network().snapshot().ready(); });
    CHECK(host.snapshot().phase == P::stopped && d.stops == 1 && !d.violations);
}

void metrics_lifecycle() {
    {
        auto disabled = options();
        disabled.collect_metrics = false;
        Fixture f(disabled);
        f.data.sampling = true;
        CHECK(f.manager->stage(settings()).ok());
        f.done(f.controller.request_core(true));
        f.done(f.controller.request_core(false));
        CHECK(!f.data.samples && !f.manager->snapshot().metrics && !f.manager->snapshot().working_set);
    }
    Fixture f;
    auto& d = f.data;
    d.sampling = true;
    CHECK(f.manager->stage(settings()).ok());
    CHECK(!f.manager->snapshot().metrics && !d.samples);
    f.done(f.controller.request_core(true));
    wait_for([&] { return f.manager->snapshot().metrics.has_value(); });
    const auto first = f.manager->snapshot();
    CHECK(first.working_set == 123456789ULL && first.metrics->upload_total == 65537 &&
          first.metrics->download_total == 12345 && first.metrics->connections == 1);
    CHECK(f.manager->stage(settings()).ok());
    CHECK(f.manager->snapshot().metrics->sampled_at == first.metrics->sampled_at && d.samples == 1);
    const auto checks_before = d.inspections.load();
    d.malformed_sample = true;
    wait_for([&] { return !f.manager->snapshot().metrics; });
    const auto failed = f.manager->snapshot();
    CHECK(failed.working_set == first.working_set && failed.phase == P::running && failed.result.ok());
    CHECK(d.inspections > checks_before && !d.stops && !d.probes);
    d.malformed_sample = false;
    d.no_memory = true;
    wait_for([&] { return f.manager->snapshot().metrics.has_value(); });
    const auto recovered = f.manager->snapshot();
    CHECK(!recovered.working_set && recovered.metrics->sampled_at > first.metrics->sampled_at);
    d.throw_sample = true;
    d.no_memory = false;
    f.done(f.controller.request_restart_core());
    wait_for([&] { return f.manager->snapshot().working_set.has_value(); });
    const auto restarted = f.manager->snapshot();
    CHECK(restarted.instance != first.instance && !restarted.metrics && restarted.phase == P::running);
    d.throw_sample = false;
    wait_for([&] { return d.reading.load(); });
    f.done(f.controller.request_core(false));
    const auto stopped = f.manager->snapshot();
    CHECK(!stopped.metrics && !stopped.working_set && !d.reading && !d.violations);
}

void trace_lifecycle() {
    auto opt = options();
    opt.trace_enabled = std::make_shared<std::atomic_bool>(false);
    Fixture f(opt);
    f.data.sampling = true;
    CHECK(f.manager->stage(settings()).ok());
    f.done(f.controller.request_core(true));
    wait_for([&] { return f.manager->snapshot().metrics.has_value(); });
    CHECK(!f.manager->snapshot().trace);
    *opt.trace_enabled = true;
    wait_for([&] { return bool(f.manager->snapshot().trace); });
    const auto first = f.manager->snapshot();
    CHECK(first.trace->valid && !first.trace->truncated && first.trace->rows.size() == 1);
    CHECK(first.trace->rows[0].source_port == 53201 && first.trace->applied == first.applied);
    CHECK(first.trace->instance == first.instance && first.metrics->connections == 1);
    *opt.trace_enabled = false;
    CHECK(!f.manager->snapshot().trace);
    f.data.malformed_sample = true;
    *opt.trace_enabled = true;
    wait_for([&] { auto s = f.manager->snapshot(); return s.trace && !s.trace->valid; });
    CHECK(f.manager->snapshot().trace->rows.empty());
    f.data.malformed_sample = false;
    f.done(f.controller.request_restart_core());
    wait_for([&] { auto s = f.manager->snapshot(); return s.trace && s.trace->valid; });
    const auto restarted = f.manager->snapshot();
    CHECK(restarted.trace->instance == restarted.instance && restarted.instance != first.instance);
    f.done(f.controller.request_core(false));
    CHECK(!f.manager->snapshot().trace && !f.data.reading && !f.data.violations);
}

void log_lifecycle() {
    auto opt = options();
    opt.logs = std::make_shared<core::LogInbox>();
    opt.collect_metrics = false;
    Fixture f(opt);
    auto& d = f.data;
    CHECK(f.manager->stage(settings()).ok());
    CHECK(!d.subscriptions && opt.logs->take().empty());
    f.done(f.controller.request_core(true));
    wait_for([&] { return d.subscriptions >= 1; });
    CHECK(d.following && d.subscriptions == 1 && opt.logs->take().size() == 1);
    CHECK(f.manager->stage(settings()).ok());
    CHECK(d.subscriptions == 1 && opt.logs->take().empty());
    f.done(f.controller.request_restart_core());
    wait_for([&] { return d.subscriptions >= 2; });
    CHECK(d.following && d.subscriptions == 2 && opt.logs->take().size() == 1);
    f.done(f.controller.request_core(false));
    CHECK(!d.following && d.stops == 2 && !d.violations && opt.logs->take().empty());
}

void preflight_and_consent() {
    {
        Fixture loop;
        auto s = settings();
        s.profile.nodes.front().server = s.nodes["one"].server = "127.0.0.1";
        s.profile.nodes.front().port = s.nodes["one"].port = 7890;
        CHECK(loop.manager->stage(s).ok());
        loop.done(loop.controller.request_core(true), net::Error::runtime_failed);
        CHECK(loop.manager->snapshot().preflight->report.findings.front().issue == cf::Issue::proxy_loop);
        CHECK(!loop.data.starts && !loop.data.secrets);
    }
    Fixture f;
    auto& c = f.controller;
    auto& d = f.data;
    const auto rejected = net::Error::runtime_failed;
    f.done(c.request_diagnose(false, false), net::Error::invalid_request);
    CHECK(f.manager->stage(settings()).ok());
    CHECK(d.inspections == 0);
    d.scenario = Scenario::port;
    f.done(c.request_diagnose(false, false));
    const auto diagnosed = f.manager->snapshot();
    const auto& blocked = diagnosed.preflight;
    CHECK(blocked && blocked->report.decision == cf::Decision::block);
    CHECK(blocked->diagnostic && blocked->sampled > 0 && blocked->settings_revision == diagnosed.staged);
    CHECK(!diagnosed.observed && !diagnosed.observed_context.sampled);
    CHECK(blocked->report.suggested_mixed == 7891 && blocked->report.findings[0].binding.pid == 44);
    CHECK(d.lock->snapshot().phase == Phase::unchecked && !d.starts && !d.gets && !d.secrets && !d.polls);
    f.done(c.request_core(true, blocked->id), rejected);
    const auto automatic = f.manager->snapshot();
    CHECK(automatic.result.error == E::conflict && !d.starts && !d.stops && !d.secrets);
    CHECK(automatic.preflight && automatic.preflight->id != blocked->id &&
          !automatic.preflight->diagnostic && automatic.preflight->sampled > 0);
    d.scenario = Scenario::exception;
    f.done(c.request_core(true), rejected);
    CHECK(f.manager->snapshot().result.error == E::conflict && !d.starts);
    d.scenario = Scenario::proxy;
    f.done(c.request_core(true), rejected);
    CHECK(f.manager->snapshot().result.error == E::confirmation_required);
    const auto initial = *f.manager->snapshot().preflight;
    CHECK(initial.report.decision == cf::Decision::confirm && initial.report.findings[0].binding.pid == 42);
    d.scenario = Scenario::different_owner;
    f.done(c.request_core(true, initial.id), rejected);
    const auto next = *f.manager->snapshot().preflight;
    CHECK(next.id != initial.id && next.report.findings[0].binding.pid == 45);
    CHECK(f.manager->stage(settings()).ok());
    f.done(c.request_core(true, next.id), rejected);
    CHECK(f.manager->snapshot().preflight->settings_revision == 2);
    f.done(c.request_diagnose(true, false));
    const auto other_target = *f.manager->snapshot().preflight;
    f.done(c.request_core(true, other_target.id), rejected);
    CHECK(!d.starts && !d.secrets);
    const auto valid = *f.manager->snapshot().preflight;
    f.done(c.request_core(true, valid.id));
    const auto started = f.manager->snapshot();
    CHECK(d.starts == 1 && !started.preflight && started.observed && started.observed->decision == cf::Decision::warn);
    const auto& live = started.observed_context;
    CHECK(live.sampled > 0 && live.instance == started.instance && live.settings_revision == valid.settings_revision);
    CHECK(live.target.running && !live.target.after_stop && live.target.own_pid == started.pid);
    d.scenario = Scenario::clear;
    wait_for([&] { return f.manager->snapshot().observed->decision == cf::Decision::clear; });
    d.scenario = Scenario::proxy;
    wait_for([&] { return f.manager->snapshot().observed->decision == cf::Decision::warn; });
    const auto health = f.manager->snapshot().observed_context;
    CHECK(health.sampled > 0 && health.instance == started.instance &&
          health.settings_revision == started.applied && health.target == live.target);
    CHECK(d.running && !d.stops);
    f.done(c.request_core(false));
    const auto stopped = f.manager->snapshot().observed_context;
    CHECK(stopped.sampled > 0 && stopped.instance == started.instance && stopped.settings_revision == started.applied);
    CHECK(stopped.target.after_stop && !stopped.target.running && !stopped.target.own_pid);
    f.done(c.request_core(true, valid.id), rejected);
    const auto refused = f.manager->snapshot();
    CHECK(d.starts == 1 && refused.result.error == E::confirmation_required);
    // The rejected attempt did not create a new session or resample the old stop report.
    const auto& prior = refused.observed_context;
    CHECK(refused.observed && prior.target == stopped.target && prior.sampled == stopped.sampled &&
          prior.instance == stopped.instance && prior.settings_revision == stopped.settings_revision);
}

void conflict_lifecycle() {
    Fixture f;
    auto& c = f.controller;
    auto& d = f.data;
    CHECK(f.manager->stage(settings()).ok());
    // A competing listener that arrives after a clean preflight cannot pass startup.
    d.scenario = Scenario::stolen;
    f.done(c.request_core(true), net::Error::runtime_failed);
    const auto failed = f.manager->snapshot();
    CHECK(failed.result.error == E::conflict && d.starts == 1 && d.stops == 1);
    CHECK(!failed.last_fault.instance);
    CHECK(failed.observed && failed.observed->decision == cf::Decision::block && !failed.applied);
    CHECK(failed.observed_context.sampled > 0 && failed.observed_context.target.running &&
          failed.observed_context.instance == failed.instance && failed.observed_context.settings_revision == failed.staged);
    d.scenario = Scenario::stale;
    d.listener_delay = 2;
    f.done(c.request_tun(true));
    CHECK(d.listener_delay == 0 && f.manager->snapshot().observed->decision == cf::Decision::clear);
    CHECK(f.done(c.request_hotspot(true)).sharing());
    const auto old = f.manager->snapshot().instance;
    d.scenario = Scenario::proxy;
    auto refused = f.done(c.request_restart_core(), net::Error::runtime_failed);
    CHECK(refused.sharing() && d.starts == 2 && d.stops == 1);
    CHECK(f.manager->snapshot().instance == old && f.manager->snapshot().result.error == E::confirmation_required);
    const auto valid = *f.manager->snapshot().preflight;
    auto current = f.done(c.request_restart_core(valid.id));
    CHECK(!current.sharing() && current.tun && d.starts == 3 && d.stops == 2);
    d.scenario = Scenario::stale;
    f.done(c.request_core(false));
    const auto stopped = f.manager->snapshot();
    CHECK(stopped.phase == P::stopped && stopped.observed->decision == cf::Decision::warn);
    CHECK(stopped.observed->findings.front().issue == cf::Issue::proxy_stale);
    CHECK(d.stops == 3 && !d.running);
    d.scenario = Scenario::clear;
    f.done(c.request_tun(true));
    d.scenario = Scenario::missing_route;
    wait_for([&] { return f.manager->snapshot().phase == P::failed; });
    CHECK(!d.running && d.stops == 4 && !d.firewall.base);
    CHECK(f.manager->snapshot().observed->findings.front().issue == cf::Issue::own_tun_missing);
    const auto fault = f.manager->snapshot().last_fault;
    CHECK(fault.instance && fault.was_tun && fault.tunnel_lost && fault.error == E::conflict);
}

void change_barriers() {
    Fixture f;
    auto& c = f.controller;
    auto& d = f.data;
    CHECK(f.manager->stage(settings()).ok());
    d.scenario = Scenario::proxy;
    f.done(c.request_diagnose(true, false));
    const auto early = *f.manager->snapshot().preflight;
    d.change_at_launch = true;
    f.done(c.request_tun(true, early.id), net::Error::runtime_failed);
    const auto race = f.manager->snapshot();
    CHECK(race.result.error == E::confirmation_required && d.starts == 1 && d.stops == 1 && !d.running);
    CHECK(race.preflight->id != early.id && race.preflight->report.findings[0].binding.pid == 45);
    CHECK(f.done(c.request_tun(true, race.preflight->id)).tun);
    CHECK(f.done(c.request_hotspot(true)).sharing());
    auto off = f.done(c.request_tun(false), net::Error::runtime_failed);
    CHECK(off.sharing() && off.tun && d.running && d.stops == 1);
    const auto approved = f.manager->snapshot().preflight->id;
    CHECK(!f.done(c.request_tun(false, approved)).tun);
    d.scenario = Scenario::clear;
    CHECK(f.done(c.request_tun(true)).tun);
    CHECK(f.done(c.request_protection(true)).lock.online());
    CHECK(f.done(c.request_hotspot(true)).sharing());
    const auto stops = d.stops.load();
    auto invalid = settings();
    invalid.authorized.clear();
    CHECK(f.manager->stage(invalid).ok());
    const auto kept = f.done(c.request_restart_core(), net::Error::runtime_failed);
    CHECK(kept.sharing() && kept.lock.online() && d.stops == stops);
    CHECK(f.manager->snapshot().result.error == E::invalid_profile);
    f.done(c.request_hotspot(false));
    d.scenario = Scenario::ordinary_proxy;
    const auto waiting = f.done(c.request_protection(false), net::Error::runtime_failed);
    CHECK(waiting.lock.online() && waiting.tun && d.stops == stops && d.running);
    const auto normal = f.manager->snapshot();
    CHECK(normal.preflight->settings_revision == normal.applied && normal.staged != normal.applied);
    CHECK(!normal.preflight->target.protection && normal.observed_context.target.protection);
    CHECK(normal.observed_context.settings_revision == normal.applied && normal.observed_context.instance == normal.instance);
    const auto unlocked = f.done(c.request_protection(false, normal.preflight->id));
    CHECK(unlocked.lock.phase == Phase::off && unlocked.tun && d.running && d.stops == stops + 1);
    f.done(c.request_core(false));
    const auto stopped = f.manager->snapshot().observed_context;
    CHECK(stopped.target.after_stop && stopped.instance == unlocked.tun->instance &&
          stopped.settings_revision == normal.applied && stopped.settings_revision != normal.staged);
}

void strict_conflicts() {
    for (const auto fault : {Scenario::vpn, Scenario::stolen, Scenario::strict_unknown, Scenario::proxy}) {
        Fixture f;
        auto& c = f.controller;
        auto& d = f.data;
        CHECK(f.manager->stage(settings()).ok());
        d.scenario = Scenario::strict_unknown;
        f.done(c.request_diagnose(false, false));
        const auto normal = *f.manager->snapshot().preflight;
        CHECK(normal.report.decision == cf::Decision::confirm);
        CHECK(f.done(c.request_protection(true)).lock.blocked());
        CHECK(f.done(c.request_core(true, normal.id), net::Error::runtime_failed).lock.blocked());
        const auto strict = *f.manager->snapshot().preflight;
        CHECK(strict.target.protection && strict.report.decision == cf::Decision::block);
        CHECK(f.done(c.request_core(true, strict.id), net::Error::runtime_failed).lock.blocked());
        CHECK(!d.starts && !d.stops && !d.probes);
        d.scenario = Scenario::clear;
        CHECK(f.done(c.request_core(true)).lock.online());
        d.listener_delay = 1;
        CHECK(f.done(c.request_tun(true)).lock.online());
        CHECK(f.done(c.request_hotspot(true)).sharing());
        const auto active = f.manager->snapshot();
        d.scenario = fault;
        wait_for([&] { return f.manager->snapshot().phase == P::failed; });
        const auto failed = f.manager->snapshot();
        CHECK(failed.result.error == E::conflict && failed.observed->decision == cf::Decision::block);
        CHECK(failed.last_fault.instance == active.instance && failed.last_fault.was_tun &&
              !failed.last_fault.tunnel_lost && failed.last_fault.error == E::conflict);
        const auto& context = failed.observed_context;
        CHECK(context.sampled > 0 && context.instance == active.instance && context.settings_revision == active.applied);
        CHECK(active.tun && context.target.running && !context.target.after_stop && context.target.protection && context.target.tun &&
              context.target.own_tun_luid == active.tun->luid && context.target.own_pid == active.pid);
        CHECK(!d.running && d.stops == 2 && d.starts == 2 && !d.violations);
        CHECK(d.lock->snapshot().blocked() && !d.lock->snapshot().hotspot_reserved);
        CHECK(d.firewall.read().permits.empty() && d.firewall.base && !d.firewall.removals);
        CHECK(f.done(c.request_refresh()).hotspot.session.stopped_confirmed);
        CHECK(d.starts == 2);
    }
}

void failed_ap_initialization() {
    Fixture f;
    f.fail_ap_init = true;
    auto& c = f.controller;
    CHECK(f.manager->stage(settings()).ok());
    CHECK(f.done(c.request_tun(true)).tun);
    CHECK(f.done(c.request_protection(true)).lock.online());
    const auto failure = f.done(c.request_hotspot(true), net::Error::hotspot_failed);
    CHECK(!failure.hotspot.start_dispatched && !failure.hotspot_owner && !failure.lock.hotspot_reserved);
    const auto stopped = f.done(c.request_core(false));
    CHECK(stopped.core_running == false && !stopped.tun && stopped.lock.blocked());
    CHECK(!f.data.running && f.data.violations == 0);
}
} // namespace

int main() {
    try {
        lifecycle();
        protection_and_hotspot();
        failures();
        health_timings();
        watchdog();
        rejection();
        cancellation();
        destruction();
        managed_switch();
        service_image_binding();
        host_facade();
        metrics_lifecycle();
        trace_lifecycle();
        log_lifecycle();
        failed_ap_initialization();
        preflight_and_consent();
        conflict_lifecycle();
        change_barriers();
        strict_conflicts();
        std::cout << checks << " offline core checks passed\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
