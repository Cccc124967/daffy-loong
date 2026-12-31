#include <fc/core_manager.h>
#include <fc/health_timing.h>
#include "readback.h"
#include "log_stream.h"
#include "trace_sample.h"
#include "paths.h"
#ifdef __APPLE__
#include <net/if.h>
#endif

#include <algorithm>
#include <charconv>
#include <condition_variable>
#include <mutex>
#include <set>
#include <stdexcept>
#include <thread>
#include <utility>

namespace fc::core {
namespace {
using namespace std::chrono_literals;
using Clock = std::chrono::steady_clock;
using Millis = std::chrono::milliseconds;
using Action = network::CoreAction;

Millis left(Clock::time_point until) {
    return std::max(0ms, std::chrono::duration_cast<Millis>(until - Clock::now()));
}

bool valid_probe(std::string_view url) {
    if (!url.starts_with("https://") || url.size() > 2048 ||
        std::ranges::any_of(url, [](unsigned char c) { return c <= 32 || c >= 127; }) ||
        url.find_first_of("\\#@") != url.npos) return false;
    url.remove_prefix(8);
    auto host = url.substr(0, url.find_first_of("/?"));
    const auto colon = host.find(':');
    if (colon != host.npos) {
        const auto port = host.substr(colon + 1);
        unsigned value = 0;
        const auto end = port.data() + port.size();
        const auto [ptr, ec] = std::from_chars(port.data(), end, value);
        if (ec != std::errc{} || ptr != end || !value || value > 65535) return false;
        host = host.substr(0, colon);
    }
    if (host.empty() || host.size() > 253 || host.front() == '.' || host.back() == '.' ||
        host.find("..") != host.npos) return false;
    return host.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-") == host.npos;
}

std::string encode(std::string_view text) {
    constexpr char digits[] = "0123456789ABCDEF";
    std::string out;
    for (unsigned char c : text) {
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
            c == '-' || c == '_' || c == '.' || c == '~') out += static_cast<char>(c);
        else {
            out += '%';
            out += digits[c >> 4];
            out += digits[c & 15];
        }
    }
    return out;
}

bool token(std::string_view value) {
    return value.size() == 64 && value.find_first_not_of("0123456789abcdef") == value.npos;
}

bool valid_options(const Options& o) {
    return o.controller_port && (o.executable.empty() == static_cast<bool>(o.catalog)) && !o.home.empty() &&
           o.startup >= 25ms && o.startup <= 60s && o.request >= 10ms && o.request <= 30s &&
           o.shutdown >= 10ms && o.shutdown <= 30s && o.interval >= 100ms && o.interval <= 30s;
}

// A desktop document is authoritative all the way to launch. Its immutable
// listener metadata must match both preflight and the compiler's reserved
// controller port. Never mix it with strict-mode inputs or typed bindings.
bool valid_client(const Options& options, const Settings& settings) {
    const auto& document = *settings.client_yaml;
    const auto& profile = settings.profile;
    return options.independent_proxy && document.controller_port() == options.controller_port &&
        profile == document.profile() && profile.mixed_port > 0 &&
        profile.mixed_port <= 65535 && profile.mixed_port != options.controller_port &&
        settings.nodes.empty() && settings.authorized.empty() && !settings.uplink_luid &&
        !document.body().empty();
}

bool loops_back(const Settings& s, const conflict::Target& t) {
    const auto direct = [&](const mihomo::Node& node) {
        if (node.port != t.mixed_port && node.port != t.controller_port) return false;
        const auto it = s.nodes.find(node.id);
        if (it == s.nodes.end()) return false; // Profile validation handles missing bindings.
        const auto& cfg = it->second;
        auto protocol = cfg.protocol;
        for (auto& c : protocol)
            if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
        return conflict::points_to_listener(t, cfg.pinned_ip.empty() ? cfg.server : cfg.pinned_ip,
            cfg.port, protocol == "hysteria2" ? conflict::Protocol::udp : conflict::Protocol::tcp);
    };
    const auto& profile = s.profile;
    if (std::ranges::any_of(profile.nodes, direct)) return true;
    if (profile.routes.empty()) return false;
    std::set<std::string> referenced;
    for (const auto& group : profile.groups)
        for (const auto& member : mihomo::effective_members(profile, group)) referenced.insert(member);
    // A later hop's localhost refers to the upstream machine.
    for (const auto& route : profile.routes)
        if (referenced.contains(route.id) && !route.hops.empty() && direct(route.hops.front())) return true;
    return false;
}

struct ReservedImage {
    update::Installed image;
    std::unique_ptr<ImagePin> pin, service_pin;
};
struct Prepared final : network::RestartGuard {
    std::shared_ptr<const Settings> settings;
    std::uint64_t revision = 0, checked = 0;
    Launch launch;
    ReservedImage reserved;
    strict::Policy policy;
    std::string probe;
};
} // namespace

struct Manager::Impl {
    Options options;
    std::shared_ptr<strict::NetworkLock> guard;
    std::unique_ptr<Platform> platform;
    // Readers and staging never wait for process creation, I/O or WFP.
    mutable std::mutex mutex;
    Snapshot published;
    std::shared_ptr<const Settings> pending;
    // Exactly one Controller worker owns everything below.
    Snapshot state;
    std::shared_ptr<const Settings> active;
    update::Installed running_image;
    // Private, verified bytes for this child only. Never publish the controller
    // secret, launch text or a native diagnostic containing user credentials.
    std::string live_yaml, live_secret;
    std::uint64_t serial = 0, lease = 0, assessment_id = 0;
    bool owned = false, fault_cleanup = false;
    Clock::time_point next_check{};
    std::string device, probe;
    std::uint64_t active_uplink = 0;
    std::vector<strict::ProxyEndpoint> first_hops;
    // An odd epoch means a reload (possibly with rollback) is in progress.
    // A sample that straddles either boundary cannot identify a route.
    std::atomic<std::uint64_t> trace_epoch{};
    std::jthread sampler;
    std::jthread log_reader;

    bool tracing() const noexcept {
        return options.trace_enabled && options.trace_enabled->load() && !(trace_epoch.load() & 1);
    }

    Impl(Options o, std::shared_ptr<strict::NetworkLock> lock, std::unique_ptr<Platform> p)
        : options(std::move(o)), guard(std::move(lock)), platform(std::move(p)) {
        if (!guard || !platform) throw std::invalid_argument("Missing core dependency");
    }
    ~Impl() {
        if (owned || lease) {
            try { halt({}); } catch (...) {}
        }
    }

    void publish() {
        std::shared_ptr<const TraceFrame> prior;
        std::lock_guard lock(mutex);
        state.revision = published.revision + 1;
        state.staged = published.staged;
        const bool same = state.phase == Phase::running && state.instance == published.instance;
        state.metrics = same ? published.metrics : std::nullopt;
        state.working_set = same ? published.working_set : std::nullopt;
        prior = std::move(published.trace);
        published = state;
        // Keep only a single published frame. No trace data in worker state.
        if (same && prior && prior->applied == state.applied && tracing())
            published.trace = std::move(prior);
    }

    void start_logs() noexcept {
        if (!options.logs) return;
        try {
            log_reader = std::jthread([this](std::stop_token stop) noexcept {
                try {
                    logs::follow(stop, *options.logs, [this](std::stop_token token, const Platform::LogSink& sink) {
                        return platform->stream_logs(token, sink);
                    });
                } catch (...) {} // Logging failures must not affect the health check.
            });
        } catch (...) {}
    }

    void start_metrics() noexcept {
        if (!options.collect_metrics || !platform->supports_metrics()) return;
        try {
            // Independent of health checks and lease renewal. The platform's
            // child handle and controller credentials stay fixed until join.
            sampler = std::jthread([this, id = state.instance](std::stop_token stop) noexcept {
                try {
                    const auto budget = std::min(options.request, 200ms);
                    std::condition_variable_any wake;
                    std::mutex idle;
                    std::unique_lock sleep(idle);
                    auto next_metrics = Clock::now();
                    while (!stop.stop_requested()) {
                        const auto now = Clock::now();
                        const bool totals = now >= next_metrics;
                        if (totals) next_metrics = now + 1s;
                        // With an opt-in switch, notice activation quickly even
                        // when idle. The normal controller request stays at 1 Hz.
                        const auto next = options.trace_enabled ? std::min(next_metrics, now + 200ms) : next_metrics;
                        const auto epoch = trace_epoch.load();
                        const bool trace = !(epoch & 1) && tracing();
                        std::shared_ptr<TraceFrame> frame;
                        std::shared_ptr<const TraceFrame> prior;
                        std::optional<Metrics> metrics;
                        const auto memory = totals ? platform->working_set() : std::nullopt;
                        try {
                            if (trace) {
                                frame = std::make_shared<TraceFrame>();
                                frame->instance = id;
                                frame->sampled = now;
                                std::lock_guard lock(mutex);
                                frame->applied = published.applied;
                            }
                            if (totals || trace) {
                                const auto reply = platform->get("/connections", budget);
                                if (reply.ok()) {
                                    if (frame) metrics = trace_detail::sample(reply.value, *frame);
                                    else metrics = readback::metrics(reply.value);
                                }
                            }
                        } catch (...) {} // A missing sample has no bearing on core health.
                        std::unique_lock lock(mutex);
                        if (stop.stop_requested() || published.phase != Phase::running || published.instance != id)
                            return;
                        if (totals) {
                            published.working_set = memory;
                            published.metrics = metrics;
                        }
                        prior = std::move(published.trace);
                        if (frame && frame->applied == published.applied && epoch == trace_epoch.load() && tracing())
                            published.trace = std::move(frame);
                        if (totals || prior || published.trace) ++published.revision;
                        lock.unlock();
                        prior.reset();
                        wake.wait_until(sleep, stop, next, [] { return false; });
                    }
                } catch (...) {} // Sampling is optional even when a wait fails.
            });
        } catch (...) {} // Resource exhaustion must not tear down a healthy child.
    }

    conflict::Target target(const Settings& settings, bool tun, bool protect) const {
        const auto& p = settings.profile;
        conflict::Target t;
        t.mixed_port = static_cast<std::uint16_t>(p.mixed_port);
        t.controller_port = options.controller_port;
        if (settings.client_yaml) for (const auto& listener : settings.client_yaml->listeners()) {
            t.extra_tcp.push_back(listener.port);
            if (listener.udp) t.extra_udp.push_back(listener.port);
        }
        t.allow_lan = p.allow_lan && !protect;
        t.lan_tcp_only = t.allow_lan && settings.client_yaml;
        t.bind_address = t.allow_lan ? p.bind_address : "127.0.0.1";
        t.tun = tun;
        t.protection = protect;
        t.ipv6 = p.ipv6;
        t.uplink_luid = protect ? settings.uplink_luid : 0;
        return t;
    }

    conflict::Report inspect(const conflict::Target& t) {
        conflict::Observation observation;
        try {
            health::Span span("inspect");
            observation = platform->inspect(t);
        }
        catch (...) {} // An unavailable collector cannot produce a clean report.
        auto report = health::timed("analyze", [&] { return conflict::analyze(t, observation); });
        // The general host can intentionally restore a configured listener.
        // A standalone session must not start carrying system traffic merely
        // by binding a previously vacant port referenced in Windows settings.
        if (t.inspect_proxy && options.independent_proxy && !t.after_stop) {
            for (const auto& ep : observation.proxy.local) {
                if (ep.port == t.controller_port || !conflict::points_to_listener(
                        t, ep.address, ep.port, conflict::Protocol::tcp)) continue;
                if (options.system_proxy_instance &&
                    (state.phase == Phase::running || state.phase == Phase::starting) &&
                    t.own_pid && t.own_pid == state.pid && state.instance &&
                    options.system_proxy_instance->load() == state.instance &&
                    active && active->profile.mixed_port == t.mixed_port &&
                    ep.address == "127.0.0.1" && observation.tcp_known &&
                    std::ranges::any_of(observation.bindings, [&](const auto& binding) {
                        return binding.protocol == conflict::Protocol::tcp &&
                            binding.local.port == ep.port && binding.pid == state.pid &&
                            (binding.local == ep || (active->profile.allow_lan &&
                                (binding.local.address == "0.0.0.0" || binding.local.address == "::")));
                    })) continue;
                // A change after startup is a warning. Abruptly stopping the
                // process under a newly configured system proxy could cut it off.
                const bool block = !t.running || report.decision == conflict::Decision::block;
                report.findings.push_back({conflict::Issue::proxy_local,
                    block ? conflict::Level::blocked : conflict::Level::warning,
                    {conflict::Protocol::tcp, ep}});
                report.decision = block ? conflict::Decision::block : conflict::Decision::warn;
                break;
            }
        }
        return report;
    }

    Status preflight(const Settings& settings, std::uint64_t revision, bool tun, bool protect,
                     std::uint64_t confirmation, std::uint64_t uplink = 0, bool diagnostic = false) {
        auto t = target(settings, tun, protect);
        if (protect && settings.client_yaml) t.uplink_luid = uplink;
        // Once this desktop listener is admitted, a later external proxy
        // change isn't a reason to halt the core or reject a route edit.
        // A new port or a protection transition always requires a new check.
        // A user-requested report should still see another proxy introduced
        // since startup. This does not affect the actual admission policy.
        if (!diagnostic && options.precheck_home && settings.client_yaml && settings.client_yaml->runtime_only() && !protect) {
            const bool same_listener = owned && active && active->client_yaml &&
                active->client_yaml->runtime_only() && active->profile.mixed_port == t.mixed_port &&
                active->profile.allow_lan == t.allow_lan &&
                (!t.allow_lan || active->profile.bind_address == t.bind_address) &&
                active->client_yaml->listeners() == settings.client_yaml->listeners();
            const bool checked = confirmation && state.preflight && state.preflight->id == confirmation &&
                state.preflight->settings_revision == revision &&
                state.preflight->report.decision != conflict::Decision::confirm &&
                state.preflight->report.decision != conflict::Decision::block;
            t.inspect_proxy = !same_listener && !checked;
        }
        if (owned && state.phase == Phase::running && alive().ok()) {
            t.own_pid = state.pid;
            if (state.tun && verify_adapter(false).ok()) t.own_tun_luid = state.tun->luid;
        }
        auto report = inspect(t);
        if (loops_back(settings, t)) {
            report.findings.push_back({conflict::Issue::proxy_loop, conflict::Level::blocked});
            report.decision = conflict::Decision::block;
        }
        const auto& last = state.preflight;
        const bool accepted = !protect && confirmation && last && last->id == confirmation &&
            last->settings_revision == revision && last->target == t && last->report == report;
        state.preflight = Assessment{++assessment_id, revision, std::move(t), std::move(report),
                                     std::time(nullptr), diagnostic};
        switch (state.preflight->report.decision) {
        case conflict::Decision::block: return {Error::conflict};
        case conflict::Decision::confirm:
            if (!accepted) return {Error::confirmation_required};
            break;
        default: break;
        }
        return {};
    }

    Status check_conflicts(bool first) {
        health::Span span("conflicts");
        auto t = target(*active, state.tun.has_value(), state.protection);
        if (state.protection && active->client_yaml) t.uplink_luid = active_uplink;
        if (options.precheck_home && active->client_yaml && active->client_yaml->runtime_only() && !state.protection)
            t.inspect_proxy = false;
        t.own_pid = state.pid;
        t.own_tun_luid = state.tun ? state.tun->luid : 0;
        t.running = true;
        state.observed = inspect(t);
        // During launch and hot reload the revision is committed only
        // after this first check succeeds.
        const auto revision = first && state.preflight ? state.preflight->settings_revision : state.applied;
        state.observed_context = {std::move(t), revision, state.instance, std::time(nullptr)};
        if (first && state.observed->decision == conflict::Decision::warn) {
            // The ordinary session has not been accepted yet. A new warning
            // between preflight and binding must not slip in as a live alert.
            for (const auto& f : state.observed->findings) {
                if (f.level == conflict::Level::warning &&
                    (!state.preflight || std::ranges::find(state.preflight->report.findings, f) ==
                                         state.preflight->report.findings.end()))
                    return {Error::confirmation_required};
            }
        }
        return state.observed->decision == conflict::Decision::block ? Status{Error::conflict} : Status{};
    }

    Status reserve(ReservedImage& out, bool keep_current, Clock::time_point until) {
        if (keep_current) out.image = running_image;
        else {
            auto selection = options.catalog->selected();
            if (!selection.ok()) return {Error::image_missing};
            out.image = std::move(selection.value);
        }
        if (!valid_path(out.image.path, false) || !token(out.image.sha256) ||
            out.image.version.empty()) return {Error::image_mismatch};
        if (left(until) <= 0ms) return {Error::timeout};
        auto pin = platform->pin_image(out.image.path, out.image.sha256, left(until));
        if (!pin.ok()) return pin.status;
        if (!pin.value) return {Error::image_mismatch};
        out.pin = std::move(pin.value);
        return {};
    }

    Status resolve_tun_image(Prepared& out, Clock::time_point until) {
        auto& launch = out.launch;
        if (left(until) <= 0ms) return {Error::timeout};
        auto actual = platform->runtime_executable(launch, left(until));
        if (!actual.ok()) return actual.status;
        if (!valid_path(actual.value, false)) return {Error::invalid_path};
        if (actual.value == launch.executable) return {};
        // A fixed-path installation has no trusted digest for a second
        // image. Never switch paths on the strength of an IPC reply alone.
        if (!out.reserved.pin || !token(launch.expected_sha256)) return {Error::image_mismatch};
        if (left(until) <= 0ms) return {Error::timeout};
        auto pin = platform->pin_image(actual.value, launch.expected_sha256, left(until));
        if (!pin.ok()) return pin.status;
        if (!pin.value) return {Error::image_mismatch};
        out.reserved.service_pin = std::move(pin.value);
        // Keep running_image tied to the selected version for subsequent
        // non-TUN launches. All grants and checks consume the bound path.
        launch.executable = std::move(actual.value);
        return {};
    }

    Status prepare(const Settings& settings, const network::Transition& t, Prepared& out, ProtectedHome* home = nullptr) {
        const auto& src = settings.profile;
        if (!valid_options(options) || options.controller_port == src.mixed_port)
            return {Error::invalid_options};
        if (settings.client_yaml && !valid_client(options, settings)) return {Error::invalid_profile};
        auto& launch = out.launch;
        const auto until = Clock::now() + options.startup;
        if (options.catalog) {
            // TUN and protection switches rebuild the live session on its
            // original image. Only explicit starts and restarts consume an update.
            const auto status = reserve(out.reserved, owned && (t.core == Action::update || t.core == Action::reload), until);
            if (!status.ok()) return status;
            launch.expected_sha256 = out.reserved.image.sha256;
            launch.executable = out.reserved.image.path;
        } else launch.executable = options.executable;
        launch.home = options.home;
        launch.controller_port = options.controller_port;
        launch.tun = t.tun;
        if (launch.tun) {
            if (auto status = resolve_tun_image(out, until); !status.ok()) return status;
        }
        if (settings.client_yaml && t.protection) {
            if (!home || !home->uplink || home->yaml.empty() || !valid_probe(options.probe_url) ||
                home->probe_target.empty() || home->probe_target == "." || home->probe_target == ".." ||
                home->probe_target.find('%') != std::string::npos) return {Error::invalid_profile};
            out.policy = {launch.executable, home->uplink, 0, std::move(home->first_hops),
                          t.tun, options.controller_port, home->allow_direct};
            if (!strict::compile(out.policy).ok()) return {Error::invalid_profile};
            launch.yaml = std::move(home->yaml);
            out.probe = "/proxies/" + encode(home->probe_target) + "/delay?url=" + encode(options.probe_url) +
                "&timeout=" + std::to_string(options.request.count() * 9 / 10) + "&expected=204";
        } else if (settings.client_yaml) {
            // Only the compiler's launch body. The original may contain
            // user-specific controller settings that must not be activated.
            launch.yaml = settings.client_yaml->managed_body(t.tun);
            if (launch.yaml.empty()) return {Error::invalid_profile};
        } else if (t.protection) {
            if (!valid_probe(options.probe_url) || !settings.uplink_luid) return {Error::invalid_options};
            auto strict = strict::make_strict_profile(src, settings.authorized, settings.nodes);
            if (!strict.ok() || strict.probe_target.empty() || strict.probe_target == "." ||
                strict.probe_target == ".." || strict.probe_target.find('%') != std::string::npos) return {Error::invalid_profile};
            out.policy = {launch.executable, settings.uplink_luid, 0, std::move(strict.first_hops),
                          t.tun, options.controller_port};
            if (!fc::strict::compile(out.policy).ok()) return {Error::invalid_profile};
            launch.yaml = std::move(strict.yaml);
            out.probe = "/proxies/" + encode(strict.probe_target) + "/delay?url=" + encode(options.probe_url) +
                "&timeout=" + std::to_string(options.request.count() * 9 / 10) + "&expected=204";
        } else {
            auto normal = strict::make_normal_profile(src, settings.nodes);
            if (!normal.ok()) return {Error::invalid_profile};
            launch.yaml = "profile:\n  store-selected: false\n  store-fake-ip: false\n"
                          "geo-auto-update: false\n" + normal.yaml;
        }
        if (t.core == Action::reload) {
            if (!token(live_secret)) return {Error::controller_identity};
            launch.secret = live_secret;
        } else {
            auto random = platform->secret();
            if (!random.ok()) return random.status;
            if (!token(random.value)) return {Error::entropy};
            launch.secret = std::move(random.value);
        }
        launch.yaml += "\nexternal-controller: \"127.0.0.1:" + std::to_string(options.controller_port) +
                       "\"\nsecret: \"" + launch.secret + "\"\n";
        if (t.tun) {
            auto nonce = platform->secret();
            if (!nonce.ok()) return nonce.status;
            if (!token(nonce.value) || nonce.value == launch.secret) return {Error::entropy};
#ifdef __APPLE__
            // Darwin requires an unused utunN. Verify the interface index after startup.
            for (int i = 0; i < 256; ++i) {
                const auto name = "utun" + std::to_string(i);
                if (!if_nametoindex(name.c_str())) { launch.tun_name = name; break; }
            }
            if (launch.tun_name.empty()) return {Error::tunnel_unavailable};
#else
            launch.tun_name = "FC-" + nonce.value.substr(0, 16);
#endif
            const mihomo::ClientTunnel defaults;
            const auto& tun = settings.client_yaml && !t.protection ? settings.client_yaml->tunnel() : defaults;
            launch.yaml += "tun:\n  enable: true\n  device: \"" + launch.tun_name +
                "\"\n  auto-route: true\n  auto-detect-interface: true\n" + tun.options;
            if (!tun.stack) launch.yaml += "  stack: gvisor\n";
            auto exclusions = tun.exclusions;
#ifdef DAFFY_WSM_GUEST
            // Leave the QEMU management network (including the SSH gateway) on en0.
            if (exclusions.find("\"10.0.2.0/24\"") == std::string::npos)
                exclusions += "    - 10.0.2.0/24\n";
#endif
            if (!exclusions.empty()) launch.yaml += "  route-exclude-address:\n" + exclusions;
            if (t.protection && !tun.strict) launch.yaml += "  strict-route: true\n";
            if ((src.dns_enabled || (settings.client_yaml && t.protection)) && !tun.hijack) launch.yaml += "  dns-hijack:\n    - \"any:53\"\n    - \"tcp://any:53\"\n";
        }
        if (launch.yaml.size() > 8 * 1024 * 1024) return {Error::invalid_profile};
        return {};
    }

    void revoke() {
        if (lease) guard->heartbeat(std::exchange(lease, 0), {});
    }

    bool halt(Status cause) {
        revoke();
        fault_cleanup = false;
        state.result = cause;
        if (owned) {
            state.phase = Phase::stopping;
            state.tun_known = false;
            publish();
            log_reader.request_stop();
            sampler = {}; // Signal and join before the platform can release handles or credentials.
            log_reader = {};
            try { state.cleanup = platform->stop(options.shutdown); }
            catch (...) { state.cleanup = {Error::stop_failed}; }
            if (!state.cleanup.ok()) {
                state.phase = Phase::cleanup_required;
                if (cause.ok()) state.result = state.cleanup;
                publish();
                return false;
            }
            owned = false;
        }
        state.tun.reset();
        state.tun_known = true;
        state.generation = state.pid = 0;
        state.protection = false;
        state.applied = 0;
        state.delay_ms.reset();
        active.reset();
        running_image = {};
        live_yaml.clear();
        live_secret.clear();
        state.managed_version.clear();
        device.clear();
        probe.clear();
        first_hops.clear();
        state.phase = cause.ok() ? Phase::stopped : Phase::failed;
        publish();
        return true;
    }

    Status alive() {
        auto s = platform->poll();
        if (!s.ok()) return s.status;
        if (!s.value.running) {
            state.exit_code = s.value.exit_code;
            return {Error::process_exited, s.value.exit_code};
        }
        if (!state.pid || platform->pid() != state.pid) return {Error::controller_identity};
        return {};
    }

    Status verify_adapter(bool first) {
        auto adapter = platform->tunnel();
        if (!adapter.ok()) return adapter.status;
        if (device.empty()) return adapter.value ? Status{Error::tunnel_conflict} : Status{};
        if (!adapter.value) return {first ? Error::tunnel_unavailable : Error::tunnel_changed};
        const auto& a = *adapter.value;
        if (!a.luid || a.id.empty() || hotspot::adapter_id(a.id) != a.id) return {Error::tunnel_changed};
        const network::Tunnel actual{a.id, a.luid, state.instance};
        if (!first) return state.tun == actual ? Status{} : Status{Error::tunnel_changed};
        state.tun = actual;
        if (state.protection) {
            const auto bound = guard->bind_tunnel(lease, a.luid);
            if (bound.generation != lease || bound.phase != strict::Phase::connecting ||
                !bound.reason.ok() || !bound.enforcement.ok() || bound.tun_pending ||
                bound.tun_luid != a.luid) return {Error::protection_failed};
        }
        return {};
    }

    bool permission(bool first) const {
        const auto current = guard->snapshot();
        if (!state.protection && (!first || !lease))
            return current.phase == strict::Phase::off && current.enforcement.ok();
        if (current.generation != lease || !current.enforcement.ok()) return false;
        if (first) return current.phase == strict::Phase::connecting && current.control_only != state.protection;
        return current.online() && !current.tun_pending && current.tun_luid == (state.tun ? state.tun->luid : 0);
    }

    Status check(bool first, Clock::time_point until, const std::function<bool()>& cancelled = {}) {
        return health::measure(first ? "reload" : "monitor", until, [&] {
            return check_impl(first, until, cancelled);
        });
    }

    Status check_impl(bool first, Clock::time_point until, const std::function<bool()>& cancelled,
                      bool launching = false) {
        const auto& profile = active->profile;
        auto get = [&](std::string_view path) -> Result<std::string> {
            if (cancelled && cancelled()) return {{Error::cancelled}};
            const auto budget = std::min(options.request, left(until));
            if (budget <= 0ms) return {{Error::timeout}};
            return platform->get(path, budget);
        };
        for (;;) {
            if (cancelled && cancelled()) return {Error::cancelled};
            if (auto status = health::timed("alive", [&] { return alive(); }); !status.ok()) return status;
            if (!health::timed("permission", [&] { return permission(first); })) return {Error::protection_failed};
            if (!first) {
                if (auto s = check_conflicts(false); !s.ok()) return s;
            }
            auto version = health::timed("version.get", [&] { return get("/version"); });
            auto status = version.status;
            if (status.ok()) {
                health::Span span("version.verify");
                status = readback::version(version.value, state.version);
                if (status.ok() && !state.managed_version.empty() && state.version != state.managed_version)
                    return {Error::image_mismatch};
            }
            if (status.ok()) {
                auto cfg = health::timed("configs.get", [&] { return get("/configs"); });
                status = cfg.status;
                if (status.ok()) {
                    health::Span span("configs.verify");
                    const bool lan = !state.protection && profile.allow_lan;
                    status = readback::config(cfg.value, profile.mixed_port, profile.mode, lan, device,
                        state.protection, lan && active->client_yaml ? &profile : nullptr);
                    // Never keep a potentially broader listener open while
                    // retrying a mismatched LAN configuration.
                    if (lan && active->client_yaml && !status.ok()) return status;
                }
            }
            if (status.ok()) status = health::timed("adapter", [&] { return verify_adapter(first && !state.tun); });
            if (status.ok() && first) status = check_conflicts(true);
            if (status.ok()) break;
            // The controller may be accepting requests before listeners and TUN are bound.
            const bool settling = status.error == Error::conflict && state.observed &&
                std::ranges::all_of(state.observed->findings, [](const auto& f) {
                    return f.level != conflict::Level::blocked || f.issue == conflict::Issue::listener_missing ||
                        f.issue == conflict::Issue::own_tun_missing;
                });
            // An early loopback connect can time out while the new child is
            // binding its controller. Retry only this read on a fresh launch,
            // within the same startup deadline. Keep live checks fail-fast.
            const bool binding = launching && version.status.error == Error::timeout;
            if (!first || (!binding && status.error != Error::controller_unavailable &&
                status.error != Error::tunnel_unavailable && status.error != Error::config_mismatch && !settling))
                return status;
            if (left(until) <= 20ms)
                return status.error == Error::controller_unavailable ? Status{Error::timeout} : status;
            health::timed("retry.wait", [] { std::this_thread::sleep_for(20ms); });
            if (left(until) <= 0ms && status.error != Error::controller_unavailable) return status;
        }
        if (state.protection) {
            auto reply = health::timed("probe.get", [&] { return get(probe); });
            if (!reply.ok()) return reply.status;
            health::Span span("probe.verify");
            if (auto status = readback::delay(reply.value, state.delay_ms); !status.ok()) return status;
        }
        if (auto status = health::timed("alive.final", [&] { return alive(); }); !status.ok()) return status;
        if (auto status = health::timed("adapter.final", [&] { return verify_adapter(false); }); !status.ok()) return status;
        if (state.protection && state.tun) {
            health::Span span("routes");
            const Adapter nic{state.tun->id, state.tun->luid};
            auto route = platform->verify_routes(nic, profile.ipv6, active_uplink, first_hops);
            if (!route.ok()) return route;
        }
        if (Clock::now() >= until) return {Error::timeout};
        if (cancelled && cancelled()) return {Error::cancelled};
        if (!health::timed("permission.final", [&] { return permission(first); })) return {Error::protection_failed};
        if (state.protection) {
            health::Span span("heartbeat");
            const auto health = guard->heartbeat(lease, {true, true, true, true});
            if (!health.online() || health.generation != lease || health.tun_pending ||
                health.tun_luid != (state.tun ? state.tun->luid : 0)) return {Error::protection_failed};
        }
        next_check = Clock::now() + options.interval;
        return {};
    }

    Status launch(const Prepared& plan, const network::Transition& t) {
        const auto before = guard->snapshot();
        if (before.generation != t.lock_generation || before.hotspot_reserved || before.hotspot_allowed)
            return {Error::protection_failed};
        const auto until = Clock::now() + options.startup;
        return health::measure("startup", until, [&] {
            return launch_impl(plan, t, until, before.blocked());
        });
    }

    Status launch_impl(const Prepared& plan, const network::Transition& t, Clock::time_point until, bool blocked) {
        if (t.protection || blocked) {
            health::Span span("guard.begin");
            const auto connect = t.protection ? guard->begin(t.lock_generation, plan.policy) :
                guard->begin_control(t.lock_generation, plan.launch.executable, options.controller_port);
            if (!connect.reason.ok() || !connect.enforcement.ok() ||
                connect.phase != strict::Phase::connecting || connect.generation != t.lock_generation + 1)
                return {Error::protection_failed};
            lease = connect.generation;
            if (t.protection) state.generation = lease;
        }
        if (t.cancelled && t.cancelled()) return {Error::cancelled};
        if (!health::timed("permission.launch", [&] { return permission(true); })) return {Error::protection_failed};
        device = plan.launch.tun_name;
        active_uplink = plan.policy.uplink_luid;
        first_hops = plan.policy.first_hops;
        probe = plan.probe;
        if (left(until) <= 0ms) return {Error::timeout};
        owned = true; // start may fail after it has created a child.
        auto result = health::timed("start", [&] { return platform->start(plan.launch, left(until)); });
        state.pid = platform->pid();
        if (!result.ok()) return result;
        return check_impl(true, until, t.cancelled, true);
    }

    bool live_edit_target(const Settings& settings, const network::Transition& t) {
        if (t.core != Action::reload && (t.core != Action::restart || !settings.replace_instance)) return true;
        return settings.replace_instance && owned && state.phase == Phase::running &&
            state.instance == settings.replace_instance && alive().ok();
    }

    Status authorize_home(bool smart, Prepared& plan) {
        // Only explicit activation from an already attached, healthy desktop
        // instance may confer privileges. Never reinterpret a staged edit.
        if (!owned || !active || !active->client_yaml || !options.catalog ||
            state.phase != Phase::running || state.protection || !state.tun_known ||
            guard->snapshot().phase != strict::Phase::off || !alive().ok() ||
            (!state.tun && (!options.system_proxy_instance ||
                            options.system_proxy_instance->load() != state.instance)))
            return {Error::not_running};
        const auto& doc = *active->client_yaml;
        if (!doc.runtime_only() || doc.route_labels().empty()) return {Error::invalid_profile};
        auto copy = options.protect_home(doc, smart, state.pid);
        if (copy.yaml.empty() || !copy.uplink || (!smart && copy.allow_direct)) return {Error::invalid_profile};
        plan.settings = active;
        plan.revision = state.applied;
        const network::Transition change{state.tun, state.tun.has_value(), true};
        auto ready = preflight(*active, plan.revision, change.tun, true, 0, copy.uplink);
        if (!ready.ok()) return ready;
        plan.checked = state.preflight->id;
        ready = prepare(*active, change, plan, &copy);
        if (!ready.ok()) return ready;
        if (!guard->preflight(plan.policy).ok()) return {Error::protection_failed};
        return platform->validate_replacement(plan.launch, options.startup);
    }

    Status plan_change(Prepared& plan, const network::Transition& t) {
        if (active && t.core == Action::update) {
            plan.settings = active;
            plan.revision = state.applied;
        } else {
            std::lock_guard guard_lock(mutex);
            plan.settings = pending;
            plan.revision = published.staged;
        }
        if (!plan.settings) return {Error::invalid_profile};
        if (t.core == Action::reload && (plan.settings->profile.allow_lan ||
            (active && active->profile.allow_lan))) return {Error::invalid_profile};
        if (plan.settings->client_yaml && t.protection) return {Error::invalid_profile};
        if (!live_edit_target(*plan.settings, t)) return {Error::not_running};
        auto status = preflight(*plan.settings, plan.revision, t.tun, t.protection, t.confirmation);
        if (!status.ok()) return status;
        plan.checked = state.preflight->id;
        status = prepare(*plan.settings, t, plan);
        if (status.ok() && t.tun && t.protection && options.catalog && !guard->preflight(plan.policy).ok())
            return {Error::protection_failed};
        return status;
    }

    bool can_reload(const network::Transition& t) const {
        const auto lock = guard->snapshot();
        return options.independent_proxy && options.catalog && owned && active && !live_yaml.empty() &&
            state.phase == Phase::running && state.tun_known && !state.tun && !state.protection && !lease &&
            !t.expected && !t.tun && !t.protection && !t.keep_blocked && !t.confirmation &&
            lock.generation == t.lock_generation && lock.phase == strict::Phase::off &&
            lock.enforcement.ok() && !lock.hotspot_reserved && !lock.hotspot_allowed;
    }

    Status validate_reload(Prepared& plan, const network::Transition& t) {
        if (!can_reload(t)) return {Error::invalid_request};
        if (auto s = plan_change(plan, t); !s.ok()) return s;
        if (t.cancelled && t.cancelled()) return {Error::cancelled};
        if (!live_edit_target(*plan.settings, t)) return {Error::not_running};
        // -t gets the very same stdin bytes that will become the PUT payload.
        // The original process, its listeners and metrics remain untouched.
        const auto test = platform->validate_config(plan.launch, options.startup);
        if (!test.ok()) return {test.error == Error::timeout ? Error::precheck_timeout : Error::precheck_failed};
        if (t.cancelled && t.cancelled()) return {Error::cancelled};
        if (auto s = preflight(*plan.settings, plan.revision, false, false, 0); !s.ok()) return s;
        if (!can_reload(t) || !live_edit_target(*plan.settings, t)) return {Error::not_running};
        std::lock_guard lock(mutex);
        return plan.revision == published.staged ? Status{} : Status{Error::busy};
    }

    bool reload(const network::Transition& t) {
        Prepared plan;
        auto reject = [this](Status failure) {
            state.result = failure;
            publish();
            return false;
        };
        Status status;
        try { status = validate_reload(plan, t); }
        catch (...) { status = {Error::precheck_failed}; }
        if (!status.ok()) return reject(status);
        if (t.cancelled && t.cancelled()) return reject({Error::cancelled});

        const auto previous = active;
        bool completed = false;
        try {
            status = platform->reload_config(plan.launch.yaml, options.startup);
            // A refused or unsent request never entered ApplyConfig.
            if (status.error == Error::reload_unsent || status.error == Error::controller_auth ||
                status.error == Error::invalid_request ||
                (status.error == Error::controller_http && status.native_code == 400))
                return reject(status);
            completed = status.ok() || status.error == Error::controller_http;
            if (status.ok()) {
                active = plan.settings;
                status = check(true, Clock::now() + options.startup, t.cancelled);
            }
        } catch (...) { status = {Error::internal}; }
        if (status.ok()) {
            live_yaml.swap(plan.launch.yaml);
            state.last_verified = state.applied = plan.revision;
            state.result = {};
            state.preflight.reset();
            publish();
            return true;
        }

        active = previous;
        // An outstanding PUT may still complete after a timeout. Never race it
        // with another PUT. Retire only our child before recovering the old
        // configuration. An explicit stop always cancels that recovery.
        if (completed && !plan.settings->restoring) {
            try {
                if (!(t.cancelled && t.cancelled()) && can_reload(t) && alive().ok() &&
                    preflight(*previous, state.applied, false, false, 0).ok() &&
                    !(t.cancelled && t.cancelled()) &&
                    platform->reload_config(live_yaml, options.startup).ok() &&
                    check(true, Clock::now() + options.startup, t.cancelled).ok()) {
                    state.preflight.reset();
                    return reject({Error::reload_restored});
                }
            } catch (...) { /* The previous runtime could not be verified. */ }
        }
        halt({t.cancelled && t.cancelled() ? Error::cancelled : Error::rollback_failed});
        return false;
    }

    bool transition(const network::Transition& t) {
        if (t.core == Action::reload) {
            ++trace_epoch;
            struct Resume {
                std::atomic<std::uint64_t>& epoch;
                ~Resume() { ++epoch; }
            } resume{trace_epoch};
            return reload(t);
        }
        if (t.core == Action::cleanup)
            return fault_cleanup && halt(state.result);
        if (t.expected != state.tun && state.tun_known) return false;
        if (t.core == Action::stop) {
            const auto previous = active;
            const auto revision = state.applied;
            state.preflight.reset();
            if (!halt({})) return false;
            if (previous) {
                auto stopped = target(*previous, false, false);
                stopped.after_stop = true;
                state.observed = inspect(stopped);
                state.observed_context = {std::move(stopped), revision, state.instance, std::time(nullptr)};
                publish();
            }
            return true;
        }
        if (!state.tun_known || state.phase == Phase::cleanup_required) return false;
        const auto lock = guard->snapshot();
        if (lock.hotspot_reserved || lock.hotspot_allowed || lock.generation != t.lock_generation ||
            (!lock.blocked() && (t.protection || lock.phase != strict::Phase::off || !lock.enforcement.ok())))
            return false;
        if (t.keep_blocked) {
            // A TUN switch is not consent to reconnect a tripped session.
            if (!t.protection || !lock.blocked() || !halt({})) return false;
            return !t.tun;
        }
        if (t.core == Action::update && !owned && !t.tun) return true;
        if (owned && t.expected) {
            auto result = alive();
            if (result.ok()) result = verify_adapter(false);
            if (!result.ok()) {
                halt(result);
                return false;
            }
        }

        Prepared fresh;
        const Prepared* plan = &fresh;
        Status ready;
        if (t.restart_guard) {
            plan = dynamic_cast<const Prepared*>(t.restart_guard);
            if (!plan || !plan->settings || plan->launch.tun != t.tun ||
                plan->probe.empty() == t.protection || (options.catalog && !plan->reserved.pin))
                return false;
        } else ready = plan_change(fresh, t);
        // A LAN edit replaces the process to close old authenticated
        // connections. Validate the new stdin before stopping the owner.
        if (ready.ok() && owned && active && t.core == Action::restart && plan->settings->replace_instance &&
            (plan->settings->profile.allow_lan || active->profile.allow_lan)) {
            const auto test = platform->validate_replacement(plan->launch, options.startup);
            if (!test.ok()) ready = {test.error == Error::timeout || test.error == Error::precheck_timeout
                ? Error::precheck_timeout : Error::precheck_failed};
        }
        // The same pinned image and stdin bytes must survive the entire
        // check. No active controller or proxy is required for this probe.
        if (ready.ok() && options.precheck_home && options.catalog && !owned) {
            if (t.cancelled && t.cancelled()) ready = {Error::cancelled};
            else ready = platform->prepare_home(plan->launch.home);
            if (ready.ok() && plan->settings->client_yaml && plan->settings->client_yaml->runtime_only()) {
                const auto test = platform->validate_start(plan->launch, options.startup);
                if (!test.ok()) ready = {test.error == Error::timeout || test.error == Error::precheck_timeout
                    ? Error::precheck_timeout : Error::precheck_failed};
            }
            if (ready.ok() && t.cancelled && t.cancelled()) ready = {Error::cancelled};
        }
        // Image verification and AP cleanup can take time. Recheck before switching.
        if (ready.ok()) ready = preflight(*plan->settings, plan->revision, t.tun, t.protection, plan->checked, plan->policy.uplink_luid);
        if (ready.ok() && !live_edit_target(*plan->settings, t)) ready = {Error::not_running};
        if (!ready.ok()) {
            // Keep a working ordinary child if validation failed before a restart.
            if (owned && !state.protection && lock.phase == strict::Phase::off) {
                state.result = ready;
                publish();
            } else halt(ready);
            return false;
        }
        // A TUN toggle or an explicit restart replaces the child. The Windows
        // proxy may stay pointed at the same local port across that rebuild;
        // transfer its ownership token to the replacement instance so
        // check_conflicts() does not report our own listener as foreign.
        bool inherit_proxy = false;
        if (options.system_proxy_instance && state.phase == Phase::running && state.instance &&
            options.system_proxy_instance->load() == state.instance && active && plan->settings &&
            active->profile.mixed_port == plan->settings->profile.mixed_port)
            inherit_proxy = true;
        if (owned && !halt({})) return false;
        auto approved = std::move(state.preflight);
        state = {};
        state.preflight = std::move(approved);
        state.instance = ++serial;
        if (inherit_proxy) options.system_proxy_instance->store(state.instance);
        state.phase = Phase::starting;
        state.protection = t.protection;
        state.tun_known = false;
        active = plan->settings;
        running_image = plan->reserved.image;
        state.managed_version = running_image.version;
        publish();
        const auto status = launch(*plan, t);
        if (!status.ok()) {
            if (halt(status) && status.error == Error::confirmation_required) {
                preflight(*plan->settings, plan->revision, t.tun, t.protection, 0);
                publish();
            }
            return false;
        }
        state.preflight.reset();
        state.phase = Phase::running;
        state.tun_known = true;
        if (options.independent_proxy && options.catalog && !t.tun && !t.protection) {
            live_yaml = plan->launch.yaml;
            live_secret = plan->launch.secret;
        }
        state.last_verified = state.applied = plan->revision;
        publish();
        start_metrics();
        start_logs();
        return true;
    }

    bool monitor() {
        if (state.phase != Phase::running) return !fault_cleanup;
        Status status;
        try {
            if (!state.protection && lease && guard->snapshot().phase == strict::Phase::off) lease = 0;
            if (!permission(false)) status = {Error::protection_failed};
            else if (Clock::now() >= next_check) {
                status = check(false, Clock::now() + options.request);
                // An unchanged report is still a fresh sample. Only a full
                // check updates its timestamp, never the liveness-only path.
                if (status.ok()) publish();
            } else status = alive();
        } catch (...) { status = {Error::internal}; }
        if (status.ok()) return true;
        // Revoke now. Controller stops AP and ICS before cleanup, even on a lost proof.
        revoke();
        sampler.request_stop();
        log_reader.request_stop();
        // Capture the running identity before halt() clears applied and tun.
        // Failed starts, edits and explicit stops also set result, but must
        // never synthesize an interruption of an established session.
        const auto error = status.error;
        const bool tunnel_lost = state.tun &&
            (error == Error::tunnel_changed || error == Error::tunnel_unavailable ||
             error == Error::tunnel_conflict || error == Error::route_changed ||
             (error == Error::conflict && state.observed &&
              std::ranges::any_of(state.observed->findings, [](const auto& f) {
                  return f.issue == conflict::Issue::own_tun_missing;
              })));
        state.last_fault = {state.instance, state.applied, error, state.tun.has_value(), tunnel_lost};
        state.phase = Phase::cleanup_required;
        state.result = status;
        state.tun_known = false;
        fault_cleanup = true;
        publish();
        return false;
    }
};

Manager::Manager(Options options, std::shared_ptr<strict::NetworkLock> lock, std::unique_ptr<Platform> adapter)
    : impl_(std::make_unique<Impl>(std::move(options), std::move(lock), std::move(adapter))) {}
Manager::~Manager() = default;

Status Manager::stage(Settings settings) {
    if ((!impl_->options.catalog && !valid_path(impl_->options.executable, false)) ||
        !valid_path(impl_->options.home, true))
        return {Error::invalid_path};
    if (!valid_options(impl_->options) || impl_->options.controller_port == settings.profile.mixed_port)
        return {Error::invalid_options};
    if (settings.client_yaml) {
        if (!valid_client(impl_->options, settings)) return {Error::invalid_profile};
    } else if (!strict::make_normal_profile(settings.profile, settings.nodes).ok()) return {Error::invalid_profile};
    auto next = std::make_shared<const Settings>(std::move(settings));
    std::lock_guard lock(impl_->mutex);
    impl_->pending = std::move(next);
    ++impl_->published.staged;
    ++impl_->published.revision;
    return {};
}

Snapshot Manager::snapshot() const {
    std::shared_ptr<const TraceFrame> retired;
    std::lock_guard lock(impl_->mutex);
    if (impl_->published.trace && !impl_->tracing()) {
        retired = std::move(impl_->published.trace);
        ++impl_->published.revision;
    }
    return impl_->published;
}
std::optional<network::Tunnel> Manager::tunnel() const {
    std::lock_guard lock(impl_->mutex);
    if (!impl_->published.tun_known) throw std::runtime_error("Unknown core tunnel");
    return impl_->published.tun;
}
std::optional<bool> Manager::core_running() const {
    std::lock_guard lock(impl_->mutex);
    return impl_->published.phase == Phase::running;
}
bool Manager::check_core() { return impl_->monitor(); }
bool Manager::diagnose(bool tun, bool protection) {
    std::shared_ptr<const Settings> settings;
    std::uint64_t revision;
    {
        std::lock_guard lock(impl_->mutex);
        settings = impl_->pending;
        revision = impl_->published.staged;
    }
    if (!settings || (settings->client_yaml && protection)) return false;
    impl_->preflight(*settings, revision, tun, protection, 0, 0, true);
    impl_->publish();
    return true;
}
bool Manager::prepare_protection(bool smart, std::unique_ptr<network::RestartGuard>& guard) {
    if (!impl_->options.protect_home) {
        if (smart || (impl_->active && impl_->active->client_yaml)) return false;
        // Typed managed TUN sessions also need to verify the service image
        // before arming. A failed pin must leave the current session alone.
        if (impl_->options.catalog && impl_->owned && impl_->state.tun)
            return prepare_change({impl_->state.tun, true, true}, guard);
        return true;
    }
    try {
        auto next = std::make_unique<Prepared>();
        const auto status = impl_->authorize_home(smart, *next);
        if (status.ok()) {
            guard = std::move(next);
            impl_->publish();
            return true;
        }
        impl_->state.result = status;
    } catch (...) { impl_->state.result = {Error::internal}; }
    impl_->publish();
    return false;
}
bool Manager::prepare_change(const network::Transition& change, std::unique_ptr<network::RestartGuard>& guard) {
    try {
        auto next = std::make_unique<Prepared>();
        const auto status = impl_->plan_change(*next, change);
        if (status.ok()) {
            guard = std::move(next);
            impl_->publish();
            return true;
        }
        impl_->state.result = status;
    } catch (...) { impl_->state.result = {Error::internal}; }
    impl_->publish();
    return false;
}
bool Manager::apply(const network::Transition& t) {
    try { return impl_->transition(t); }
    catch (...) {
        impl_->halt({Error::internal});
        return false;
    }
}

const char* describe(Error e) noexcept {
    switch (e) {
    case Error::none: return "完成";
    case Error::invalid_options: return "请检查内核路径、端口、超时或探测地址";
    case Error::invalid_path: return "内核文件或工作目录不可用";
    case Error::invalid_profile: return "配置、节点凭据或首跳授权无效";
    case Error::invalid_request: return "不支持此内核请求";
    case Error::busy: return "上一次内核操作尚未完成";
    case Error::not_running: return "内核未运行";
    case Error::entropy: return "无法生成控制密钥";
    case Error::access_denied: return "内核操作权限不足";
    case Error::launch_failed: return "创建内核进程失败";
    case Error::job_failed: return "无法隔离管理内核进程";
    case Error::stdin_failed: return "内核配置传输失败";
    case Error::timeout: return "等待内核响应超时";
    case Error::cancelled: return "内核操作已取消";
    case Error::process_failed: return "无法核实内核进程状态";
    case Error::process_exited: return "内核进程意外退出";
    case Error::stop_failed: return "尚未确认内核停止，请重试";
    case Error::controller_unavailable: return "本机控制接口不可用";
    case Error::controller_identity: return "控制接口与当前内核身份不符";
    case Error::controller_auth: return "控制接口认证失败";
    case Error::controller_http: return "控制接口请求失败";
    case Error::invalid_response: return "内核返回的数据无效";
    case Error::config_mismatch: return "内核运行参数与请求不符";
    case Error::tunnel_conflict: return "TUN 网卡名称或身份冲突";
    case Error::tunnel_unavailable: return "无法确认 TUN 网卡状态";
    case Error::tunnel_changed: return "TUN 网卡已变化";
    case Error::route_changed: return "TUN 路由或物理上行路径已变化";
    case Error::probe_failed: return "代理健康检查未通过";
    case Error::protection_failed: return "无法核实本次防泄漏授权";
    case Error::hotspot_busy: return "代理热点尚未停止";
    case Error::precheck_failed: return "mihomo 原生配置预检未通过";
    case Error::precheck_timeout: return "mihomo 原生配置预检超时";
    case Error::reload_unsent: return "未能向自有内核发送重载请求";
    case Error::reload_restored: return "热重载未通过核验，已恢复原配置";
    case Error::rollback_failed: return "原进程无法确认恢复，请检查内核状态";
    case Error::internal: return "内核管理器内部错误";
    case Error::image_missing: return "请先读取或安装受管内核";
    case Error::image_mismatch: return "受管内核校验或版本不匹配";
    case Error::conflict: return "代理冲突或关键网络状态无法核实，请查看检测报告";
    case Error::confirmation_required: return "发现潜在代理冲突，请核对本次报告后再继续";
    }
    return "未知内核错误";
}

} // namespace fc::core
