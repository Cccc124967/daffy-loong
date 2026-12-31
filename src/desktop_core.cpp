#include "desktop_core.h"
#include "conflict_view.h"

#include <charconv>
#include <set>
#include <thread>

namespace fc {
namespace {
using Error = core::Error;
using Phase = core::Phase;
using namespace std::chrono_literals;
constexpr std::uint16_t mixed = 17891, controller = DesktopCore::controller_port;

// Hosts without an explicit native provider cannot arm or remove a system lock.
class NoFirewall final : public strict::Firewall {
    strict::Result<bool> present() override { return {{}, false}; }
    strict::Status close() override { return {}; }
    strict::Status ensure_base() override { return {strict::Error::unavailable}; }
    strict::Status install(const strict::Plan&) override { return {strict::Error::unavailable}; }
    strict::Status audit() override { return {strict::Error::unavailable}; }
    strict::Status remove_base() override { return {strict::Error::unavailable}; }
};

// Accept a single explicit, unauthenticated SOCKS5 host:port. Reuse the
// conflict detector's offline host/IP grammar, without URL or list syntax.
std::optional<core::Settings> settings(std::string_view endpoint) {
    if (endpoint.empty() || endpoint.size() > 259 ||
        endpoint.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789.-:[]")
            != endpoint.npos) return {};
    auto parsed = core::conflict::parse_proxy(std::wstring(endpoint.begin(), endpoint.end()), false, false);
    if (parsed.malformed) return {};
    const auto split = endpoint.rfind(':');
    if (split == endpoint.npos) return {};
    std::uint16_t port = 0;
    const auto end = endpoint.data() + endpoint.size();
    const auto result = std::from_chars(endpoint.data() + split + 1, end, port);
    // Reject both reserved ports even for hostnames. A name might resolve
    // to loopback at a later time, after the initial conflict check.
    if (result.ec != std::errc{} || result.ptr != end || !port || port == mixed || port == controller)
        return {};
    auto address = endpoint.substr(0, split);
    const bool ipv6 = address.starts_with('[');
    if (ipv6) address = address.substr(1, address.size() - 2);

    core::Settings out;
    auto& p = out.profile;
    p.mixed_port = mixed;
    p.allow_lan = false;
    p.dns_enabled = false;
    p.ipv6 = ipv6;
    p.mode = "rule";
    p.log_level = "silent";
    auto& node = out.nodes["upstream"];
    node.server = address;
    node.port = port;
    node.protocol = "socks5";
    p.nodes.push_back({"upstream", "FC-SOCKS5", node.protocol, node.server, node.port, false});
    // A non-UDP outbound can be skipped for datagrams. Keep a terminal
    // rejection so an unmatched request never falls through to DIRECT.
    p.rules = {{"NETWORK", "TCP", "upstream"}, {"MATCH", "", "@reject"}};
    return out;
}

// Detect placeholders in the authority only. A rule matching a .invalid
// suffix or a URL path containing one does not initiate a connection there.
bool placeholder(std::string_view value) {
    const auto scheme = value.find("://");
    if (scheme != value.npos) value.remove_prefix(scheme + 3);
    auto host = value.substr(0, value.find_first_of(":/?"));
    if (host.ends_with('.')) host.remove_suffix(1);
    const auto dot = host.rfind('.');
    if (dot != host.npos) host.remove_prefix(dot + 1);
    return std::ranges::equal(host, std::string_view("invalid"), [](char a, char b) {
        return a == b || (a >= 'A' && a <= 'Z' && a - 'A' + 'a' == b);
    });
}

// Bind only the typed, credential-free subset. Private route IDs not used
// by any group don't become outbounds or block an unrelated profile.
CoreApply bind_profile(const mihomo::Profile& input, core::Settings& out) {
    if (input.mixed_port == controller) return CoreApply::conflict;
    auto& p = out.profile;
    p = input;
    std::set<std::string> referenced;
    for (const auto& group : p.groups) {
        if (placeholder(group.url)) return CoreApply::placeholder;
        for (const auto& id : mihomo::effective_members(p, group)) referenced.insert(id);
    }
    std::erase_if(p.routes, [&](const auto& route) {
        if (referenced.contains(route.id)) return false;
        if (route.id == p.home_target) p.home_target.clear();
        return true;
    });
    if (p.dns_enabled) {
        for (const auto& dns : p.dns)
            if (placeholder(dns) || dns == "192.0.2.53" || dns == "198.51.100.53") return CoreApply::placeholder;
    }
    if (!mihomo::validate(p).empty()) return CoreApply::invalid;
    auto bind = [&](const mihomo::Node& node, bool first) {
        if (placeholder(node.server)) return CoreApply::placeholder;
        if (node.id.empty() || node.protocol != "socks5" ||
            node.server.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789.-:")
                != std::string::npos) return CoreApply::invalid;
        const bool ipv6 = node.server.find(':') != std::string::npos;
        const auto host = ipv6 ? "[" + node.server + "]" : node.server;
        const auto endpoint = host + ":" + std::to_string(node.port);
        const auto parsed = core::conflict::parse_proxy(std::wstring(endpoint.begin(), endpoint.end()), false, false);
        if (parsed.malformed) return CoreApply::invalid;
        // A name could resolve to our own listener. Numeric non-local peers
        // are unambiguous and may use the same port on a different machine.
        if (first && (node.port == p.mixed_port || node.port == controller) &&
            (!parsed.local.empty() || (!ipv6 && node.server.find_first_not_of("0123456789.") != std::string::npos)))
            return CoreApply::conflict;
        const auto [it, inserted] = out.nodes.try_emplace(node.id);
        auto& cfg = it->second;
        if (!inserted && (cfg.server != node.server || cfg.port != node.port || cfg.udp != node.udp))
            return CoreApply::invalid;
        cfg.server = node.server;
        cfg.port = static_cast<std::uint16_t>(node.port);
        cfg.protocol = node.protocol;
        cfg.udp = node.udp;
        return CoreApply::ready;
    };
    for (const auto& node : p.nodes) {
        if (auto result = bind(node, true); result != CoreApply::ready) return result;
    }
    for (const auto& route : p.routes) {
        for (const auto& hop : route.hops) {
            if (auto result = bind(hop, &hop == &route.hops.front()); result != CoreApply::ready) return result;
        }
    }
    return CoreApply::ready;
}

std::string conflict_field(const core::Snapshot& state, const core::Settings& settings) {
    if (!state.preflight || state.preflight->diagnostic || state.result.error != Error::conflict) return {};
    for (const auto& finding : state.preflight->report.findings) {
        const auto port = finding.binding.local.port;
        if (finding.issue == core::conflict::Issue::controller_busy) return "external-controller";
        if (finding.issue != core::conflict::Issue::mixed_busy) continue;
        if (port == settings.profile.mixed_port) return "mixed-port";
        if (settings.client_yaml) for (const auto& listener : settings.client_yaml->listeners())
            if (listener.port == port) return listener.field;
    }
    return {};
}

std::string_view diagnostic(const core::Snapshot& s) {
    switch (s.result.error) {
    case Error::invalid_profile: return "host.endpoint";
    case Error::invalid_path: return "host.directory";
    case Error::image_missing: return "host.install";
    case Error::image_mismatch: return "host.integrity";
    case Error::precheck_failed: return "notice.precheck_failed";
    case Error::precheck_timeout: return "notice.precheck_timeout";
    case Error::access_denied: return "host.denied";
    case Error::conflict:
    case Error::confirmation_required:
        if (s.preflight && !s.preflight->diagnostic) {
            using enum core::conflict::Issue;
            for (const auto& f : s.preflight->report.findings) {
                if (f.issue == mixed_busy || f.issue == controller_busy) return "host.port";
                if (f.issue == proxy_local || f.issue == proxy_remote || f.issue == proxy_stale ||
                    f.issue == proxy_controller || f.issue == pac || f.issue == proxy_malformed)
                    return "host.otherProxy";
            }
        }
        return "host.conflict";
    case Error::timeout: return "host.timeout";
    case Error::controller_unavailable:
    case Error::controller_identity:
    case Error::controller_auth:
    case Error::controller_http:
    case Error::invalid_response:
    case Error::config_mismatch: return "host.verify";
    case Error::process_exited: return "host.exit";
    default: return "host.failure";
    }
}
} // namespace

// A config change must not silently pick up an update. Keep this session's
// verified selection for candidate and recovery launches. The host still
// re-pins the file and verifies its digest on every process creation.
struct DesktopCore::SessionCatalog final : core::update::Catalog {
    std::shared_ptr<const core::update::Catalog> source;
    core::update::Result<core::update::Installed> selection;
    core::update::Result<core::update::Installed> selected() const override { return selection; }
};

bool DesktopCore::start(std::string endpoint) {
    std::lock_guard lock(mutex_);
    try {
        return submit(placeholder(endpoint) ? std::nullopt : settings(endpoint));
    } catch (...) {
        local_ = Error::internal;
        return false;
    }
}

bool DesktopCore::start_home(std::shared_ptr<const mihomo::ClientYaml> document) {
    std::lock_guard lock(mutex_);
    try {
        if (!document || !document->runtime_only()) return false;
        core::Settings next;
        next.profile = document->profile();
        next.client_yaml = std::move(document);
        return submit(std::move(next));
    } catch (...) {
        local_ = Error::internal;
        return false;
    }
}

bool DesktopCore::matches_home(const std::shared_ptr<const mihomo::ClientYaml>& document) const {
    if (!document || !document->runtime_only()) return false;
    std::lock_guard lock(mutex_);
    if (!host_ || reload_ || !committed_ || !committed_->client_yaml) return false;
    const auto net = host_->network().snapshot();
    if (!net.ready() || net.result != network::Error::none) return false;
    const auto state = host_->snapshot();
    if (state.phase != Phase::running || !state.result.ok() || !state.pid || !state.instance ||
        !state.applied || state.applied != state.last_verified || !state.tun_known) return false;
    // The form projection omits private route aliases and credentials. Compare
    // the immutable launch body directly, before per-process controls are added.
    const auto& live = *committed_->client_yaml;
    return live.runtime_only() && live.controller_port() == document->controller_port() &&
           live.body() == document->body();
}

bool DesktopCore::missing_image() const {
    if (missing_) return missing_();
    std::lock_guard lock(mutex_);
    return local_ == Error::image_missing;
}

bool DesktopCore::prepare_home(std::shared_ptr<const mihomo::ClientYaml> document) {
    std::lock_guard lock(mutex_);
    try {
        if (!document || !document->runtime_only() || reload_) return false;
        if (host_) {
            if (!host_->network().snapshot().ready()) return false;
            const auto phase = host_->snapshot().phase;
            if (phase != Phase::stopped && phase != Phase::failed) return false;
        }
        core::Settings next;
        next.profile = document->profile();
        next.client_yaml = std::move(document);
        if (!ensure_host()) return false;
        catalog_->selection = catalog_->source->selected();
        if (!catalog_->selection.ok()) {
            local_ = Error::image_missing;
            return false;
        }
        local_ = host_->stage(next).error;
        if (local_ != Error::none) return false;
        committed_ = std::move(next);
        return true;
    } catch (...) {
        local_ = Error::internal;
        return false;
    }
}

network::Controller* DesktopCore::network_controller() const {
    std::lock_guard lock(mutex_);
    return host_ ? &host_->network() : nullptr;
}

std::optional<core::update::Installed> DesktopCore::tun_image() const {
    std::lock_guard lock(mutex_);
    if (!host_ || !committed_ || !catalog_ || !catalog_->selection.ok()) return {};
    // Read the same immutable identity as Manager, even if the updater has
    // just installed or rolled back another image. Never mix their fields.
    return catalog_->selection.value;
}

bool DesktopCore::ensure_host() {
    if (host_) return true;
    if (!factory_) return false;
    auto env = factory_();
    if (!env.catalog || env.home.empty() || !env.platform) {
        local_ = !env.catalog ? Error::image_missing : Error::invalid_path;
        return false;
    }
    core::Options options;
#if defined(__APPLE__) && defined(DAFFY_WSM_GUEST)
    // A single health deadline includes the guest's privileged listener
    // inspections, route check and both controller reads. Under TUN the
    // supporting processes can take longer than the 1200 ms native budget.
    options.request = 3500ms;
#endif
    options.home = std::move(env.home);
    options.controller_port = controller;
    options.independent_proxy = true;
    options.precheck_home = true;
    options.logs = logs_;
    options.trace_enabled = trace_enabled_;
    options.system_proxy_instance = proxy_instance_;
    catalog_ = std::make_shared<SessionCatalog>();
    catalog_->source = std::move(env.catalog);
    options.catalog = catalog_;
    if (!env.hotspot)
        env.hotspot = [](auto, auto) { return std::unique_ptr<hotspot::Service>{}; };
    if (!env.firewall) env.firewall = std::make_unique<NoFirewall>();
    if (env.protect_home) {
        options.protect_home = std::move(env.protect_home);
        options.probe_url = "https://www.gstatic.com/generate_204";
    }
    host_ = std::make_unique<core::Host>(std::move(options), std::move(env.firewall),
        std::move(env.platform), std::move(env.hotspot));
    return true;
}

bool DesktopCore::submit(std::optional<core::Settings> next) {
    if (!factory_ || reload_) return false;
    if (host_) {
        if (!host_->network().snapshot().ready()) return false;
        const auto phase = host_->snapshot().phase;
        if (phase != Phase::stopped && phase != Phase::failed) return false;
    }
    if (!next) {
        local_ = Error::invalid_profile;
        return false;
    }
    if (!ensure_host()) return false;
    catalog_->selection = catalog_->source->selected();
    if (!catalog_->selection.ok()) {
        local_ = Error::image_missing;
        return false;
    }
    local_ = host_->stage(*next).error;
    if (local_ != Error::none) return false;
    // No confirmation token. Existing proxies, competing routes and other
    // conditions requiring explicit consent must keep this session stopped.
    if (host_->network().request_core(true) != network::Error::none) return false;
    committed_ = std::move(*next);
    return true;
}

bool DesktopCore::stop() {
    std::lock_guard lock(mutex_);
    if (!host_ || proxy_instance_->load()) return false;
    local_ = Error::none;
    if (host_->network().request_core(false) != network::Error::none) return false;
    // A user stop always supersedes an edit, including an in-flight recovery.
    if (reload_) {
        cancelled_ = true;
        reload_.reset();
    }
    return true;
}

CoreApply DesktopCore::begin_apply(const mihomo::Profile& profile) {
    if (profile.allow_lan) {
        // Never hand a typed desktop LAN edit to the native UDP-enabled
        // mixed listener. Use the same checked compiler as the YAML editor.
        core::Settings checked;
        if (auto result = bind_profile(profile, checked); result != CoreApply::ready) return result;
        return begin_apply_yaml(mihomo::compile_client_yaml(mihomo::yaml(checked.profile), controller));
    }
    return begin_reload(profile, {});
}

CoreApply DesktopCore::begin_apply_yaml(std::shared_ptr<const mihomo::ClientYaml> document) {
    if (!document) return CoreApply::invalid;
    return begin_reload(document->profile(), document);
}

CoreApply DesktopCore::begin_reload(const mihomo::Profile& profile, std::shared_ptr<const mihomo::ClientYaml> document) {
    std::lock_guard lock(mutex_);
    if (!host_) return CoreApply::unavailable;
    const auto net = host_->network().snapshot();
    if (reload_ || !net.ready() || protection_locked(net)) return CoreApply::busy;
    apply_port_conflict_.clear();
    const auto state = host_->snapshot();
    if (state.phase != Phase::running) return CoreApply::unavailable;
    if (proxy_instance_->load() && (!document || !document->runtime_only() ||
        profile.mixed_port != committed_->profile.mixed_port)) return CoreApply::conflict;
    cancelled_ = false;
    try {
        Reload edit;
        // Revoke established connections too when changing the access list.
        edit.restart = (state.tun_known && state.tun.has_value()) ||
                       profile.allow_lan || committed_->profile.allow_lan;
        if (document) {
            if (profile.mixed_port == controller) return CoreApply::conflict;
            edit.candidate.profile = profile;
            edit.candidate.client_yaml = std::move(document);
        } else if (auto result = bind_profile(profile, edit.candidate); result != CoreApply::ready) return result;
        edit.original = state.instance;
        edit.candidate.replace_instance = edit.original;
        const auto stage = host_->stage(edit.candidate);
        if (!stage.ok()) return stage.error == Error::invalid_profile ? CoreApply::invalid : CoreApply::failed;
        edit.revision = host_->snapshot().staged;
        reload_ = std::move(edit);
        // A reload must target this exact managed instance. No implicit
        // startup or previous conflict confirmation is allowed.
        const auto requested = reload_->restart ? host_->network().request_restart_core()
                                               : host_->network().request_reload_core();
        if (requested != network::Error::none) {
            host_->stage(*committed_);
            return complete(CoreApply::busy);
        }
        return CoreApply::pending;
    } catch (...) {
        return complete(CoreApply::failed);
    }
}

CoreApply DesktopCore::complete(CoreApply outcome) {
    reload_.reset();
    return outcome;
}

// Reject an uncommitted candidate if even restoration was blocked. Never
// stop a previous instance retained by the controller's initial preflight.
CoreApply DesktopCore::abandon(const core::Snapshot& state) {
    if (state.phase == Phase::running && state.applied == reload_->revision &&
        host_->network().request_core(false) == network::Error::none) {
        reload_->step = Reload::Step::stopping;
        return CoreApply::pending;
    }
    return complete(CoreApply::restore_failed);
}

CoreApply DesktopCore::restore(const core::Snapshot& state, bool restart) {
    // A failed disk commit normally rolls back in place. Only the previous
    // committed profile may be used for a single process recovery attempt.
    if ((state.instance != reload_->original &&
         !(reload_->restart && state.instance == reload_->applied_instance)) ||
        (state.phase != Phase::running && state.phase != Phase::failed)) return abandon(state);
    if (reload_->restart || (state.phase == Phase::running && state.tun_known && state.tun.has_value())) restart = true;
    if (state.phase == Phase::failed) restart = true;
    try {
        auto previous = *committed_;
        previous.restoring = !restart;
        if (state.phase == Phase::running) previous.replace_instance = state.instance;
        if (!host_->stage(std::move(previous)).ok()) return abandon(state);
        reload_->recovery_revision = host_->snapshot().staged;
        const auto accepted = state.phase == Phase::failed ? host_->network().request_core(true) :
            restart ? host_->network().request_restart_core() : host_->network().request_reload_core();
        if (accepted != network::Error::none) return abandon(state);
        reload_->step = restart ? Reload::Step::restarting : Reload::Step::restoring;
        return CoreApply::pending;
    } catch (...) {
        return abandon(state);
    }
}

CoreApply DesktopCore::poll_apply() {
    std::lock_guard lock(mutex_);
    if (std::exchange(cancelled_, false)) return CoreApply::cancelled;
    if (!reload_) return CoreApply::idle;
    const auto net = host_->network().snapshot();
    if (!net.ready()) return CoreApply::pending;
    const auto state = host_->snapshot();
    // A monitor failure can publish cleanup before the controller finishes
    // reaping the child. Wait for a confirmed failure or a cleanup error.
    if (state.phase == Phase::stopping || (state.phase == Phase::cleanup_required && state.cleanup.ok()))
        return CoreApply::pending;
    const bool running = state.phase == Phase::running;
    const bool accepted = running && net.result == network::Error::none && state.result.ok();
    if (reload_->step == Reload::Step::stopping) return complete(CoreApply::restore_failed);
    const bool same = state.instance == reload_->original;
    if (reload_->step == Reload::Step::restoring || reload_->step == Reload::Step::restarting) {
        const bool in_place = reload_->step == Reload::Step::restoring;
        if (accepted && same == in_place && state.applied == reload_->recovery_revision)
            return complete(CoreApply::restored);
        if (in_place && same && (state.phase == Phase::failed ||
            (running && state.applied == reload_->revision && state.result.error == Error::reload_unsent)))
            return restore(state, true);
        return abandon(state);
    }
    const bool swapped = reload_->restart ? !same : same;
    if (accepted && swapped && state.applied == reload_->revision) {
        reload_->applied_instance = state.instance;
        reload_->step = Reload::Step::awaiting_save;
        return CoreApply::ready;
    }
    if (!same && reload_->restart && state.phase == Phase::failed && !state.pid &&
        (reload_->candidate.profile.allow_lan || committed_->profile.allow_lan)) {
        // A validated replacement may still fail to bind or fail ACL
        // readback. Recover only the prior, committed listener once.
        reload_->applied_instance = state.instance;
        return restore(state, true);
    }
    if (!same) {
        try { host_->stage(*committed_); } catch (...) {}
        return complete(CoreApply::failed);
    }
    if (state.phase == Phase::failed &&
        (state.result.error == Error::rollback_failed || state.last_verified == reload_->revision))
        return restore(state, true);
    if (running && state.applied == reload_->revision) return restore(state);
    // A refused edit leaves the original child and its applied revision alone.
    // Remove the rejected settings so no later action can accidentally use them.
    try { host_->stage(*committed_); } catch (...) { return complete(CoreApply::failed); }
    switch (state.result.error) {
    case Error::confirmation_required:
    case Error::conflict:
        apply_port_conflict_ = conflict_field(state, reload_->candidate);
        return complete(CoreApply::conflict);
    case Error::precheck_failed: return complete(CoreApply::precheck_failed);
    case Error::precheck_timeout: return complete(CoreApply::precheck_timeout);
    case Error::reload_restored: return complete(running ? CoreApply::restored : CoreApply::restore_failed);
    case Error::rollback_failed: return complete(CoreApply::restore_failed);
    default: return complete(CoreApply::failed);
    }
}

CoreApply DesktopCore::finish_apply(bool saved) {
    std::lock_guard lock(mutex_);
    if (!reload_) return CoreApply::idle;
    if (reload_->step != Reload::Step::awaiting_save) return CoreApply::pending;
    if (!saved) return restore(host_->snapshot());
    committed_ = std::move(reload_->candidate);
    committed_->replace_instance = 0;
    return complete(CoreApply::committed);
}

const core::Settings& DesktopCore::loaded(const core::Snapshot& state) const {
    return reload_ && reload_->revision == state.applied ? reload_->candidate : *committed_;
}

std::optional<mihomo::Profile> DesktopCore::current_profile() const {
    std::lock_guard lock(mutex_);
    const auto state = read_state();
    if (state.phase != Phase::running) return {};
    const auto& settings = loaded(state);
    if (settings.client_yaml) return {}; // The form can only show a partial projection.
    return settings.profile;
}

std::optional<std::string> DesktopCore::current_yaml() const {
    std::lock_guard lock(mutex_);
    const auto state = read_state();
    if (state.phase != Phase::running) return {};
    const auto& settings = loaded(state);
    if (settings.client_yaml) {
        if (settings.client_yaml->runtime_only()) return {};
        return settings.client_yaml->source();
    }
    return mihomo::yaml(settings.profile);
}

void DesktopCore::shutdown() noexcept {
    std::unique_ptr<core::Host> retiring;
    {
        std::lock_guard lock(mutex_);
        factory_ = {};
        retiring = std::move(host_);
        reload_.reset();
        committed_.reset();
        catalog_.reset();
        local_ = Error::none;
    }
    if (!retiring) return;
    try {
        auto& control = retiring->network();
        const bool pending = !control.snapshot().ready();
        const auto phase = retiring->snapshot().phase;
        if ((pending || (phase != Phase::stopped && phase != Phase::failed)) &&
            control.request_core(false) == network::Error::none) {
            const auto deadline = std::chrono::steady_clock::now() + 9s;
            while (!control.snapshot().ready() && std::chrono::steady_clock::now() < deadline)
                std::this_thread::sleep_for(10ms);
        }
    } catch (...) {
        // Host teardown still owns the process job and its final cleanup.
    }
}

core::Snapshot DesktopCore::snapshot() const {
    std::lock_guard lock(mutex_);
    return read_state();
}

ConflictView DesktopCore::conflicts() const {
    std::lock_guard lock(mutex_);
    if (!host_) return {};
    const auto net = host_->network().snapshot();
    return ConflictView::from(host_->snapshot(), net, reload_.has_value());
}

ConflictScan DesktopCore::diagnose(std::uint64_t staged, bool tun) {
    using S = ConflictScan::Status;
    std::lock_guard lock(mutex_);
    if (!host_ || !staged) return {S::unavailable};
    const auto state = host_->snapshot();
    if (state.staged != staged) return {S::changed};
    auto& control = host_->network();
    if (reload_ || !control.snapshot().ready() || state.phase == Phase::starting ||
        state.phase == Phase::stopping || state.phase == Phase::cleanup_required) return {S::busy};
    // Inspect the existing staged settings. Never stage a draft, replay a
    // blocked command or send a confirmation token from the details view.
    const auto accepted = control.request_diagnose(tun, false);
    if (accepted != network::Error::none)
        return {accepted == network::Error::busy ? S::busy : S::failed};
    return {S::pending, state.preflight ? state.preflight->id : 0, staged, tun};
}

std::string DesktopCore::error_key() const {
    return std::string(diagnostic(snapshot()));
}

std::string DesktopCore::startup_port_conflict() const {
    std::lock_guard lock(mutex_);
    return committed_ ? conflict_field(read_state(), *committed_) : std::string{};
}

std::optional<SpeedRoute> DesktopCore::speed_route() const {
    std::lock_guard lock(mutex_);
    return speed_route_locked(read_state());
}

std::optional<SpeedRoute> DesktopCore::service_listener(bool home_matches) const {
    std::lock_guard lock(mutex_);
    if (!host_ || reload_ || !committed_) return {};
    if (committed_->client_yaml && committed_->client_yaml->runtime_only() && !home_matches) return {};
    const auto net = host_->network().snapshot();
    using enum network::Operation;
    if (protection_transition(net) || net.pending == tun_on || net.pending == tun_off ||
        net.pending == core_start || net.pending == core_stop || net.pending == core_restart ||
        net.pending == core_reload) return {};
    const auto state = host_->snapshot();
    if (state.applied != state.last_verified) return {};
    return speed_route_locked(state);
}

std::optional<SpeedRoute> DesktopCore::speed_route_locked(const core::Snapshot& state) const {
    if (reload_ || !committed_ || state.phase != Phase::running || !state.pid ||
        !state.instance || !state.applied || !loaded(state).profile.mixed_port) return {};
    const auto& p = loaded(state).profile;
    if (p.allow_lan && state.applied != state.last_verified) return {};
    return SpeedRoute{state.pid, static_cast<std::uint16_t>(p.mixed_port), state.instance, state.applied,
                      p.allow_lan && !state.protection};
}

bool DesktopCore::same_lan(const mihomo::ClientYaml& next) const {
    std::lock_guard lock(mutex_);
    if (!host_ || reload_ || !committed_ || !committed_->client_yaml) return false;
    const auto state = host_->snapshot();
    return state.phase == Phase::running && state.applied && state.applied == state.last_verified &&
           !state.protection && committed_->client_yaml->same_lan(next);
}

std::optional<LanListener> DesktopCore::lan_listener() const {
    std::lock_guard lock(mutex_);
    if (!host_ || reload_ || !committed_ || !committed_->profile.allow_lan) return {};
    const auto net = host_->network().snapshot();
    if (!net.ready() || protection_locked(net)) return {};
    const auto state = host_->snapshot();
    if (state.phase != Phase::running || state.protection || !state.pid || !state.instance ||
        !state.applied || state.applied != state.last_verified) return {};
    const auto& p = committed_->profile;
    return LanListener{state.pid, static_cast<std::uint16_t>(p.mixed_port), state.instance, state.applied,
                       p.bind_address, p.lan_allowed_ips, p.lan_disallowed_ips};
}

std::string DesktopCore::proxy_auth(const SpeedRoute& route) const {
    std::lock_guard lock(mutex_);
    const auto state = read_state();
    if (reload_ || !committed_ || state.phase != Phase::running || !state.pid ||
        state.pid != route.pid || state.instance != route.instance || state.applied != route.applied ||
        loaded(state).profile.mixed_port != route.port ||
        route.lan != (loaded(state).profile.allow_lan && !state.protection)) return {};
    const auto& document = loaded(state).client_yaml;
    return document ? document->proxy_auth() : std::string{};
}

std::shared_ptr<const mihomo::RouteLabels> DesktopCore::route_labels(const SpeedRoute& route) const {
    std::lock_guard lock(mutex_);
    const auto state = read_state();
    if (reload_ || !committed_ || state.phase != Phase::running || state.pid != route.pid ||
        state.instance != route.instance || state.applied != route.applied ||
        loaded(state).profile.mixed_port != route.port ||
        route.lan != (loaded(state).profile.allow_lan && !state.protection)) return {};
    const auto& doc = loaded(state).client_yaml;
    if (!doc || doc->route_labels().empty()) return {};
    return {doc, &doc->route_labels()};
}

core::Snapshot DesktopCore::read_state() const {
    const auto net = host_ ? host_->network().snapshot() : network::Snapshot{};
    auto s = host_ ? host_->snapshot() : core::Snapshot{};
    if (net.pending == network::Operation::core_start && s.phase != Phase::running) {
        s.phase = Phase::starting;
        s.result = {};
    } else if (net.pending == network::Operation::core_stop) {
        s.phase = Phase::stopping;
        s.result = {};
    } else if (s.phase == Phase::stopped || s.phase == Phase::failed) {
        if (local_ != Error::none) s.result = {local_};
        else if (s.result.ok() && net.result != network::Error::none) s.result = {Error::internal};
        if (!s.result.ok()) s.phase = Phase::failed;
    }
    return s;
}

DesktopCoreView DesktopCore::view(Language lang) const {
    std::lock_guard lock(mutex_);
    const auto s = read_state();
    DesktopCoreView v;
    v.address = "127.0.0.1:" + std::to_string(s.phase == Phase::running ? loaded(s).profile.mixed_port : mixed);
    v.running = s.phase == Phase::running;
    v.busy = reload_ || s.phase == Phase::starting || s.phase == Phase::stopping ||
             (host_ && protection_transition(host_->network().snapshot()));
    v.error = s.phase == Phase::failed || s.phase == Phase::cleanup_required;
    v.can_stop = v.running || s.phase == Phase::cleanup_required || s.phase == Phase::starting;
    if (v.running) v.version = s.version;
    const auto status = v.running ? "host.running" : s.phase == Phase::starting ? "host.starting" :
        s.phase == Phase::stopping ? "host.stopping" : s.phase == Phase::cleanup_required ? "host.cleanup" :
        s.phase == Phase::failed ? "host.failed" : "host.stopped";
    v.status = tr(lang, status);
    if (v.running) {
        const bool warning = s.observed && s.observed->decision == core::conflict::Decision::warn;
        v.detail = warning ? tr(lang, "host.warning") : tf(lang, "host.local", v.address);
    } else if (s.phase == Phase::cleanup_required) v.detail = tr(lang, "host.retryStop");
    else if (v.error) v.detail = tr(lang, diagnostic(s));
    else v.detail = v.busy ? v.status : tr(lang, "host.idle");
    return v;
}

} // namespace fc
