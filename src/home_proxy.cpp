#include "home_proxy.h"
#include "core_updates.h"
#include <fc/network_control.h>
#include <functional>

namespace fc {
using namespace std::chrono_literals;

namespace {
TunServiceProvider g_tun_service_provider;

// An older saved plan may contain an allow-lan value that was previously
// inert. Only an explicit editor apply can grant or expand LAN access.
void retain_lan(HomeDocument& compiled, const DesktopCore& core, bool cold = false) {
    if (!compiled.document || !compiled.document->profile().allow_lan ||
        (!cold && core.same_lan(*compiled.document))) return;
    compiled.document = mihomo::loopback_only(*compiled.document);
    if (!compiled.document) compiled.error = "live.invalid";
}
}

void set_tun_service_provider(TunServiceProvider provider) {
    g_tun_service_provider = std::move(provider);
}

bool HomeProxy::protected_session() const {
    const auto* controller = core_.network_controller();
    return controller && protection_locked(controller->snapshot());
}

void HomeProxy::capture_selection(const Home& home, const std::vector<Endpoint>& nodes,
                                  const mihomo::Profile& profile) {
    ServiceBindings bindings;
    if (home.mode == ProxyMode::rule) {
        bindings.follows_home = std::ranges::any_of(profile.nodes, legacy_sample_node);
        for (const auto& group : profile.groups) {
            bindings.follows_home |= group.follow_home;
            for (const auto& member : group.members)
                if (member.starts_with("route:")) bindings.fixed.insert(member.substr(6));
        }
    }
    auto selection = service_selection(home, nodes, subscriptions(), bindings);
    compiling_selection_ = {std::move(bindings), std::move(selection)};
}

ServiceRoute HomeProxy::service_route(const Home& home, const std::vector<Endpoint>& nodes) const {
    ServiceRoute route{service_selection(home, nodes, subscriptions(), applied_selection_.bindings), {}};
    const auto state = activity();
    if (!state.pending && !state.mismatch)
        route.listener = core_.service_listener(applied_selection_.selection == route.selection);
    return route;
}

void HomeProxy::recover(const TitleFeedback& feedback) {
    if (os_.busy()) return;
    os_job_ = SystemJob::recover;
    os_active_ = active();
    os_restoring_ = restoring();
    if (!os_.begin_recover()) feedback.error("sysproxy.restore");
}

void HomeProxy::begin_prepare() {
    if (building_.valid() || step_ != Step::idle || profile_applying_ || active() || tun_) return;
    prepare_ = PreparePhase::preparing;
    warm_ = true;
    submitted_ = false;
    prepare_deadline_ = std::chrono::steady_clock::now() + prepare_timeout_;
}

void HomeProxy::detach() {
    core_.proxy_instance(0);
    queued_ = mismatch_ = false;
    plan_.reset();
}

void HomeProxy::failed(const TitleFeedback& feedback, std::string key, std::string field) {
    if (step_ == Step::arming_tun) settle_tun(false);
    step_ = Step::idle;
    queued_ = false;
    mismatch_ = active();
    if (!active()) {
        detach();
        if (!tun_ && !warm_ && std::exchange(started_, false) && core_.view(current_language()).can_stop)
            core_.stop();
    }
    feedback.error(std::move(key), std::move(field));
}

// Only committed YAML is eligible for startup or for attaching a proxy.
// The catalog is owned by the UI. Resolve credentials against its immutable
// snapshot on the worker, never the live lists being edited on the UI thread.
bool HomeProxy::compile(const DesktopPreview& session, const std::vector<Endpoint>& nodes, int port, Purpose purpose) try {
    if (building_.valid()) return false;
    const auto& source = plan_ ? *plan_ : session.config;
    if (!source.stored()) return false;
    purpose_ = purpose;
    if (!port) port = source.document()->baseline.mixed_port;
    capture_selection(session.home, nodes, source.document()->baseline);
    building_ = std::async(std::launch::async,
        [plans = source, home = session.home, nodes, port, resolver = snapshot_ ? snapshot_() : resolve_]() mutable {
            plans.update(plans.document()->baseline);
            return profile_document(home, plans, nodes, port, resolver, home.yaml_target.empty());
        });
    return true;
} catch (...) { return false; }

void HomeProxy::enable(const SpeedRoute& route, const TitleFeedback& feedback) {
    os_job_ = SystemJob::enable;
    os_active_ = active();
    os_restoring_ = restoring();
    attaching_ = route;
    step_ = Step::idle;
    if (!os_.begin_enable(route)) failed(feedback, "sysproxy.apply");
}

bool HomeProxy::poll_system(const TitleFeedback& feedback) {
    auto issue = os_.poll();
    if (!issue) return false;
    if (os_job_ == SystemJob::disable) {
        const bool stop_core = std::exchange(stop_after_disable_, false);
        if (update_stop_ && !issue->empty()) {
            // An external write revokes the old claim. Do not stop the
            // listener on an uncertain restore, or reclaim a changed proxy.
            update_stop_failed_ = true;
            if (!active()) detach();
            feedback.error(*issue);
        } else if (!complete_disable(feedback, stop_core, *issue) && update_stop_) {
            update_stop_failed_ = true;
        }
    } else if (os_job_ == SystemJob::recover) {
        if (!issue->empty()) {
            resume_.reset();
            feedback.error(*issue);
        }
    } else if (os_job_ == SystemJob::watch) {
        if (!active()) detach();
        if (!issue->empty()) feedback.error(*issue);
        if (std::exchange(disable_queued_, false))
            disable(feedback, std::exchange(stop_after_disable_, false));
    } else {
        const auto expected = std::exchange(attaching_, {});
        if (active() && expected) core_.proxy_instance(expected->instance);
        if (!issue->empty() || !active()) {
            failed(feedback, issue->empty() ? "sysproxy.listener" : *issue);
        } else if (core_.speed_route() != expected) {
            feedback.error("sysproxy.listener");
            disable(feedback, false);
        } else {
            mismatch_ = false;
            next_watch_ = std::chrono::steady_clock::now() + 1s;
            feedback.success("notice.proxy_on");
        }
    }
    return true;
}

CoreApply HomeProxy::begin_profile(const Home& home, const ConfigDemo& plans, const std::vector<Endpoint>& nodes,
                                   bool change_port, bool apply_lan) {
    issue_ = {};
    if (protected_session()) {
        issue_ = {"settings.guard.needStop", {}};
        return CoreApply::busy;
    }
    if (activity().pending || tun_switching_ || restoring() || prepare_ == PreparePhase::preparing)
        return CoreApply::busy;
    const auto route = core_.speed_route();
    if (!route) return CoreApply::unavailable;
    const int port = change_port ? plans.profile().mixed_port : route->port;
    if (active() && port != route->port) return CoreApply::conflict;
    auto compiled = profile_document(home, plans, nodes, port, resolve_, home.yaml_target.empty());
    if (!apply_lan) retain_lan(compiled, core_);
    if (!compiled.document) {
        issue_ = {compiled.error, compiled.field};
        return CoreApply::invalid;
    }
    capture_selection(home, nodes, plans.profile());
    const auto result = core_.begin_apply_yaml(std::move(compiled.document));
    profile_applying_ = result == CoreApply::pending;
    return result;
}

void HomeProxy::finish_profile(const ConfigDemo* committed) {
    profile_applying_ = false;
    if (committed) {
        applied_selection_ = std::move(compiling_selection_);
        mismatch_ = false;
        if (active() || tun_) plan_ = *committed;
        else plan_.reset();
    }
    if (active()) {
        if (const auto route = core_.speed_route()) core_.proxy_instance(route->instance);
    }
}

void HomeProxy::submit(const DesktopPreview& session, const std::vector<Endpoint>& nodes,
                       const TitleFeedback& feedback, bool attaching) {
    queued_ = false;
    const auto route = core_.speed_route();
    if (!route || core_.view(current_language()).busy) return failed(feedback, "sysproxy.listener");
    if (!plan_) plan_ = session.config;
    if (!compile(session, nodes, route->port, attaching ? Purpose::attach : Purpose::change))
        return failed(feedback, "live.invalid");
    step_ = Step::compiling;
}

void HomeProxy::finish_compile(const DesktopPreview& session, const std::vector<Endpoint>& nodes,
                               const TitleFeedback& feedback) {
    if (building_.wait_for(0ms) != std::future_status::ready) return;
    HomeDocument compiled;
    try { compiled = building_.get(); } catch (...) { compiled.error = "live.invalid"; }
    step_ = Step::idle;
    if (queued_) {
        queued_ = false;
        if (purpose_ == Purpose::tun) {
            apply_tun(session, nodes, feedback);
            return;
        }
        return submit(session, nodes, feedback, purpose_ == Purpose::attach);
    }
    retain_lan(compiled, core_);
    if (!compiled.document || !core_.speed_route()) {
        if (purpose_ == Purpose::tun) settle_tun(false);
        return failed(feedback, compiled.error.empty() ? "sysproxy.listener" : compiled.error, compiled.field);
    }
    if (core_.matches_home(compiled.document)) {
        applied_selection_ = std::move(compiling_selection_);
        if (purpose_ == Purpose::attach) {
            if (auto route = core_.speed_route()) return enable(*route, feedback);
            return failed(feedback, "sysproxy.listener");
        }
        if (purpose_ == Purpose::tun) {
            start_tun(feedback);
            return;
        }
        mismatch_ = false;
        feedback.success("live.applied");
        return;
    }
    if (core_.begin_apply_yaml(std::move(compiled.document)) != CoreApply::pending) {
        if (purpose_ == Purpose::tun) settle_tun(false);
        return failed(feedback, "live.reloadFailed");
    }
    step_ = purpose_ == Purpose::attach ? Step::attaching :
            purpose_ == Purpose::tun ? Step::arming_tun : Step::switching;
}

bool HomeProxy::disable(const TitleFeedback& feedback, bool stop_core) {
    if (os_.busy() && os_job_ == SystemJob::watch) {
        disable_queued_ = true;
        stop_after_disable_ |= stop_core;
        return true;
    }
    if (os_.busy() || step_ == Step::compiling) { feedback.warning("notice.busy"); return false; }
    if (!active() && !restoring()) return complete_disable(feedback, stop_core, {});
    os_active_ = active();
    os_restoring_ = restoring();
    os_job_ = SystemJob::disable;
    stop_after_disable_ = stop_core;
    if (os_.begin_disable()) return true;
    feedback.error("sysproxy.restore");
    return false;
}

bool HomeProxy::complete_disable(const TitleFeedback& feedback, bool stop_core, const std::string& issue) {
    if (!issue.empty()) feedback.error(issue);
    if (active()) return false; // Keep serving until Windows can be restored.
    detach();
    const bool keep_running = !stop_core && (tun_ || (warm_ && started_));
    const bool stop = keep_running ? false : (std::exchange(started_, false) || stop_core);
    if (stop) {
        const bool was_warm = std::exchange(warm_, false);
        if (was_warm) prepare_ = PreparePhase::failed;
        step_ = Step::idle;
        if (core_.view(current_language()).can_stop && !core_.stop()) {
            feedback.error("notice.core_blocked");
            return false;
        }
    } else if (step_ != Step::idle) {
        // An independently started child belongs to the user. Roll its
        // pending edit back rather than terminating that process.
        step_ = Step::cancelling;
    }
    if (issue.empty() && !stop_core) feedback.success("notice.proxy_off");
    return issue.empty();
}

bool HomeProxy::stop(const TitleFeedback& feedback) {
    resume_.reset();
    return disable(feedback, true);
}

UpdateNetworkView HomeProxy::update_network() const {
    const auto status = activity();
    const auto core = core_.view(current_language());
    UpdateNetworkView view;
    view.live = {core.running, active(), false};
    view.busy = core.busy || status.pending || status.prepare == PreparePhase::preparing || resume_.has_value();
    view.checking = status.checking;
    view.failed = restoring() || status.mismatch || (core.can_stop && !core.running && !core.busy) ||
                  (update_stop_ && update_stop_failed_);
    if (auto* control = core_.network_controller()) {
        const auto net = control->snapshot();
        const auto& ap = net.hotspot;
        view.live.tun = net.tun.has_value();
        view.protected_session = protection_locked(net);
        view.sharing = net.hotspot_owner || net.lock.hotspot_reserved ||
                       ap.pending != hotspot::Operation::none || !ap.session.stopped_confirmed ||
                       ap.session.phase == hotspot::Phase::cleanup_required || (!ap.worker.ok() && ap.start_dispatched);
        view.busy |= !net.ready();
        if (!view.busy && (core.running || update_stop_)) {
            view.failed |= !net.tun_known || net.core_running != core.running ||
                           (update_stop_ && net.result != network::Error::none);
        }
    }
    return view;
}

bool HomeProxy::stop_for_update(const TitleFeedback& feedback) {
    const auto view = update_network();
    if (update_stop_ || view.checking || view.blocker()) return false;
    update_stop_ = true;
    update_stop_failed_ = false;
    if (view.live.core && !stop(feedback)) update_stop_failed_ = true;
    return !update_stop_failed_;
}

void HomeProxy::poll_update_stop(const TitleFeedback& feedback) {
    if (!update_stop_) return;
    if (os_.busy() && !poll_system(feedback)) return;
    // Never run normal TUN reconciliation, health watches or warm-up during
    // this interval. The saved TUN intent belongs to the next instance.
    if (!rollback_) return;
    const auto view = update_network();
    if (view.busy || view.checking) return;
    const auto before = *std::exchange(rollback_, {});
    update_stop_ = false;
    if (view.failed || view.protected_session || view.sharing || active()) return;
    if (before.core) restore_after_update(before.proxy, before.tun);
}

void HomeProxy::cancel_update_stop(UpdateNetworkState before) {
    if (update_stop_) rollback_ = before;
}

void HomeProxy::idle_after_update() {
    warm_ = started_ = tun_ = false;
    tun_result_.reset();
    resume_.reset();
    prepare_ = PreparePhase::stopped;
}

void HomeProxy::restore_after_update(bool proxy, bool tun) {
    if (active() || protected_session()) return;
    idle_after_update();
    resume_ = UpdateNetworkState{true, proxy, tun};
    begin_prepare();
}

void HomeProxy::resume_poll(const DesktopPreview& session, const std::vector<Endpoint>& nodes,
                            const TitleFeedback& feedback) {
    if (!resume_ || activity().pending || os_.busy()) return;
    const auto wanted = *std::exchange(resume_, {});
    if (!session.home.saved || session.home.tun != wanted.tun || tun_result_ ||
        tun_ != wanted.tun || restoring() || protected_session() || !core_.speed_route()) {
        feedback.warning("maintenance.resumeFailed");
        return;
    }
    // Consume before starting any asynchronous work. A failed attempt or
    // later user action must never re-arm a background proxy request.
    if (wanted.proxy && !active()) submit(session, nodes, feedback, true);
}

bool HomeProxy::apply_tun(const DesktopPreview& session, const std::vector<Endpoint>& nodes,
                          const TitleFeedback& feedback) {
    const bool want = session.home.tun;
    if (activity().pending || core_.view(current_language()).busy) return false;
    auto* controller = core_.network_controller();
    if (!controller || protection_locked(controller->snapshot())) return false;
    if (want) {
        const auto route = core_.speed_route();
        if (prepare_ != PreparePhase::ready || !route) return false;
        tun_ = true;
        if (!active()) {
            if (!compile(session, nodes, route->port, Purpose::tun)) {
                settle_tun(false);
                feedback.error("live.invalid");
                return false;
            }
            step_ = Step::compiling;
        } else start_tun(feedback);
    } else {
        tun_ = false;
        const auto result = controller->request_tun(false);
        tun_switching_ = result == network::Error::none;
        if (!tun_switching_) {
            settle_tun(controller->snapshot().tun.has_value());
            feedback.error("settings.net.runtime_failed");
        }
    }
    return true;
}

void HomeProxy::settle_tun(bool actual) {
    tun_switching_ = false;
    if (tun_ != actual) tun_result_ = actual;
    tun_ = actual;
}

void HomeProxy::start_tun(const TitleFeedback& feedback) {
    if (g_tun_service_provider) {
        try {
            tun_service_ = std::async(std::launch::async, g_tun_service_provider, std::ref(core_));
            tun_switching_ = true;
            return;
        } catch (...) {
            settle_tun(false);
            feedback.error("notice.tun_service_failed");
            return;
        }
    }
    request_tun(feedback);
}

void HomeProxy::request_tun(const TitleFeedback& feedback) {
    auto* controller = core_.network_controller();
    if (!controller || controller->request_tun(true) != network::Error::none) {
        settle_tun(false);
        feedback.error("settings.net.runtime_failed");
        return;
    }
    tun_switching_ = true;
}

bool HomeProxy::change(const Home& before, DesktopPreview& next, const std::vector<Endpoint>& nodes,
                       const TitleFeedback& feedback) {
    auto& home = next.home;
    const bool toggle = std::exchange(home.proxy_request, false);
    if (toggle || home.tun != before.tun) resume_.reset();
    const bool requested = home.system_proxy;
    home.system_proxy = active();
    const bool tun_changed = home.tun != before.tun;
    const bool changed = selected_route_changed(before, home) || home.mode != before.mode ||
        home.catalog_revision != before.catalog_revision || home.custom != before.custom;
    if ((toggle || tun_changed || changed) && !allow_change(feedback)) {
        home = before;
        home.system_proxy = active();
        home.proxy_request = false;
        return true;
    }
    if ((os_.busy() && os_job_ != SystemJob::watch) || ((toggle || tun_changed) && activity().pending) || profile_applying_) {
        home.tun = before.tun;
        feedback.warning("notice.busy");
        return true;
    }
    if (prepare_ != PreparePhase::ready && !(toggle && active()) && !(tun_changed && !home.tun)) {
        home.system_proxy = active();
        home.tun = before.tun;
        tun_ = before.tun;
        return true;
    }
    if (tun_changed) {
        if (!apply_tun(next, nodes, feedback) && home.tun) {
            home.tun = false;
            tun_ = false;
        }
    }
    if (toggle) {
        if (active() || step_ != Step::idle) {
            if (step_ != Step::cancelling) disable(feedback, false);
        } else if (requested && !before.system_proxy) {
            if (!home.saved) feedback.io_error("preview.ini");
            else submit(next, nodes, feedback, true);
        }
        home.system_proxy = active();
        return true;
    }
    if (tun_changed) return true;
    if (((!active() && !tun_) && step_ == Step::idle) || step_ == Step::cancelling) return false;
    if (!changed || !home.saved) return false;
    if (step_ != Step::idle) queued_ = true;
    else submit(next, nodes, feedback);
    return true;
}

void HomeProxy::prepare_poll(const DesktopPreview& session, const std::vector<Endpoint>& nodes,
                             const TitleFeedback& feedback) {
    const auto& plans = session.config;
    const auto now = std::chrono::steady_clock::now();
    if (building_.valid() && building_.wait_for(0ms) != std::future_status::ready) return;
    const auto view = core_.view(current_language());
    // A background update check or download must not consume the launch
    // budget of a core that's already installed and available.
    const auto packages = desktop_updates().view();
    if (!submitted_ && packages.busy && packages.current.empty()) {
        prepare_deadline_ = now + prepare_timeout_;
        return;
    }
    if (view.busy) {
        if (now >= prepare_deadline_) prepare_ = PreparePhase::failed;
        return;
    }
    missing_core_ = core_.missing_image();
    const auto remember = [&] {
        preparing_selection_ = plans.selected;
        preparing_yaml_ = plans.document() ? plans.document()->text : std::string{};
        preparing_home_ = session.home;
    };
    if (!submitted_ && !building_.valid()) remember();
    if (!plans.stored() || missing_core_) {
        if (building_.valid()) building_ = {};
        remember();
        prepare_ = plans.invalid_file() ? PreparePhase::invalid_config :
            !plans.stored() ? PreparePhase::missing_config : PreparePhase::missing_core;
        return;
    }
    if (now >= prepare_deadline_) {
        if (building_.valid()) building_ = {};
        prepare_ = PreparePhase::failed;
        return;
    }
    if (view.running && core_.speed_route()) {
        if (building_.valid()) building_ = {};
        prepare_ = PreparePhase::ready;
        preparing_home_.reset();
        preparing_yaml_.clear();
        return;
    }
    if (submitted_) {
        const auto error = core_.snapshot().result.error;
        missing_core_ = missing_core_ || error == core::Error::image_missing;
        if (missing_core_) prepare_ = PreparePhase::missing_core;
        else if (error == core::Error::precheck_failed || error == core::Error::invalid_profile)
            prepare_ = PreparePhase::invalid_config;
        else prepare_ = PreparePhase::failed;
        const auto field = core_.startup_port_conflict();
        if (field.empty()) feedback.error(core_.error_key());
        else feedback.error("live.occupied", field);
        return;
    }
    if (!building_.valid()) {
        if (!compile(session, nodes, 0, Purpose::startup)) prepare_ = PreparePhase::failed;
        return;
    }
    HomeDocument compiled;
    try { compiled = building_.get(); } catch (...) { compiled.error = "live.invalid"; }
    if (inputs_changed(session)) return; // discard a stale result before launching
    if (compiled.document && compiled.document->profile().allow_lan) {
        retain_lan(compiled, core_, true);
        if (compiled.document) feedback.warning("notice.lan_apply");
    }
    if (!compiled.document) {
        prepare_ = compiled.error == "live.node" ? PreparePhase::missing_route : PreparePhase::invalid_config;
        feedback.error(compiled.error, compiled.field);
        return;
    }
    submitted_ = true;
    if (core_.start_home(std::move(compiled.document))) {
        applied_selection_ = std::move(compiling_selection_);
        started_ = true;
    } else {
        missing_core_ = core_.missing_image();
        prepare_ = missing_core_ ? PreparePhase::missing_core : PreparePhase::failed;
        feedback.error(core_.error_key());
    }
}

bool HomeProxy::inputs_changed(const DesktopPreview& session) const {
    const auto& plans = session.config;
    if (!preparing_home_ || preparing_selection_ != plans.selected) return true;
    if ((plans.document() ? std::string_view(plans.document()->text) : std::string_view{}) != preparing_yaml_)
        return true;
    const auto& prev = *preparing_home_;
    const auto& home = session.home;
    return prev.mode != home.mode || prev.selected != home.selected || prev.relays != home.relays ||
           prev.active_group != home.active_group || prev.custom != home.custom ||
           prev.catalog_revision != home.catalog_revision || prev.yaml_target != home.yaml_target;
}

void HomeProxy::poll(const DesktopPreview& session, const std::vector<Endpoint>& nodes,
                     const TitleFeedback& feedback) {
    if (update_stop_) return poll_update_stop(feedback);
    if (os_.busy() && (!poll_system(feedback) || os_.busy())) return;
    // A changed or unreadable Home preference invalidates the handoff.
    // In particular do not enter the ordinary TUN path on a stale request.
    if (resume_ && (!session.home.saved || session.home.tun != resume_->tun) &&
        !building_.valid() && !activity().pending && !submitted_) {
        idle_after_update();
        feedback.warning("maintenance.resumeFailed");
        return;
    }
    if (prepare_ == PreparePhase::stopped) {
        if (!core_.view(current_language()).running) return;
        prepare_ = PreparePhase::ready;
    }
    if (auto* controller = core_.network_controller()) {
        const auto net = controller->snapshot();
        // During a protected restart the controller owns the listener and
        // migrates its claim. Watching a disappearing PID would restore the
        // system proxy too early. Re-pin only once the replacement is final.
        if (protection_transition(net)) {
            if (net.pending == network::Operation::repair) repair_pending_ = true;
            next_watch_ = {};
            return;
        }
        // A failed restart or explicit lock repair can leave the tunnel off.
        // Publish the actual state before the stale Home value can re-arm it.
        if (!activity().pending && net.ready() && net.tun_known && tun_ && !net.tun)
            settle_tun(false);
        if (net.ready() && std::exchange(repair_pending_, false) && !net.core_running.value_or(true)) {
            // Explicit repair stopped this instance. Restore our OS claim
            // normally and wait for a manual retry instead of auto-starting.
            warm_ = started_ = false;
            prepare_ = PreparePhase::failed;
            if (active() || restoring()) disable(feedback, true);
            return;
        }
    }
    if (prepare_ != PreparePhase::preparing && prepare_ != PreparePhase::ready && warm_ &&
        !profile_applying_ && !desktop_updates().view().busy &&
        (inputs_changed(session) || missing_core_ != core_.missing_image())) begin_prepare();
    if (prepare_ == PreparePhase::preparing) {
        prepare_poll(session, nodes, feedback);
        if (resume_ && prepare_ != PreparePhase::preparing && prepare_ != PreparePhase::ready) {
            resume_.reset();
            feedback.error("maintenance.resumeFailed");
        }
        return;
    }
    else if (!profile_applying_ && prepare_ == PreparePhase::failed && step_ == Step::idle) {
        // A timed-out launch must not leave a late child serving without a
        // system proxy claim. Retry cleanup once a pending start settles.
        const auto view = core_.view(current_language());
        if (view.can_stop && !view.busy && core_.stop()) started_ = false;
    } else if (!profile_applying_ && prepare_ == PreparePhase::ready && warm_ && step_ == Step::idle) {
        const auto view = core_.view(current_language());
        // Switching the tunnel replaces the child. A transient stopped
        // snapshot during that operation must not cancel a healthy restart.
        if (!view.running && !view.busy) {
            auto* controller = core_.network_controller();
            if (!controller || controller->snapshot().ready()) prepare_ = PreparePhase::failed;
        }
    }
    if (resume_ && (prepare_ != PreparePhase::ready || !session.home.saved ||
                    session.home.tun != resume_->tun)) {
        resume_.reset();
        feedback.warning("maintenance.resumeFailed");
        return;
    }
    if (prepare_ == PreparePhase::ready && !tun_result_ && !activity().pending && session.home.tun != tun_)
        apply_tun(session, nodes, feedback);
    if (tun_service_.valid()) {
        if (tun_service_.wait_for(0ms) != std::future_status::ready) return;
        auto result = TunServiceResult::failed;
        try { result = tun_service_.get(); } catch (...) {}
        tun_switching_ = false;
        if (result == TunServiceResult::ok && session.home.tun) request_tun(feedback);
        else if (result != TunServiceResult::ok) {
            settle_tun(false);
            feedback.error(result == TunServiceResult::cancelled ? "notice.tun_service_cancelled" :
                           result == TunServiceResult::missing ? "notice.tun_service_missing" :
                           result == TunServiceResult::busy ? "notice.tun_service_busy" :
                           result == TunServiceResult::mismatch ? "notice.tun_service_mismatch" : "notice.tun_service_failed");
        }
    }
    if (tun_switching_) {
        auto* controller = core_.network_controller();
        if (!core_.view(current_language()).busy && (!controller || controller->snapshot().ready())) {
            const bool actual = controller && controller->snapshot().tun.has_value();
            if (actual != tun_) {
                // The installed copy can change between ensuring the helper
                // and pinning the image for the controller's new session.
                const auto error = tun_ ? core_.snapshot().result.error : core::Error::none;
                feedback.error(error == core::Error::image_mismatch ? "notice.tun_service_mismatch" :
                               error == core::Error::busy ? "notice.tun_service_busy" : "settings.net.runtime_failed");
            }
            settle_tun(actual);
        }
    }
    if (resume_ && prepare_ == PreparePhase::ready && !activity().pending) {
        resume_poll(session, nodes, feedback);
        return;
    }
    if (!profile_applying_ && !active() && step_ == Step::idle && started_ && !tun_ && !warm_) {
        const auto view = core_.view(current_language());
        auto* controller = core_.network_controller();
        if (!view.busy && view.can_stop && controller) {
            const auto net = controller->snapshot();
            if (net.ready() && net.tun_known && !net.tun.has_value()) {
                started_ = false;
                if (!core_.stop()) started_ = true;
            }
        }
    }
    if (step_ == Step::idle) {
        const auto now = std::chrono::steady_clock::now();
        // Check only our existing claim. Never block the UI on a slow OS
        // preferences read or race the temporary listener gap of a restart.
        if (!activity().pending && (active() || restoring()) && now >= next_watch_ &&
            !core_.view(current_language()).busy) {
            next_watch_ = now + 1s;
            os_active_ = active();
            os_restoring_ = restoring();
            os_job_ = SystemJob::watch;
            if (!os_.begin_watch(core_.speed_route())) feedback.error("sysproxy.read");
        }
        return;
    }
    const auto operation = step_;
    if (operation == Step::compiling) return finish_compile(session, nodes, feedback);
    {
        auto result = core_.poll_apply();
        if (result == CoreApply::ready) result = core_.finish_apply(operation != Step::cancelling);
        if (result == CoreApply::pending) return;
        if (operation == Step::cancelling) {
            step_ = Step::idle;
            if (result == CoreApply::restore_failed) feedback.error("notice.restore_failed");
            return;
        }
        if (result != CoreApply::committed) {
            if (queued_ && core_.speed_route()) return submit(session, nodes, feedback, operation == Step::attaching);
            return failed(feedback, result == CoreApply::precheck_failed ? "notice.precheck_failed" :
                result == CoreApply::restore_failed ? "notice.restore_failed" :
                result == CoreApply::conflict ? "notice.apply_conflict" : "live.reloadFailed");
        }
    }
    applied_selection_ = std::move(compiling_selection_);
    if (operation == Step::arming_tun) {
        step_ = Step::idle;
        if (!session.home.tun) { tun_ = false; queued_ = false; return; }
        if (std::exchange(queued_, false)) {
            apply_tun(session, nodes, feedback);
            return;
        }
        return start_tun(feedback);
    }
    if (queued_) return submit(session, nodes, feedback, operation == Step::attaching);
    auto route = core_.speed_route();
    if (!route) return failed(feedback, "sysproxy.listener");
    if (operation == Step::attaching) return enable(*route, feedback);
    if (active()) {
        core_.proxy_instance(route->instance);
        next_watch_ = {};
    } else if (!tun_) return failed(feedback, "sysproxy.listener");
    step_ = Step::idle;
    mismatch_ = false;
    feedback.success(operation == Step::switching || !active() ? "live.applied" : "notice.proxy_on");
}

void HomeProxy::shutdown() noexcept {
    try {
        os_.wait();
        if (tun_service_.valid()) tun_service_.wait();
        if (building_.valid()) building_.wait();
        system_.disable();
        if (!active()) detach();
        warm_ = false;
    } catch (...) { /* The independent recovery helper still owns its journal. */ }
}

} // namespace fc
