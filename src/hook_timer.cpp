#include "hook_timer.h"

#include <charconv>
#include <format>
#include <utility>

namespace fc {
using namespace std::chrono_literals;

int TimerDraft::seconds() const {
    constexpr int scales[] = {1, 60, 3600};
    if (unit < 0 || unit > 2 || amount.empty() || amount.size() > 6) return 0;
    int n = 0;
    const auto end = amount.data() + amount.size();
    const auto parsed = std::from_chars(amount.data(), end, n);
    if (parsed.ec != std::errc{} || parsed.ptr != end || n < 1 || n > 604800 / scales[unit]) return 0;
    return n * scales[unit];
}

std::string countdown(int seconds) {
    return std::format("{:02}:{:02}:{:02}", seconds / 3600, seconds / 60 % 60, seconds % 60);
}

HookTimer& hook_timer() {
    static HookTimer service;
    return service;
}

bool HookTimer::start(TimerDraft plan, Time now) {
    if (running_ || !plan.seconds() || plan.action < TimedAction::proxy_off || plan.action >= TimedAction::count ||
        (plan.launches() && plan.file.path.empty())) return false;
    if (!plan.launches()) plan.file = {};
    deadline_ = now + std::chrono::seconds(plan.seconds());
    plan_ = std::move(plan);
    started_ = sent_proxy_ = sent_tun_ = false;
    running_ = true;
    return true;
}

int HookTimer::remaining(Time now) const {
    if (!running_ || now >= deadline_) return 0;
    return int(std::chrono::ceil<std::chrono::seconds>(deadline_ - now).count());
}

TimerStep HookTimer::finish(TimerStep step) {
    running_ = false;
    return step;
}

TimerStep HookTimer::abort() { return finish(TimerStep::failed); }

bool HookTimer::cancel() {
    if (!running_ || started_) return false;
    running_ = false;
    return true;
}

TimerStep HookTimer::advance(TimerTargets state, Time now) {
    using enum TimerStep;
    if (!due(now)) return wait;
    if (!started_) {
        started_ = true;
        limit_ = now + 45s;
    }
    if (plan_.action == TimedAction::quit) return finish(quit);
    if (plan_.launches()) return finish(launch);
    if (now >= limit_) return abort();
    if (state.busy) return wait;
    if (!state.ready) return abort();

    // -1 preserves the other switch. Bring up a requested replacement before
    // tearing down the previous path. Wait for each transition to settle.
    int proxy = -1, tun = -1;
    switch (plan_.action) {
    case TimedAction::proxy_on: proxy = 1; break;
    case TimedAction::proxy_off: proxy = 0; break;
    case TimedAction::tun_on: tun = 1; break;
    case TimedAction::tun_off: tun = 0; break;
    case TimedAction::both_off: proxy = tun = 0; break;
    case TimedAction::both_on: proxy = tun = 1; break;
    case TimedAction::proxy_only: proxy = 1; tun = 0; break;
    case TimedAction::tun_only: proxy = 0; tun = 1; break;
    default: return abort();
    }
    // Never retry a refused or superseded switch on the user's behalf.
    auto send = [&](bool& sent, TimerStep next) {
        if (sent) return abort();
        sent = true;
        return next;
    };
    if (proxy == 1 && !state.proxy) return send(sent_proxy_, enable_proxy);
    if (tun == 1 && (!state.tun || !state.tun_requested)) {
        if (state.tun_requested) return abort();
        return send(sent_tun_, enable_tun);
    }
    if (proxy == 0 && state.proxy) return send(sent_proxy_, disable_proxy);
    if (tun == 0 && (state.tun || state.tun_requested)) {
        if (!state.tun_requested) return abort();
        return send(sent_tun_, disable_tun);
    }
    return finish(done);
}
} // namespace fc
