#include "hook_timer_desktop.h"
#include "hook_timer.h"
#include "home_proxy.h"

namespace fc {
bool poll_hook_timer(const std::function<Home()>& read, const std::function<void(Home)>& publish,
                     const TitleFeedback& feedback) {
    auto& timer = hook_timer();
    if (!timer.due() || !read || !publish) return false;
    try {
        auto home = read();
        TimerTargets state;
        if (!timer.plan().launches() && timer.plan().action != TimedAction::quit) {
            const auto& proxy = home_proxy();
            if (!proxy.allow_change(feedback)) {
                timer.abort();
                return false;
            }
            const auto activity = proxy.activity();
            const auto& core = desktop_core();
            const auto view = core.view(current_language());
            state.proxy = proxy.active();
            state.tun_requested = home.tun;
            const auto action = timer.plan().action;
            const bool proxy_only_change = action == TimedAction::proxy_on || action == TimedAction::proxy_off;
            const bool disabling = action == TimedAction::proxy_off || action == TimedAction::tun_off ||
                                   action == TimedAction::both_off;
            state.busy = activity.pending || activity.prepare == PreparePhase::preparing || view.busy ||
                         proxy.restoring() || state.proxy != home.system_proxy;
            state.ready = activity.prepare == PreparePhase::ready && (!activity.mismatch || disabling);
            if (auto* controller = core.network_controller()) {
                const auto network = controller->snapshot();
                state.busy |= !network.ready();
                if (!proxy_only_change) state.ready &= network.tun_known;
                state.tun = network.tun.has_value();
            } else if (!proxy_only_change && (view.running || view.error)) {
                state.ready = false;
            }
        }
        const auto next = timer.advance(state);
        switch (next) {
        case TimerStep::wait: return false;
        case TimerStep::quit: return true;
        case TimerStep::launch:
            if (run_hook_file(timer.plan().file)) feedback.success("timer.launched");
            else feedback.error("timer.launch_failed");
            return false;
        case TimerStep::done:
            feedback.success("timer.done");
            return false;
        case TimerStep::failed: break;
        case TimerStep::enable_proxy:
        case TimerStep::disable_proxy:
            if (home.saved || next == TimerStep::disable_proxy) {
                home.system_proxy = next == TimerStep::enable_proxy;
                home.proxy_request = true;
                publish(std::move(home));
                return false;
            }
            break;
        case TimerStep::enable_tun:
        case TimerStep::disable_tun:
            if (home.saved) {
                auto updated = toggle_tun(std::move(home));
                if (updated.saved && updated.tun == (next == TimerStep::enable_tun)) {
                    publish(std::move(updated));
                    return false;
                }
            }
            break;
        }
    } catch (...) { /* Report an action failure without disclosing user paths. */ }
    timer.abort();
    feedback.error("timer.failed");
    return false;
}
} // namespace fc
