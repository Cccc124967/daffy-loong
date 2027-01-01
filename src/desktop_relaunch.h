#pragma once
#include "core_updates.h"
#include "home_proxy.h"
#include "relaunch.h"
#include "tray.h"

namespace fc {
inline const char* setup_blocker() {
    return home_proxy().update_network().blocker();
}
inline const char* setup_hint(bool busy) {
    if (const auto* reason = setup_blocker()) return reason;
    return busy ? "maintenance.setupBlocked" : "maintenance.setupHint";
}

inline void start_desktop_network(const TitleFeedback& feedback) {
    auto& proxy = home_proxy();
    proxy.recover(feedback);
#ifdef _WIN32
    if (const auto previous = take_update_resume()) {
        if (previous->core) proxy.restore_after_update(previous->proxy, previous->tun);
        else proxy.idle_after_update();
        return;
    }
#endif
    proxy.begin_prepare();
}

inline UpdateTransition setup_transition;
inline bool pausing_for_update() { return setup_transition.before.has_value(); }

#ifdef _WIN32
inline Relaunch advance_setup(const TitleFeedback& feedback) {
    using Step = UpdateTransition::Step;
    auto& proxy = home_proxy();
    auto& transition = setup_transition;
    if (transition.before) proxy.poll_update_stop(feedback);
    auto view = proxy.update_network();
    view.busy |= desktop_updates().view().busy;
    switch (transition.next(view, setup_waiting())) {
    case Step::wait: return Relaunch::preparing;
    case Step::prepare:
        // Persist first: a full disk must not take a healthy connection down.
        if (save_update_resume(view.live) && proxy.update_network().live == view.live) {
            transition.before = view.live;
            if (proxy.stop_for_update(feedback)) return Relaunch::preparing;
        }
        break;
    case Step::permit: {
        const auto result = finish_setup(true);
        if (result != Relaunch::accepted) {
            proxy.cancel_update_stop(*transition.before);
            transition.before.reset();
        }
        return result;
    }
    case Step::abort: break;
    }
    if (transition.before) proxy.cancel_update_stop(*transition.before);
    transition.before.reset();
    return finish_setup(false);
}
#endif

// Poll on the UI thread from JMN or the native tray timer. Recheck just before
// shutdown as background work can start while the wizard is open.
inline bool finish_relaunch(const TitleFeedback& feedback) {
    if (!preparing_relaunch()) return false;
    auto result = poll_relaunch();
#ifdef _WIN32
    if (result == Relaunch::setup_ready) result = advance_setup(feedback);
#endif
    if (result == Relaunch::preparing) return false;
    setup_modal(false);
    if (result == Relaunch::accepted) return true;
    if (result == Relaunch::setup_closed) feedback.warning("maintenance.setupClosed");
    if (result == Relaunch::setup_blocked) feedback.warning("maintenance.setupInterrupted");
    if (result == Relaunch::setup_failed) feedback.error("maintenance.setupFailed");
    if (result == Relaunch::failed) feedback.error("maintenance.restartError");
    return false;
}
} // namespace fc
