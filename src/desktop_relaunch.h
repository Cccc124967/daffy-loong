#pragma once
#include "core_updates.h"
#include "home_proxy.h"
#include "relaunch.h"
#include "tray.h"

namespace fc {
inline bool setup_network_busy() {
    const auto& proxy = home_proxy();
    return proxy.activity().pending || proxy.active() || proxy.restoring() || proxy.protected_session();
}

// Poll on the UI thread from JMN or the native tray timer. Recheck just before
// shutdown as background work can start while the wizard is open.
inline bool finish_relaunch(const TitleFeedback& feedback) {
    if (!preparing_relaunch()) return false;
    const auto core = desktop_core().view(current_language());
    const auto result = poll_relaunch(!core.running && !core.busy && !core.can_stop &&
                                      !desktop_updates().view().busy && !setup_network_busy());
    if (result == Relaunch::preparing) return false;
    setup_modal(false);
    if (result == Relaunch::accepted) return true;
    if (result == Relaunch::setup_closed) feedback.warning("maintenance.setupClosed");
    if (result == Relaunch::setup_blocked) feedback.warning("maintenance.setupBlocked");
    if (result == Relaunch::setup_failed) feedback.error("maintenance.setupFailed");
    if (result == Relaunch::failed) feedback.error("maintenance.restartError");
    return false;
}
} // namespace fc
