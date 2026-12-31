#pragma once
#include "title_feedback.h"
#include "home_model.h"
#include "preferences.h"
#include "service_model.h"

namespace fc {

// Report what the operation actually changed. These are independent of log
// recording, log filters and the current page. Never repeat the startup log.
inline void report_home(const TitleFeedback& feedback, const Home& before, const Home& after) {
    if (!after.saved) return feedback.io_error("preview.ini");
    if (after.system_proxy != before.system_proxy)
        return feedback.success(after.system_proxy ? "notice.proxy_on" : "notice.proxy_off");
    if (after.tun != before.tun)
        return feedback.success(after.tun ? "notice.tun_on" : "notice.tun_off");
    if (after.mode != before.mode)
        return feedback.success(after.mode == ProxyMode::rule ? "notice.rule" :
                                after.mode == ProxyMode::global ? "notice.global" : "notice.direct");
    if (after.catalog_revision != before.catalog_revision) return feedback.success("notice.nodes_updated");
    if (before.updated != after.updated) return feedback.success("event.update");
    if (before.custom != after.custom) return feedback.success("notice.route_edited");
    if (before.favorite_slots() != after.favorite_slots()) return feedback.success("notice.favorites");
    if (selected_route_changed(before, after))
        feedback.success("notice.route_changed");
}

inline void report_preferences(const TitleFeedback& feedback, const Preferences& before, const Preferences& after) {
    if (!after.saved) return feedback.io_error("ui.ini");
    if (before.language != after.language) return feedback.success("notice.language");
    if (before != after) feedback.saved(true);
}

// A test batch can finish over several UI ticks. Report once at the end
// and include timeouts from earlier ticks, never those from a previous test.
inline void report_checks(const TitleFeedback& feedback, const Home&,
                          const Checks& before, const Checks& after) {
    if (!after.route || before.route != after.route || after.busy() || !before.busy()) return;
    if (after.failed) feedback.warning(after.unavailable ? "speed.unavailable" : "speed.warning");
    else feedback.success("speed.complete");
}

} // namespace fc
