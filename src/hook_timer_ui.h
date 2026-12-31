#pragma once
#include "hook_timer.h"
#include "i18n.h"
#include <array>
#include <vector>

namespace fc {
inline constexpr std::array timer_actions{
    "timer.proxy_off", "timer.proxy_on", "timer.tun_off", "timer.tun_on",
    "timer.both_off", "timer.both_on", "timer.proxy_only", "timer.tun_only",
    "timer.quit", "timer.launch"
};
static_assert(timer_actions.size() == int(TimedAction::count));
inline std::vector<std::string> timer_labels(Language lang) {
    std::vector<std::string> result;
    for (auto key : timer_actions) result.push_back(tr(lang, key));
    return result;
}
inline std::string timer_label(Language lang, TimedAction action) {
    return tr(lang, timer_actions.at(int(action)));
}
inline std::vector<std::string> timer_units(Language lang) {
    return {tr(lang, "timer.seconds"), tr(lang, "timer.minutes"), tr(lang, "timer.hours")};
}
inline std::string start_timer(const TimerDraft& plan) {
    if (!plan.seconds()) return tr("timer.range");
    if (plan.launches()) {
        auto issue = validate_hook_file(plan.file);
        if (!issue.empty()) return issue;
    }
    return hook_timer().start(plan) ? std::string{} : tr("timer.busy");
}
} // namespace fc
