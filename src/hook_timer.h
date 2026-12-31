#pragma once

#include "hook_settings.h"
#include <chrono>
#include <cstdint>
#include <string_view>

namespace fc {

enum class TimedAction {
    proxy_off, proxy_on, tun_off, tun_on, both_off, both_on, proxy_only, tun_only, quit, launch, count
};

struct TimerDraft {
    std::string amount = "30";
    int unit = 1; // seconds, minutes, hours
    TimedAction action = TimedAction::proxy_off;
    HookFile file;
    bool operator==(const TimerDraft&) const = default;
    int seconds() const;
    bool launches() const { return action == TimedAction::launch; }
};

struct TimerTargets {
    bool proxy = false, tun = false;       // verified against the live controller
    bool tun_requested = false;           // the persisted Home switch
    bool busy = false, ready = true;
};

enum class TimerStep { wait, enable_proxy, disable_proxy, enable_tun, disable_tun, quit, launch, done, failed };

// UI-thread only. The desktop owns one deadline for this run. Closing a popup,
// changing pages or hiding the window cannot reschedule it.
class HookTimer {
public:
    using Clock = std::chrono::steady_clock;
    using Time = Clock::time_point;
    bool start(TimerDraft plan, Time now = Clock::now());
    bool cancel();
    bool running() const { return running_; }
    bool firing() const { return running_ && started_; }
    const TimerDraft& plan() const { return plan_; }
    int remaining(Time now = Clock::now()) const;
    bool due(Time now = Clock::now()) const { return running_ && now >= deadline_; }
    TimerStep advance(TimerTargets state, Time now = Clock::now());
    TimerStep abort();

private:
    TimerDraft plan_;
    Time deadline_{}, limit_{};
    bool running_ = false, started_ = false;
    bool sent_proxy_ = false, sent_tun_ = false;
    TimerStep finish(TimerStep step);
};

HookTimer& hook_timer();
std::string countdown(int seconds);

} // namespace fc
