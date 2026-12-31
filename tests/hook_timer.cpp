#include "hook_timer.h"

#include <iostream>
#include <stdexcept>

namespace {
using namespace fc;
using namespace std::chrono_literals;
using Action = TimedAction;
using Step = TimerStep;
constexpr HookTimer::Time start_time{};
constexpr auto deadline = start_time + 1s;
constexpr auto tick = HookTimer::Clock::duration{1};

#define CHECK(...) do { if (!(__VA_ARGS__)) throw std::runtime_error( \
    "hook_timer.cpp " + std::to_string(__LINE__) + ": " #__VA_ARGS__); } while (false)

TimerDraft draft(Action action) {
    return {"1", 0, action, {"virtual file.py", false}};
}

void check_idle(HookTimer& timer, HookTimer::Time now) {
    CHECK(!timer.running() && !timer.firing() && !timer.due(now));
    CHECK(timer.remaining(now) == 0 && !timer.cancel());
    CHECK(timer.advance({}, now) == Step::wait);
    CHECK(timer.advance({}, now + 24h) == Step::wait);
}

void duration_and_validation() {
    CHECK(TimerDraft{}.seconds() == 1800);
    CHECK(countdown(0) == "00:00:00");
    CHECK(countdown(59) == "00:00:59");
    CHECK(countdown(60) == "00:01:00");
    CHECK(countdown(3599) == "00:59:59");
    CHECK(countdown(3661) == "01:01:01");
    CHECK(countdown(604800) == "168:00:00");
    HookTimer timer;
    check_idle(timer, start_time);
    constexpr int scales[] = {1, 60, 3600};
    for (int unit = 0; unit < 3; ++unit) {
        auto plan = draft(Action::proxy_off);
        plan.unit = unit;
        CHECK(plan.seconds() == scales[unit]);
        plan.amount = std::to_string(604800 / scales[unit]);
        CHECK(plan.seconds() == 604800 && timer.start(plan, start_time));
        CHECK(timer.remaining(start_time) == 604800);
        CHECK(timer.remaining(start_time + 168h - tick) == 1);
        CHECK(timer.advance({}, start_time + 168h) == Step::done);
        plan.amount = std::to_string(604800 / scales[unit] + 1);
        CHECK(plan.seconds() == 0 && !timer.start(plan, start_time));
    }
    for (auto amount : {"", "0", "000000", "-1", "+1", " 1", "1 ", "1.5", "1s", "1e3", "0000001"}) {
        auto plan = draft(Action::quit);
        plan.amount = amount;
        CHECK(!plan.seconds() && !timer.start(plan, start_time));
    }
    for (int unit : {-1, 3}) {
        auto plan = draft(Action::quit);
        plan.unit = unit;
        CHECK(!plan.seconds() && !timer.start(plan, start_time));
    }
    CHECK(!timer.start(draft(Action::count), start_time));
    CHECK(!timer.start(draft(static_cast<Action>(-1)), start_time));
    auto missing = draft(Action::launch);
    missing.file = {"", true};
    CHECK(!timer.start(missing, start_time));
    check_idle(timer, start_time);
}

// The table is the expected sequence of controller requests. Simulate each
// acknowledgement in memory, without ever dispatching a real command.
void actions() {
    using enum Step;
    struct Path { Step first = done, second = done; };
    struct Row { Action action; Path paths[4]; };
    constexpr Row cases[] = {
        //                    Neither                      Proxy only                    TUN only                      Both
        {Action::proxy_off,  {{},                         {disable_proxy},              {},                           {disable_proxy}}},
        {Action::proxy_on,   {{enable_proxy},             {},                           {enable_proxy},               {}}},
        {Action::tun_off,    {{},                         {},                           {disable_tun},                {disable_tun}}},
        {Action::tun_on,     {{enable_tun},               {enable_tun},                 {},                           {}}},
        {Action::both_off,   {{},                         {disable_proxy},              {disable_tun},                {disable_proxy, disable_tun}}},
        {Action::both_on,    {{enable_proxy, enable_tun}, {enable_tun},                 {enable_proxy},               {}}},
        {Action::proxy_only, {{enable_proxy},             {},                           {enable_proxy, disable_tun},  {disable_tun}}},
        {Action::tun_only,   {{enable_tun},               {enable_tun, disable_proxy},  {},                           {disable_proxy}}},
        {Action::quit,       {{quit},                     {quit},                       {quit},                       {quit}}},
        {Action::launch,     {{launch},                   {launch},                     {launch},                     {launch}}},
    };
    static_assert(std::size(cases) == static_cast<int>(Action::count));
    HookTimer timer;
    auto now = start_time;
    for (const auto& row : cases) {
        for (int initial = 0; initial < 4; ++initial) {
            const auto plan = draft(row.action);
            const bool tun = (initial & 2) != 0;
            TimerTargets state{(initial & 1) != 0, tun, tun};
            CHECK(timer.start(plan, now));
            CHECK(timer.plan().action == row.action);
            CHECK(timer.plan().file == (plan.launches() ? plan.file : HookFile{}));
            now += 1s;
            CHECK(timer.advance(state, now - tick) == wait && !timer.firing());
            CHECK(timer.due(now) && timer.remaining(now) == 0);
            if (row.action == Action::quit || row.action == Action::launch) {
                // A file task or quit request does not need the network controller.
                state.busy = true;
                state.ready = false;
            }
            const auto path = row.paths[initial];
            for (auto expected : {path.first, path.second, done}) {
                CHECK(timer.advance(state, now) == expected);
                if (expected == done || expected == launch || expected == quit) break;
                CHECK(timer.running() && timer.firing() && !timer.cancel());
                state.busy = true;
                now += 1ms;
                CHECK(timer.advance(state, now) == wait);
                if (expected == enable_proxy || expected == disable_proxy)
                    state.proxy = expected == enable_proxy;
                else
                    state.tun_requested = state.tun = expected == enable_tun;
                now += 1ms;
                CHECK(timer.advance(state, now) == wait);
                state.busy = false;
                now += 1ms;
            }
            check_idle(timer, now);
            now += 24h;
        }
    }
}

void cancellation_and_deadlines() {
    HookTimer timer;
    auto file = draft(Action::launch);
    file.amount = "2";
    CHECK(timer.start(file, start_time));
    file.file.path.clear();
    CHECK(timer.plan().file.path == "virtual file.py");
    CHECK(timer.remaining(start_time + 1s - tick) == 2);
    CHECK(timer.remaining(start_time + 1s) == 1);
    CHECK(!timer.start(draft(Action::quit), start_time + 1s));
    CHECK(!timer.due(start_time + 2s - tick));
    CHECK(timer.cancel());
    check_idle(timer, start_time + 2s);

    const TimerTargets busy{false, false, false, true, false};
    CHECK(timer.start(draft(Action::proxy_on), start_time));
    // An overdue timer gets its transition window from the first firing tick.
    const auto late = deadline + 2h;
    CHECK(timer.advance(busy, late) == Step::wait);
    CHECK(timer.firing() && !timer.cancel() && !timer.start(draft(Action::quit), late));
    CHECK(timer.advance(busy, late + 45s - tick) == Step::wait);
    CHECK(timer.advance(busy, late + 45s) == Step::failed);
    check_idle(timer, late + 45s);

    CHECK(timer.start(draft(Action::both_on), start_time));
    CHECK(timer.advance(busy, deadline) == Step::wait);
    CHECK(timer.advance({}, deadline + 40s) == Step::enable_proxy);
    CHECK(timer.advance({true}, deadline + 44s) == Step::enable_tun);
    CHECK(timer.advance(busy, deadline + 45s) == Step::failed); // No per-step extension.
    check_idle(timer, deadline + 45s);
}

void failed_transitions() {
    HookTimer timer;
    for (auto action : {Action::proxy_on, Action::proxy_off, Action::tun_on, Action::tun_off}) {
        const bool tun = action == Action::tun_off;
        TimerTargets initial{action == Action::proxy_off, tun, tun};
        CHECK(timer.start(draft(action), start_time));
        initial.ready = false;
        CHECK(timer.advance(initial, deadline) == Step::failed);
        CHECK(timer.start(draft(action), start_time));
        initial.ready = true;
        const auto step = timer.advance(initial, deadline);
        CHECK(step == Step::enable_proxy || step == Step::disable_proxy ||
              step == Step::enable_tun || step == Step::disable_tun);
        CHECK(timer.advance(initial, deadline + tick) == Step::failed); // No retries.
        check_idle(timer, deadline + tick);
    }
    // An unavailable snapshot cannot confirm even an apparent no-op.
    CHECK(timer.start(draft(Action::tun_off), start_time));
    CHECK(timer.advance({.ready = false}, deadline) == Step::failed);

    // A failed TUN request must not silently drop the still-working proxy.
    CHECK(timer.start(draft(Action::tun_only), start_time));
    CHECK(timer.advance({true}, deadline) == Step::enable_tun);
    CHECK(timer.advance({true, false, true}, deadline + tick) == Step::failed);
    check_idle(timer, deadline + tick);
    CHECK(timer.start(draft(Action::tun_off), start_time));
    CHECK(timer.advance({false, true, false}, deadline) == Step::failed);
    CHECK(timer.start(draft(Action::tun_off), start_time));
    CHECK(timer.advance({false, false, true}, deadline) == Step::disable_tun);
    CHECK(timer.advance({}, deadline + tick) == Step::done);
    CHECK(timer.start(draft(Action::tun_on), start_time));
    CHECK(timer.advance({false, true, false}, deadline) == Step::enable_tun);
    CHECK(timer.advance({false, true, true}, deadline + tick) == Step::done);

    CHECK(timer.start(draft(Action::proxy_only), start_time));
    CHECK(timer.advance({false, true, true}, deadline) == Step::enable_proxy);
    CHECK(timer.abort() == Step::failed);
    check_idle(timer, deadline);
}
} // namespace

int main() try {
    duration_and_validation();
    actions();
    cancellation_and_deadlines();
    failed_transitions();
    std::cout << "Hook timer tests passed (10 actions, 40 initial states, virtual time).\n";
    return 0;
} catch (const std::exception& error) {
    std::cerr << error.what() << '\n';
    return 1;
}
