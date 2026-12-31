#include "lan_notices.h"
#include "i18n.h"
#include <iostream>
#include <semaphore>
#include <stdexcept>

#define CHECK(...) do { if (!(__VA_ARGS__)) throw std::runtime_error( \
    "lan_notices.cpp " + std::to_string(__LINE__) + ": " #__VA_ARGS__); } while (false)

// A delivery delayed by a reload must not start monitoring the old session.
// Both suppliers are synthetic. No live process or TCP inspection is linked.
void delivery(bool stale) {
    using namespace std::chrono_literals;
    const auto current = []() -> std::optional<fc::LanListener> {
        return fc::LanListener{42, 7890, 1, 2, "*", {"10.0.0.0/8"}, {}};
    };
    const auto previous = [](const fc::LanListener& active) noexcept -> std::optional<fc::LanSample> {
        fc::LanSample sample{active, {}};
        --sample.listener.applied;
        return sample;
    };
    const auto same = [](const fc::LanListener& active) noexcept -> std::optional<fc::LanSample> {
        return fc::LanSample{active, {}};
    };
    std::binary_semaphore ready(0);
    fc::LanMonitor monitor(current, stale ? +previous : +same, [&] { ready.release(); return true; });
    CHECK(ready.try_acquire_for(3s));
    CHECK(!monitor.take(true, true));
    CHECK(monitor.status(fc::Language::en) ==
          fc::tf(fc::Language::en, stale ? "tray.wait" : "tray.monitor", std::string("7890")));
}

int main() try {
    using namespace std::chrono_literals;
    delivery(true);
    delivery(false);
    fc::LanPresence roster;
    fc::LanListener listener{1, 7890, 1, 1, "*", {"192.168.0.0/16", "10.0.0.0/8", "fc00::/7"}, {}};
    const std::chrono::steady_clock::time_point start{};
    const auto check = [&](std::chrono::seconds elapsed, std::set<std::string> clients,
                           bool joins = true, bool leaves = true) {
        return roster.observe(fc::LanSample{listener, std::move(clients)}, start + elapsed, joins, leaves);
    };
    const std::string a = "192.168.1.12", b = "fd00::b", c = "10.0.0.4";
    CHECK(!roster.listening() && !check(0s, {a}));
    CHECK(roster.listening());
    const auto join = check(1s, {a, b});
    CHECK(join && join->title.find(L"加入") != std::wstring::npos && join->body.starts_with(L"fd00::b"));
    CHECK(!check(2s, {a, b, b}));
    CHECK(!check(3s, {a}) && !check(17s, {a}));
    CHECK(!check(18s, {a, b})); // Back at the deadline. No exit and rejoin.
    CHECK(!check(19s, {a}) && !check(33s, {a}));
    const auto left = check(34s, {a});
    CHECK(left && left->title.find(L"退出") != std::wstring::npos && left->body.starts_with(L"fd00::b"));
    CHECK(!check(35s, {a}));
    CHECK(!check(36s, {a, b}, false, true));
    CHECK(!check(37s, {a}, false, true));
    const auto leave_only = check(52s, {a}, false, true);
    CHECK(leave_only && leave_only->body == left->body);
    const auto join_only = check(53s, {a, b}, true, false);
    CHECK(join_only && join_only->body == join->body);
    CHECK(!check(54s, {a}) && !check(69s, {a}, true, false) && !check(70s, {a}));
    CHECK(!check(71s, {}));
    const auto both = check(86s, {b, c});
    CHECK(both && both->body.find(L"2 台") != std::wstring::npos && both->body.find(L"退出") != std::wstring::npos);

    CHECK(!roster.observe({}, start + 87s, true, true));
    CHECK(!roster.listening() && !check(110s, {a}));
    listener.pid = 2;
    CHECK(!check(111s, {b}) && !check(140s, {b}));
    ++listener.instance; // PID reuse must not carry over the previous roster.
    CHECK(!roster.listening(listener) && !check(141s, {a}) && roster.listening(listener));
    ++listener.applied;
    CHECK(!check(142s, {c}));
    listener.denied = {"10.0.0.0/16"};
    CHECK(!check(143s, {b}));
    listener.port = 7900;
    CHECK(!check(150s, {}));
    CHECK(check(151s, {a}).has_value());
    for (const auto joined : {true, false}) {
        const auto test = fc::preview_lan_notice(joined);
        CHECK(test.title.find(L"测试") != std::wstring::npos && test.title.size() < 64 && test.body.size() < 256);
        CHECK(test.body.find(L"测试") != std::wstring::npos);
        CHECK((test.title + test.body).find_first_of(L"0123456789") == std::wstring::npos);
        CHECK(test.title.find(joined ? L"加入" : L"退出") != std::wstring::npos);
    }
    std::cout << "PASS LAN proxy notification timing, batching, rebasing and independent switches\n";
    return 0;
} catch (const std::exception& error) {
    std::cerr << error.what() << '\n';
    return 1;
}
