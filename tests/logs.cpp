#include "log_events.h"
#include "title_results.h"
#include "log_motion.h"
#include "node_view.h"
#include <windows.h>
#include <cmath>
#include <iostream>
#include <limits>
#include <stdexcept>

using namespace fc;

void test_log_preferences();

#define CHECK(...) do { if (!(__VA_ARGS__)) throw std::runtime_error( \
    std::to_string(__LINE__) + ": " #__VA_ARGS__); } while (false)

static void history() {
    Logbook book;
    CHECK(!LogFilter{}.active() && book.filter({}).empty());
    book.add(LogLevel::debug, "代理", "Tokyo");
    book.add(LogLevel::warning, "配置", "Bad\nDNS\tentry");
    book.add(LogLevel::error, "代理", "Tokyo");
    book.add(LogLevel::info, "应用", "已启动");
    const auto all = book.filter({});
    CHECK(all.size() == 4 && all.front().id == 4 && all.back().id == 1);
    CHECK(all[2].message.find_first_of("\r\n\t") == std::string::npos);
    CHECK(all[0].time.size() == 8 && all[0].date.size() == 10);
    const auto matches = book.filter({0, "代理", "tOkYo"});
    CHECK(matches == std::vector<LogRecord>{all[1], all[3]});
    CHECK(log_text(matches) == all[3].line() + "\r\n" + all[1].line());
    CHECK(log_text({}).empty());
    CHECK(book.filter({3, "代理", "TOKYO"}) == std::vector<LogRecord>{all[1]});
    CHECK(book.filter({3, "配置", "TOKYO"}).empty());
    CHECK(book.filter({0, "全部来源", "警告"}) == book.filter({2}));
    CHECK(book.filter({0, "全部来源", "debug"}) == book.filter({4}));

    // A paused snapshot remains readable after eviction and clearing the live view.
    const auto paused = book;
    for (int i = 0; i < Logbook::capacity; ++i) book.add(LogLevel::info, "应用", std::to_string(i));
    CHECK(book.rows.size() == Logbook::capacity && book.rows.back().id == 5);
    const auto latest = book.serial;
    book.rows.clear();
    book.add(LogLevel::debug, "应用", "next");
    CHECK(book.rows.size() == 1 && book.rows.front().id == latest + 1);
    CHECK(paused.filter({}) == all && paused.serial == 4);
}

static void log_wheel() {
    Logbook book;
    for (int i = 0; i < 10; ++i) book.add(LogLevel::info, "应用", "行");
    const auto start = LogWheel{}.sync(book.filter({}), 240, 40);
    CHECK(start.behind == 0 && start.offset() == 160);
    const auto reading = start.seek(80);
    book.add(LogLevel::debug, "配置", "隐藏");
    book.add(LogLevel::info, "应用", "新增");
    const auto rows = book.filter({1});
    const auto held = reading.sync(rows, 240, 40);
    CHECK(held.offset() == 80 && held.unread == 1 && held.width() == reading.width());
    const auto live = start.sync(rows, 240, 40);
    CHECK(live.offset() == 200 && live.unread == 0 && held.seek(200).unread == 0);
    CHECK(held.sync(rows, 600, 40).behind == 0);

    // The first frame of the next arrival must leave existing rows untouched.
    const auto before = live.visible(rows, live.width(), true);
    book.add(LogLevel::info, "应用", "下一条");
    const auto next = book.filter({1});
    const auto incoming = live.sync(next, 240, 40).visible(next, live.width(), true);
    CHECK(!before.empty() && incoming.size() == before.size() + 1);
    const auto& previous = incoming[incoming.size() - 2];
    CHECK(previous.entry.id == before.back().entry.id && previous.y == before.back().y);
    CHECK(previous.sx == before.back().sx && previous.opacity == before.back().opacity);

    const float sample = .25f * start.width() + .75f * live.width();
    const auto rising = live.visible(rows, sample, true);
    const auto settled = live.visible(rows, live.width(), true);
    const auto flat = live.visible(rows, start.width(), false);
    CHECK(!rising.empty() && !settled.empty() && !flat.empty());
    CHECK(rising.back().entry.id == rows.front().id && rising.back().y > settled.back().y);
    const auto& edge = rising.back();
    const auto& center = rising[rising.size() / 2];
    CHECK(edge.sx < center.sx && edge.sy < center.sy && edge.opacity < center.opacity);
    for (std::size_t i = 1; i < rising.size(); ++i)
        CHECK(rising[i - 1].entry.id < rising[i].entry.id && rising[i - 1].y < rising[i].y);
    CHECK(flat.back().entry.id == rows.front().id && flat.back().y == 200);
    CHECK(flat.back().sx == 1 && flat.back().sy == 1 && flat.back().opacity == 1);

    // The side view follows the original right-edge arc without changing row width.
    constexpr float row_width = 820.f;
    constexpr float tolerance = 2 * row_width * std::numeric_limits<float>::epsilon();
    const auto side = live.visible(rows, live.width(), true, row_width, 1);
    const auto moving = live.visible(rows, sample, true, row_width, 1);
    CHECK(side.size() == settled.size() && moving.size() == rising.size());
    const auto count = std::size_t(live.height / live.tall);
    CHECK(side.size() >= count);
    const auto first = side.size() - count;
    for (std::size_t i = 0; i < count / 2; ++i) {
        const float top = side[first + i].x;
        CHECK(std::abs(top - side[side.size() - 1 - i].x) <= tolerance);
        if (i) CHECK(top < side[first + i - 1].x);
    }
    for (const auto& pose : moving) {
        CHECK(pose.sx == 1 && std::abs(pose.trim - row_width * .036f) <= tolerance);
        CHECK(pose.x >= 0 && pose.x <= pose.trim);
    }
    const auto right = [](const LogPose& p) { return p.x + (row_width - p.trim) * p.sx; };
    const float left_delta = moving.back().x - side.back().x;
    CHECK(left_delta > 0 && std::abs(right(moving.back()) - right(side.back()) - left_delta) <= tolerance);
    for (const auto& pose : rising) CHECK(pose.x == 0 && pose.trim == 0);
    for (const auto& pose : live.visible(rows, sample, false, row_width, 1))
        CHECK(pose.x == 0 && pose.trim == 0 && pose.sx == 1);

    // Eviction shifts the top offset by one row while the reader stays on the same entry.
    while (book.rows.size() < Logbook::capacity) book.add(LogLevel::info, "应用", "行");
    const auto full = LogWheel{}.sync(book.filter({}), 240, 40).seek(80, true);
    book.add(LogLevel::info, "应用", "新增");
    const auto rolled = full.sync(book.filter({}), 240, 40);
    CHECK(rolled.offset() == 40 && rolled.unread == 1 && rolled.width() == full.width());
}

static void transitions() {
    // The built-in endpoint catalog is available without calling load_home().
    Home home;
    Preferences prefs;
    using_renderer = Renderer::software;
    prefs.renderer = Renderer::software;
    DesktopPreview session(home, endpoints());
    Logbook book;
    log_start(book, session, prefs);
    CHECK(!book.rows.empty());
    const auto snapshot = book;
    CHECK(book.filter({1, "应用", "DESKTOP APPLICATION STARTED"}, Language::en).size() == 1);
    CHECK(book.filter({1, "应用", "桌面程序已启动"}, Language::zh).size() == 1);
    CHECK(book.filter({1, "应用", "桌面程序已启动"}, Language::en).empty());
    CHECK(log_text(book.filter({}), Language::en).find("[App] Desktop application started") != std::string::npos);
    CHECK(book == snapshot);
    for (const auto& row : book.rows)
        CHECK(std::ranges::find(log_sources, row.source) != log_sources.end());

    Preferences requested = prefs;
    requested.renderer = Renderer::vulkan;
    log_start(book, session, requested);
    CHECK(book.filter({2, "应用", "vulkan"}).size() == 1);
    requested.renderer = Renderer::metal;
    log_start(book, session, requested);
    CHECK(book.filter({2, "应用", "metal"}, Language::en).size() == 1);
    CHECK(book.filter({2, "应用", "软件光栅"}, Language::zh).size() == 2);
    using_renderer = Renderer::metal;
    log_start(book, session, requested);
    CHECK(book.filter({4, "应用", "metal"}, Language::en).size() == 1);
    log_prefs(book, prefs, requested);
    CHECK(book.filter({1, "设置", "metal"}, Language::zh).size() == 1);
    CHECK(renderer_note(using_renderer, requested.renderer, Language::en) == "Using Metal");
    using_renderer = Renderer::software;
    log_stats(book, false, true);
    CHECK(book.rows.front().level == LogLevel::error);
    log_stats(book, true, true);
    CHECK(book.rows.front().level == LogLevel::info);

    book = {};
    log_home(book, home, home);
    log_config(book, session.config, session.config);
    log_prefs(book, prefs, prefs);
    CHECK(book.rows.empty());
    auto changed = home;
    changed.tun = !home.tun;
    log_home(book, home, changed);
    log_home(book, changed, changed);
    CHECK(book.rows.size() == 1 && book.rows.front().source == "代理");
    auto failed = changed;
    failed.saved = false;
    log_home(book, changed, failed);
    log_home(book, failed, failed);
    CHECK(book.rows.size() == 2 && book.rows.front().level == LogLevel::error);
    log_home(book, failed, changed);
    CHECK(book.rows.size() == 3 && book.rows.front().level == LogLevel::info);
    auto light = prefs;
    light.dark = false;
    light.theme = Theme::light;
    log_prefs(book, prefs, light);
    log_prefs(book, light, light);
    CHECK(book.rows.size() == 4 && book.rows.front().source == "设置");

    const auto before = session.config;
    auto after = before;
    auto profile = before.profile();
    profile.dns = {"https://private.invalid/doH?token=secret"};
    after.update(profile);
    log_config(book, before, after);
    CHECK(book.rows.size() == 5 && book.rows.front().source == "配置");
    changed.custom.push_back({"g1", "https://private.invalid/secret", "secret", {1, 0}});
    changed.active_group = "g1";
    changed.relays = {1};
    log_home(book, home, changed);
    CHECK(after.create("token=secret").empty());
    log_config(book, before, after);
    const auto text = log_text(book.filter({}));
    CHECK(text.find("private.invalid") == text.npos && text.find("secret") == text.npos);
    const auto english = log_text(book.filter({}), Language::en);
    CHECK(english.find("private.invalid") == english.npos && english.find("secret") == english.npos);
    CHECK(english.find("(name hidden)") != english.npos);
    auto flat = prefs;
    flat.log_style = LogStyle::off;
    log_prefs(book, prefs, flat);
    CHECK(book.rows.front().source == "设置" && book.rows.front().message.find("关闭") != std::string::npos);
}

static void title_feedback() {
    TitleFeedback output;
    const auto page = output;
    TitleMessages state;
    CHECK(!state.current && state.lines.empty());
    output.io_error("preview.ini");
    output.listen([&](TitleNotice notice) { state = state.show(std::move(notice)); });
    CHECK(state.lines.size() == 1 && state.lines.front().level == NoticeLevel::error);
    CHECK(state.lines.front().text(Language::en) == "Cannot access preview.ini");
    const auto error = state.current;
    const int error_ms = state.duration();
    page.copied(true);
    const auto first = state.current;
    const auto success_ms = state.duration();
    CHECK(state.lines.size() == 2 && first != error && state.lines.back().level == NoticeLevel::success);
    CHECK(state.lines.back().text(Language::zh) == "已复制到剪贴板");
    CHECK(state.lines.back().text(Language::en) == "Copied");
    page.copied(true);
    CHECK(state.current == first && state.ticket != first && state.lines.size() == 1);
    state = state.retire(error);
    CHECK(state.current == first && state.lines.size() == 1);
    page.warning("notice.invalid_ip");
    CHECK(state.lines.back().level == NoticeLevel::warning);
    CHECK(state.duration() > success_ms && state.duration() < error_ms);
    page.warning("feed.partial", "4");
    for (auto lang : {Language::zh, Language::en}) {
        const auto message = state.lines.back().text(lang);
        CHECK(message.find('4') != std::string::npos && message.find("{}") == std::string::npos);
    }
    for (int i = 0; i < 50; ++i) {
        page.saved(i % 2 == 0);
        CHECK(state.lines.size() <= 2 && state.lines.back().id == state.current);
    }
    const auto outgoing = state.current;
    state = state.hide();
    CHECK(!state.current && !state.duration());
    page.copied(false);
    state = state.retire(outgoing);
    CHECK(state.lines.size() == 1 && state.lines.back().key == "notice.copy_failed");
    state = state.hide().retire(state.current);
    CHECK(!state.current && state.lines.empty());

    Home home;
    report_home(output, home, home);
    report_preferences(output, Preferences{}, Preferences{});
    CHECK(state.lines.empty()); // A poll with no change is silent.
    auto next = home;
    next.tun = true;
    report_home(output, home, next);
    CHECK(state.lines.back().key == "notice.tun_on");
    next.saved = false;
    report_home(output, home, next);
    CHECK(state.lines.back().level == NoticeLevel::error);

    // The first site times out, but a later one succeeds. Emit just one warning.
    const ServiceRoute route{{}, SpeedRoute{123, 456, 1, 1}};
    auto submit = [](SpeedTarget) { return std::make_shared<SpeedMailbox>(SpeedResult{SpeedStatus::pending}); };
    auto pending = Checks{}.start(0, 1, route, submit).start(1, 5000, route, submit);
    const int start = state.ticket;
    pending.samples[0].ticket->store({SpeedStatus::timeout});
    auto tick = pending.tick(route);
    report_checks(page, home, pending, tick);
    CHECK(tick.busy() && state.ticket == start);
    pending = tick;
    pending.samples[1].ticket->store({SpeedStatus::ok, 123});
    tick = pending.tick(route);
    report_checks(page, home, pending, tick);
    CHECK(!tick.busy() && state.ticket == start + 1 && state.lines.back().key == "speed.warning");
    pending = tick.start(1, 5000, route, submit);
    pending.samples[1].ticket->store({SpeedStatus::ok, 45});
    report_checks(page, home, pending, pending.tick(route));
    CHECK(state.ticket == start + 2 && state.lines.back().key == "speed.complete");
    pending = tick.start(1, 5000, ServiceRoute{}, submit);
    report_checks(page, home, pending, pending.tick(ServiceRoute{}));
    CHECK(state.lines.back().key == "speed.unavailable" && state.lines.back().level == NoticeLevel::warning);
}

static void expired_connectivity() {
    Home home;
    Logbook book;
    TitleFeedback page;
    TitleMessages state;
    page.listen([&](TitleNotice notice) { state = state.show(std::move(notice)); });
    const ServiceRoute route{{}, SpeedRoute{123, 456, 1, 1}};
    const ServiceRoute reloaded{{}, SpeedRoute{123, 456, 1, 2}};
    auto submit = [](SpeedTarget) { return std::make_shared<SpeedMailbox>(SpeedResult{SpeedStatus::pending}); };
    auto publish = [&](const Checks& before, const Checks& after) {
        log_checks(book, home, before, after);
        report_checks(page, home, before, after);
    };

    auto pending = Checks{}.start(0, 1, route, submit).start(1, 5000, route, submit);
    pending.samples[0].ticket->store({SpeedStatus::timeout});
    const auto partial = pending.tick(route);
    publish(pending, partial);
    CHECK(partial.busy() && book.rows.size() == 1 && book.rows.front().level == LogLevel::warning);
    CHECK(state.lines.empty());

    // The old response arrived before the UI observed the new applied revision.
    const auto logged = book;
    partial.samples[1].ticket->store({SpeedStatus::ok, 123});
    const auto expired = partial.tick(reloaded);
    publish(partial, expired);
    CHECK(!expired.busy() && expired.samples[0].result.status == SpeedStatus::idle);
    CHECK(expired.samples[1].result.status == SpeedStatus::idle && !expired.samples[1].ticket);
    CHECK(book == logged && state.lines.empty());

    // The old partial timeout must not turn the new success into a warning.
    const auto retry = expired.start(1, 5000, reloaded, submit);
    retry.samples[1].ticket->store({SpeedStatus::ok, 45});
    publish(retry, retry.tick(reloaded));
    CHECK(book.rows.size() == 2 && book.rows.front().level == LogLevel::info);
    CHECK(book.rows.front().message.find("45 ms") != std::string::npos);
    CHECK(state.ticket == 1 && state.lines.back().key == "speed.complete");
}

static void connectivity() {
    Home home;
    Logbook book;
    Checks checks;
    const ServiceRoute route{{}, SpeedRoute{123, 456, 1, 1}};
    auto submit = [](SpeedTarget t) {
        return std::make_shared<SpeedMailbox>(t.timeout_ms < 20 ? SpeedResult{SpeedStatus::timeout}
                                                               : SpeedResult{SpeedStatus::ok, 20});
    };
    auto pending = checks.start(-1, Preferences{}.test_timeout_ms, route, submit);
    log_checks(book, home, checks, pending);
    CHECK(book.rows.empty());
    auto next = pending.tick(route);
    log_checks(book, home, pending, next);
    log_checks(book, home, next, next.tick(route));
    CHECK(!next.busy() && book.rows.size() == std::size(services));
    for (const auto& service : services) {
        const auto result = book.filter({0, "连通性", service.host});
        CHECK(result.size() == 1);
        CHECK(result.front().message.find("20 ms") != std::string::npos);
        CHECK(result.front().message.find("mihomo") != std::string::npos);
        CHECK(result.front().message.find("模拟") == std::string::npos);
    }
    pending = checks.start(1, 1, route, submit).start(1, 5000, route, submit);
    next = pending.tick(route);
    log_checks(book, home, pending, next);
    CHECK(next.samples[1].result.status == SpeedStatus::timeout);
    CHECK(book.rows.front().level == LogLevel::warning);
    CHECK(book.rows.front().message.find("超时（1 ms）") != std::string::npos);
    CHECK(checks.start(1, 20, route, submit).tick(route).samples[1].result.success());
}

int main() try {
    // Disable all local profile paths for this process only.
    CHECK(SetEnvironmentVariableW(L"LOCALAPPDATA", nullptr) || GetLastError() == ERROR_ENVVAR_NOT_FOUND);
    history();
    log_wheel();
    transitions();
    connectivity();
    expired_connectivity();
    title_feedback();
    test_log_preferences();
    std::cout << "PASS log history, filters, scrolling, preferences, transitions and offline check results\n";
} catch (const std::exception& error) {
    std::cerr << error.what() << '\n';
    return 1;
}
