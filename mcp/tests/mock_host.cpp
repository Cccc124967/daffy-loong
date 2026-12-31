// Test binary only. The session facade is linked without the core or updater.
#include "desktop.h"
#include "feed_store.h"
#include "board_fixture.h"
#include "plan_fixture.h"

#include <atomic>
#include <cassert>
#include <iostream>

using namespace fc::mcp;
using namespace std::chrono_literals;

// The isolated catalog must never depend on a disk or network subscription.
std::optional<fc::feed::Snapshot> fc::feed::read(const std::string&, const std::string&) {
    assert(false && "unexpected feed lookup in isolated MCP fixture");
    return {};
}

void fc::feed::discard(const std::string&, const std::string&) noexcept {
    assert(false && "unexpected feed deletion in isolated MCP fixture");
}

void test_wire() {
    const std::string id = "abcdef0123456789abcdef0123456789";
    const auto prefix = R"({"v":1,"id":")" + id + R"(","tool":")";
    auto nodes = [&](std::string args) { return decode(prefix + R"(list_nodes","args":)" + args + "}"); };
    assert(nodes("{}")->limit == 25);
    assert(nodes(R"({"offset":1000000,"limit":100})")->limit == 100);
    for (auto invalid : {R"({"limit":1,"limit":1})", R"({"limit":2,"x":3})", R"({"limit":null})",
                         R"({"limit":2.0})", R"({"limit":0})", R"({"offset":-1})", R"({"offset":1000001})",
                         R"({"limit\u0000":2})", "[]", "null", "{}{}"}) assert(!nodes(invalid));
    const auto good = prefix + R"(get_status","args":{}})";
    assert(decode(good));
    assert(!decode(good + '\0'));
    assert(!decode(good + "X"));
    assert(!decode(good.substr(0, good.size()-1) + R"(,"\u0069d":")" + id + R"("})"));
    assert(decode(good + std::string(65536 - good.size(), ' ')));
    assert(!decode(good + std::string(65537 - good.size(), ' ')));
    assert(!decode(prefix + R"(approve","args":{}})"));
    auto propose = [&](std::string revision) {
        return decode(prefix + R"(propose_core_update","args":{"action":"check","revision":")" + revision + R"("}})");
    };
    assert(propose("0") && propose("18446744073709551615"));
    assert(!propose("18446744073709551616") && !propose("01") && !propose("-1"));
    assert(!propose(std::string(1, '\xff')));
}

Snapshot fixture() {
    fc::CoreView v;
    v.revision = 10;
    v.busy = false;
    v.current = "v1.2.3";
    v.previous = "v1.2.0";
    v.latest = "v1.3.0";
    v.can_download = v.can_rollback = true;
    fc::core::Snapshot core;
    core.phase = fc::core::Phase::running;
    core.version = "v1.2.1";
    core.applied = 42;
    core.tun_known = false;
    fc::core::conflict::Report report;
    report.decision = fc::core::conflict::Decision::warn;
    report.findings.push_back({fc::core::conflict::Issue::pac, fc::core::conflict::Level::warning});
    fc::mihomo::Profile profile;
    profile.nodes = {{"id", "SECRET-NAME", "socks5", "SECRET-SERVER"}, {"id2", "n", "SECRET-PROTOCOL"}};
    profile.routes = {{"r", "SECRET-ROUTE", profile.nodes}};
    struct Runtime {
        fc::core::Snapshot data;
        fc::mihomo::Profile profile;
        bool replace{};
        auto snapshot() const { return data; }
        std::optional<fc::mihomo::Profile> current_profile() {
            if (replace) ++data.instance;
            return profile;
        }
    } runtime{core, profile};
    runtime.data.preflight.emplace().report = report;
    runtime.data.preflight->settings_revision = core.applied;
    fc::TrafficFrame frame;
    frame.core = frame.stream.available = true;
    frame.stream.session = {UINT64_MAX, 20};
    const Grants all{true, true, true, true};
    runtime.replace = true;
    assert(!desktop::capture_from(all, runtime, v, &frame).config);
    runtime.replace = false;
    runtime.data.observed.emplace();
    runtime.data.observed_context.target.running = true;
    runtime.data.observed_context.settings_revision = core.applied;
    assert(!desktop::capture_from(all, runtime, v, &frame).conflicts->observed);
    runtime.data.observed_context.instance = runtime.data.instance;
    assert(desktop::capture_from(all, runtime, v, &frame).conflicts->observed);
    runtime.data.observed.reset();
    auto basic = desktop::capture_from({}, runtime, v, &frame);
    assert(!basic.config && !basic.traffic && !basic.conflicts);
    return desktop::capture_from(all, runtime, v, &frame);
}

struct MockUpdater {
    const Versions& state;
    const std::string& instruction;
    Action expected;
    int& submissions;
    int reads{};

    fc::CoreView view() {
        fc::CoreView v;
        v.revision = state.revision;
        v.current = state.current;
        v.previous = state.previous;
        v.latest = state.latest;
        v.downloaded = state.downloaded;
        v.busy = state.busy;
        v.automatic = state.automatic;
        v.can_download = state.can_download;
        v.can_install = state.can_install;
        v.can_rollback = state.can_rollback;
        if (instruction == "stale" || (instruction == "race" && ++reads == 2)) ++v.revision;
        return v;
    }
    bool request(fc::CoreTask task) {
        using enum fc::CoreTask;
        assert((task == check && expected == Action::check) ||
               (task == download && expected == Action::download) ||
               (task == install && expected == Action::install) ||
               (task == rollback && expected == Action::rollback));
        ++submissions;
        if (instruction == "throw") throw std::runtime_error("SECRET-EXCEPTION");
        return instruction != "fail";
    }
};

#include "desktop_fixture.h"

int main(int argc, char** argv) {
    if (argc == 2 && std::string_view(argv[1]) == "--desktop-test") return desktop_test::run(false);
    if (argc == 2 && std::string_view(argv[1]) == "--desktop-base") return desktop_test::run(true);
    if (argc == 2 && std::string_view(argv[1]) == "--edit-test") return plan_test::run(false, true);
    if (argc == 2 && std::string_view(argv[1]) == "--private-history") return plan_test::run(false, true, false);
    if (argc == 2 && std::string_view(argv[1]) == "--plan-test") return plan_test::run(false);
    if (argc == 2 && std::string_view(argv[1]) == "--plan-read-only") return plan_test::run(true);
    test_wire();
    test_board_model();
    std::atomic_int ticks = 0;
    const bool restricted = argc > 1;
    Service host(restricted ? Grants{} : Grants{true, true, true, true, true},
                 [&] { return Clock::time_point{} + std::chrono::seconds(ticks.load()); });
    auto s = fixture();
    BoardFixture boards;
    s.boards = desktop::capture_boards(boards.home, boards.sheet);
    host.publish(s);
    auto key = host.start();
    if (!key || host.start()) return 2;
    // Anonymous stdin/stdout are private to the test runner. No actual user secret.
    std::cout << *key << std::endl;
    int submissions = 0;
    std::string line;
    while (std::getline(std::cin, line)) {
        const auto p = host.pending();
        if (line == "stop") break;
        if (line.starts_with("board_")) {
            boards.change(line);
            s.boards = desktop::capture_boards(boards.home, boards.sheet);
        } else if (line == "age") ticks += 15;
        else if (line == "expire") ticks += 120;
        else if (line == "change") ++s.versions.revision;
        else if (line == "core_idle") s.status = {};
        else if (line == "auto") s.versions.automatic = true;
        else if (line == "malformed") s.versions.latest = "SECRET-VERSION";
        else if (line == "installable") {
            s.versions.downloaded = s.versions.latest;
            s.versions.can_install = true;
            s.versions.can_download = false;
        } else if (line == "empty") s.config.reset();
        else if (p && (line == "yes" || line == "yes_wait" || line == "no" || line == "stale" || line == "fail" ||
                       line == "wrong" || line == "throw" || line == "race")) {
            MockUpdater updater{s.versions, line, p->action, submissions};
            desktop::decide_with(host, line == "wrong" ? "wrong" : p->ticket, line != "no", updater);
            if (line != "wrong") assert(!desktop::decide_with(host, p->ticket, true, updater));
        }
        if (line != "age" && line != "expire" && line != "yes_wait") host.publish(s);
        std::cout << submissions << std::endl;
    }
    host.stop();
    assert(!host.pending() && !host.start());
    return 0;
}
