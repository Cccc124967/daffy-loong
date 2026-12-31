#pragma once
#include "desktop_mcp.h"
#include <thread>

namespace desktop_test {
inline int submissions{};
inline std::uint64_t revision{10};
}

namespace fc {
mcp::Snapshot mcp_test_sample(mcp::Grants grants, const Home& home, const GroupSheet& manual) {
    auto result = fixture();
    result.versions.revision = desktop_test::revision;
    if (grants.topology) result.boards = mcp::desktop::capture_boards(home, manual);
    if (grants.history && result.boards) result.history = mcp::desktop::capture_history(home, *result.boards);
    return result;
}
bool mcp_test_submit(mcp::Service& service, std::string_view ticket) {
    auto versions = fixture().versions;
    versions.revision = desktop_test::revision;
    const std::string instruction = "yes";
    MockUpdater updater{versions, instruction, mcp::Action::check, desktop_test::submissions};
    return mcp::desktop::decide_with(service, ticket, true, updater);
}
} // namespace fc

namespace desktop_test {
inline int run(bool basic) {
    using namespace fc;
    if (!plan_test::isolated()) return 21;
    auto home = load_home();
    if (!home.saved || !plan_test::seed_edits(home)) return 22;
    // Pure in-memory view fields. This binary has no system-proxy implementation.
    home.system_proxy = true;
    home.yaml_target = "SECRET-LIVE";
    const GroupSheet manual{};
    const auto extended = McpOptions{}.toggled(3).toggled(5).toggled(6).toggled(7);
    assert(extended.enabled(4) && extended.toggled(4) == McpOptions{}.toggled(3));
    const auto options = basic ? McpOptions{} : extended;
    assert(!mcp_view().active && mcp_client_config({}).find("--allow") == std::string::npos);
    assert(mcp_start(options) && !mcp_start({}));
    auto config = mcp_client_config(options);
    std::erase(config, '\n');
    std::cout << config << std::endl;
    std::string line, ticket;
    while (std::getline(std::cin, line)) {
        if (line == "state") mcp_poll(home, manual, false);
        auto view = mcp_view();
        std::string result = "no";
        if (line == "state") {
            if (view.connected) {
                result = "connected";
            } else if (!view.pair_ticket.empty()) {
                assert(view.pid && !view.image.empty() && view.options == options);
                result = "pair";
            } else result = view.active ? "listening" : "off";
        } else if (line == "wrong") {
            assert(!mcp_pair("wrong", true) && !mcp_view().connected);
        } else if (line == "allow" || line == "deny") {
            if (mcp_pair(view.pair_ticket, line == "allow")) result = "ok";
        } else if (line == "open" || line == "blocked") {
            if (view.pending && mcp_open_review()) {
                std::this_thread::sleep_for(365ms);
                auto tick = mcp_poll(home, manual, line == "blocked");
                ticket = tick.review.ticket;
                if (ticket.empty()) result = tick.notice;
                else if (tick.review.wire) {
                    assert(!tick.review.after.hops.empty());
                    result = tick.review.before.hops.empty() ? "create" : "edit";
                } else result = "update";
            }
        } else if (line == "shown") {
            if (mcp_shown(ticket, home, manual, false)) result = "ok";
        } else if (line == "change") {
            ++revision;
        } else if (line == "submissions") {
            result = std::to_string(submissions);
        } else if (line == "yes" || line == "no" || line == "busy" || line == "stale") {
            if (line == "stale") {
                auto external = home;
                external.tun = !home.tun;
                assert(ini::write(ini::File::preview, config_text(external)));
            }
            const auto decision = mcp_decide(ticket, line != "no", home, manual, line == "busy");
            result = decision.key;
            if (decision.changed) {
                assert(home.system_proxy && home == refresh_home(home));
                assert(home.custom.size() > 3 ? home.yaml_target.empty() : home.yaml_target == "SECRET-LIVE");
            }
        } else if (line == "stop") {
            mcp_stop();
            result = "ok";
        } else if (line == "restart") {
            if (mcp_start(options)) result = "ok";
        }
        std::cout << result << std::endl;
    }
    mcp_stop();
    return 0;
}
} // namespace desktop_test
