#pragma once

#include "board_adapter.h"
#include "plan.h"
#include "wire.h"
#include <cassert>

// Only the built-in, memory-resident preview catalog is used. No load_home,
// refresh_home, editor save, subscription update, monitor or network call.
struct BoardFixture {
    fc::Home home;
    fc::GroupSheet sheet;
    using Graph = fc::WireGraph;

    BoardFixture() {
        const fc::RelayPool pool{{0, 1, 2}, false, false, {1}};
        const fc::RelayPool exit{{3, 5, 7}, true, true, {}};
        fc::Group fixed{"SECRET-ID", "SECRET-NAME", "SECRET-NOTE", {4, pool.selected(), 3}, {}, {pool}};
        fc::Group adaptive{"SECRET-ID2", "SECRET-POOL", {}, {pool.selected(), exit.selected()}, {}, {pool, exit}};
        home.custom = {fixed, adaptive};
        home.active_group = fixed.id;
        home.selected = 3;
        home.relays = {4, pool.selected()};
        home.favorites = {1, static_cast<int>(fc::endpoints().size()), 0};
        home.occupied = 0b0111;
        sheet = fc::GroupSheet::editor(home, fixed);
        sheet.graph.disconnect(4);
    }

    void change(const std::string& line) {
        auto& g = sheet.graph;
        if (line == "board_replace") {
            assert(g.connect(4, Graph::first_pool));
            assert(g.add(6) && g.fill_exit(6));
            assert(!g.has(3) && g.docked() == 6);
        } else if (line == "board_pin_gap") {
            // Keep the compact order. Only slot 2 becomes empty.
            home.occupied = 0b1101;
        } else if (line == "board_clear") g.clear_wires();
        else if (line == "board_unplug") {
            for (int id : g.pools.at(Graph::first_pool).members) assert(g.set_linked(Graph::first_pool, id, false));
        } else if (line == "board_link") {
            assert(g.set_linked(Graph::first_pool, 1, true));
        } else if (line == "board_empty") sheet = fc::GroupSheet::editor(home);
        else if (line == "board_pool") {
            auto id = g.add_pool();
            assert(g.connect(Graph::start, id) && g.connect(id, Graph::finish));
        } else if (line == "board_close") sheet = fc::GroupSheet::list();
        else if (line == "board_single") {
            home.active_group.clear();
            home.selected = 1;
            home.relays.clear();
        } else if (line == "board_rotate") {
            sheet = fc::GroupSheet::editor(home, home.custom[0]);
            g.pools.at(Graph::first_pool).fastest = true;
            g.pools.at(Graph::first_pool).collapsed = true;
        } else if (line == "board_invalid") {
            g.edges.push_back({Graph::start, Graph::finish});
        } else if (line == "board_rename") {
            home.custom[0].name = "SECRET-RENAMED";
            sheet.entry.note = "SECRET-EDIT";
        } else assert(false);
    }
};

inline void test_board_model() {
    using namespace fc::mcp;
    {
        BoardFixture pins;
        auto snapshot = [&] { return desktop::capture_boards(pins.home, pins.sheet); };
        pins.home.occupied = 0b1000;
        assert(!snapshot()); // more picks than occupied slots
        pins.home.favorites = {0};
        const auto last = snapshot();
        assert(last && last->single_pins.at(0) == 4);
        pins.home.favorites = {-1};
        assert(!snapshot()); // an occupied slot cannot hold the empty sentinel
        pins.home.favorites = {static_cast<int>(fc::endpoints().size() + pins.home.custom.size())};
        assert(!snapshot());
        pins.home.occupied = 0b1010;
        pins.home.favorites = {0};
        assert(!snapshot()); // fewer picks than occupied slots
        pins.home.favorites = {0, 0};
        assert(!snapshot()); // duplicate
    }
    {
        topology::Snapshot data;
        data.active_board = 1;
        data.endpoints.resize(5);
        data.endpoints[0].retired = true;
        data.endpoints[2].delay_ms = data.endpoints[3].delay_ms = 18;
        data.endpoints[4].delay_ms = 1;
        PlanStep pool;
        pool.members = {1, 2, 4, 3, 5};
        pool.unplugged = {5};
        auto winner = [&] {
            auto plan = resolve_plan(data, 1, {pool});
            assert(plan && plan->path.size() == 1);
            return plan->path.front();
        };
        pool.fastest = true;
        assert(winner() == 2);
        pool.fastest = false;
        assert(winner() == 4);
        data.endpoints[2].delay_ms = data.endpoints[3].delay_ms = 0;
        assert(winner() == 2);
        for (auto& endpoint : data.endpoints) endpoint.retired = true;
        assert(winner() == 1);
    }
    const std::string prefix = R"({"v":1,"id":"12345678901234567890123456789012","tool":"get_wire_board","args":)";
    auto board = [&](const std::string& args) { return decode(prefix + args + "}"); };
    assert(board(R"({"board":0,"revision":"1"})"));
    for (auto args : {R"({"board":0})", R"({"revision":"1"})", R"({"board":1,"board":2,"revision":"1"})",
                      R"({"board":0,"revision":"1","\u0072evision":"2"})", R"({"board":0,"revision":1})",
                      R"({"board":null,"revision":"1"})", R"({"board":1,"revision":"1","step":2})",
                      R"({"board":1,"revision":"1","offset":1,"limit":1,"limit":1})"})
        assert(!board(args));

    // Change insertion order and stored edge order independently of traversal.
    fc::Home home;
    home.selected = 0;
    auto sheet = fc::GroupSheet::editor(home);
    using G = fc::WireGraph;
    std::vector<int> path{0, 1, 2, 3, 4, 5};
    do {
        auto& g = sheet.graph;
        g = G::from_path(path);
        std::ranges::sort(g.nodes);
        std::ranges::reverse(g.edges);
        const auto snap = desktop::capture_boards(home, sheet);
        assert(snap && snap->draft && snap->draft->complete());
        const auto& b = *snap->draft;
        assert(b.steps.size() == path.size() && b.entry_step == 1 && b.exit_step == path.size());
        for (unsigned i = 0; i < b.steps.size(); ++i) {
            const auto& s = b.steps[i];
            assert(s.endpoint == static_cast<unsigned>(path[i] + 1));
            assert(s.upstream == static_cast<int>(i) && s.from_device && s.to_exit);
            assert(s.downstream == (i + 1 == path.size() ? 0 : static_cast<int>(i) + 2));
        }
    } while (std::next_permutation(path.begin(), path.end()));

    auto& g = sheet.graph;
    g.edges = {{0, 1}, {1, 0}};
    assert(!desktop::capture_boards(home, sheet)); // cycle
    g.edges = {{0, 1}, {0, 2}};
    assert(!desktop::capture_boards(home, sheet)); // split
    g.edges = {{0, 1}, {2, 1}};
    assert(!desktop::capture_boards(home, sheet)); // merge
    g.edges = {{G::start, 7}};
    assert(!desktop::capture_boards(home, sheet)); // missing endpoint
    g = {};
    const int id = g.add_pool();
    assert(g.attach(id, 0) && g.add(1));
    g.pools.at(id).members.push_back(1);
    assert(!desktop::capture_boards(home, sheet)); // same endpoint used twice
    g.pools.at(id).members.pop_back();
    g.pools.at(id).unplugged = {2};
    assert(!desktop::capture_boards(home, sheet));
    fc::Endpoint injected{"SECRET-ID", "SECRET-NAME", "SECRET-CODE", "SECRET-PROTOCOL", 10};
    auto safe = desktop::board_detail::endpoint(injected);
    assert(safe.region.empty() && safe.protocol == "other");
    injected.delay = -1;
    assert(desktop::board_detail::endpoint(injected).delay_ms == 0);
    injected.delay = 10;
    injected.retired = true;
    auto stale = desktop::board_detail::endpoint(injected);
    assert(stale.retired && !stale.delay_ms);
}
