#pragma once

#include "../src/group_view.h"

// Uses wire_graph.cpp's disposable preview profile and demo endpoints.
static void relay_graph_checks() {
    // Moving an existing hop to the exit keeps all other hops in order,
    // including when a wire is missing at either end or between two hops.
    const std::vector<int> route{0, 1, 2, 3};
    for (int cut : {none, start, 0, 1, 2, 3}) {
        auto draft = Graph::from_path(route);
        if (cut != none) draft.disconnect(cut);
        for (int exit : route) {
            auto test = draft;
            auto expected = route;
            std::erase(expected, exit);
            expected.push_back(exit);
            CHECK(test.set_exit(exit) && test.path() == expected);
            const auto unchanged = test;
            CHECK(test.set_exit(exit) && !test.set_exit(5) && test == unchanged);
        }
    }
    Graph loose;
    CHECK(loose.add(0) && loose.add(1) && loose.connect(0, 1));
    CHECK(loose.set_exit(0) && loose.path() == std::vector<int>{1, 0});
    CHECK(loose.add(2) && loose.add(3) && loose.set_exit(3));
    CHECK(!loose.complete() && loose.prev(2) == none && loose.next(2) == none);
    loose.remove(2);
    CHECK(loose.path() == std::vector<int>{1, 0, 3});

    const auto original = load_home();
    CHECK(original.saved);
    auto sheet = GroupSheet::editor(original);
    sheet.entry.name = "顺延画布";
    auto& g = sheet.graph;
    const int first = g.add_pool();
    CHECK(Graph::is_pool(first) && g.set_exit(first));
    CHECK(g.next(start) == first && g.next(first) == finish);
    CHECK(!g.complete() && !sheet.problem().empty() && sheet.save() == original);
    CHECK(g.attach(first, 0) && g.attach(first, 1) && g.complete());
    CHECK(g.path() == std::vector<int>{first} && g.resolved_path() == std::vector<int>{0});

    // Unplugging a candidate neither frees it for another hop nor breaks
    // the surrounding wires. Removing it does release its catalog ID.
    const auto wires = g.edges;
    CHECK(g.set_linked(first, 0, false) && g.set_linked(first, 0, false));
    CHECK(g.resolve(first) == 1 && g.used(0) && !g.add(0) && !g.attach(first, 0));
    CHECK(!g.set_linked(first, 2, false) && !g.detach(first, 2));
    CHECK(g.set_linked(first, 1, false) && g.edges == wires);
    CHECK(!g.complete() && !g.problem().empty() && g.resolved_path().empty());
    CHECK(!sheet.applied(original) && sheet.save() == original && load_home() == original);
    CHECK(g.detach(first, 1) && !g.used(1) && g.pools.at(first).unplugged == std::vector<int>{0});
    CHECK(g.attach(first, 1) && g.resolve(first) == 1);
    CHECK(g.set_linked(first, 0, true) && g.resolve(first) == 0 && g.edges == wires);

    CHECK(g.add(2) && g.set_exit(2));
    const int second = g.add_pool();
    CHECK(first != second && !g.attach(second, 0) && !g.attach(second, 2));
    const auto pacific = std::ranges::count(endpoints(), 1, &Endpoint::source);
    CHECK(g.attach_source(second, local_source) == 0 && g.attach_source(second, 1) == pacific);
    CHECK(g.attach_source(second, 1) == 0 && g.set_linked(second, 3, false));
    g.pools.at(second).fastest = false;
    g.pools.at(second).collapsed = true;
    CHECK(g.placed().size() == size_t(3 + pacific));
    for (int id = 0; id < int(endpoints().size()); ++id)
        CHECK(g.used(id) == (id < 3 || endpoints()[id].source == 1));
    CHECK(g.set_exit(second) && g.path() == std::vector<int>{first, 2, second});
    CHECK(sheet.problem().empty() && g.resolved_path() == std::vector<int>{0, 2, 5});
    g.positions = {{second, .8f, .4f}, {first, .2f, .6f}, {2, .5f, .1f}};
    const auto saved = sheet.save();
    CHECK(sheet.applied(saved) && saved == load_home());
    const auto group = current_group(saved);
    CHECK(group.path == g.resolved_path() && group.pools == std::vector<RelayPool>{g.pools.at(first), g.pools.at(second)});
    CHECK(group.positions == CanvasLayout{{5, .8f, .4f}, {0, .2f, .6f}, {2, .5f, .1f}});

    // Change the representative and reorder pools. Coordinates must follow
    // the logical steps even when reopening assigns different virtual IDs.
    auto edit = GroupSheet::editor(saved, group);
    CHECK(edit.applied(saved) && edit.graph.path() == g.path() && edit.graph.positions == g.positions);
    edit.graph.pools.at(first).fastest = false;
    CHECK(edit.graph.set_exit(first) && !edit.applied(saved));
    CHECK(edit.graph.positions == g.positions && edit.graph.resolved_path() == std::vector<int>{2, 5, 1});
    const auto revised = edit.save();
    CHECK(edit.applied(revised) && !sheet.applied(revised) && revised == load_home());
    CHECK(revised.active_group == saved.active_group && revised.custom.size() == saved.custom.size());
    const auto moved = current_group(revised);
    CHECK(moved.positions == CanvasLayout{{5, .8f, .4f}, {1, .2f, .6f}, {2, .5f, .1f}});
    auto reopened = GroupSheet::editor(revised, moved);
    CHECK(reopened.applied(revised) && reopened.save() == revised);
    const int relay = reopened.graph.next(2);
    CHECK(reopened.graph.pools.at(relay) == g.pools.at(second));
    reopened.graph.remove(relay);
    CHECK(!reopened.graph.complete() && !reopened.graph.pools.contains(relay));
    CHECK(!reopened.graph.used(3) && !reopened.graph.used(4) && !reopened.graph.used(5));
    CHECK(reopened.graph.positions.size() == 2 && reopened.save() == revised);
    CHECK(ini::write(ini::File::preview, config_text(original)) && load_home() == original);
}
