#pragma once

// Runs in wire_graph.cpp's isolated LOCALAPPDATA fixture.
static void relay_model_checks() {
    const auto original = load_home();
    CHECK(original.saved);
    const RelayPool first{{0, 1}, true, false};
    const RelayPool second{{3, 4, 5}, false, true, {3}};
    CHECK(RelayPool{{1, 0}, true}.selected() == 1);
    CHECK(first.selected() == 0 && RelayPool{{0, 1}, false}.selected() == 1);
    CHECK(second.selected() == 5 && second.linked(4) && !second.linked(3) && !second.linked(1));
    CHECK(RelayPool{{0, 1}, true, false, {0}}.selected() == 1);
    CHECK(RelayPool{{0, 1}, false, true, {1}}.selected() == 0);
    CHECK(RelayPool{}.selected() == -1 && RelayPool{{-1}}.selected() == -1);
    CHECK(RelayPool{{0, 1}, true, false, {0, 1}}.selected() == -1);

    Group draft{"", "顺延选路", {}, {0, 2, 5}, {{0, .2f, .3f}, {5, .7f, .6f}}, {first, second}};
    const auto saved = save_group(original, draft, false);
    CHECK(saved.saved && saved.selected == 5 && saved.relays == std::vector<int>{0, 2});
    draft.id = saved.active_group;
    CHECK(!draft.id.empty() && current_group(saved) == draft && load_home() == saved);
    const auto text = config_text(saved);
    const auto prefix = "group." + draft.id + ".pool.";
    const auto key = prefix + "1=fastest,expanded,jp-tokyo-01,hk-01";
    const auto offset = text.find(key);
    CHECK(offset != text.npos);
    CHECK(text.find(prefix + "2=latency,collapsed,us-la-01,kr-seoul-01,tw-taipei-01") != text.npos);
    CHECK(text.find(prefix + "2.unplugged=us-la-01") != text.npos);

    // Disconnected members still belong to their pool and cannot appear elsewhere.
    for (const auto& ids : std::vector<std::vector<int>>{{}, {-1}, {0, 0}, {0, 1, 2}, {0, 1, 3}}) {
        auto invalid = draft;
        invalid.pools[0].members = ids;
        CHECK(save_group(saved, invalid, false) == saved && load_home() == saved);
    }
    CHECK(set_chain(saved, {0, 1, 2}, 5) == saved && set_chain(saved, {0, 3}, 5) == saved);

    // Editing an INI strategy or disconnecting the winning member changes the
    // representative without resetting the position of the corresponding step.
    for (const auto& line : {prefix + "1=latency,expanded,jp-tokyo-01,hk-01",
                             key + "\n" + prefix + "1.unplugged=jp-tokyo-01"}) {
        CHECK(ini::write(ini::File::preview, std::string(text).replace(offset, key.size(), line)));
        const auto edited = load_home();
        CHECK(edited.saved && edited.relays == std::vector<int>{1, 2} && edited.selected == 5);
        CHECK(current_group(edited).positions == CanvasLayout{{1, .2f, .3f}, {5, .7f, .6f}});
    }
    for (const auto& line : {prefix + "1=other,expanded,jp-tokyo-01", prefix + "1=latency,unknown,hk-01",
                             prefix + "1=latency,expanded", prefix + "1=latency,expanded,missing",
                             key + ",sg-01", key + ",us-la-01", key + ",hk-01",
                             key + "\n" + prefix + "1.unplugged=jp-tokyo-01,hk-01",
                             key + "\n" + prefix + "1.unplugged=hk-01,hk-01",
                             key + "\n" + prefix + "1.unplugged=sg-01",
                             key + "\n" + prefix + "3.unplugged=sg-01"}) {
        CHECK(ini::write(ini::File::preview, std::string(text).replace(offset, key.size(), line)));
        CHECK(!load_home().saved && !toggle_tun(saved).saved && !load_home().saved);
    }
    CHECK(ini::write(ini::File::preview, text));
    const auto moved = set_chain(saved, {5, 2}, 0);
    CHECK(load_home() == moved && moved.selected == 0 && current_group(moved).positions == draft.positions);
    CHECK(current_group(moved).pools == std::vector<RelayPool>{second, first});
    auto changed = current_group(moved);
    changed.pools.back().collapsed = true;
    const auto revised = save_group(moved, changed, false);
    CHECK(revised != moved && set_chain(moved, {2}, 0) == revised);
    const auto shorter = set_chain(revised, {2}, 0);
    CHECK(load_home() == shorter && current_group(shorter).pools == std::vector<RelayPool>{changed.pools.back()});
    CHECK(current_group(shorter).positions == CanvasLayout{draft.positions.front()});
    const auto replaced = set_chain(shorter, {2}, 1);
    CHECK(load_home() == replaced && current_group(replaced).pools.empty());
    CHECK(ini::write(ini::File::preview, config_text(original)) && load_home() == original);
}
