#pragma once

#include "chain_edit.h"
#include "proxy_measure.h"
#include "wire_graph.h"
#include <cctype>
#include <utility>

namespace fc {

// Resolve a group's route against the same catalog as the chain editor.
inline std::string route_text(Language lang, const Group& group, bool compact = false) {
    std::string text;
    for (int i : group.path) {
        if (!text.empty()) text += group.path.size() > 3 ? "→" : " → ";
        if (compact || group.path.size() > 3) text += endpoints()[i].code;
        else {
            auto city = ChainStep{i, 0, false}.label(lang);
            if (city.ends_with(" 01")) city.resize(city.size() - 3);
            text += city;
        }
    }
    return text;
}

struct GroupItem {
    Group group;
    int index = -1, pin = 0;
    bool custom = false;
    bool active = false;
    // Delay and subscription edits can leave a group's IDs unchanged.
    // Include the epochs so JMN still refreshes labels on the same tile.
    int catalog_revision = 0, delay_revision = 0;
    bool operator==(const GroupItem&) const = default;
    const Endpoint& exit() const { return endpoints().at(group.path.back()); }
    int delay() const { return group_delay(group); }
    std::string delay_label(Language lang) const {
        const auto result = route_result(group.path);
        return result.status == SpeedStatus::idle ? "—" : result.label(lang);
    }
    bool has_failure() const {
        const auto result = route_result(group.path);
        return !result.success() && result.status != SpeedStatus::idle;
    }
    std::string detail(Language lang, bool compact = false) const {
        if (custom) return route_text(lang, group, compact);
        if (exit().retired) return tr(lang, "feed.removed");
        return subscription_label(lang, subscriptions()[exit().source]) + " · " + exit().protocol;
    }
};

inline int pin_number(const FavoriteSlots& slots, int index) {
    const auto it = std::ranges::find(slots, index);
    return it == slots.end() ? 0 : int(it - slots.begin()) + 1;
}

inline std::vector<GroupItem> group_items(const Home& home, const FavoriteSlots& slots) {
    const auto list = groups(home);
    const auto current = current_group(home).id;
    std::vector<GroupItem> result;
    auto append = [&](int i) {
        result.push_back({list[i], i, pin_number(slots, i), i >= int(endpoints().size()), list[i].id == current,
                          home.catalog_revision, home.delay_revision});
    };
    for (int i = int(endpoints().size()); i < int(list.size()); ++i) append(i);
    for (int i = 0; i < int(endpoints().size()); ++i) if (!endpoints()[i].retired) append(i);
    return result;
}

inline std::vector<GroupItem> group_items(const Home& home) {
    return group_items(home, home.favorite_slots());
}

inline std::vector<GroupItem> slot_choices(const Home& home, const FavoriteSlots& slots,
                                           Language lang, std::string_view query) {
    auto items = group_items(home, slots);
    if (query.empty()) return items;
    const auto matches = [&](std::string_view text) {
        return std::search(text.begin(), text.end(), query.begin(), query.end(), [](unsigned char a, unsigned char b) {
            return std::tolower(a) == std::tolower(b);
        }) != text.end();
    };
    std::erase_if(items, [&](const auto& item) {
        return !matches(group_label(lang, item.group)) && !matches(item.detail(lang)) && !matches(item.group.note);
    });
    return items;
}

inline std::vector<GroupItem> shortcut_grid(const Home& home, const FavoriteSlots& slots) {
    std::vector<GroupItem> grid(favorite_limit);
    const auto current = current_group(home).id;
    for (int i = 0; i < favorite_limit; ++i) {
        const int index = slots[i];
        if (index == -1) continue;
        const auto count = int(endpoints().size());
        const bool custom = index >= count;
        if (!custom && endpoints()[index].retired) continue;
        auto group = custom ? home.custom.at(index - count) :
            Group{endpoints()[index].id, endpoints()[index].name, {}, {index}};
        grid[i] = {group, index, i + 1, custom, group.id == current, home.catalog_revision, home.delay_revision};
    }
    return grid;
}

inline std::vector<GroupItem> shortcuts(const Home& home) {
    auto items = shortcut_grid(home, home.favorite_slots());
    std::erase_if(items, [](const auto& item) { return item.pin == 0; });
    return items;
}

struct RouteSweep {
    int tick = 0, revision = 0;
    bool pinned = false, choose = false;
    std::string selection, yaml_target;
    std::map<std::string, std::vector<int>> paths;
    measurement::Samples samples;
    bool operator==(const RouteSweep&) const = default;
    bool active() const { return !samples.empty(); }
    static auto routes(const Home& home, bool pinned) {
        std::map<std::string, std::vector<int>> result;
        for (const auto& item : pinned ? shortcuts(home) : group_items(home))
            result.emplace(item.group.id, item.group.path);
        return result;
    }
    static RouteSweep start(const Home& home, bool pinned, bool choose, int timeout_ms) {
        RouteSweep batch;
        batch.revision = home.catalog_revision;
        batch.pinned = pinned;
        batch.choose = choose;
        batch.selection = current_group(home).id;
        batch.yaml_target = home.yaml_target;
        batch.paths = routes(home, pinned);
        measurement::Paths targets;
        for (const auto& [id, path] : batch.paths) {
            auto& ids = targets[id];
            for (int index : path) {
                const auto& node = endpoints().at(index);
                if (!measurement::eligible(node)) { ids.clear(); break; }
                ids.push_back(node.id);
            }
        }
        if (!targets.empty()) batch.samples = measurement::submit(targets, timeout_ms);
        return batch;
    }
    bool stale(const Home& home) const {
        return revision != home.catalog_revision || (choose &&
            (selection != current_group(home).id || yaml_target != home.yaml_target));
    }
    int completed() const {
        return int(std::ranges::count_if(samples, [](const auto& p){ return !p.second.result.waiting(); }));
    }
    bool poll() {
        ++tick;
        for (auto& [id, sample] : samples) sample.poll();
        return completed() == int(samples.size());
    }
    bool publish(Home& home) const {
        if (stale(home) || paths != routes(home, pinned)) return false;
        std::map<std::vector<int>, SpeedResult> results;
        for (const auto& [id, sample] : samples) results[paths.at(id)] = sample.result;
        return record_route_delays(home, results);
    }
    std::string best() const { return measurement::fastest(samples); }
    bool success() const {
        return std::ranges::all_of(samples, [](const auto& p){ return p.second.result.success(); });
    }
    bool offline() const {
        return std::ranges::all_of(samples, [](const auto& p){ return p.second.result.status == SpeedStatus::offline; });
    }
};

inline Home toggle_pin(const Home& home, int index) {
    auto slots = home.favorite_slots();
    if (const int pin = pin_number(slots, index)) slots[pin - 1] = -1;
    else if (auto empty = std::ranges::find(slots, -1); empty != slots.end()) *empty = index;
    return set_favorite_slots(home, slots);
}

// The window owns the form snapshot. Changing subscriptions or receiving a
// tray update must never replace a half-edited route.
struct GroupSheet {
    enum class Page { closed, list, editor, pins };
    Page page = Page::closed;
    Group entry;
    Home base;
    WireGraph graph;
    bool pin = false;
    bool confirm = false;
    bool from_list = false;
    FavoriteSlots pins = empty_favorites;
    int slot = 0;
    std::string warning;
    bool operator==(const GroupSheet&) const = default;

    static GroupSheet list() {
        GroupSheet sheet;
        sheet.page = Page::list;
        return sheet;
    }
    static GroupSheet arrange(const Home& home, int position = 0) {
        GroupSheet sheet;
        sheet.page = Page::pins;
        sheet.base = home;
        sheet.pins = home.favorite_slots();
        sheet.slot = position;
        return sheet;
    }
    void place(int index) {
        const int previous = pin_number(pins, index);
        if (index >= 0 && previous) std::swap(pins.at(slot), pins[previous - 1]);
        else pins.at(slot) = index;
    }
    static GroupSheet editor(const Home& home, Group group = {}, bool from_list = false) {
        GroupSheet sheet;
        sheet.page = Page::editor;
        sheet.from_list = from_list;
        sheet.pin = group.id.empty();
        sheet.base = home;
        sheet.entry = group;
        sheet.graph = WireGraph::from_group(group);
        return sheet;
    }
    std::string problem() const {
        if (entry.name.find_first_not_of(" \t") == std::string::npos) return tr("home.route.needName");
        for (const auto& item : groups(base))
            if (item.id != entry.id && item.name == entry.name) return tr("home.route.exists");
        return graph.problem();
    }
    Home save() const {
        if (!graph.complete()) return base;
        return save_group(base, graph.export_group(entry), pin);
    }
    bool applied(const Home& home) const {
        if (!home.saved || home.active_group.empty() || !graph.complete()) return false;
        auto expected = graph.export_group(entry);
        if (expected.id.empty()) expected.id = home.active_group;
        return current_group(home) == expected;
    }
};

} // namespace fc
