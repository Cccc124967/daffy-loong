#pragma once
#include "wire_review.h"
#include "history_decoder.h"
#include <atomic>
#include <cassert>
#include <filesystem>
#include <iostream>

namespace plan_test {
namespace fs = std::filesystem;
using namespace fc::mcp;
using Review = desktop::WireReview;

// Refuse to exercise any read/write path unless the runner supplied a new
// empty sibling under mcp/.build. A manual launch must never use a real profile.
inline bool isolated() {
    std::wstring path(32768, L'\0');
    auto size = GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size()));
    if (!size || size >= path.size()) return false;
    path.resize(size);
    const auto build = fs::canonical(path).parent_path();
    const auto preview = fc::ini::path(fc::ini::File::preview);
    const auto profile = preview.parent_path().parent_path();
    return build.filename() == ".build" && build.parent_path().filename() == "mcp" &&
           profile.parent_path() == build && profile.filename().wstring().starts_with(L"wire-test-") &&
           fs::canonical(profile) == profile && fs::is_directory(profile) && fs::is_empty(profile) &&
           preview == profile / "FuckingClash" / "preview.ini" &&
           fc::ini::path(fc::ini::File::catalog) == profile / "FuckingClash" / "catalog.ini";
}

inline void check_decoder() {
    auto plan = [](std::string args) {
        return decode(R"({"v":1,"id":"12345678901234567890123456789012","tool":"propose_wire_plan","args":)" + args + "}");
    };
    assert(plan(R"({"revision":"1","relays":[],"exit":{"kind":"fixed","endpoint":1}})"));
    for (const auto& invalid : {
        R"({"revision":"1","relays":[],"exit":{"kind":"node","endpoint":1}})",
        R"({"revision":"1","relays":[],"exit":{"kind":"fixed","endpoint":1,"endpoint":2}})",
        R"({"revision":"1","relays":[],"exit":{"kind":"fixed","endpoint":1},"approve":true})",
        R"({"revision":"1","relays":[],"exit":{"kind":"fixed","endpoint":1.2}})",
        R"({"revision":"1","relays":[],"exit":{"kind":"pool","strategy":"latency","members":[]}})",
        R"({"revision":"1","relays":[],"exit":{"kind":"pool","strategy":"latency","members":[1,1]}})",
        R"({"revision":"1","relays":[],"exit":{"kind":"pool","strategy":"latency","members":[1,2],"unplugged":[3]}})",
        R"({"revision":"1","relays":[],"exit":{"kind":"pool","strategy":"latency","members":[1,2],"unplugged":[2,1]}})",
        R"({"revision":"1","relays":[{"kind":"pool","strategy":"latency","members":[2,1],"unplugged":[1]}],"exit":{"kind":"fixed","endpoint":1}})",
        R"({"revision":"1","relays":[{"kind":"node","endpoint":1}],"exit":{"kind":"fixed","endpoint":1}})"})
        assert(!plan(invalid));
}

inline bool seed_edits(fc::Home& home) {
    const fc::RelayPool pool{{0, 1, 2}, false, true, {1}};
    const fc::RelayPool exit{{3, 5, 7, 8}, true, false, {8}};
    home.custom = {
        {"g1", "SECRET-FIRST", "SECRET-NOTE", {4, pool.selected(), 3},
         {{4, .2f, .4f}, {pool.selected(), .5f, .6f}, {3, .85f, .2f}}, {pool}},
        {"g2", "SECRET-SECOND", "SECRET-EXIT", {0, exit.selected()}, {{exit.selected(), .7f, .5f}}, {exit}},
        {"g3", "SECRET-THIRD", {}, {0, exit.selected()}, {}, {exit}},
    };
    home.active_group = "g1";
    home.selected = 3;
    home.relays = {4, pool.selected()};
    const int n = static_cast<int>(fc::endpoints().size());
    home.favorites = {n, n + 1, 0, 1};
    home.occupied.set();
    return fc::ini::write(fc::ini::File::preview, fc::config_text(home)) && fc::load_home() == home;
}

inline void check_edit_decoder() {
    auto edit = [](const std::string& args) {
        return decode(R"({"v":1,"id":"12345678901234567890123456789012","tool":"propose_wire_edit","args":)" + args + "}");
    };
    auto keep = edit(R"({"board":1,"revision":"1","relays":[]})");
    assert(keep && keep->keep_exit && keep->steps.empty());
    for (const auto& invalid : {
        R"({"board":0,"revision":"1","relays":[]})",
        R"({"board":1,"board":2,"revision":"1","relays":[]})",
        R"({"board":1,"revision":"1","relays":[],"exit":null})",
        R"({"board":1,"revision":"1","relays":[],"exit":{"kind":"keep","endpoint":1}})",
        R"({"board":1,"revision":"1","relays":[],"exit":{"kind":"keep","kind":"keep"}})",
        R"({"board":1,"revision":"1","relays":[],"approve":true})",
        R"({"board":1,"revision":"1","relays":[],"name":"x"})"})
        assert(!edit(invalid));
}

inline int run(bool read_only, bool editing = false, bool share_history = true) {
    check_decoder();
    check_edit_decoder();
    check_history_decoder();
    if (!isolated()) return 21;
    auto home = fc::load_home();
    if (!home.saved || !home.custom.empty()) return 22;
    if (editing) {
        if (!seed_edits(home)) return 25;
    } else {
        auto initial = fc::GroupSheet::editor(home);
        initial.entry.name = "AI 线路 1";
        initial.pin = false;
        initial.graph = fc::WireGraph::from_path({3});
        home = initial.save();
        if (!initial.applied(home) || home != fc::load_home()) return 23;
    }
    auto manual = fc::GroupSheet::editor(home);
    manual.entry.name = "AI 线路 2";
    manual.entry.note = "SECRET-MANUAL";
    manual.graph.add(4);

    std::atomic_int seconds{};
    Service service(Grants{.topology = true, .drafts = !read_only, .edits = editing, .history = editing && share_history},
                    [&] { return Clock::time_point{} + std::chrono::seconds(seconds.load()); });
    auto publish = [&] {
        Snapshot snap;
        snap.boards = desktop::capture_boards(home, manual);
        if (editing && share_history && snap.boards) snap.history = desktop::capture_history(home, *snap.boards);
        service.publish(std::move(snap));
    };
    publish();
    const auto key = service.start();
    if (!key) return 24;
    std::cout << *key << std::endl;
    std::optional<Review> review;
    std::string cmd;
    while (std::getline(std::cin, cmd)) {
        if (cmd == "stop") break;
        bool ok = false;
        if (cmd == "prepare") {
            review = Review::prepare(service, home, manual);
            ok = review.has_value();
            if (ok) {
                const auto& sheet = review->sheet();
                assert(sheet.graph.complete() && !sheet.pin);
                if (review->plan().board) {
                    assert(review->original() && sheet.entry == *review->original());
                    assert(sheet.entry == home.custom.at(review->plan().board - 1));
                } else {
                    assert(!review->original() && sheet.entry.id.empty());
                    assert(sheet.entry.name != "AI 线路 1" && sheet.entry.name != manual.entry.name);
                }
                assert(std::ssize(sheet.graph.pools) == std::ranges::count_if(review->plan().steps,
                    [](const auto& step) { return !step.endpoint; }));
            }
        } else if (cmd == "shown") {
            ok = review && review->shown(service, home, manual);
        } else if (cmd == "confirm") {
            const auto before = home;
            const auto original = manual;
            ok = review && review->confirm(service, home, manual) == PlanState::applied;
            if (ok) {
                assert(home == fc::load_home() && manual == original && home.favorites == before.favorites);
                if (review->plan().board) {
                    const auto index = review->plan().board - 1;
                    assert(home.custom.size() == before.custom.size() && home.active_group == before.active_group);
                    for (std::size_t i = 0; i < home.custom.size(); ++i) {
                        const auto& a = before.custom[i];
                        const auto& b = home.custom[i];
                        assert(a.id == b.id && a.name == b.name && a.note == b.note);
                        assert((i == index) == (a != b));
                    }
                    if (home.active_group != home.custom[index].id)
                        assert(home.selected == before.selected && home.relays == before.relays);
                } else assert(review->sheet().applied(home));
            }
            publish();
        } else if (editing && cmd == "refresh") {
            home = fc::load_home();
            publish();
            ok = home.saved;
        } else if (editing && cmd == "disconnect") {
            service.stop();
            review.reset();
            ok = true;
        } else if (editing && (cmd == "local_preview" || cmd.starts_with("local_id "))) {
            review = Review::prepare_restore(home, manual, "g1", cmd == "local_preview" ? "" : cmd.substr(9));
            ok = review.has_value();
        } else if (editing && cmd == "local_shown") {
            ok = review && review->shown_local(home, manual);
        } else if (editing && cmd == "local_click") {
            ok = review && review->restore_on_click(home, manual) == PlanState::applied;
            publish();
        } else if (editing && cmd == "rename") {
            home.custom[0].name = "SECRET-NAME-UPDATED";
            home.custom[0].note = "SECRET-NOTE-UPDATED";
            ok = fc::ini::write(fc::ini::File::preview, fc::config_text(home));
            publish();
        } else if (editing && cmd == "swap_aliases") {
            std::swap(home.custom[1], home.custom[2]);
            ok = fc::ini::write(fc::ini::File::preview, fc::config_text(home));
            publish();
        } else if (editing && cmd == "manual_target") {
            manual = fc::GroupSheet::editor(home, home.custom.front());
            manual.graph.clear_wires();
            publish();
            ok = true;
        } else if (editing && cmd == "native_selection") {
            home.active_group.clear();
            home.selected = 7;
            home.relays.clear();
            ok = fc::ini::write(fc::ini::File::preview, fc::config_text(home));
            publish();
        } else if (cmd == "decline") {
            const auto plan = service.pending_plan();
            ok = plan && service.decline_plan(plan->ticket);
        } else if (cmd == "expire") {
            seconds += 120;
            publish();
            ok = true;
        } else if (cmd == "edit_private") {
            manual.entry.name = "SECRET-RENAMED";
            publish();
            ok = true;
        } else if (cmd == "edit_graph") {
            manual.graph.add(5);
            publish();
            ok = true;
        } else if (cmd == "disk_change") {
            auto other = home;
            other.custom.front().note = "SECRET-CHANGED";
            ok = fc::ini::write(fc::ini::File::preview, fc::config_text(other));
        }
        std::cout << (ok ? "ok" : "no") << std::endl;
    }
    service.stop();
    return 0;
}

} // namespace plan_test
