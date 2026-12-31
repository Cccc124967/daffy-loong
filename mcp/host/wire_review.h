#pragma once

#include "history_adapter.h"
#include "service.h"

namespace fc::mcp::desktop {

// Application-thread only. The AI never receives the local name, Home, UI
// draft, or the confirmation object. Render sheet() separately from the
// user's editor, then call shown() only once that preview is on screen.
class WireReview final {
public:
    static std::optional<WireReview> prepare(Service& service, const Home& current, const GroupSheet& manual) {
        auto plan = service.pending_plan();
        if (!plan || plan->state != PlanState::pending) return {};
        if (!service.check_review(plan->ticket, capture_boards(current, manual), false)) return {};
        WireReview review(std::move(*plan), current, manual);
        if (!current.saved || !review.build()) {
            service.check_review(review.plan_.ticket, std::nullopt, false);
            return {};
        }
        return review;
    }

    // Desktop-only undo, independent of the MCP process and its permissions.
    // Bind the button to this exact review, never resolve "latest" on click.
    static std::optional<WireReview> prepare_restore(const Home& current, const GroupSheet& manual,
                                                     std::string_view group_id, std::string_view history_id = {}) {
        auto boards = capture_boards(current, manual);
        if (!boards || !current.saved) return {};
        const auto group = std::ranges::find(current.custom, group_id, &Group::id);
        if (group == current.custom.end()) return {};
        const auto records = capture_history(current, *boards);
        if (!records) return {};
        Request req;
        req.board = static_cast<unsigned>(group - current.custom.begin()) + 1;
        const auto item = std::ranges::find_if(*records, [&](const HistoryItem& entry) {
            return entry.board == req.board && (history_id.empty() || history_id == entry.id);
        });
        if (item == records->end()) return {};
        req.history_id = item->id;
        const char* reason{};
        auto plan = resolve_rollback(*boards, 0, *records, req, reason);
        if (!plan) return {};
        plan->deadline = Clock::now() + std::chrono::seconds(120);
        WireReview review(std::move(*plan), current, manual);
        review.local_ = std::move(boards);
        if (!review.build()) return {};
        return review;
    }

    // The history panel renders the preview in advance, then the user's
    // single "restore this version" click is the explicit confirmation.
    bool shown_local(const Home& current, const GroupSheet& manual) {
        if (!local_ || plan_.state != PlanState::pending) return false;
        if (Clock::now() >= plan_.deadline || live(current, manual) != local_) {
            plan_.state = PlanState::stale;
            return false;
        }
        plan_.state = PlanState::previewed;
        return true;
    }

    PlanState restore_on_click(Home& current, const GroupSheet& manual) {
        if (!local_ || plan_.state != PlanState::previewed) return PlanState::rejected;
        if (Clock::now() >= plan_.deadline) return plan_.state = PlanState::expired;
        plan_.state = PlanState::applying;
        try {
            if (live(current, manual) != local_) return plan_.state = PlanState::stale;
            return plan_.state = save(current);
        } catch (...) { return plan_.state = PlanState::unknown_result; }
    }

    const GroupSheet& sheet() const { return sheet_; }
    const WirePlan& plan() const { return plan_; }
    // Local, read-only source for the left side of a before/after comparison.
    const Group* original() const { return plan_.board ? &sheet_.base.custom.at(plan_.board - 1) : nullptr; }

    bool shown(Service& service, const Home& current, const GroupSheet& manual) {
        if (local_ || shown_) return false;
        shown_ = service.check_review(plan_.ticket, live(current, manual), true);
        return shown_;
    }

    // Bind this method to the confirm button for this exact review. Re-read
    // the persisted preview only on the user's explicit desktop action.
    PlanState confirm(Service& service, Home& current, const GroupSheet& manual) {
        if (local_ || !shown_) return PlanState::rejected;
        shown_ = false;
        auto fresh = live(current, manual);
        return service.commit_plan(plan_.ticket, fresh, [&] { return save(current); });
    }

private:
    WireReview(WirePlan plan, const Home& current, const GroupSheet& manual)
        : plan_(std::move(plan)), sheet_(GroupSheet::editor(current)), manual_(manual) {}

    PlanState save(Home& current) const {
        // Keep the desktop's live system-proxy and YAML selection. Neither
        // can be authorized or reconstructed from preview.ini.
        const auto before = fc::refresh_home(current);
        if (!before.saved) return PlanState::rejected;
        if (before != sheet_.base || !matches_graph() || !sheet_.problem().empty())
            return PlanState::stale;
        if (plan_.board) return save_edit(before, current);
        auto saved = sheet_.save(); // same creation/activation logic as the desktop editor
        if (!saved.saved || saved == before) return PlanState::rejected;
        if (!only_requested_change(before, saved) || fc::refresh_home(saved) != saved)
            return PlanState::unknown_result;
        current = std::move(saved);
        return PlanState::applied;
    }

    bool build() {
        sheet_.pin = false; // never evict an existing favorite
        auto& graph = sheet_.graph;
        int previous = WireGraph::start;
        for (const auto& step : plan_.steps) {
            int id;
            if (step.endpoint) {
                id = static_cast<int>(step.endpoint - 1);
                if (!graph.add(id)) return false;
            } else {
                id = graph.add_pool();
                auto& pool = graph.pools.at(id);
                pool.fastest = step.fastest;
                pool.collapsed = step.collapsed;
                for (unsigned index : step.members)
                    if (!graph.attach(id, static_cast<int>(index - 1))) return false;
                for (unsigned index : step.unplugged)
                    if (!graph.set_linked(id, static_cast<int>(index - 1), false)) return false;
            }
            if (!graph.connect(previous, id)) return false;
            previous = id;
        }
        if (!graph.connect(previous, WireGraph::finish) || !matches_graph()) return false;
        if (plan_.board) {
            if (plan_.board > sheet_.base.custom.size()) return false;
            sheet_.entry = *original();
            if (manual_.page == GroupSheet::Page::editor && manual_.entry.id == sheet_.entry.id) return false;
            if (plan_.history_id.empty()) inherit_positions(WireGraph::from_group(sheet_.entry), graph);
            else if (!restore_layout()) return false;
            return sheet_.problem().empty();
        }
        // Names stay on the desktop. Avoid a clash even with an open unsaved editor.
        const auto& base = sheet_.base;
        auto used = [&](std::string_view name) {
            auto same = [&](const auto& item) { return ini::trim(item.name) == name; };
            return std::ranges::any_of(endpoints(), same) || std::ranges::any_of(base.custom, same) ||
                   (manual_.page == GroupSheet::Page::editor && same(manual_.entry));
        };
        unsigned n = 1;
        do { sheet_.entry.name = "AI 线路 " + std::to_string(n++); } while (used(sheet_.entry.name));
        return sheet_.problem().empty();
    }

    bool restore_layout() {
        const auto archive = history_detail::read(sheet_.base);
        if (!archive) return false;
        const auto it = std::ranges::find(archive->records, plan_.history_id, &history::Record::id);
        if (it == archive->records.end() || it->group != history_detail::group_key(sheet_.entry)) return false;
        auto& graph = sheet_.graph;
        const auto order = graph.path();
        if (it->steps != history_detail::freeze(graph.export_group(sheet_.entry)).steps) return false;
        graph.positions.clear();
        for (auto p : it->positions) graph.positions.push_back({order.at(p.step), p.x, p.y});
        restore_ = *it;
        return true;
    }

    // Pool numbers are local to a graph. Keep the point for the same set of
    // candidates, even if it moved or changed winner. New cards auto-layout.
    static void inherit_positions(const WireGraph& old, WireGraph& graph) {
        for (auto point : old.positions) {
            if (WireGraph::is_pool(point.id)) {
                const auto& members = old.pools.at(point.id).members;
                const auto it = std::ranges::find_if(graph.pools, [&](const auto& item) {
                    return std::ranges::is_permutation(members, item.second.members);
                });
                if (it == graph.pools.end()) continue;
                point.id = it->first;
            } else if (!graph.has(point.id)) continue;
            graph.positions.push_back(point);
        }
    }

    bool matches_graph() const {
        const auto& graph = sheet_.graph;
        if (!graph.complete() || (graph.docked() >= 0) != (plan_.steps.back().endpoint != 0)) return false;
        const auto order = graph.path();
        if (order.size() != plan_.steps.size()) return false;
        auto same_id = [](int id, unsigned alias) { return id >= 0 && static_cast<unsigned>(id) + 1 == alias; };
        for (std::size_t i = 0; i < order.size(); ++i) {
            const auto& step = plan_.steps[i];
            const int id = order[i];
            if (!same_id(graph.resolve(id), plan_.path[i])) return false;
            if (step.endpoint) {
                if (!same_id(id, step.endpoint)) return false;
            } else {
                if (!WireGraph::is_pool(id)) return false;
                const auto& p = graph.pools.at(id);
                if (p.fastest != step.fastest || p.collapsed != step.collapsed ||
                    !std::ranges::equal(p.members, step.members, same_id) ||
                    !std::ranges::equal(p.unplugged, step.unplugged, same_id)) return false;
            }
        }
        return !plan_.keep_exit || (plan_.before.steps.back() == plan_.steps.back() &&
                                     plan_.before.path.back() == plan_.path.back());
    }

    std::optional<topology::Snapshot> live(const Home& current, const GroupSheet& manual) const {
        if (current != sheet_.base || manual != manual_ || !matches_graph()) return {};
        return capture_boards(current, manual);
    }

    // GroupSheet::save always activates the saved group. An edit must leave
    // the current selection alone, so serialize exactly one validated Home
    // change through the desktop's existing preview writer.
    PlanState save_edit(const Home& before, Home& current) const {
        const auto index = plan_.board - 1;
        if (index >= before.custom.size() || before.custom[index] != sheet_.entry) return PlanState::stale;
        Home next = before;
        auto& target = next.custom[index];
        target = sheet_.graph.export_group(before.custom[index]);
        if (target == before.custom[index]) return PlanState::rejected;
        if (next.active_group == target.id) {
            next.selected = target.path.back();
            next.relays.assign(target.path.begin(), target.path.end() - 1);
        }
        const auto body = fc::config_text(next);
        if (body.empty() || body.size() >= ini::byte_limit(ini::File::preview)) return PlanState::rejected;
        const auto result = history_detail::save(before, next, index, body, restore_);
        if (result != PlanState::applied) return result;
        current = std::move(next);
        return PlanState::applied;
    }

    bool only_requested_change(const Home& before, const Home& after) const {
        if (after.custom.size() != before.custom.size() + 1 || !sheet_.applied(after)) return false;
        auto expected = before;
        auto group = sheet_.graph.export_group(sheet_.entry);
        group.id = after.active_group;
        expected.custom.push_back(group);
        expected.active_group = group.id;
        expected.yaml_target.clear(); // save_group selects the new route.
        expected.selected = group.path.back();
        expected.relays.assign(group.path.begin(), group.path.end() - 1);
        return expected == after;
    }

    WirePlan plan_;
    GroupSheet sheet_;
    GroupSheet manual_;
    std::optional<topology::Snapshot> local_;
    std::optional<history::Record> restore_;
    bool shown_{};
};

} // namespace fc::mcp::desktop
