#pragma once
#include "topology.h"
#include "wire.h"

#include <algorithm>
#include <chrono>
#include <optional>
#include <set>

namespace fc::mcp {

enum class PlanState { pending, previewed, declined, expired, stale, applying, applied, rejected, unknown_result };

struct RoutePlan {
    std::vector<PlanStep> steps;
    std::vector<unsigned> path;
    bool operator==(const RoutePlan&) const = default;
};

// History on the pipe thread contains only current aliases. A missing or
// retired endpoint disables the entire record, including unplugged members.
struct HistoryItem {
    unsigned board{};
    std::string id;
    std::uint64_t saved_at_ms{};
    bool rollback{}, fixed{};
    std::optional<RoutePlan> route;
    bool operator==(const HistoryItem&) const = default;
};
using History = std::vector<HistoryItem>;

struct WirePlan : RoutePlan {
    std::string ticket;
    std::string history_id;
    std::uint64_t revision{};
    unsigned previous_board{};
    unsigned board{}; // Nonzero only for in-place edits of saved custom boards.
    bool keep_exit{};
    RoutePlan before;
    std::chrono::steady_clock::time_point deadline{};
    PlanState state{PlanState::pending};
    bool waiting() const noexcept {
        return state == PlanState::pending || state == PlanState::previewed;
    }
};

// Restore the whole group from the published topology, not just the winner
// of each pool. Zero rank is a retained but unplugged member.
inline std::optional<RoutePlan> original_route(const topology::Board& board) {
    if (!board.complete() || board.steps.empty() || board.steps.size() > 32 ||
        board.exit_step != board.steps.size()) return {};
    RoutePlan original;
    std::size_t total = 0;
    for (const auto& step : board.steps) {
        if (!step.endpoint || step.members.size() > 128) return {};
        auto& slot = original.steps.emplace_back();
        if (step.strategy == topology::Strategy::none) {
            slot.endpoint = step.endpoint;
            ++total;
        } else {
            slot.fastest = step.strategy == topology::Strategy::fastest;
            slot.collapsed = step.collapsed;
            for (auto candidate : step.members) {
                slot.members.push_back(candidate.endpoint);
                if (!candidate.rank) slot.unplugged.push_back(candidate.endpoint);
            }
            total += slot.members.size();
        }
        if (total > 512) return {};
        original.path.push_back(step.endpoint);
    }
    return original;
}

// Input is already structurally validated by decode(). Resolve against the
// revision's public aliases without access to the GUI or the runtime. The
// desktop independently rebuilds the actual WireGraph before displaying it.
inline std::optional<WirePlan> resolve_plan(const topology::Snapshot& data, std::uint64_t revision,
                                           const std::vector<PlanStep>& steps) {
    if (steps.empty() || !data.active_board) return {};
    WirePlan plan;
    plan.revision = revision;
    plan.previous_board = data.active_board;
    plan.steps = steps;
    for (const auto& step : steps) {
        unsigned winner = step.endpoint;
        if (winner > data.endpoints.size()) return {};
        for (unsigned id : step.members) {
            if (!id || id > data.endpoints.size()) return {};
            if (std::ranges::find(step.unplugged, id) != step.unplugged.end()) continue;
            if (!winner) {
                winner = id;
                continue;
            }
            const auto& node = data.endpoints[id - 1];
            const auto& best = data.endpoints[winner - 1];
            if (node.precedes(best, step.fastest)) winner = id;
        }
        if (!winner) return {};
        plan.path.push_back(winner);
    }
    return plan;
}

// A missing exit means "retain the existing step". No client-provided
// winner can stand in for a stored pool, or for its unplugged candidates.
inline std::optional<WirePlan> resolve_edit(const topology::Snapshot& data, std::uint64_t revision,
                                            const Request& req, const char*& error) {
    error = "not_found";
    if (!req.board || req.board > data.custom.size()) return {};
    auto original = original_route(data.custom[req.board - 1]);
    if (!original) {
        error = "too_large";
        return {};
    }
    auto steps = req.steps;
    if (req.keep_exit) {
        steps.push_back(original->steps.back());
        // The wire decoder could not check references against the inherited exit.
        std::set<unsigned> used;
        for (const auto& step : steps) {
            if (step.endpoint) {
                if (!used.insert(step.endpoint).second) {
                    error = "invalid_arguments";
                    return {};
                }
            } else {
                for (unsigned id : step.members) {
                    if (!used.insert(id).second) {
                        error = "invalid_arguments";
                        return {};
                    }
                }
            }
        }
        if (used.size() > 512) {
            error = "invalid_arguments";
            return {};
        }
    }
    if (steps == original->steps) {
        error = "no_change";
        return {};
    }
    auto plan = resolve_plan(data, revision, steps);
    if (!plan) return {};
    if (req.keep_exit && plan->path.back() != original->path.back()) {
        error = "stale";
        return {};
    }
    plan->before = std::move(*original);
    plan->board = req.board;
    plan->keep_exit = req.keep_exit;
    return plan;
}

inline std::optional<WirePlan> resolve_rollback(const topology::Snapshot& data, std::uint64_t revision,
                                                const History& history, const Request& req, const char*& error) {
    error = "not_found";
    const auto it = std::ranges::find(history, req.history_id, &HistoryItem::id);
    if (it == history.end() || it->board != req.board) return {};
    if (!it->route) {
        error = "unavailable";
        return {};
    }
    // The client supplies a reference only. Build a full replacement solely
    // from the desktop's validated snapshot, including the original exit.
    Request restore;
    restore.board = req.board;
    restore.steps = it->route->steps;
    auto plan = resolve_edit(data, revision, restore, error);
    if (plan) {
        plan->history_id = it->id;
        plan->keep_exit = plan->steps.back() == plan->before.steps.back();
    }
    return plan;
}

} // namespace fc::mcp
