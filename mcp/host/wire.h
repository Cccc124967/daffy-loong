#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace fc::mcp {

enum class Tool {
    status, versions, traffic, config, conflicts, nodes, routes, propose, proposal_status,
    boards, board, candidates, catalog, plan_preview, plan_propose, plan_status,
    edit_preview, edit_propose, edit_status,
    history, rollback_preview, rollback_propose, rollback_status
};
enum class Action { check, download, install, rollback };

struct PlanStep {
    unsigned endpoint{}; // Zero denotes a pool.
    bool fastest{}, collapsed{};
    std::vector<unsigned> members, unplugged;
    bool operator==(const PlanStep&) const = default;
};

struct Request {
    std::string id;
    Tool tool{};
    Action action{};
    std::string revision, ticket;
    std::uint32_t offset = 0, limit = 25;
    std::uint32_t board = 0, step = 0;
    std::vector<PlanStep> steps; // Relays in order, followed by the exit unless keep_exit.
    bool keep_exit{};
    std::string history_id;
};

std::optional<Request> decode(std::string_view bytes);

} // namespace fc::mcp
