#include "wire.h"

#include <yyjson.h>

#include <charconv>
#include <cstddef>
#include <memory>
#include <set>

namespace fc::mcp {
namespace {

// Preserve decoded lengths, including escaped NULs, for all comparisons.
std::string_view text(const yyjson_val* value) {
    if (!yyjson_is_str(value)) return {};
    return {yyjson_get_str(value), yyjson_get_len(value)};
}

bool valid_id(std::string_view s) {
    return s.size() == 32 && s.find_first_not_of("0123456789abcdef") == s.npos;
}

bool valid_revision(std::string_view s) {
    if (s.empty() || s.size() > 20 || (s.size() > 1 && s.front() == '0')) return false;
    std::uint64_t number{};
    const auto end = s.data() + s.size();
    const auto [ptr, error] = std::from_chars(s.data(), end, number);
    return error == std::errc{} && ptr == end;
}

std::optional<Tool> tool_name(std::string_view name) {
    if (name == "get_status") return Tool::status;
    if (name == "get_core_versions") return Tool::versions;
    if (name == "get_traffic") return Tool::traffic;
    if (name == "get_config_summary") return Tool::config;
    if (name == "get_conflicts") return Tool::conflicts;
    if (name == "list_nodes") return Tool::nodes;
    if (name == "list_routes") return Tool::routes;
    if (name == "propose_core_update") return Tool::propose;
    if (name == "get_proposal_status") return Tool::proposal_status;
    if (name == "list_wire_boards") return Tool::boards;
    if (name == "get_wire_board") return Tool::board;
    if (name == "list_wire_candidates") return Tool::candidates;
    if (name == "list_wire_endpoints") return Tool::catalog;
    if (name == "preview_wire_plan") return Tool::plan_preview;
    if (name == "propose_wire_plan") return Tool::plan_propose;
    if (name == "get_wire_plan_status") return Tool::plan_status;
    if (name == "preview_wire_edit") return Tool::edit_preview;
    if (name == "propose_wire_edit") return Tool::edit_propose;
    if (name == "get_wire_edit_status") return Tool::edit_status;
    if (name == "list_wire_history") return Tool::history;
    if (name == "preview_wire_rollback") return Tool::rollback_preview;
    if (name == "propose_wire_rollback") return Tool::rollback_propose;
    if (name == "get_wire_rollback_status") return Tool::rollback_status;
    return {};
}

bool integer(const yyjson_val* value, std::uint32_t low, std::uint32_t high, std::uint32_t& out) {
    if (!yyjson_is_uint(value)) return false;
    const auto n = yyjson_get_uint(value);
    if (n < low || n > high) return false;
    out = static_cast<std::uint32_t>(n);
    return true;
}

bool pagination(const yyjson_val* args, Request& out, std::size_t other_fields = 0) {
    const auto offset = yyjson_obj_get(args, "offset");
    const auto limit = yyjson_obj_get(args, "limit");
    const auto fields = other_fields + (offset ? 1u : 0u) + (limit ? 1u : 0u);
    if (yyjson_obj_size(args) != fields) return false;
    return (!offset || integer(offset, 0, 1'000'000, out.offset)) &&
           (!limit || integer(limit, 1, 100, out.limit));
}

bool wire_page(const yyjson_val* args, Request& out) {
    std::size_t fields = 0;
    if (const auto revision = yyjson_obj_get(args, "revision")) {
        const auto value = text(revision);
        if (!valid_revision(value)) return false;
        out.revision = value;
        ++fields;
    } else if (out.tool != Tool::boards) return false;

    // The draft is board zero. An omitted board must never select it implicitly.
    if (out.tool == Tool::board || out.tool == Tool::candidates) {
        if (!integer(yyjson_obj_get(args, "board"), 0, 1'000'000, out.board)) return false;
        ++fields;
    }
    if (out.tool == Tool::candidates) {
        if (!integer(yyjson_obj_get(args, "step"), 1, 1'000'000, out.step)) return false;
        ++fields;
    }
    return pagination(args, out, fields);
}

bool wire_history(const yyjson_val* args, Request& out) {
    const bool listing = out.tool == Tool::history;
    if (yyjson_obj_size(args) != (listing ? 2u : 3u)) return false;
    const auto revision = text(yyjson_obj_get(args, "revision"));
    if (!valid_revision(revision) ||
        !integer(yyjson_obj_get(args, "board"), 1, 1'000'000, out.board)) return false;
    out.revision = revision;
    if (!listing) {
        const auto id = text(yyjson_obj_get(args, "history_id"));
        if (!valid_id(id)) return false;
        out.history_id = id;
    }
    return true;
}

constexpr std::size_t max_plan_nodes = 512;

bool pool(const yyjson_val* obj, PlanStep& step, std::set<unsigned>& used) {
    const auto strategy = text(yyjson_obj_get(obj, "strategy"));
    const auto members = yyjson_obj_get(obj, "members");
    const auto unplugged = yyjson_obj_get(obj, "unplugged");
    const auto collapsed = yyjson_obj_get(obj, "collapsed");
    if (yyjson_obj_size(obj) != 3u + (unplugged ? 1u : 0u) + (collapsed ? 1u : 0u)) return false;
    if (strategy != "fastest" && strategy != "latency") return false;
    step.fastest = strategy == "fastest";
    if (collapsed) {
        if (!yyjson_is_bool(collapsed)) return false;
        step.collapsed = yyjson_get_bool(collapsed);
    }

    if (!yyjson_is_arr(members)) return false;
    const auto count = yyjson_arr_size(members);
    if (!count || count > 128 || used.size() + count > max_plan_nodes) return false;
    std::set<unsigned> disconnected;
    std::size_t index, length;
    yyjson_val* item;
    std::uint32_t endpoint{};
    if (unplugged) {
        if (!yyjson_is_arr(unplugged) || yyjson_arr_size(unplugged) >= count) return false;
        yyjson_arr_foreach(unplugged, index, length, item) {
            if (!integer(item, 1, 1'000'000, endpoint) || !disconnected.insert(endpoint).second)
                return false;
        }
    }
    // Keep the original member order for both lists. Disconnected nodes
    // still consume their slot in the plan and cannot occur in another step.
    step.members.reserve(count);
    yyjson_arr_foreach(members, index, length, item) {
        if (!integer(item, 1, 1'000'000, endpoint) || !used.insert(endpoint).second) return false;
        step.members.push_back(endpoint);
        if (disconnected.erase(endpoint)) step.unplugged.push_back(endpoint);
    }
    return disconnected.empty(); // Every unplugged endpoint must be a member of this pool.
}

bool wire_plan(const yyjson_val* args, Request& out) {
    const bool editing = out.tool == Tool::edit_preview || out.tool == Tool::edit_propose;
    const auto exit_step = yyjson_obj_get(args, "exit");
    if (yyjson_obj_size(args) != (editing && exit_step ? 4u : 3u)) return false;
    if (editing) {
        if (!integer(yyjson_obj_get(args, "board"), 1, 1'000'000, out.board)) return false;
        if (!exit_step) out.keep_exit = true;
        else if (text(yyjson_obj_get(exit_step, "kind")) == "keep") {
            if (yyjson_obj_size(exit_step) != 1) return false;
            out.keep_exit = true;
        }
    }
    if (!out.keep_exit && !yyjson_is_obj(exit_step)) return false;
    const auto revision = text(yyjson_obj_get(args, "revision"));
    const auto relays = yyjson_obj_get(args, "relays");
    if (!valid_revision(revision) || !yyjson_is_arr(relays) || yyjson_arr_size(relays) > 31)
        return false;
    out.revision = revision;
    out.steps.reserve(yyjson_arr_size(relays) + 1);
    std::set<unsigned> used;
    const auto append = [&](const yyjson_val* obj, std::string_view single_kind) {
        if (!yyjson_is_obj(obj)) return false;
        const auto kind = text(yyjson_obj_get(obj, "kind"));
        auto& step = out.steps.emplace_back();
        if (kind == "pool") return pool(obj, step, used);
        std::uint32_t endpoint{};
        if (kind != single_kind || yyjson_obj_size(obj) != 2 || used.size() >= max_plan_nodes ||
            !integer(yyjson_obj_get(obj, "endpoint"), 1, 1'000'000, endpoint) ||
            !used.insert(endpoint).second) return false;
        step.endpoint = endpoint;
        return true;
    };
    std::size_t index, length;
    yyjson_val* relay;
    yyjson_arr_foreach(relays, index, length, relay) {
        if (!append(relay, "node")) return false;
    }
    // The resolver validates the preserved exit against the submitted relays.
    return out.keep_exit || append(exit_step, "fixed");
}

bool proposal(const yyjson_val* args, Request& out) {
    if (yyjson_obj_size(args) != 2) return false;
    const auto action = text(yyjson_obj_get(args, "action"));
    if (action == "check") out.action = Action::check;
    else if (action == "download") out.action = Action::download;
    else if (action == "install") out.action = Action::install;
    else if (action == "rollback") out.action = Action::rollback;
    else return false;
    const auto revision = text(yyjson_obj_get(args, "revision"));
    if (!valid_revision(revision)) return false;
    out.revision = revision;
    return true;
}

} // namespace

std::optional<Request> decode(std::string_view bytes) {
    if (bytes.empty() || bytes.size() > 64 * 1024 || bytes.find('\0') != bytes.npos) return {};
    const std::unique_ptr<yyjson_doc, decltype(&yyjson_doc_free)> doc(
        yyjson_read(bytes.data(), bytes.size(), YYJSON_READ_NOFLAG), &yyjson_doc_free);
    if (!doc) return {};
    // yyjson counts duplicate members. Matching each distinct permitted key
    // and the exact member count excludes duplicates and unknown fields.
    const auto root = yyjson_doc_get_root(doc.get());
    if (!yyjson_is_obj(root) || yyjson_obj_size(root) != 4) return {};
    const auto version = yyjson_obj_get(root, "v");
    const auto id = text(yyjson_obj_get(root, "id"));
    const auto tool = tool_name(text(yyjson_obj_get(root, "tool")));
    const auto args = yyjson_obj_get(root, "args");
    if (!yyjson_is_uint(version) || yyjson_get_uint(version) != 1 || !valid_id(id) ||
        !tool || !yyjson_is_obj(args)) return {};

    Request result;
    result.id = id;
    result.tool = *tool;
    switch (*tool) {
    case Tool::nodes:
    case Tool::routes:
        if (!pagination(args, result)) return {};
        break;
    case Tool::boards:
    case Tool::board:
    case Tool::candidates:
    case Tool::catalog:
        if (!wire_page(args, result)) return {};
        break;
    case Tool::plan_preview:
    case Tool::plan_propose:
    case Tool::edit_preview:
    case Tool::edit_propose:
        if (!wire_plan(args, result)) return {};
        break;
    case Tool::history:
    case Tool::rollback_preview:
    case Tool::rollback_propose:
        if (!wire_history(args, result)) return {};
        break;
    case Tool::propose:
        if (!proposal(args, result)) return {};
        break;
    case Tool::proposal_status:
    case Tool::plan_status:
    case Tool::edit_status:
    case Tool::rollback_status: {
        const auto ticket = text(yyjson_obj_get(args, "ticket"));
        if (yyjson_obj_size(args) != 1 || !valid_id(ticket)) return {};
        result.ticket = ticket;
        break;
    }
    default:
        if (yyjson_obj_size(args) != 0) return {};
    }
    return result;
}

} // namespace fc::mcp
