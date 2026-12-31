#pragma once
#include "topology.h"
#include "auth.h"
#include "group_view.h"

#include <algorithm>
#include <map>
#include <set>

namespace fc::mcp::desktop {
namespace board_detail {

using Graph = fc::WireGraph;
using namespace fc::mcp::topology;

inline topology::Endpoint endpoint(const fc::Endpoint& n) {
    static constexpr std::pair<std::string_view, std::string_view> names[]{
        {"VLESS", "vless"}, {"Trojan", "trojan"}, {"Shadowsocks", "ss"}, {"Hysteria2", "hysteria2"},
        {"SOCKS5", "socks5"}, {"HTTP", "http"}, {"HTTPS", "https"}, {"VMess", "vmess"}};
    std::string protocol = "other";
    for (auto [name, key] : names) if (n.protocol == name) protocol = key;
    const bool region = n.code.size() == 2 && n.code.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZ") == n.code.npos;
    const bool udp = protocol == "hysteria2" || (protocol != "http" && protocol != "https" && n.options.udp);
    return {region ? n.code : "", protocol, udp, n.retired ? 0 : std::max(0, n.delay),
            n.source >= 0 ? static_cast<unsigned>(n.source) + 1 : 0u, n.source == local_source, n.retired};
}

inline void issue(Board& board, Issue reason) {
    if (std::ranges::find(board.issues, reason) == board.issues.end()) board.issues.push_back(reason);
}

// Use the application's actual choice. Ranking is explanatory, preserves
// member order on ties, and excludes unplugged candidates entirely.
inline bool pool_step(const RelayPool& pool, const topology::Snapshot& data,
                      std::set<int>& placed, Board& board, Step& step) {
    step.strategy = pool.fastest ? Strategy::fastest : Strategy::latency;
    step.collapsed = pool.collapsed;
    ++board.pools;
    std::set<int> off(pool.unplugged.begin(), pool.unplugged.end());
    if (off.size() != pool.unplugged.size()) return false;
    std::vector<std::size_t> ranked;
    for (int id : pool.members) {
        if (id < 0 || static_cast<std::size_t>(id) >= data.endpoints.size() || !placed.insert(id).second)
            return false;
        if (!off.erase(id)) ranked.push_back(step.members.size());
        step.members.push_back({static_cast<unsigned>(id + 1), 0});
    }
    if (!off.empty()) return false;
    if (pool.members.empty()) issue(board, Issue::empty_pool);
    else if (ranked.empty()) issue(board, Issue::no_linked_candidates);
    const auto candidate = [&](std::size_t i) -> const topology::Endpoint& {
        return data.endpoints[step.members[i].endpoint - 1];
    };
    std::stable_sort(ranked.begin(), ranked.end(), [&](auto a, auto b) {
        return candidate(a).precedes(candidate(b), pool.fastest);
    });
    unsigned rank = 0;
    for (auto i : ranked) step.members[i].rank = ++rank;
    step.endpoint = static_cast<unsigned>(pool.selected() + 1);
    return step.endpoint == (ranked.empty() ? 0u : step.members[ranked.front()].endpoint);
}

// Graph::nodes records insertion order. Walk the device run first, then each
// disconnected run from its own head. Never join fragments by their position.
inline std::optional<Board> project(const Graph& graph, const topology::Snapshot& data) {
    Board board;
    if (graph.nodes.size() > 1'000'000 || graph.edges.size() > graph.nodes.size() + 1) return {};
    struct Ports { int in = Graph::none, out = Graph::none; };
    std::map<int, Ports> ports;
    for (int id : graph.nodes)
        if (id < 0 || !ports.try_emplace(id).second || Graph::is_pool(id) != graph.pools.contains(id)) return {};
    int entry = Graph::none, tail = Graph::none;
    for (auto [from, to] : graph.edges) {
        if ((from != Graph::start && !ports.contains(from)) || (to != Graph::finish && !ports.contains(to)) ||
            (from == Graph::start && to == Graph::finish)) return {};
        auto& next = from == Graph::start ? entry : ports.at(from).out;
        auto& prev = to == Graph::finish ? tail : ports.at(to).in;
        if (next != Graph::none || prev != Graph::none) return {};
        next = to;
        prev = from;
    }
    std::set<int> placed;
    unsigned runs = 0;
    auto walk = [&](int head, bool device) {
        const auto begin = board.steps.size();
        ++runs;
        for (int id = head; id >= 0; id = ports.at(id).out) {
            if (board.steps.size() >= graph.nodes.size()) return false;
            const auto [in, out] = ports.at(id);
            const int index = static_cast<int>(board.steps.size()) + 1;
            auto& step = board.steps.emplace_back();
            step.upstream = in == Graph::none ? -1 : in == Graph::start ? 0 : index - 1;
            step.downstream = out == Graph::none ? -1 : out == Graph::finish ? 0 : index + 1;
            step.from_device = device;
            if (in == Graph::start) board.entry_step = index;
            if (out == Graph::finish) {
                board.exit_step = index;
                for (auto i = begin; i < board.steps.size(); ++i) board.steps[i].to_exit = true;
            }
            if (Graph::is_pool(id)) {
                if (!pool_step(graph.pools.at(id), data, placed, board, step)) return false;
            } else {
                if (static_cast<std::size_t>(id) >= data.endpoints.size() || !placed.insert(id).second) return false;
                step.endpoint = static_cast<unsigned>(id + 1);
            }
        }
        return true;
    };
    if (entry >= 0 && !walk(entry, true)) return {};
    for (int id : graph.nodes)
        if (ports.at(id).in == Graph::none && !walk(id, false)) return {};
    // Unreachable cycles and orphan pool objects cannot be produced by the editor.
    if (board.steps.size() != graph.nodes.size() || board.pools != graph.pools.size()) return {};
    if (graph.nodes.empty()) issue(board, Issue::empty_board);
    else {
        if (entry < 0) issue(board, Issue::missing_start);
        if (tail < 0) issue(board, Issue::missing_exit);
        if (runs > 1) issue(board, Issue::disconnected);
    }
    if (board.complete() != graph.complete()) return {};
    return board;
}

} // namespace board_detail

// Call on the UI thread with the same Home and GroupSheet as HomeAndNodes.
// No INI loading, layout hit testing, probing or runtime lookups.
inline std::optional<topology::Snapshot> capture_boards(const Home& home, const GroupSheet& sheet) {
    topology::Snapshot data;
    const auto& nodes = endpoints();
    if (nodes.empty() || nodes.size() >= WireGraph::first_pool || home.custom.size() > 1'000'000 - nodes.size())
        return {};
    data.endpoints.reserve(nodes.size());
    for (const auto& node : nodes) data.endpoints.push_back(board_detail::endpoint(node));
    data.single_pins.resize(nodes.size());
    const auto custom = static_cast<unsigned>(home.custom.size());
    // IDs are private and stable. Do not send them or use user-visible names
    // to identify a route. Include the endpoint order for retained aliases.
    static const Auth local_key;
    std::string ordered;
    auto bind_id = [&](const auto& item) {
        ordered += std::to_string(item.id.size()) + ":" + item.id;
    };
    for (const auto& node : nodes) bind_id(node);
    ordered += "|";
    for (const auto& group : home.custom) bind_id(group);
    data.identity = local_key.board_identity(ordered);
    unsigned editing = 0;
    for (const auto& group : home.custom) {
        auto board = board_detail::project(WireGraph::from_group(group), data);
        if (!board || !board->complete() || board->steps.size() != group.path.size() || group.id.empty()) return {};
        data.custom.push_back(std::move(*board));
        const auto index = static_cast<unsigned>(data.custom.size());
        if (home.active_group == group.id) data.active_board = index;
        if (sheet.entry.id == group.id) editing = index;
    }
    if (home.active_group.empty()) {
        if (home.selected < 0 || static_cast<std::size_t>(home.selected) >= nodes.size()) return {};
        data.active_board = custom + home.selected + 1;
    }
    if (!data.active_board) return {};

    // Home::favorites indexes native singles first; the visual list puts
    // custom routes first. Convert once, never expose raw model identifiers.
    // favorite_slots() indexes the compact list once per occupied slot.
    // Reject inconsistent snapshots before expanding it, and preserve holes.
    if (home.occupied.count() != home.favorites.size()) return {};
    const auto slots = home.favorite_slots();
    for (std::size_t slot = 0; slot < slots.size(); ++slot) {
        if (!home.occupied[slot]) continue;
        const auto index = static_cast<std::size_t>(slots[slot]);
        if (index >= nodes.size() + custom) return {};
        auto& value = index < nodes.size() ? data.single_pins[index] : data.custom[index - nodes.size()].pin;
        if (value) return {};
        value = static_cast<unsigned>(slot + 1);
    }
    if (sheet.page == GroupSheet::Page::editor) {
        data.draft = board_detail::project(sheet.graph, data);
        if (!data.draft) return {};
        data.draft->editing_board = editing;
    }
    return data;
}

} // namespace fc::mcp::desktop
