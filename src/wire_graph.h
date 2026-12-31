#pragma once

#include "home_model.h"
#include <algorithm>
#include <map>

namespace fc {

struct WireEdge {
    int from, to;
    bool operator==(const WireEdge&) const = default;
};

// A draft may contain several disjoint runs. Only a complete path can be saved.
// Virtual IDs keep the wires and coordinates stable when a pool changes winner.
// Only concrete endpoint IDs leave the editor in Group::path and positions.
struct WireGraph {
    using Edge = WireEdge;
    static constexpr int start = -1, finish = -2, none = -3, pool_tool = -4;
    static constexpr int source_tool(int source) { return -5 - source; }
    static constexpr int first_pool = 1'000'000;
    static constexpr bool is_pool(int id) { return id >= first_pool; }
    std::vector<int> nodes;
    std::vector<Edge> edges;
    CanvasLayout positions;
    std::map<int, RelayPool> pools;
    bool operator==(const WireGraph&) const = default;

    static WireGraph from_path(const std::vector<int>& path) {
        WireGraph graph;
        int tail = start;
        for (int id : path) {
            // A saved path may reference a removed endpoint. Keep its
            // position and edges so the user can replace it in the editor.
            if (id < 0 || id >= int(endpoints().size()) || is_pool(id) || graph.used(id)) return {};
            graph.nodes.push_back(id);
            graph.edges.push_back({tail, id});
            tail = id;
        }
        if (tail != start) graph.edges.push_back({tail, finish});
        return graph;
    }

    static WireGraph from_group(const Group& group) {
        auto graph = from_path(group.path);
        if (graph.nodes.empty()) return graph;
        graph.positions = group.positions;
        for (const auto& pool : group.pools) {
            const int endpoint = pool.selected();
            auto node = std::ranges::find(graph.nodes, endpoint);
            if (node == graph.nodes.end()) return {};
            const int id = first_pool + int(graph.pools.size());
            graph.pools.emplace(id, pool);
            *node = id;
            for (auto& edge : graph.edges) {
                if (edge.from == endpoint) edge.from = id;
                if (edge.to == endpoint) edge.to = id;
            }
            for (auto& p : graph.positions) if (p.id == endpoint) p.id = id;
        }
        return graph;
    }

    bool has(int id) const {
        return std::find(nodes.begin(), nodes.end(), id) != nodes.end();
    }
    bool used(int id) const {
        if (has(id)) return true;
        for (const auto& [key, pool] : pools)
            if (std::ranges::find(pool.members, id) != pool.members.end()) return true;
        return false;
    }
    std::vector<int> placed() const {
        std::vector<int> result;
        for (int id : nodes) {
            if (!is_pool(id)) result.push_back(id);
            else {
                const auto& ids = pools.at(id).members;
                result.insert(result.end(), ids.begin(), ids.end());
            }
        }
        return result;
    }
    bool add(int id) {
        if (id < 0 || id >= int(endpoints().size()) || endpoints()[id].retired || is_pool(id) || used(id)) return false;
        nodes.push_back(id);
        return true;
    }
    int add_pool() {
        const int id = pools.empty() ? first_pool : pools.rbegin()->first + 1;
        pools.try_emplace(id);
        nodes.push_back(id);
        return id;
    }
    bool attach(int pool, int endpoint) {
        auto it = pools.find(pool);
        if (it == pools.end() || endpoint < 0 || endpoint >= int(endpoints().size()) ||
            endpoints()[endpoint].retired || is_pool(endpoint) || used(endpoint)) return false;
        it->second.members.push_back(endpoint);
        return true;
    }
    // The palette and batch drops must follow the current feed order even
    // though existing wires keep their original, stable catalog slots.
    static std::vector<int> candidates(int source) {
        std::vector<int> ids;
        const auto& catalog = endpoints();
        for (int i = 0; i < int(catalog.size()); ++i)
            if (catalog[i].source == source && !catalog[i].retired) ids.push_back(i);
        std::ranges::stable_sort(ids, {}, [&](int id) { return catalog[id].feed_order; });
        return ids;
    }
    int attach_source(int pool, int source) {
        int added = 0;
        for (int i : candidates(source))
            if (attach(pool, i)) ++added;
        return added;
    }
    bool detach(int pool, int endpoint) {
        auto it = pools.find(pool);
        if (it == pools.end() || !std::erase(it->second.members, endpoint)) return false;
        std::erase(it->second.unplugged, endpoint);
        return true;
    }
    bool set_linked(int pool, int endpoint, bool linked) {
        auto it = pools.find(pool);
        if (it == pools.end()) return false;
        auto& item = it->second;
        auto member = std::ranges::find(item.members, endpoint);
        if (member == item.members.end() || (linked && endpoints().at(endpoint).retired)) return false;
        if (linked) std::erase(item.unplugged, endpoint);
        else if (item.linked(endpoint)) {
            // Keep the stored order independent of the sequence of edits.
            auto pos = std::ranges::find_if(item.unplugged, [&](int off) {
                return std::ranges::find(item.members, off) > member;
            });
            item.unplugged.insert(pos, endpoint);
        }
        return true;
    }
    void remove(int id) {
        if (!std::erase(nodes, id)) return;
        pools.erase(id);
        std::erase_if(edges, [id](Edge e) { return e.from == id || e.to == id; });
        std::erase_if(positions, [id](auto p) { return p.id == id; });
    }
    int next(int id) const {
        for (auto e : edges) if (e.from == id) return e.to;
        return none;
    }
    int prev(int id) const {
        for (auto e : edges) if (e.to == id) return e.from;
        return none;
    }

    // Keep the real last hop in the saved route. On the canvas the fixed
    // green socket owns its input. Pools still expose their candidate panel.
    int docked() const {
        const int last = prev(finish);
        return is_pool(last) ? none : last;
    }
    int socket(int id) const {
        return id >= 0 && id == docked() ? finish : id;
    }
    int input_node(int id) const {
        const int slot = docked();
        return id == finish && slot >= 0 ? slot : id;
    }
    void clear_wires() {
        const int slot = docked();
        edges.clear();
        if (slot >= 0) edges.push_back({slot, finish});
    }

    bool connect(int from, int to) {
        if ((from != start && !has(from)) || (to != finish && !has(to)) ||
            (from == start && to == finish)) return false;
        if (next(from) == to) return true;
        // Replacing the two occupied ports cannot break a path from to back
        // to from. Reject a loop before touching either existing wire.
        for (int id = to; id >= 0; id = next(id))
            if (id == from) return false;
        edges.reserve(edges.size() + 1);
        std::erase_if(edges, [=](Edge e) { return e.from == from || e.to == to; });
        edges.push_back({from, to});
        return true;
    }
    void disconnect(int from) {
        std::erase_if(edges, [from](Edge e) { return e.from == from; });
    }

    // Move the requested step to the tail. Splice its former neighbours
    // together first so changing the exit preserves every other hop.
    bool set_exit(int id) {
        if (!has(id)) return false;
        const auto first = [&](int node) {
            while (prev(node) >= 0) node = prev(node);
            return node;
        };
        const auto last = [&](int node) {
            while (next(node) >= 0) node = next(node);
            return node;
        };
        const int before = prev(id), after = next(id);
        if (after >= 0) {
            disconnect(id);
            if (before != none) connect(before, after);
            connect(last(after), id);
        }
        // Preserve a separate exit run even if the chosen node is already
        // on the run from start. In that case splice it in just before id.
        const int old_exit = prev(finish);
        if (old_exit >= 0 && old_exit != id) {
            const int head = first(id);
            if (prev(head) == start) {
                connect(prev(id), first(old_exit));
                connect(old_exit, id);
            } else connect(old_exit, head);
        }
        if (!connect(id, finish)) return false;
        const int head = first(id);
        if (prev(head) == start) return true;
        if (next(start) >= 0) return connect(last(next(start)), head);
        // A lone exit or one connected run needs no further wiring. Do not
        // invent an order if there are unrelated fragments on the canvas.
        return edges.size() != nodes.size() || connect(start, head);
    }

    // Dropping on a filled slot replaces its ordinary occupant. Preserve a
    // disconnected input too, rather than quietly wiring the slot back up.
    bool fill_exit(int id) {
        if (!has(id)) return false;
        const int old = docked();
        if (old == id) return true;
        if (old >= 0) {
            const int upstream = prev(old);
            remove(old);
            if (prev(id) == none && next(id) == none) {
                connect(id, finish);
                if (upstream != none && upstream != id) connect(upstream, id);
                return true;
            }
        }
        return set_exit(id);
    }

    bool complete() const {
        // With one input, one output and no cycles, N+1 wires cover every
        // port, leaving only the single run from start to finish.
        return !nodes.empty() && edges.size() == nodes.size() + 1 &&
               std::ranges::all_of(pools, [](const auto& p) {
                   return p.second.members.size() > p.second.unplugged.size();
               });
    }
    std::vector<int> path() const {
        if (!complete()) return {};
        std::vector<int> ordered;
        ordered.reserve(nodes.size());
        for (int id = next(start); id >= 0; id = next(id)) ordered.push_back(id);
        return ordered;
    }
    int resolve(int id) const {
        return is_pool(id) ? pools.at(id).selected() : id;
    }
    std::vector<int> resolved_path() const {
        auto ordered = path();
        for (int& id : ordered) id = resolve(id);
        return ordered;
    }
    Group export_group(Group group) const {
        group.path = path();
        group.pools.clear();
        for (int& id : group.path) {
            if (is_pool(id)) group.pools.push_back(pools.at(id));
            id = resolve(id);
        }
        group.positions = positions;
        for (auto& p : group.positions) p.id = resolve(p.id);
        return group;
    }
    std::string role(int id, Language lang = current_language()) const {
        if (next(id) == finish) return tr(lang, "home.wire.exit");
        if (next(id) != none) {
            int step = 1;
            for (int p = next(start); p >= 0; p = next(p), ++step)
                if (p == id) return tf(lang, "home.chain.relay", step);
        }
        return tr(lang, "home.wire.pending");
    }
    std::string problem() const {
        if (nodes.empty()) return tr("home.wire.empty");
        for (const auto& [id, pool] : pools) {
            if (pool.members.empty()) return tr("home.pool.empty");
            if (pool.members.size() == pool.unplugged.size()) return tr("home.pool.noLinks");
        }
        if (next(start) == none) return tr("home.wire.fromStart");
        if (prev(finish) == none) return tr("home.wire.toFinish");
        if (!complete()) return tr("home.wire.incomplete");
        return {};
    }
};

} // namespace fc
