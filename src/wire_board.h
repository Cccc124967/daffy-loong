#pragma once
#include "wire_graph.h"
#include "wire_paint.h"
#include <include/ui_capabilities.h>
#include <cmath>
#include <utility>

namespace fc {

// All coordinates are client DIPs. Palette rows retain capture during a drag,
// so their window coordinates must refer to the same origin as the canvas.
struct WireFrame {
    float width, height, catalog, work, w, h, left, top, card;
    WireFrame(float window_width = 1100, float window_height = 760) {
        width = std::min(1048.f, window_width - 36);
        height = std::min(682.f, window_height - 36);
        catalog = std::clamp(std::round(width * .28f), 240.f, 294.f);
        work = height - 188; // outer padding, title, fields, footer and three gaps
        w = width - 40 - catalog - 18;
        h = work - 42 - 34; // toolbar and help strip
        left = (window_width - width) / 2 + 20;
        top = (window_height - height) / 2 + 152; // 20+30+12+36+12+42
        card = std::clamp(std::round(w * .235f), 118.f, 136.f);
    }
    bool operator==(const WireFrame&) const = default;
};

struct WireXY {
    float x{}, y{};
    bool operator==(const WireXY&) const = default;
    float distance(WireXY b) const { return std::hypot(x - b.x, y - b.y); }
};

struct WireRow {
    int id;
    float y; // Centre relative to the top of the card.
    bool chosen, linked;
    bool operator==(const WireRow&) const = default;
};

struct WireNode {
    int id;
    WireXY center;
    float width;
    float height = 54;
    int page = 0, pages = 1;
    std::vector<WireRow> rows;
    float openness = 1;
    float row_opacity() const { return std::clamp((openness - .56f) / .44f, 0.f, 1.f); }
    bool operator==(const WireNode&) const = default;
    float top() const { return center.y - height / 2; }
    float left() const { return center.x - width / 2; }
    WireXY port(bool input, int member = -1) const {
        if (input) return {left(), center.y};
        for (auto row : rows)
            if (member < 0 ? row.chosen : row.id == member) return {left() + width, top() + row.y};
        return {left() + width, center.y};
    }
    bool contains(WireXY p, float pad = 0) const {
        return std::abs(p.x - center.x) <= width / 2 + pad && std::abs(p.y - center.y) <= height / 2 + pad;
    }
    bool close_hit(WireXY p) const {
        return id >= 0 && p.x > left() + width - 26 && p.y < top() + (WireGraph::is_pool(id) ? 32 : 22) && contains(p);
    }
    // Small controls live in the same pointer receiver as the canvas, so
    // neither the menu button nor an unwired member steals a captured drag.
    enum { nothing = -1, fold = -2, strategy = -3, prev_page = -4, next_page = -5 };
    int control(WireXY p) const {
        if (!WireGraph::is_pool(id) || !contains(p)) return nothing;
        const float right = left() + width - p.x, y = p.y - top();
        if (y < 35) {
            if (p.x - left() < 32) return fold;
            if (right >= 26 && right <= 105) return strategy;
        }
        if (openness < .96f) return nothing;
        if (pages > 1 && y >= 35 && y <= 57 && right < 78) return right < 41 ? next_page : prev_page;
        if (right < 33 && right > 10)
            for (auto row : rows) if (std::abs(y - row.y) <= 12) return row.id;
        return nothing;
    }
};

struct WireBoard {
    using Graph = WireGraph;
    static constexpr int none = Graph::none;
    enum class Drag { idle, add, undock, move, link, remove, control };
    Drag drag = Drag::idle;
    int held = none, hot = none, target = none;
    int armed = none; // a click on a port can also start a two-click connection
    int lifted = none; // original output of a wire being replugged; keep the draft intact until drop
    int branch = none, pressed = WireNode::nothing, policy = none;
    std::map<int,int> pages;
    // Per-panel JMN animation samples. Never persist an in-between layout.
    std::map<int,float> folds;
    bool reverse = false, moved = false;
    WireXY cursor, start, offset;
    std::string message;
    bool operator==(const WireBoard&) const = default;

    bool ghost() const { return (drag == Drag::add || drag == Drag::undock) && moved; }
    bool linking() const { return drag == Drag::link || armed != none; }
    bool replugging() const { return lifted != none; }
    bool active_port(int id, bool input) const {
        if (!linking()) return false;
        return input == reverse ? id == (armed == none ? held : armed) : id == target;
    }
    Graph preview(Graph g) const {
        if (replugging() && branch < 0) g.disconnect(lifted);
        return g;
    }
    bool inside(const WireFrame& f) const {
        return cursor.x >= 0 && cursor.y >= 0 && cursor.x <= f.w && cursor.y <= f.h;
    }
    // Normalizing and restoring a center can move it a fraction of a pixel.
    static constexpr float tolerance = .01f;
    WireNode card(int id, const Graph& graph, const WireFrame& f, int max_rows = 99) const {
        WireNode n{id, {}, f.card};
        if (!Graph::is_pool(id)) return n;
        const auto& pool = graph.pools.at(id);
        n.width = 216;
        const int size = int(pool.members.size());
        n.openness = pool.collapsed ? 0.f : 1.f;
        n.height = size == 0 && !pool.collapsed ? 98.f : 72.f;
        if (pool.collapsed || !size) return n;
        // Keep the winning socket visible when an entire subscription is
        // larger than the canvas. The remaining rows can be paged in place.
        const int count = std::min({size, max_rows, std::max(2, int((f.h - 86) / 28))});
        const auto winner = pool.selected();
        const int pinned = size > count && winner >= 0 ? 1 : 0;
        n.pages = (size - pinned + (count - pinned) - 1) / (count - pinned);
        if (pages.contains(id)) n.page = std::clamp(pages.at(id), 0, n.pages - 1);
        int skip = n.page * (count - pinned);
        auto append = [&](int member) {
            n.rows.push_back({member, 72.f + 28.f * n.rows.size(), member == winner, pool.linked(member)});
        };
        if (pinned) append(winner);
        for (int member : pool.members) {
            if (pinned && member == winner) continue;
            if (skip > 0) { --skip; continue; }
            append(member);
            if (int(n.rows.size()) == count) break;
        }
        n.height = 62.f + 28.f * n.rows.size();
        return n;
    }

    static WireXY clamp(WireXY p, const WireFrame& f, const WireNode& node) {
        const float y = 10 + node.height / 2;
        p.y = std::clamp(p.y, y, f.h - y);
        const bool mid = std::abs(p.y - f.h / 2) < node.height / 2 + 47 - tolerance;
        return {std::clamp(p.x, (mid ? 93 : 17) + node.width / 2,
                            f.w - (mid ? 111 : 17) - node.width / 2), p.y};
    }
    static WireXY slot(int index, int count, const WireFrame& f) {
        const float mid = f.h / 2;
        if (count == 1) return {f.w / 2, mid - 35};
        const int columns = count >= 3 && count != 4 && f.w >= 3*f.card + 250 ? 3 : 2;
        const int rows = (count + columns - 1) / columns;
        const int row = index / columns, col = index % columns;
        const float side = 103 + f.card / 2;
        const float x = (row == rows - 1 && count % columns == 1) ? f.w / 2 :
                        side + col * (f.w - 2 * side) / (columns - 1);
        const float y = rows == 1 ? mid + (col % 2 ? 36 : -36) :
                        mid + (row - (rows - 1) * .5f) * std::min(119.f, (f.h - 90) / (rows - 1));
        return {x, y};
    }

    static bool vacant(const std::vector<WireNode>& placed, const WireNode& node, WireXY p) {
        for (const auto& n : placed)
            if (n.id >= 0 && n.id != node.id &&
                std::abs(n.center.x - p.x) < (node.width + n.width) / 2 + 23 - tolerance &&
                std::abs(n.center.y - p.y) < (node.height + n.height) / 2 + 16 - tolerance) return false;
        return true;
    }

    // Only solve collisions on placement, never snap the drag preview.
    static WireXY landing(const WireFrame& f, const std::vector<WireNode>& placed, const WireNode& n, WireXY p) {
        auto location = clamp(p, f, n);
        if (vacant(placed, n, location)) return location;
        float best = f.w + f.h;
        std::vector<float> xs{p.x, 0, f.w}, ys{p.y, 0, f.h};
        for (const auto& other : placed) {
            if (other.id == n.id) continue;
            auto dy = n.height / 2 + (other.id < 0 ? 47 : other.height / 2 + 16);
            auto dx = (other.width + n.width) / 2 + 23;
            xs.push_back(other.center.x - dx); xs.push_back(other.center.x + dx);
            ys.push_back(other.center.y - dy); ys.push_back(other.center.y + dy);
        }
        for (float y : ys) for (float x : xs) {
            auto candidate = clamp({x, y}, f, n);
            const auto distance = candidate.distance(p);
            if (distance < best && vacant(placed, n, candidate)) { location = candidate; best = distance; }
        }
        return location;
    }

    std::vector<WireNode> settled(const WireFrame& f, const Graph& g) const {
        std::vector<WireNode> nodes{{Graph::start, {42, f.h/2}, 56}, {Graph::finish, {f.w-50, f.h/2}, 76, 68}};
        auto visible = g.nodes;
        std::erase(visible, g.docked());
        const int count = int(visible.size());
        // Fall back to a shorter page, then reclaim space above or below
        // a centred card before allowing any overlap in a cramped window.
        for (int capacity : {99, 4, 2, -2}) {
            nodes.resize(2);
            bool fits = true;
            for (int i = 0; i < count; ++i) {
                const int id = visible[i];
                auto n = card(id, g, f, std::abs(capacity));
                auto p = slot(i, count, f);
                if (count == 1 && (Graph::is_pool(id) || g.next(id) == Graph::finish)) p.y = f.h/2;
                if (count == 2) {
                    // Give fan-out curves a real horizontal span. The free
                    // space is shared by the input, fan-out and exit wires.
                    const auto other = card(visible[1 - i], g, f, 2);
                    const float room = f.w - 158 - n.width - other.width;
                    if (room >= 69) {
                        const float inset = std::max(23.f, room * .27f) + n.width / 2;
                        p = {i == 0 ? 70 + inset : f.w - 88 - inset, f.h / 2};
                    }
                }
                for (auto saved : g.positions)
                    if (saved.id == id) p = {saved.x * f.w, saved.y * f.h};
                if (capacity < 0) p.y = p.y <= f.h / 2 ? 0.f : f.h;
                n.center = landing(f, nodes, n, p);
                fits &= vacant(nodes, n, n.center);
                nodes.push_back(std::move(n));
            }
            if (fits || g.pools.empty()) break;
        }
        if (drag == Drag::move && moved) {
            auto it = std::ranges::find(nodes, held, &WireNode::id);
            if (it != nodes.end()) {
                it->center = {cursor.x - offset.x, cursor.y - offset.y};
                std::rotate(it, it + 1, nodes.end()); // draw the moving card above its target
            }
        }
        return nodes;
    }

    // The panel, the sockets and their Bezier curves consume the very same
    // geometry. Interpolate the two collision-free layouts, not the graph.
    std::vector<WireNode> layout(const WireFrame& f, const Graph& g) const {
        auto nodes = settled(f, g);
        for (auto [id, amount] : folds) {
            if (!g.pools.contains(id)) continue;
            const bool closing = g.pools.at(id).collapsed;
            const float remaining = closing ? amount : 1.f - amount;
            if (remaining < .0001f) continue;
            auto opposite = g;
            opposite.pools.at(id).collapsed = !closing;
            const auto from = settled(f, opposite);
            for (size_t i = 2; i < nodes.size(); ++i) {
                auto& node = nodes[i];
                const auto& before = from[i];
                node.center.x = std::lerp(node.center.x, before.center.x, remaining);
                node.center.y = std::lerp(node.center.y, before.center.y, remaining);
                if (node.id != id) continue;
                if (closing) {
                    node.rows = before.rows;
                    node.page = before.page;
                    node.pages = before.pages;
                }
                const float full = closing ? before.height : node.height;
                node.height = std::lerp(node.height, before.height, remaining);
                node.openness = amount;
                for (auto& row : node.rows)
                    row.y = node.height / 2 + (row.y - full / 2) * amount;
            }
        }
        return nodes;
    }

    // An empty keyed list unmounts the popover, so reopening the same pool
    // starts with fresh animation state. A hidden JMN branch retains it.
    std::vector<WireNode> strategy_anchors(const WireFrame& f, const Graph& g) const {
        if (!g.pools.contains(policy)) return {};
        for (const auto& node : layout(f, g))
            if (node.id == policy) return {node};
        return {};
    }

    // Click-added nodes can be connected in an order different from their
    // placement. Capture any missing centers before saving in traversal order.
    static void remember(Graph& g, const WireFrame& f) {
        const auto nodes = WireBoard{}.layout(f, g);
        for (const auto& n : nodes) if (n.id >= 0) {
            auto it = std::ranges::find(g.positions, n.id, &CanvasPosition::id);
            if (it == g.positions.end()) g.positions.push_back({n.id, n.center.x / f.w, n.center.y / f.h});
            else if (n.center.distance({it->x * f.w, it->y * f.h}) > tolerance)
                *it = {n.id, n.center.x / f.w, n.center.y / f.h};
        }
    }
    void place(const WireFrame& f, Graph& g, int id, WireXY p) const {
        auto nodes = settled(f, g);
        auto it = std::ranges::find(nodes, id, &WireNode::id);
        if (it == nodes.end()) return;
        it->center = landing(f, nodes, *it, p);
        g.positions.clear();
        for (const auto& n : nodes) if (n.id >= 0)
            g.positions.push_back({n.id, n.center.x / f.w, n.center.y / f.h});
    }

    bool over_exit(const WireFrame& f) const {
        return std::abs(cursor.x - (f.w - 50)) <= 48 && std::abs(cursor.y - f.h / 2) <= 43;
    }
    int drop_target(const Graph& graph, const WireFrame& f) const {
        if (!inside(f)) return none;
        if (over_exit(f)) return Graph::finish;
        if (held == Graph::pool_tool || Graph::is_pool(held)) return none;
        for (const auto& n : layout(f, graph))
            if (Graph::is_pool(n.id) && n.contains(cursor, 5)) return n.id;
        return none;
    }
    bool onto_pool(Graph& g, int id, int dest) {
        if (id <= Graph::source_tool(0)) {
            const int added = g.attach_source(dest, Graph::source_tool(0) - id);
            message = added ? tf("home.pool.added", added) : tr("home.pool.nothing");
            return added > 0;
        }
        if (g.has(id)) {
            if (g.prev(id) != none || g.next(id) != none) {
                message = tr("home.pool.disconnect");
                return false;
            }
            g.remove(id);
        }
        if (g.attach(dest, id)) return true;
        message = tr("home.pool.duplicate");
        return false;
    }
    void make_exit(Graph& g, int id) {
        if (g.fill_exit(id)) message = g.resolve(id) < 0 ? tr("home.wire.exitEmpty") : tr("home.wire.exitSet");
    }
    std::string ghost_name(Language lang) const {
        if (held == Graph::pool_tool) return tr(lang, "home.pool.title");
        if (held <= Graph::source_tool(0)) return subscription_label(lang, subscriptions().at(Graph::source_tool(0) - held));
        return held >= 0 ? endpoint_label(lang, endpoints().at(held)) : "";
    }

    void release() {
        drag = Drag::idle;
        held = armed = target = lifted = branch = none;
        pressed = WireNode::nothing;
        moved = false;
    }

    void join(Graph& g, int from, int to) {
        if (reverse) std::swap(from, to);
        to = g.input_node(to);
        if (!g.connect(from, to))
            message = from == Graph::start && to == Graph::finish ? tr("home.wire.needNode") : tr("home.wire.loop");
        else if (branch >= 0) g.set_linked(from, branch, true);
        release();
    }

    void drop(Graph& g, const WireFrame& f) {
        if (moved && !inside(f)) return;
        const bool batch = held <= Graph::source_tool(0);
        if (!moved && batch) return; // a group header click toggles expansion
        if (!moved && g.used(held)) { message = tr("home.wire.onBoard"); return; }
        if (held == g.docked() && held >= 0) {
            if (target == Graph::finish) return;
            if (Graph::is_pool(target)) {
                message = tr("home.wire.removeFirst");
                return;
            }
            g.disconnect(held);
            place(f, g, held, cursor);
            message = tr("home.wire.undocked");
            return;
        }
        if (Graph::is_pool(target)) {
            onto_pool(g, held, target);
            return;
        }
        const bool exit = target == Graph::finish;
        if (exit && g.has(held)) { make_exit(g, held); return; }
        if (held >= 0 && !g.has(held) && g.used(held)) {
            if (!exit) {
                message = tr("home.pool.removeFirst");
                return;
            }
            // Promote even an unplugged candidate without duplicating its ID.
            for (auto& [pool, data] : g.pools) if (g.detach(pool, held)) {
                if (data.members.empty()) {
                    const int before = g.prev(pool), after = g.next(pool);
                    pages.erase(pool);
                    folds.erase(pool);
                    g.remove(pool);
                    if (before != none && after != none) g.connect(before, after);
                }
                break;
            }
        }
        const auto old_positions = g.positions;
        if (moved || !g.positions.empty()) remember(g, f);
        const int id = held < 0 ? g.add_pool() : held;
        if (batch && !onto_pool(g, held, id)) {
            g.remove(id);
            g.positions = old_positions;
            return;
        }
        if (!g.has(id) && !g.add(id)) return;
        if (exit) {
            make_exit(g, id);
            if (old_positions.empty() && g.nodes.size() <= 2) g.positions.clear();
            else if (Graph::is_pool(id)) place(f, g, id, {f.w * .55f, f.h/2});
        } else if (moved) place(f, g, id, cursor);
        else if (!g.positions.empty()) place(f, g, id, slot(int(g.nodes.size()) - 1, int(g.nodes.size()), f));
    }

    void toggle_branch(Graph& g, int id, int member) {
        const bool enable = !g.pools.at(id).linked(member);
        g.set_linked(id, member, enable);
        message = enable ? tr("home.pool.reconnected") : tr("home.pool.detached");
    }

    void catalog(Graph& g, const WireFrame& f, int id, const saya::jmn::NodePointerEvent& ev) {
        using namespace saya::jmn;
        if (ev.phase == PointerPhase::Cancel) { release(); return; }
        const WireXY p{ev.position.x - f.left, ev.position.y - f.top};
        if (ev.phase == PointerPhase::Down && ev.button == PointerButton::Left) {
            release();
            message.clear();
            held = id;
            drag = Drag::add;
            cursor = start = p;
        } else if (drag == Drag::add && held == id) {
            cursor = p;
            moved |= p.distance(start) > 4;
            if (moved) target = drop_target(g, f);
            if (ev.phase != PointerPhase::Up || ev.button != PointerButton::Left) return;
            drop(g, f);
            release();
        }
    }

    void pointer(Graph& g, const WireFrame& f, const saya::jmn::NodePointerEvent& ev) {
        using namespace saya::jmn;
        if (ev.phase == PointerPhase::Cancel) { release(); hot = none; return; }
        if (ev.phase == PointerPhase::Leave) { hot = none; return; }
        if (drag == Drag::add) return;
        cursor = {ev.local_position.x, ev.local_position.y};
        const auto nodes = layout(f, g);
        const WireNode* hit = nullptr;
        bool input = false, port = false;
        int hit_branch = none;
        hot = none;
        for (const auto& n : nodes) {
            const bool left = n.id != Graph::start && n.port(true).distance(cursor) <= 13;
            bool right = n.id != Graph::finish && n.rows.empty() && n.port(false).distance(cursor) <= 13;
            for (const auto& row : n.rows)
                if (n.openness > .96f && n.port(false, row.id).distance(cursor) <= 11) {
                    right = true; hit_branch = row.id; break;
                }
            if (left || right || n.contains(cursor)) {
                hit = &n;
                hot = n.id;
                port = left || right || n.id < 0;
                input = left || n.id == Graph::finish;
                break;
            }
        }
        if (linking()) {
            const int anchor = armed != none ? armed : held;
            target = hot != anchor && (!port || input != reverse) ? hot : none;
        }
        if (ev.phase == PointerPhase::Down) {
            message.clear();
            const bool slot_body = hot == Graph::finish && g.docked() >= 0 && hit->port(true).distance(cursor) > 13;
            if (ev.button == PointerButton::Right) {
                release();
                if (slot_body) {
                    g.remove(g.docked());
                    message = tr("home.wire.exitCleared");
                } else if (hit_branch >= 0) toggle_branch(g, hot, hit_branch);
                else if (port) g.disconnect(input ? g.prev(g.input_node(hot)) : hot);
                return;
            }
            if (ev.button != PointerButton::Left) return;
            if (armed != none) {
                if (reverse) branch = hit_branch;
                if (target != none) join(g, armed, target);
                else release();
                return;
            }
            release();
            if (!hit) return;
            start = cursor;
            held = hot;
            if (slot_body) {
                held = g.docked();
                drag = Drag::undock;
            } else if (port) {
                drag = Drag::link;
                const int other = input ? g.prev(g.input_node(hot)) : g.socket(g.next(hot));
                reverse = input;
                if (hit_branch >= 0) {
                    branch = hit_branch;
                    if (other != none && g.pools.at(hot).linked(branch)) lifted = hot;
                    return;
                }
                if (other != none) {
                    // Grab this end of the existing wire. Its opposite socket
                    // remains the anchor, including for the two-click gesture.
                    lifted = input ? other : hot;
                    held = other;
                    reverse = !input;
                }
            } else if (hit->close_hit(cursor)) drag = Drag::remove;
            else if ((pressed = hit->control(cursor)) != WireNode::nothing) drag = Drag::control;
            else {
                drag = Drag::move;
                offset = {cursor.x - hit->center.x, cursor.y - hit->center.y};
            }
            return;
        }
        if (drag != Drag::idle) moved |= cursor.distance(start) > 4;
        if ((drag == Drag::move || drag == Drag::undock) && moved) target = drop_target(g, f);
        if (ev.phase != PointerPhase::Up || ev.button != PointerButton::Left || drag == Drag::idle) return;
        if (drag == Drag::link) {
            if (!moved && branch >= 0 && g.next(held) != none) {
                toggle_branch(g, held, branch);
                release();
                return;
            }
            if (!moved) { armed = held; held = none; drag = Drag::idle; return; }
            if (reverse && target != none) branch = hit_branch;
            if (inside(f) && target != none) { join(g, held, target); return; }
            if (inside(f) && !hit && replugging()) {
                if (branch >= 0) toggle_branch(g, lifted, branch);
                else g.disconnect(lifted);
            }
        } else if (drag == Drag::undock && moved) {
            drop(g, f);
        } else if (drag == Drag::move && moved) {
            if (target == Graph::finish) make_exit(g, held);
            else if (Graph::is_pool(target)) onto_pool(g, held, target);
            else place(f, g, held, {cursor.x - offset.x, cursor.y - offset.y});
        } else if (drag == Drag::remove && hit && hot == held && hit->close_hit(cursor)) {
            g.remove(held);
            pages.erase(held);
            folds.erase(held);
            hot = none;
        } else if (drag == Drag::control && hit && hot == held && pressed == hit->control(cursor)) {
            auto& pool = g.pools.at(held);
            if (pressed == WireNode::fold) pool.collapsed = !pool.collapsed;
            else if (pressed == WireNode::strategy) policy = held;
            else if (pressed == WireNode::prev_page) pages[held] = std::max(0, hit->page - 1);
            else if (pressed == WireNode::next_page) pages[held] = std::min(hit->pages - 1, hit->page + 1);
            else if (pressed >= 0) g.detach(held, pressed);
        }
        release();
    }
};

struct WireSegment {
    int key;
    float x, y, dx, dy;
    bool below, preview, dim = false;
    float opacity = 1.f;
    bool operator==(const WireSegment&) const = default;
    WireArt::Box box() const { return WireArt::box(dx, dy, below); }
    float length() const { return WireArt::length(dx, dy, below); }
    auto image(bool live, bool dark) const { return WireArt::line(dx, dy, live && !dim, preview, dark, below); }
};

inline std::vector<WireSegment> wire_segments(const WireFrame& f, const WireGraph& g, const WireBoard& board) {
    const auto nodes = board.layout(f, g);
    std::vector<WireSegment> result;
    auto port = [&](int id, bool input, int member = -1) {
        for (const auto& n : nodes) if (n.id == id) return n.port(input, member);
        return board.cursor;
    };
    auto append = [&](int key, WireXY a, WireXY b, bool preview, bool dim = false, float opacity = 1.f) {
        if (a.distance(b) < 2) return;
        result.push_back({key, a.x, a.y, b.x - a.x, b.y - a.y, a.y + b.y < f.h, preview, dim, opacity});
    };
    for (auto edge : g.edges) {
        if (edge.from == g.docked()) continue;
        if (edge.from == board.lifted && board.branch < 0) continue;
        const auto to = port(g.socket(edge.to), true);
        if (WireGraph::is_pool(edge.from)) {
            const auto& n = *std::ranges::find(nodes, edge.from, &WireNode::id);
            if (!n.rows.empty()) {
                for (auto row : n.rows)
                    if (row.linked && row.id != board.branch && !row.chosen)
                        append(-10 - row.id, n.port(false, row.id), to, false, true, n.openness);
                for (auto row : n.rows)
                    if (row.chosen && row.id != board.branch)
                        append(-10 - row.id, n.port(false, row.id), to, false);
                continue;
            }
            if (g.resolve(edge.from) < 0) continue;
        }
        append(edge.from, port(edge.from, false), to, false);
    }
    if (board.linking() && board.inside(f)) {
        auto a = port(board.armed == WireGraph::none ? board.held : board.armed, board.reverse, board.branch);
        auto b = port(board.target, !board.reverse);
        if (board.reverse) std::swap(a, b);
        append(WireGraph::none, a, b, true);
    }
    return result;
}

struct WireLight {
    int key;
    float x, y, angle, opacity;
    bool operator==(const WireLight&) const = default;
};

// One shared clock moves the small sprites by distance, not Bezier parameter.
// The cached curve textures don't need to be redrawn on every tick.
inline std::vector<WireLight> wire_lights(const std::vector<WireSegment>& lines, int tick) {
    std::vector<WireLight> lights;
    for (const auto& line : lines) {
        if (line.preview || line.dim) continue;
        const auto length = line.length();
        if (length < 2) continue;
        const int count = std::max(1, int(std::round(length / 82.f)));
        for (int i = 0; i < count; ++i) {
            const float t = std::fmod(.77f * tick / length + (i + .45f) / count, 1.f);
            const auto p = WireArt::point(line.dx, line.dy, t, line.below);
            const float fade = std::clamp(std::min(t, 1-t) * length / 10, 0.f, 1.f);
            lights.push_back({int(lights.size()), line.x + p.x, line.y + p.y, p.angle, fade});
        }
    }
    return lights;
}

} // namespace fc
