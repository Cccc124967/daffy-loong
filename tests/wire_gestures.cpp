#include "wire_board.h"
#include <stdexcept>

namespace {
using namespace fc;
using saya::jmn::NodePointerEvent;
using saya::jmn::PointerButton;
using Phase = saya::jmn::PointerPhase;
constexpr int A = 0, B = 1, C = 2;
constexpr int start = WireGraph::start, finish = WireGraph::finish;
constexpr WireXY blank{19, 19};
int checks = 0;
#define CHECK(...) do { if (!(__VA_ARGS__)) throw std::runtime_error("gesture " + std::to_string(__LINE__) + ": " #__VA_ARGS__); ++checks; } while(0)

struct Fixture {
    WireFrame frame;
    WireBoard board;
    WireGraph graph;
    explicit Fixture(WireFrame f) : frame(f) {
        if (!graph.add(A) || !graph.add(B) || !graph.add(C) || !graph.connect(A, B))
            throw std::runtime_error("Need at least three catalog nodes");
    }
    WireXY port(int id, bool input) const {
        if (input) id = graph.socket(id);
        for (auto n : board.layout(frame, graph)) if (n.id == id) return n.port(input);
        throw std::runtime_error("Missing node");
    }
    void input(Phase phase, WireXY p, PointerButton button = PointerButton::Left) {
        NodePointerEvent e;
        e.phase = phase;
        e.button = button;
        e.buttons = phase == Phase::Down || phase == Phase::Move ? 1 : 0;
        e.local_position = {p.x, p.y};
        e.position = {p.x + frame.left, p.y + frame.top};
        board.pointer(graph, frame, e);
    }
    void click(WireXY p) {
        input(Phase::Down, p);
        input(Phase::Up, p);
    }
    WireNode node(int id) const {
        for (const auto& n : board.layout(frame, graph)) if (n.id == id) return n;
        throw std::runtime_error("Missing node");
    }
    void palette(int id, WireXY p, Phase end = Phase::Up) {
        NodePointerEvent e;
        e.button = PointerButton::Left;
        e.phase = Phase::Down;
        e.position = {frame.left + frame.w + 80, frame.top + 40};
        board.catalog(graph, frame, id, e);
        const auto before = graph;
        for (int offset : {5, 1, -1, -5}) {
            e.phase = Phase::Move;
            e.position = {frame.left + frame.w + offset, frame.top + 40};
            board.catalog(graph, frame, id, e);
            CHECK(board.ghost() && graph == before);
            CHECK(board.cursor.distance({frame.w + offset, 40}) < .01f);
        }
        e.phase = end;
        e.position = {frame.left + p.x, frame.top + p.y};
        board.catalog(graph, frame, id, e);
        CHECK(!board.ghost() && board.drag == WireBoard::Drag::idle);
    }
    void drag(WireXY from, WireXY to, Phase end = Phase::Up) {
        input(Phase::Down, from);
        input(Phase::Move, blank);
        input(Phase::Move, to);
        input(end, to);
        CHECK(!board.linking());
        CHECK(board.drag == WireBoard::Drag::idle);
    }
    void preview(WireXY a, WireXY b) const {
        auto lines = wire_segments(frame, graph, board);
        CHECK(lines.size() == 1);
        if (lines.empty()) return;
        const auto& line = lines.back();
        CHECK(line.preview);
        CHECK(a.distance({line.x, line.y}) < .01f);
        CHECK(b.distance({line.x + line.dx, line.y + line.dy}) < .01f);
    }
};

static void move_tip(WireFrame f, bool input) {
    Fixture t(f);
    const auto source = t.port(A, false);
    const auto dest = t.port(B, true);
    const auto grabbed = input ? dest : source;
    const auto target = t.port(C, input);
    t.input(Phase::Down, grabbed);
    t.input(Phase::Move, blank);
    t.preview(input ? source : blank, input ? blank : dest);
    t.input(Phase::Move, target);
    t.preview(input ? source : target, input ? target : dest);
    t.input(Phase::Up, target);
    CHECK(t.graph.edges.size() == 1);
    CHECK(t.graph.next(input ? A : C) == (input ? C : B));
    CHECK(!t.board.linking());

    const Fixture base(f);
    t = base;
    t.drag(grabbed, blank);
    CHECK(t.graph.edges.empty());
    CHECK(t.graph.nodes == base.graph.nodes);
    t = base;
    t.drag(grabbed, target, Phase::Cancel);
    CHECK(t.graph == base.graph);
    t.drag(grabbed, {f.w + 12.f, 64.f});
    CHECK(t.graph == base.graph);
    t.drag(grabbed, grabbed);
    CHECK(t.graph == base.graph);
    t.drag(grabbed, t.port(input ? A : B, input)); // self
    CHECK(t.graph == base.graph);
    t = base;
    CHECK(t.graph.connect(input ? C : B, input ? A : C));
    const auto before = t.graph;
    t.drag(grabbed, target); // would form A ↔ C or B ↔ C
    CHECK(t.graph == before);

    // Click to lift an occupied tip. A blank click cancels, a valid click transfers.
    t = base;
    t.click(grabbed);
    CHECK(t.board.replugging() && t.graph == base.graph);
    t.click(blank);
    CHECK(!t.board.linking() && t.graph == base.graph);
    t.click(grabbed);
    t.click(target);
    CHECK(!t.board.linking() && t.graph.next(input ? A : C) == (input ? C : B));
    t = base;

    // Empty sockets are still usable in both directions.
    t = base;
    t.graph.disconnect(A);
    t.drag(grabbed, input ? source : dest);
    CHECK(t.graph == base.graph);
    t.graph.disconnect(A);
    t.click(grabbed);
    CHECK(t.board.linking());
    t.click(input ? source : dest);
    CHECK(t.graph == base.graph);
    CHECK(!t.board.linking());

    // Reconnect to one of the external sockets.
    t.drag(grabbed, t.port(input ? finish : start, input));
    CHECK(t.graph.edges.size() == 1);
    CHECK(t.graph.next(input ? A : start) == (input ? finish : B));
    if (input) {
        CHECK(t.graph.docked() == A);
        t.drag(t.node(finish).center, blank);
        CHECK(t.graph.docked() == WireGraph::none && t.graph.has(A));
        t.drag(t.port(A,false), t.port(B,true));
        CHECK(t.graph.edges == base.graph.edges);
    } else {
        t.drag(t.port(start, false), grabbed);
        CHECK(t.graph == base.graph);
    }

    // Swap the first or final node without disturbing the opposite endpoint.
    t.graph = WireGraph::from_path({A,B});
    CHECK(t.graph.add(C));
    if (input) {
        t.drag(t.port(A,true), t.port(C,true));
        CHECK(t.graph.next(start) == C && t.graph.prev(A) == WireGraph::none);
        CHECK(t.graph.next(A) == B && t.graph.next(B) == finish);
    } else {
        t.drag(t.node(C).center, t.node(finish).center);
        CHECK(t.graph.prev(finish) == C && !t.graph.used(B));
        CHECK(t.graph.next(start) == A && t.graph.next(A) == C);
    }

    // Move a tip on a complete path to a different occupied socket.
    t.graph = WireGraph::from_path({A,B,C});
    t.drag(input ? t.port(B,true) : t.port(B,false), input ? t.port(C,true) : t.port(A,false));
    CHECK(t.graph.next(A) == C);
    CHECK(t.graph.prev(B) == WireGraph::none && t.graph.next(B) == WireGraph::none);
    CHECK(t.graph.next(start) == A && t.graph.prev(finish) == C);
    CHECK(!t.graph.complete());
    t.drag(t.port(B,false), t.port(C,true));
    t.drag(t.port(A,false), t.port(B,true));
    CHECK(t.graph.path() == std::vector<int>{A,B,C});
}

static void exit_slot_gestures(WireFrame frame) {
    Fixture t(frame);
    auto& g = t.graph;
    const auto slot = t.node(finish);
    const auto body = slot.center, input = slot.port(true), output = t.port(start,false);
    g = {};
    t.palette(A, body);
    CHECK(g.docked() == A && t.board.layout(frame,g).size() == 2);
    const auto lines = wire_segments(frame,g,t.board);
    CHECK(lines.size() == 1 && lines[0].key == start);
    CHECK(input.distance({lines[0].x+lines[0].dx, lines[0].y+lines[0].dy}) < .01f);
    t.input(Phase::Down, output);
    t.input(Phase::Move, blank);
    t.preview(blank, input);
    t.input(Phase::Cancel, blank);
    CHECK(g.complete() && g.docked() == A);
    t.drag(input, blank);
    CHECK(g.docked() == A && !g.complete() && wire_segments(frame,g,t.board).empty());
    t.palette(B, body);
    CHECK(g.docked() == B && !g.used(A) && !g.complete());
    t.drag(input, output);
    CHECK(g.resolved_path() == std::vector<int>{B});
    g.clear_wires();
    CHECK(g.docked() == B && !g.complete());
    t.drag(output, body);
    CHECK(g.complete());
    t.drag(body, blank, Phase::Cancel);
    CHECK(g.docked() == B && g.complete());
    t.drag(body, {frame.w*.5f, frame.h*.3f});
    CHECK(g.has(B) && g.prev(B) == start && g.docked() == WireGraph::none);
    t.palette(A, body);
    CHECK(g.resolved_path() == std::vector<int>{B,A});
    const auto relay = t.node(B);
    t.palette(C, body);
    CHECK(g.resolved_path() == std::vector<int>{B,C} && t.node(B) == relay);
    WireBoard::remember(g,frame);
    auto reopened = WireGraph::from_group(g.export_group({}));
    CHECK(reopened.docked() == C && reopened.resolved_path() == g.resolved_path());
    CHECK(t.board.layout(frame,reopened) == t.board.layout(frame,g));
    t.input(Phase::Down, input, PointerButton::Right);
    t.input(Phase::Up, input, PointerButton::Right);
    CHECK(g.docked() == C && g.prev(C) == WireGraph::none);
    t.input(Phase::Down, body, PointerButton::Right);
    t.input(Phase::Up, body, PointerButton::Right);
    CHECK(!g.used(C) && g.docked() == WireGraph::none && g.has(B));
    CHECK(t.node(finish) == slot);

    g = {};
    t.palette(WireGraph::pool_tool, body);
    const int pool = g.prev(finish);
    t.palette(A, t.node(pool).center);
    t.palette(B, t.node(pool).center);
    t.palette(B, body);
    CHECK(g.docked() == B && g.resolved_path() == std::vector<int>{A,B});
    CHECK(g.pools.at(pool).members == std::vector<int>{A});
    t.palette(A, body);
    CHECK(g.pools.empty() && g.resolved_path() == std::vector<int>{A});
}

static void relay_gestures(WireFrame frame) {
    Fixture t(frame);
    t.graph = {};
    auto& g = t.graph;
    const auto exit = t.node(finish).center;
    t.palette(A, exit, Phase::Cancel);
    CHECK(g.nodes.empty());
    t.palette(A, exit);
    CHECK(g.resolved_path() == std::vector<int>{A});
    t.palette(B, exit);
    CHECK(g.resolved_path() == std::vector<int>{B} && !g.used(A));
    t.palette(A, {frame.w/2, 80});
    t.drag(t.node(A).center, exit);
    CHECK(g.resolved_path() == std::vector<int>{A} && !g.used(B));
    g = {};
    t.palette(WireGraph::pool_tool, exit);
    const auto pool = g.prev(finish);
    CHECK(WireGraph::is_pool(pool) && !g.complete());
    for (int id : {A,B,C}) t.palette(id, t.node(pool).center);
    const auto expanded = t.node(pool);
    CHECK(expanded.rows.size() == 3 && g.complete());
    t.board.folds[pool] = .5f;
    const auto halfway = t.node(pool);
    CHECK(halfway.height == (expanded.height + 72.f) / 2 && halfway.rows.size() == 3);
    CHECK(halfway.row_opacity() == 0 && halfway.port(false, C).y - halfway.port(false, B).y == 14.f);
    const auto merging = wire_segments(frame, g, t.board);
    CHECK(std::ranges::count(merging, .5f, &WireSegment::opacity) == 2);
    CHECK(std::ranges::any_of(merging, [&](auto l){
        return l.key == -10-A && WireXY{l.x,l.y}.distance(halfway.port(false,A)) < .01f;
    }));
    g.pools.at(pool).collapsed = true;
    CHECK(t.node(pool) == halfway);
    g.pools.at(pool).collapsed = false;
    t.board.folds.clear();
    auto lines = wire_segments(frame, g, t.board);
    CHECK(lines.size() == 4 && std::ranges::count(lines, true, &WireSegment::dim) == 2);
    CHECK(g.resolve(pool) == A && std::ranges::any_of(lines, [](auto l) { return l.key == -10 - A && !l.dim; }));
    auto live = lines;
    std::erase_if(live, [](const auto& line){ return line.dim; });
    CHECK(wire_lights(lines, 42) == wire_lights(live, 42));
    const auto a = expanded.port(false, A);
    const auto before = g;
    t.drag(a, blank, Phase::Cancel);
    CHECK(g == before);
    t.drag(a, blank);
    CHECK(g.complete() && g.resolve(pool) == B && g.used(A));
    CHECK(wire_segments(frame, g, t.board).size() == 3);
    t.click(a);
    CHECK(g == before);
    t.input(Phase::Down, a, PointerButton::Right);
    t.input(Phase::Up, a, PointerButton::Right);
    CHECK(!g.pools.at(pool).linked(A) && g.resolve(pool) == B);
    t.click(expanded.port(false, B));
    t.click(expanded.port(false, C));
    CHECK(!g.complete() && g.resolve(pool) < 0);
    CHECK(wire_segments(frame, g, t.board).size() == 1);
    t.drag(a, exit);
    CHECK(g.complete() && g.resolve(pool) == A);
    t.click({expanded.left()+16, expanded.top()+18});
    CHECK(g.pools.at(pool).collapsed && t.node(pool).height < expanded.height);
    CHECK(wire_segments(frame, g, t.board).size() == 2);
    t.click({t.node(pool).left()+16, t.node(pool).top()+18});
    CHECK(t.node(pool).rows.size() == expanded.rows.size() && !g.pools.at(pool).collapsed);
    // Closing must drop the keyed menu row even when the same pool opens next.
    for (int i = 0; i < 2; ++i) {
        t.click({a.x - 62, expanded.top()+18});
        CHECK(t.board.policy == pool);
        CHECK(t.board.strategy_anchors(frame, g) == std::vector<WireNode>{t.node(pool)});
        t.board.policy = WireGraph::none;
        CHECK(t.board.strategy_anchors(frame, g).empty());
    }
    t.click({a.x - 20, a.y});
    CHECK(!g.used(A) && !g.complete());
    t.palette(A, t.node(pool).center);
    CHECK(g.resolve(pool) == A && g.complete());
    t.palette(WireGraph::source_tool(2), t.node(pool).center);
    CHECK(g.pools.at(pool).members.size() == size_t(std::ranges::count(endpoints(), 2, &Endpoint::source)));
    t.palette(WireGraph::source_tool(1), t.node(pool).center);
    const auto full = t.node(pool);
    CHECK(full.pages > 1 && full.top() >= 9 && full.top()+full.height < frame.h);
    const auto winner = g.resolve(pool);
    CHECK(full.rows.front().id == winner);
    t.click({full.left()+full.width-16, full.top()+46});
    CHECK(t.node(pool).page == 1 && t.node(pool).rows.front().id == winner);
    g = {};
    t.palette(WireGraph::source_tool(2), exit);
    CHECK(g.complete() && g.pools.size() == 1 && g.placed().size() > 3);
    const auto bulk = g;
    t.palette(WireGraph::source_tool(2), exit);
    CHECK(g == bulk);
    t.palette(WireGraph::pool_tool, {frame.w*.4f, 35});
    CHECK(g.pools.size() == 2);
    CHECK(WireBoard::vacant({t.node(g.nodes[0])}, t.node(g.nodes[1]), t.node(g.nodes[1]).center));
    g = bulk;
    t.palette(3, exit);
    CHECK(g.complete() && g.resolved_path().size() == 2 && g.prev(finish) == 3);
    CHECK(t.board.layout(frame,g).size() == 3 && g.docked() == 3);
    for (auto line : wire_segments(frame,g,t.board)) if (line.key != start)
        CHECK(t.port(finish,true).distance({line.x+line.dx,line.y+line.dy}) < .01f);
}

static void layout_round_trip(WireFrame frame) {
    Fixture t(frame);
    t.graph = WireGraph::from_path({A, B, C});
    t.drag(t.board.layout(frame, t.graph)[2].center,
           {frame.w * .40f, frame.h * .18f});
    // Change the route while keeping all three cards in place.
    const auto positions = t.graph.positions;
    CHECK(positions.size() == 2); // The fixed exit needs no manual coordinates.
    t.graph.edges.clear();
    CHECK(t.graph.connect(start, C) && t.graph.connect(C, A));
    CHECK(t.graph.connect(A, B) && t.graph.connect(B, finish));
    const auto before = t.board.layout(frame, t.graph);
    WireBoard::remember(t.graph, frame);
    auto reopened = WireGraph::from_path(t.graph.path());
    reopened.positions = t.graph.positions;
    CHECK(reopened.positions.size() == 3);
    for (auto p : positions) CHECK(std::ranges::find(reopened.positions, p) != reopened.positions.end());
    Fixture restored(frame);
    restored.graph = reopened;
    for (const auto& n : before) {
        if (n.id >= 0) CHECK(n.port(true).distance(restored.port(n.id, true)) < .01f);
    }
    restored.graph.remove(A);
    CHECK(restored.graph.positions.size() == 2);
    CHECK(std::ranges::find(restored.graph.positions, A, &CanvasPosition::id) == restored.graph.positions.end());

    // Nodes added by click may have no manual positions until the form is saved.
    t.graph.positions.clear();
    WireBoard::remember(t.graph, frame);
    CHECK(t.graph.positions.size() == 2);
}

} // namespace

int check_wire_gestures() {
    for (auto frame : {WireFrame(832,586), WireFrame(1100,760), WireFrame(1440,960)}) {
        move_tip(frame, true);
        move_tip(frame, false);
        layout_round_trip(frame);
        exit_slot_gestures(frame);
        relay_gestures(frame);
    }
    return checks;
}
