#pragma once
#include "reply.h"
#include "topology.h"
#include "wire.h"

#include <algorithm>

namespace fc::mcp::topology {

inline const char* name(Strategy s) {
    return s == Strategy::fastest ? "fastest" : s == Strategy::latency ? "latency" : "none";
}

inline void describe_endpoint(json::Object out, const Snapshot& data, unsigned id) {
    const auto& e = data.endpoints.at(id - 1);
    static constexpr std::string_view protocols[]{"vless", "vmess", "trojan", "ss", "socks5", "hysteria2", "http", "https"};
    const bool region = e.region.size() == 2 && e.region.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZ") == e.region.npos;
    out.number("endpoint", id);
    out.text("region", region ? e.region : "");
    out.text("protocol", std::ranges::find(protocols, e.protocol) != std::end(protocols) ? e.protocol : "other");
    out.flag("udp", e.udp);
    out.number("delay_ms", e.delay_ms);
    // Keep the wire key without inventing bandwidth from a latency sample.
    json::require(yyjson_mut_obj_add_null(out.doc, out.obj, "speed_mbps"));
    out.flag("retired", e.retired);
    out.number("catalog_group", e.catalog_group);
    out.flag("local", e.local);
}

// Synthesize a single endpoint's equivalent graph only when requested.
inline const Board* lookup(const Snapshot& data, unsigned id, Board& single) {
    if (id == 0) return data.draft ? &*data.draft : nullptr;
    if (id <= data.custom.size()) return &data.custom[id - 1];
    const auto index = id - data.custom.size() - 1;
    if (index >= data.endpoints.size()) return nullptr;
    single.pin = data.single_pins.at(index);
    single.entry_step = single.exit_step = 1;
    auto& step = single.steps.emplace_back();
    step.upstream = step.downstream = 0;
    step.from_device = step.to_exit = true;
    step.endpoint = static_cast<unsigned>(index + 1);
    return &single;
}

inline void summary(json::Object out, const Snapshot& data, unsigned id, const Board& b) {
    const auto* exit = b.exit_step ? &b.steps.at(b.exit_step - 1) : nullptr;
    out.number("board", id);
    out.text("kind", !id ? "draft" : id <= data.custom.size() ? "saved" : "single");
    out.flag("selected", id && id == data.active_board);
    out.number("pin", b.pin);
    out.number("editing_board", b.editing_board);
    out.flag("complete", b.complete());
    out.number("steps", b.steps.size());
    out.number("pools", b.pools);
    out.number("entry_step", b.entry_step);
    out.number("exit_step", b.exit_step);
    out.text("exit_kind", !exit ? "empty" : exit->strategy == Strategy::none ? "fixed" : "pool");
    out.number("exit_endpoint", exit ? exit->endpoint : 0);
}

inline void describe_step(json::Object out, unsigned index, const Step& step) {
    out.number("step", index);
    out.text("kind", step.strategy == Strategy::none ? "node" : "pool");
    out.text("role", step.downstream == 0 ? "exit" : step.from_device && step.downstream > 0 ? "relay" : "pending");
    out.number("upstream", step.upstream);
    out.number("downstream", step.downstream);
    out.flag("from_device", step.from_device);
    out.flag("to_exit", step.to_exit);
    out.number("endpoint", step.endpoint);
    out.text("strategy", name(step.strategy));
    out.flag("collapsed", step.collapsed);
    out.number("candidates", step.members.size());
    out.number("linked", std::ranges::count_if(step.members, [](auto c) { return c.rank > 0; }));
}

inline std::string render(json::Reply& reply, const Snapshot& data, std::uint64_t revision, const Request& req) {
    Board single;
    const Board* b = nullptr;
    const Step* pool = nullptr;
    if (req.tool == Tool::board || req.tool == Tool::candidates) {
        b = lookup(data, req.board, single);
        if (!b) return reply.error("not_found");
        if (req.tool == Tool::candidates) {
            if (!req.step || req.step > b->steps.size()) return reply.error("not_found");
            pool = &b->steps[req.step - 1];
            if (pool->strategy == Strategy::none) return reply.error("not_found");
        }
    }

    auto out = reply.data();
    out.decimal("revision", revision);
    out.text("view", "home_preview");
    out.text("metrics", "snapshot");
    out.number("offset", req.offset);
    auto page = [&](std::size_t count, auto write) {
        out.number("total", count);
        auto rows = yyjson_mut_obj_add_arr(out.doc, out.obj, "items");
        json::require(rows != nullptr);
        for (unsigned i = req.offset; i < count && i < req.offset + req.limit; ++i) {
            json::Object row{out.doc, yyjson_mut_arr_add_obj(out.doc, rows)};
            json::require(row.obj != nullptr);
            write(row, i);
        }
    };
    if (req.tool == Tool::boards) {
        out.number("active_board", data.active_board);
        out.flag("draft_open", data.draft.has_value());
        out.number("endpoints", data.endpoints.size());
        page(data.custom.size() + data.endpoints.size() + data.draft.has_value(), [&](json::Object row, unsigned i) {
            const unsigned id = data.draft ? i : i + 1;
            Board temp;
            const auto* item = lookup(data, id, temp);
            json::require(item != nullptr);
            summary(row, data, id, *item);
        });
    } else if (req.tool == Tool::catalog) {
        page(data.endpoints.size(), [&](json::Object row, unsigned i) { describe_endpoint(row, data, i + 1); });
    } else if (pool) {
        out.number("board", req.board);
        out.number("step", req.step);
        out.text("strategy", name(pool->strategy));
        out.number("winner", pool->endpoint);
        out.number("downstream", pool->downstream);
        page(pool->members.size(), [&](json::Object row, unsigned i) {
            const auto& c = pool->members[i];
            describe_endpoint(row, data, c.endpoint);
            row.number("order", i + 1);
            row.number("rank", c.rank);
            row.flag("linked", c.rank != 0);
            row.flag("selected", c.rank == 1);
            row.flag("in_path", c.rank == 1 && b->complete());
        });
    } else if (b) {
        json::Object info{out.doc, yyjson_mut_obj_add_obj(out.doc, out.obj, "summary")};
        auto issues = yyjson_mut_obj_add_arr(out.doc, out.obj, "issues");
        auto path = yyjson_mut_obj_add_arr(out.doc, out.obj, "resolved_path");
        json::require(info.obj && issues && path);
        summary(info, data, req.board, *b);
        static constexpr const char* reasons[]{"empty_board", "missing_start", "missing_exit", "disconnected",
                                               "empty_pool", "no_linked_candidates"};
        for (const auto issue : b->issues)
            json::require(yyjson_mut_arr_add_str(out.doc, issues, reasons[static_cast<unsigned>(issue)]));
        page(b->steps.size(), [&](json::Object row, unsigned i) {
            const auto& step = b->steps[i];
            describe_step(row, i + 1, step);
            if (b->complete()) json::require(yyjson_mut_arr_add_uint(out.doc, path, step.endpoint));
        });
    }
    return reply.finish();
}

} // namespace fc::mcp::topology
