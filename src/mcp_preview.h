#pragma once

#include "mcp_review.h"
#include <host/wire_review.h>

namespace fc {
namespace mcp_preview_detail {

// A local label must not add lines that look like additional candidates.
inline std::string single_line(std::string text) {
    for (char& c : text)
        if (static_cast<unsigned char>(c) < 0x20 || c == 0x7f) c = ' ';
    return text;
}

inline McpMemberPreview member(int index, bool linked, bool selected) {
    const auto& endpoint = endpoints().at(static_cast<std::size_t>(index));
    return {index + 1, single_line(endpoint_label(Language::zh, endpoint)),
            single_line(endpoint_label(Language::en, endpoint)), linked, selected};
}

inline McpRoutePreview route(const WireGraph& graph) {
    McpRoutePreview view;
    const auto path = graph.path();
    view.hops.reserve(path.size());
    for (int id : path) {
        auto& hop = view.hops.emplace_back();
        hop.exit = view.hops.size() == path.size();
        hop.pool = WireGraph::is_pool(id);
        if (!hop.pool) {
            hop.members.push_back(member(id, true, true));
            continue;
        }
        const auto& pool = graph.pools.at(id);
        hop.ordered = pool.fastest; // Legacy flag for priority by list position.
        hop.collapsed = pool.collapsed;
        const int selected = pool.selected();
        hop.members.reserve(pool.members.size());
        for (int index : pool.members)
            hop.members.push_back(member(index, pool.linked(index), index == selected));
    }
    return view;
}

} // namespace mcp_preview_detail

inline McpReview mcp_preview(const mcp::desktop::WireReview& review) {
    McpReview view;
    const auto& plan = review.plan();
    view.ticket = plan.ticket;
    view.wire = true;
    view.name = mcp_preview_detail::single_line(review.sheet().entry.name);
    const auto& home = review.sheet().base;
    const auto selected = current_group(home);
    view.selection_zh = mcp_preview_detail::single_line(group_label(Language::zh, selected));
    view.selection_en = mcp_preview_detail::single_line(group_label(Language::en, selected));
    view.kind = McpReview::Kind::create;
    if (const auto* original = review.original()) {
        view.kind = plan.history_id.empty() ? McpReview::Kind::edit : McpReview::Kind::restore;
        view.selected = original->id == selected.id;
        view.keep_exit = plan.keep_exit;
        view.before = mcp_preview_detail::route(WireGraph::from_group(*original));
    }
    view.after = mcp_preview_detail::route(review.sheet().graph);
    return view;
}

inline McpReview mcp_preview(const mcp::Proposal& update) {
    McpReview view;
    view.ticket = update.ticket;
    view.current = mcp_preview_detail::single_line(update.preview.current);
    view.target = mcp_preview_detail::single_line(update.target);
    switch (update.action) {
    case mcp::Action::check: view.kind = McpReview::Kind::check; break;
    case mcp::Action::download: view.kind = McpReview::Kind::download; break;
    case mcp::Action::install: view.kind = McpReview::Kind::install; break;
    case mcp::Action::rollback: view.kind = McpReview::Kind::rollback; break;
    }
    return view;
}

} // namespace fc
