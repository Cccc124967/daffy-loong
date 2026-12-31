#pragma once

#include "service.h"
#include "board_adapter.h"
#include "wire_review.h"
#include "core_updates.h"
#include "desktop_core.h"
#include "traffic_live.h"

// Optional GUI adapter. This header is only included by the desktop owner.
// No updater, preference store, traffic reader or core is started here.
namespace fc::mcp::desktop {

inline Versions versions(const CoreView& v) {
    return {v.revision, v.current, v.previous, v.latest, v.downloaded,
            v.busy, v.automatic, !v.busy && (v.revision != 0 || !v.error),
            v.can_download, v.can_install, v.can_rollback && !v.automatic};
}

inline Status status(const core::Snapshot& s) {
    Status out;
    switch (s.phase) {
    case core::Phase::stopped: out.phase = Phase::stopped; break;
    case core::Phase::starting: out.phase = Phase::starting; break;
    case core::Phase::running: out.phase = Phase::running; break;
    case core::Phase::stopping: out.phase = Phase::stopping; break;
    case core::Phase::failed: out.phase = Phase::failed; break;
    case core::Phase::cleanup_required: out.phase = Phase::cleanup_required; break;
    }
    out.tun = !s.tun_known ? Tun::unknown : s.tun ? Tun::on : Tun::off;
    out.protection_mode = s.protection;
    out.applied_revision = s.applied;
    if (s.phase == core::Phase::running) out.running_version = s.version;
    return out;
}

inline Conflicts conflicts(const core::conflict::Report& report, bool observed) {
    namespace diag = core::conflict;
    Conflicts out;
    out.observed = observed;
    switch (report.decision) {
    case diag::Decision::clear: out.decision = Decision::clear; break;
    case diag::Decision::warn: out.decision = Decision::warn; break;
    case diag::Decision::confirm: out.decision = Decision::confirm; break;
    case diag::Decision::block: out.decision = Decision::block; break;
    }
    for (const auto& f : report.findings) {
        switch (f.level) {
        case diag::Level::notice: ++out.notices; break;
        case diag::Level::warning: ++out.warnings; break;
        case diag::Level::blocked: ++out.blocked; break;
        }
    }
    return out;
}

inline Config config(const mihomo::Profile& p) {
    Config c;
    c.mode = p.mode;
    c.ipv6 = p.ipv6;
    c.allow_lan = p.allow_lan;
    c.dns_enabled = p.dns_enabled;
    c.groups = static_cast<std::uint32_t>(p.groups.size());
    c.rules = static_cast<std::uint32_t>(p.rules.size());
    c.nodes.reserve(p.nodes.size());
    c.route_hops.reserve(p.routes.size());
    for (const auto& n : p.nodes) c.nodes.push_back({n.protocol, n.udp});
    for (const auto& r : p.routes) c.route_hops.push_back(static_cast<std::uint32_t>(r.hops.size()));
    return c;
}

// Sample UI-owned copies only on the desktop thread. Do not infer a running
// profile from a draft or parse a private YAML document for this endpoint.
inline Snapshot capture_from(Grants grants, auto& runtime, const CoreView& view, const TrafficFrame* frame) {
    const auto core = runtime.snapshot();
    Snapshot out;
    out.status = status(core);
    out.versions = versions(view);
    if (grants.traffic && frame) {
        const auto& f = *frame;
        out.traffic = Traffic{f.core, f.stream.available, f.stream.session.down,
                              f.stream.session.up, f.stream.connections};
    }
    if (grants.conflicts) {
        const auto& info = core.observed_context;
        const auto& scan = core.preflight;
        if (core.observed && core.phase == core::Phase::running && info.target.running &&
            info.instance == core.instance && info.settings_revision && info.settings_revision == core.applied)
            out.conflicts = conflicts(*core.observed, true);
        else if (scan && scan->settings_revision && (scan->settings_revision == core.staged ||
                 (!scan->diagnostic && scan->settings_revision == core.applied)))
            out.conflicts = conflicts(scan->report, false);
    }
    if (grants.config && core.phase == core::Phase::running) {
        if (const auto p = runtime.current_profile()) {
            const auto after = runtime.snapshot();
            if (after.phase == core::Phase::running && after.instance == core.instance && after.applied == core.applied)
                out.config = config(*p);
        }
    }
    return out;
}

inline Snapshot capture(Grants grants) {
    return capture_from(grants, desktop_core(), desktop_updates().view(),
                        grants.traffic ? &traffic_frame() : nullptr);
}

inline Snapshot capture(Grants grants, const Home& home, const GroupSheet& sheet) {
    auto result = capture(grants);
    if (grants.topology) result.boards = capture_boards(home, sheet);
    if (grants.history && result.boards) result.history = capture_history(home, *result.boards);
    return result;
}

// Only call on the application thread from the user's explicit confirmation
// event. request() returns acceptance, not success. Never change preferences.
inline bool decide_with(Service& service, std::string_view ticket, bool approve, auto& updates) {
    if (!approve) return service.decide(ticket, false, {});
    const auto fresh = versions(updates.view());
    return service.decide(ticket, true, fresh, [&](const Proposal& proposal) {
        if (versions(updates.view()) != proposal.preview) return false;
        switch (proposal.action) {
        case Action::check: return updates.request(CoreTask::check);
        case Action::download: return updates.request(CoreTask::download);
        case Action::install: return updates.request(CoreTask::install);
        case Action::rollback: return updates.request(CoreTask::rollback);
        }
        return false;
    });
}

inline bool on_decision(Service& service, std::string_view ticket, bool approve) {
    return decide_with(service, ticket, approve, desktop_updates());
}

} // namespace fc::mcp::desktop
