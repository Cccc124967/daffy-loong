#pragma once

#include "i18n.h"
#include "platform_text.h"
#include <fc/core_manager.h>
#include <algorithm>
#include <array>

namespace fc {

// Only local, human-readable evidence crosses into JMN. Do not retain a
// Snapshot here: it can also contain connection traces and tunnel identities.
struct ConflictFinding {
    int index = 0, level = 0;
    std::string issue, endpoint, process;
    std::uint32_t pid = 0;
    bool operator==(const ConflictFinding&) const = default;
    std::string title(Language lang) const { return tr(lang, "conflict.issue." + issue); }
    std::string help(Language lang) const { return tr(lang, "conflict.help." + issue); }
    std::string evidence(Language lang) const {
        auto text = endpoint;
        if (pid) text += (text.empty() ? "" : "  ·  ") + tf(lang, "conflict.pid", pid);
        if (!process.empty()) text += (text.empty() ? "" : "  ·  ") + process;
        return text;
    }

    static ConflictFinding from(const core::conflict::Finding& source, int index) {
        using namespace core::conflict;
        static constexpr std::array names{
            "invalid_target", "tcp_unknown", "udp_unknown", "mixed_busy", "controller_busy",
            "listener_missing", "unexpected_bind", "proxy_unknown", "proxy_malformed", "proxy_remote",
            "proxy_local", "proxy_stale", "proxy_controller", "pac", "autodetect", "routes_unknown",
            "foreign_tun", "competing_route", "uplink_mismatch", "own_tun_missing",
            "dns_unknown", "local_dns", "tunnel_dns", "proxy_loop"};
        static_assert(names.size() == size_t(Issue::proxy_loop) + 1);
        ConflictFinding row;
        row.index = index;
        row.level = source.level == Level::blocked ? 2 : source.level == Level::warning ? 1 : 0;
        row.issue = names.at(size_t(source.issue));
        switch (source.issue) {
        case Issue::mixed_busy: case Issue::controller_busy: case Issue::listener_missing:
        case Issue::unexpected_bind: case Issue::proxy_local: case Issue::proxy_stale:
        case Issue::proxy_controller: break;
        default: return row;
        }
        const auto& b = source.binding;
        if (b.local.port) {
            row.endpoint = b.protocol == Protocol::udp ? "UDP  " : "TCP  ";
            const auto& addr = b.local.address;
            if (!addr.empty() && addr.size() <= 48 && (addr == "*" || addr == "localhost" ||
                addr.find_first_not_of("0123456789abcdefABCDEF.:[]") == addr.npos)) {
                row.endpoint += addr.find(':') != addr.npos && addr.front() != '[' ? "[" + addr + "]" : addr;
                row.endpoint += ":";
            }
            row.endpoint += std::to_string(b.local.port);
        }
        row.pid = b.pid;
        const auto name = std::string_view(b.process).substr(b.process.find_last_of("/\\") + 1);
        if (name.size() <= 255 && platform_text::utf8(name) &&
            std::ranges::none_of(name, [](unsigned char ch) { return ch < 32 || ch == 127; }))
            row.process = name;
        return row;
    }
};

struct ConflictReport {
    using Decision = core::conflict::Decision;
    enum class Kind { none, preflight, diagnostic, running, stopped, history };
    Kind kind = Kind::none;
    Decision decision = Decision::clear;
    std::uint64_t id = 0, revision = 0;
    std::uint16_t mixed = 0, control = 0, suggest_mixed = 0, suggest_control = 0;
    std::time_t sampled = 0;
    bool stale = false, tun = false, protection = false, inspect_proxy = true, lan = false;
    std::vector<ConflictFinding> rows;
    bool operator==(const ConflictReport&) const = default;
    bool present() const { return kind != Kind::none; }
    int level() const { return decision == Decision::block ? 2 : decision == Decision::clear ? 0 : 1; }
    std::string heading(Language lang) const {
        if (stale) return tr(lang, "diag.stale");
        switch (kind) {
        case Kind::preflight: return tr(lang, "conflict.preflight");
        case Kind::diagnostic: return tr(lang, "conflict.diagnostic");
        case Kind::running: return tr(lang, "conflict.running");
        case Kind::stopped: return tr(lang, "conflict.stopped");
        default: return tr(lang, "conflict.history");
        }
    }
    std::string decision_label(Language lang) const {
        switch (decision) {
        case Decision::block: return tr(lang, "conflict.block");
        case Decision::confirm: return tr(lang, "conflict.confirm");
        case Decision::warn: return tr(lang, "conflict.warn");
        default: return tr(lang, rows.empty() ? "conflict.clear" : "conflict.notice");
        }
    }
    std::string scope(Language lang) const {
        std::string text;
        std::tm local{};
        char buffer[32]{};
        if (sampled && platform_text::local_time(sampled, local) &&
            std::strftime(buffer, sizeof(buffer), "%Y-%m-%d %H:%M:%S", &local))
            text = std::string(buffer) + "  ·  ";
        if (id) text += tf(lang, "conflict.id", id) + "  ·  ";
        text += tf(lang, "conflict.version", revision);
        if (mixed && control) text += "\n" + tf(lang, "conflict.ports", mixed, control);
        if (lan) text += "  ·  LAN";
        if (kind == Kind::stopped) text += "\n" + tr(lang, "conflict.stopScope");
        else {
            text += tun ? "  ·  TUN" : "  ·  " + tr(lang, "conflict.normal");
            if (protection) text += "  ·  " + tr(lang, "conflict.protection");
            if (!inspect_proxy) text += "\n" + tr(lang, "conflict.proxySkipped");
        }
        if (stale) text += "\n" + tr(lang, "conflict.old");
        if (decision == Decision::confirm) text += "\n" + tr(lang, "conflict.review");
        return text;
    }
    std::string suggestions(Language lang) const {
        if (stale || kind == Kind::history || kind == Kind::stopped) return {};
        std::string value;
        if (suggest_mixed) value = tf(lang, "conflict.mixed", suggest_mixed);
        if (suggest_control)
            value += (value.empty() ? "" : "  ·  ") + tf(lang, "conflict.controller", suggest_control);
        return value;
    }

    static ConflictReport from(Kind kind, const core::conflict::Report& report,
                               const core::conflict::Target& target, std::uint64_t revision, std::time_t sampled) {
        ConflictReport out;
        out.kind = kind;
        out.revision = revision;
        out.sampled = sampled;
        out.decision = report.decision;
        out.mixed = target.mixed_port;
        out.control = target.controller_port;
        out.tun = target.tun;
        out.protection = target.protection;
        out.lan = target.allow_lan;
        out.inspect_proxy = target.inspect_proxy;
        out.suggest_mixed = report.suggested_mixed;
        out.suggest_control = report.suggested_controller;
        for (const auto& f : report.findings)
            out.rows.push_back(ConflictFinding::from(f, int(out.rows.size())));
        std::ranges::stable_sort(out.rows, std::greater{}, &ConflictFinding::level);
        return out;
    }
};

struct ConflictView {
    ConflictReport preflight, observed;
    std::uint64_t staged = 0;
    bool busy = false, scanning = false, failed = false;
    bool operator==(const ConflictView&) const = default;
    bool empty() const { return !preflight.present() && !observed.present(); }
    bool can_scan() const { return staged && !busy; }

    static ConflictView from(const core::Snapshot& state, const network::Snapshot& net, bool applying) {
        using Kind = ConflictReport::Kind;
        ConflictView view;
        view.staged = state.staged;
        view.scanning = net.pending == network::Operation::diagnose;
        view.busy = applying || !net.ready() || state.phase == core::Phase::cleanup_required ||
                    state.phase == core::Phase::starting || state.phase == core::Phase::stopping;
        view.failed = net.result != network::Error::none;
        if (const auto& p = state.preflight) {
            auto& report = view.preflight;
            report = ConflictReport::from(p->diagnostic ? Kind::diagnostic : Kind::preflight,
                                          p->report, p->target, p->settings_revision, p->sampled);
            report.id = p->id;
            report.stale = !report.revision || (report.revision != state.staged &&
                (p->diagnostic || report.revision != state.applied));
        }
        if (state.observed) {
            const auto& info = state.observed_context;
            const bool live = state.phase == core::Phase::running && info.target.running &&
                info.instance == state.instance && info.settings_revision && info.settings_revision == state.applied;
            const auto kind = info.target.after_stop ? Kind::stopped : live ? Kind::running : Kind::history;
            view.observed = ConflictReport::from(kind, *state.observed, info.target, info.settings_revision, info.sampled);
        }
        return view;
    }
};

// A competing operation (notably Stop) may supersede a manual scan.
// Never acknowledge an earlier report merely because the worker is idle.
struct ConflictScan {
    enum class Status { idle, pending, complete, busy, unavailable, changed, failed };
    Status status = Status::idle;
    std::uint64_t previous = 0, staged = 0;
    bool tun = false;
    bool operator==(const ConflictScan&) const = default;
    bool waiting() const { return status == Status::pending; }
    ConflictScan poll(const ConflictView& view) const {
        if (!waiting() || view.scanning) return *this;
        const auto& p = view.preflight;
        if (view.busy || staged != view.staged) return {Status::changed};
        if (view.failed) return {Status::failed};
        if (p.kind != ConflictReport::Kind::diagnostic || p.id <= previous ||
            p.revision != staged || p.tun != tun || p.protection || p.stale) return {Status::changed};
        return {Status::complete, previous, staged, tun};
    }
    std::string note(Language lang, const ConflictView& view) const {
        if (view.scanning || waiting()) return tr(lang, "conflict.scanning");
        if (!view.staged) return tr(lang, "conflict.unavailable");
        if (view.busy) return tr(lang, "conflict.busy");
        if (status == Status::changed) return tr(lang, "conflict.changed");
        if (status == Status::failed) return tr(lang, "conflict.failed");
        const auto& p = view.preflight;
        if (status == Status::complete && p.kind == ConflictReport::Kind::diagnostic &&
            p.id > previous && p.revision == staged && p.tun == tun && !p.stale)
            return tf(lang, "conflict.id", p.id) + "  ·  " + p.decision_label(lang) +
                "  ·  " + tf(lang, "conflict.ready", view.staged);
        return tf(lang, "conflict.ready", view.staged);
    }
};

} // namespace fc
