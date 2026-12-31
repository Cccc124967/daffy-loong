#include "service.h"
#include "reply.h"
#include "board_json.h"

#include <algorithm>
#include <charconv>

namespace fc::mcp {
namespace {
using namespace std::chrono_literals;

using json::Object;
using json::Reply;
using json::require;

bool valid_version(std::string_view value) {
    if (value.size() < 6 || value.size() > 33 || value.front() != 'v') return false;
    value.remove_prefix(1);
    for (int i = 0; i < 3; ++i) {
        const auto dot = value.find('.');
        if ((dot == value.npos) != (i == 2)) return false;
        const auto part = value.substr(0, dot);
        if (part.empty() || (part.size() > 1 && part.front() == '0')) return false;
        std::uint32_t n{};
        const auto end = part.data() + part.size();
        const auto [p, e] = std::from_chars(part.data(), end, n);
        if (e != std::errc{} || p != end) return false;
        if (dot != value.npos) value.remove_prefix(dot + 1);
    }
    return true;
}

Versions clean(Versions v) {
    bool malformed = false;
    for (auto* s : {&v.current, &v.previous, &v.latest, &v.downloaded}) {
        if (!s->empty() && !valid_version(*s)) {
            s->clear();
            malformed = true;
        }
    }
    const bool ready = !malformed && !v.busy;
    v.can_check &= ready;
    v.can_download &= ready && !v.latest.empty();
    v.can_install &= ready && !v.downloaded.empty();
    v.can_rollback &= ready && !v.automatic && !v.previous.empty();
    return v;
}

bool enabled(const Versions& v, Action a) {
    switch (a) {
    case Action::check: return v.can_check;
    case Action::download: return v.can_download;
    case Action::install: return v.can_install;
    case Action::rollback: return v.can_rollback;
    }
    return false;
}
std::string target(const Versions& v, Action a) {
    switch (a) {
    case Action::download: return v.latest;
    case Action::install: return v.downloaded;
    case Action::rollback: return v.previous;
    default: return {};
    }
}
bool allowed(Grants grants, Tool tool) {
    switch (tool) {
    case Tool::status:
    case Tool::versions: return true;
    case Tool::traffic: return grants.traffic;
    case Tool::conflicts: return grants.conflicts;
    case Tool::nodes:
    case Tool::routes:
    case Tool::config: return grants.config;
    case Tool::boards:
    case Tool::board:
    case Tool::candidates:
    case Tool::plan_preview:
    case Tool::edit_preview:
    case Tool::catalog: return grants.topology;
    case Tool::edit_propose:
    case Tool::edit_status: return grants.topology && grants.edits;
    case Tool::history:
    case Tool::rollback_preview: return grants.topology && grants.history;
    case Tool::rollback_propose:
    case Tool::rollback_status: return grants.topology && grants.history && grants.edits;
    case Tool::plan_propose:
    case Tool::plan_status: return grants.topology && grants.drafts;
    case Tool::propose:
    case Tool::proposal_status: return grants.updates;
    }
    return false;
}

void describe_history(Object out, const History& history, unsigned board, std::uint64_t revision) {
    out.text("view", "home_preview");
    out.text("metrics", "snapshot");
    out.decimal("revision", revision);
    out.number("board", board);
    auto items = yyjson_mut_obj_add_arr(out.doc, out.obj, "items");
    require(items != nullptr);
    for (const auto& item : history) {
        if (item.board != board) continue;
        Object row{out.doc, yyjson_mut_arr_add_obj(out.doc, items)};
        require(row.obj != nullptr);
        row.text("history_id", item.id);
        row.decimal("saved_at_ms", item.saved_at_ms);
        row.text("action", item.rollback ? "rollback" : "edit");
        row.flag("available", item.route.has_value());
        row.text("exit_kind", item.fixed ? "fixed" : "pool");
        auto path = yyjson_mut_obj_add_arr(out.doc, row.obj, "resolved_path");
        require(path != nullptr);
        if (item.route)
            for (auto id : item.route->path) require(yyjson_mut_arr_add_uint(out.doc, path, id));
    }
}

void describe_route(Object out, const RoutePlan& plan) {
    out.text("exit_kind", plan.steps.back().endpoint ? "fixed" : "pool");
    out.number("exit_endpoint", plan.path.back());
    auto ids = [](Object parent, const char* key, const auto& values) {
        auto array = yyjson_mut_obj_add_arr(parent.doc, parent.obj, key);
        require(array != nullptr);
        for (unsigned value : values) require(yyjson_mut_arr_add_uint(parent.doc, array, value));
    };
    ids(out, "resolved_path", plan.path);
    auto steps = yyjson_mut_obj_add_arr(out.doc, out.obj, "steps");
    require(steps != nullptr);
    for (std::size_t i = 0; i < plan.steps.size(); ++i) {
        const auto& step = plan.steps[i];
        Object row{out.doc, yyjson_mut_arr_add_obj(out.doc, steps)};
        require(row.obj != nullptr);
        row.number("step", i + 1);
        row.text("role", i + 1 == plan.steps.size() ? "exit" : "relay");
        row.text("kind", step.endpoint ? "node" : "pool");
        row.number("endpoint", plan.path[i]);
        row.text("strategy", step.endpoint ? "none" : step.fastest ? "fastest" : "latency");
        row.flag("collapsed", step.collapsed);
        ids(row, "members", step.members);
        ids(row, "unplugged", step.unplugged);
    }
}

void describe_plan(Object out, const WirePlan& plan) {
    out.text("view", "home_preview");
    out.text("metrics", "snapshot");
    out.text("effect", !plan.history_id.empty() ? "restore_in_place" :
                       plan.board ? "update_in_place" : "create_and_select");
    if (!plan.history_id.empty()) out.text("history_id", plan.history_id);
    out.decimal("revision", plan.revision);
    out.number("previous_board", plan.previous_board);
    if (plan.board) {
        out.number("board", plan.board);
        out.text("exit_policy", plan.keep_exit ? "keep" : "replace");
        Object original{out.doc, yyjson_mut_obj_add_obj(out.doc, out.obj, "before")};
        require(original.obj != nullptr);
        describe_route(original, plan.before);
    }
    describe_route(out, plan);
    if (!plan.ticket.empty()) {
        static constexpr const char* states[]{"pending", "previewed", "declined", "expired", "stale",
                                               "applying", "applied", "rejected", "unknown_result"};
        out.text("ticket", plan.ticket);
        out.text("state", states[static_cast<unsigned>(plan.state)]);
    }
}

void status(Object out, const Status& status) {
    static constexpr const char* phases[]{"stopped", "starting", "running", "stopping", "failed", "cleanup_required"};
    static constexpr const char* tunnels[]{"off", "on", "unknown"};
    out.text("phase", phases[static_cast<unsigned>(status.phase)]);
    out.text("tun", tunnels[static_cast<unsigned>(status.tun)]);
    out.flag("protection_mode", status.protection_mode);
    out.decimal("applied_revision", status.applied_revision);
    out.text("running_version", status.running_version);
}

void versions(Object out, const Versions& v) {
    out.decimal("revision", v.revision);
    out.text("current", v.current);
    out.text("previous", v.previous);
    out.text("latest", v.latest);
    out.text("downloaded", v.downloaded);
    out.flag("busy", v.busy);
    out.flag("automatic", v.automatic);
    out.flag("can_check", v.can_check);
    out.flag("can_download", v.can_download);
    out.flag("can_install", v.can_install);
    out.flag("can_rollback", v.can_rollback);
}

void proposal(Object out, const Proposal& p, Outcome state) {
    static constexpr const char* actions[]{"check", "download", "install", "rollback"};
    static constexpr const char* policies[]{"check_only", "latest_at_download", "verified_package", "previous_install"};
    static constexpr const char* states[]{"pending", "declined", "expired", "stale", "submitting", "submitted",
                                          "rejected", "unknown_result"};
    out.text("ticket", p.ticket);
    out.text("action", actions[static_cast<unsigned>(p.action)]);
    out.text("target_policy", policies[static_cast<unsigned>(p.action)]);
    out.text("state", states[static_cast<unsigned>(state)]);
    out.decimal("revision", p.preview.revision);
    out.text("current", p.preview.current);
    out.text("target", p.target);
}

void config(Object out, const Config& c, const Request& req, std::uint64_t revision) {
    out.decimal("revision", revision);
    if (req.tool == Tool::config) {
        out.text("mode", c.mode);
        out.flag("ipv6", c.ipv6);
        out.flag("allow_lan", c.allow_lan);
        out.flag("dns_enabled", c.dns_enabled);
        out.number("nodes", c.nodes.size());
        out.number("routes", c.route_hops.size());
        out.number("groups", c.groups);
        out.number("rules", c.rules);
        return;
    }
    const bool nodes = req.tool == Tool::nodes;
    const auto total = nodes ? c.nodes.size() : c.route_hops.size();
    out.number("total", total);
    out.number("offset", req.offset);
    const auto items = yyjson_mut_obj_add_arr(out.doc, out.obj, "items");
    require(items != nullptr);
    for (auto i = req.offset; i < total && i < req.offset + req.limit; ++i) {
        Object item{out.doc, yyjson_mut_arr_add_obj(out.doc, items)};
        require(item.obj != nullptr);
        item.number("index", i + 1);
        if (nodes) {
            item.text("protocol", c.nodes[i].protocol);
            item.flag("udp", c.nodes[i].udp);
        } else item.number("hops", c.route_hops[i]);
    }
}

} // namespace

Service::Service(Grants grants, std::function<Clock::time_point()> now)
    : grants_(grants), now_(std::move(now)) {}

std::optional<std::string> Service::start() {
    if (started_ || retired_) return {};
    auto secret = auth_.secret();
    started_ = pipe_.start(auth_.channel(), [this](auto line) { return handle(line); });
    if (started_) return secret;
    return {};
}

void Service::stop() noexcept {
    pipe_.stop();
    std::lock_guard lock(mutex_);
    retired_ = true;
    snapshot_.reset();
    proposal_.reset();
    plan_.reset();
    requests_.clear();
}

void Service::publish(Snapshot snapshot) {
    snapshot.versions = clean(std::move(snapshot.versions));
    if (snapshot.status.phase != Phase::running || !valid_version(snapshot.status.running_version))
        snapshot.status.running_version.clear();
    if (!grants_.traffic) snapshot.traffic.reset();
    if (!grants_.conflicts) snapshot.conflicts.reset();
    if (!grants_.topology) snapshot.boards.reset();
    if (!grants_.history || !snapshot.boards) snapshot.history.reset();
    if (!grants_.config || snapshot.status.phase != Phase::running) snapshot.config.reset();
    if (snapshot.config) {
        auto& c = *snapshot.config;
        if (c.mode != "global" && c.mode != "rule" && c.mode != "direct") c.mode = "unknown";
        for (auto& n : c.nodes) {
            static constexpr std::string_view protocols[]{"ss", "ssr", "vmess", "vless", "trojan", "socks5",
                "http", "hysteria", "hysteria2", "tuic", "wireguard", "snell", "anytls"};
            if (std::ranges::find(protocols, n.protocol) == std::end(protocols)) n.protocol = "other";
        }
    }
    std::lock_guard lock(mutex_);
    if (retired_) return;
    // Editor mutations do not increment Home::catalog_revision. Pin all pages
    // to the projected content, including selection, slots and unplugged wires.
    if (snapshot.boards && (!snapshot_ || snapshot.boards != snapshot_->boards ||
                            snapshot.history != snapshot_->history)) ++board_revision_;
    snapshot_ = std::move(snapshot);
    refresh_updates_ = false;
    published_ = now_();
    expire();
}

void Service::expire() {
    if (plan_ && plan_->waiting()) {
        if (now_() >= plan_->deadline) plan_->state = PlanState::expired;
        else if (!snapshot_ || !snapshot_->boards || board_revision_ != plan_->revision)
            plan_->state = PlanState::stale;
    }
    if (!proposal_ || outcome_ != Outcome::pending) return;
    if (now_() >= proposal_->deadline) outcome_ = Outcome::expired;
    else if (!snapshot_ || snapshot_->versions != proposal_->preview) outcome_ = Outcome::stale;
}

std::optional<WirePlan> Service::pending_plan() {
    std::lock_guard lock(mutex_);
    expire();
    if (plan_ && plan_->waiting()) return plan_;
    return {};
}

bool Service::decline_plan(std::string_view ticket) {
    std::lock_guard lock(mutex_);
    expire();
    if (!plan_ || !plan_->waiting() || plan_->ticket != ticket) return false;
    plan_->state = PlanState::declined;
    return true;
}

bool Service::same_board(const std::optional<topology::Snapshot>& live) const {
    return live && snapshot_ && snapshot_->boards == live && board_revision_ == plan_->revision;
}

bool Service::check_review(std::string_view ticket, const std::optional<topology::Snapshot>& live, bool displayed) {
    std::lock_guard lock(mutex_);
    expire();
    if (!plan_ || plan_->ticket != ticket || plan_->state != PlanState::pending) return false;
    if (!same_board(live)) {
        plan_->state = PlanState::stale;
        return false;
    }
    if (displayed) plan_->state = PlanState::previewed;
    return true;
}

PlanState Service::commit_plan(std::string_view ticket, const std::optional<topology::Snapshot>& live,
                               const std::function<PlanState()>& save) {
    std::unique_lock lock(mutex_);
    expire();
    if (!plan_ || plan_->ticket != ticket || plan_->state != PlanState::previewed)
        return PlanState::rejected;
    if (!same_board(live)) return plan_->state = PlanState::stale;
    plan_->state = PlanState::applying; // consume before any filesystem operation
    lock.unlock();
    auto result = PlanState::unknown_result;
    try { result = save(); } catch (...) { /* never replay an uncertain save */ }
    lock.lock();
    if (plan_ && plan_->ticket == ticket) {
        plan_->state = result;
        // Do not hand out old aliases while the desktop refreshes after a save.
        if (snapshot_ && (result == PlanState::applied || result == PlanState::unknown_result ||
                          result == PlanState::stale)) snapshot_->boards.reset();
    }
    return result;
}

std::optional<Proposal> Service::pending() {
    std::lock_guard lock(mutex_);
    expire();
    if (outcome_ == Outcome::pending) return proposal_;
    return {};
}

bool Service::decide(std::string_view ticket, bool approve, const Versions& fresh,
                     const std::function<bool(const Proposal&)>& submit) {
    std::unique_lock lock(mutex_);
    expire();
    if (!proposal_ || outcome_ != Outcome::pending || proposal_->ticket != ticket) return false;
    if (!approve) {
        outcome_ = Outcome::declined;
        return true;
    }
    if (fresh != proposal_->preview || !enabled(fresh, proposal_->action)) {
        outcome_ = Outcome::stale;
        return false;
    }
    const auto copy = *proposal_;
    outcome_ = Outcome::submitting; // consume before calling any desktop code
    refresh_updates_ = true; // invalidate only update data, not an unrelated board page
    lock.unlock();
    auto result = Outcome::unknown_result;
    try {
        result = submit && submit(copy) ? Outcome::submitted : Outcome::rejected;
    } catch (...) {
        // The updater may have accepted the command before throwing.
    }
    lock.lock();
    if (proposal_ && proposal_->ticket == copy.ticket) outcome_ = result;
    return result == Outcome::submitted;
}

std::string Service::handle(std::string_view line) {
    const auto json = auth_.verify(line);
    if (!json) return {};
    const auto decoded = decode(*json);
    if (!decoded) return {};
    const auto& req = *decoded;
    Reply reply(req.id);
    auto error = [&](const char* reason) { return auth_.sign(reply.error(reason)); };
    if (!allowed(grants_, req.tool)) return error("forbidden");
    std::lock_guard lock(mutex_);
    // Consume the ID even when the snapshot is missing, stale or busy.
    if ((req.tool == Tool::propose || req.tool == Tool::plan_propose || req.tool == Tool::edit_propose ||
         req.tool == Tool::rollback_propose) &&
        (requests_.size() >= 4096 || !requests_.insert(req.id).second))
        return error("forbidden");
    expire();
    if (req.tool == Tool::plan_status || req.tool == Tool::edit_status || req.tool == Tool::rollback_status) {
        if (!plan_ || plan_->ticket != req.ticket) return error("not_found");
        const auto status_tool = !plan_->history_id.empty() ? Tool::rollback_status :
                                 plan_->board ? Tool::edit_status : Tool::plan_status;
        if (req.tool != status_tool) return error("not_found");
        describe_plan(reply.data(), *plan_);
        return auth_.sign(reply.finish());
    }
    if (req.tool == Tool::proposal_status) {
        if (!proposal_ || proposal_->ticket != req.ticket) return error("not_found");
        proposal(reply.data(), *proposal_, outcome_);
        return auth_.sign(reply.finish());
    }
    if (!snapshot_ || now_() - published_ >= 15s) return error("unavailable");
    if (refresh_updates_ && (req.tool == Tool::versions || req.tool == Tool::propose))
        return error("unavailable");
    const auto& s = *snapshot_;
    switch (req.tool) {
    case Tool::history:
        if (!s.boards || !s.history) return error("unavailable");
        if (req.revision != std::to_string(board_revision_)) return error("stale");
        if (!req.board || req.board > s.boards->custom.size()) return error("not_found");
        describe_history(reply.data(), *s.history, req.board, board_revision_);
        break;
    case Tool::rollback_preview:
    case Tool::rollback_propose:
    case Tool::edit_preview:
    case Tool::edit_propose:
    case Tool::plan_preview:
    case Tool::plan_propose: {
        if (!s.boards) return error("unavailable");
        if (req.revision != std::to_string(board_revision_)) return error("stale");
        const bool restoring = req.tool == Tool::rollback_preview || req.tool == Tool::rollback_propose;
        if (restoring && !s.history) return error("unavailable");
        const bool editing = req.tool == Tool::edit_preview || req.tool == Tool::edit_propose;
        const char* reason = "not_found";
        auto plan = restoring ? resolve_rollback(*s.boards, board_revision_, *s.history, req, reason) :
                    editing ? resolve_edit(*s.boards, board_revision_, req, reason) :
                              resolve_plan(*s.boards, board_revision_, req.steps);
        if (!plan) return error(reason);
        if (req.tool == Tool::plan_preview || req.tool == Tool::edit_preview || req.tool == Tool::rollback_preview) {
            describe_plan(reply.data(), *plan);
        } else {
            if (plan->board && s.boards->draft && s.boards->draft->editing_board == plan->board)
                return error("editing");
            if (plan_ && (plan_->waiting() || plan_->state == PlanState::applying)) return error("busy");
            plan->ticket = random_id();
            plan->deadline = now_() + 120s;
            plan_ = std::move(plan);
            describe_plan(reply.data(), *plan_);
        }
        break;
    }
    case Tool::boards:
    case Tool::board:
    case Tool::candidates:
    case Tool::catalog:
        if (!s.boards) return error("unavailable");
        if (!req.revision.empty() && req.revision != std::to_string(board_revision_)) return error("stale");
        return auth_.sign(topology::render(reply, *s.boards, board_revision_, req));
    case Tool::status: status(reply.data(), s.status); break;
    case Tool::versions: versions(reply.data(), s.versions); break;
    case Tool::traffic: {
        if (!s.traffic) return error("unavailable");
        const auto& t = *s.traffic;
        auto out = reply.data();
        out.text("scope", t.core ? "core" : "system");
        out.flag("available", t.available);
        out.decimal("down_bytes", t.down);
        out.decimal("up_bytes", t.up);
        out.number("connections", t.connections ? static_cast<std::int64_t>(*t.connections) : -1);
        break;
    }
    case Tool::conflicts: {
        if (!s.conflicts) return error("unavailable");
        const auto& report = *s.conflicts;
        static constexpr const char* decisions[]{"clear", "warn", "confirm", "block"};
        auto out = reply.data();
        out.text("source_report", report.observed ? "observed" : "preflight");
        out.text("decision", decisions[static_cast<unsigned>(report.decision)]);
        out.number("notices", report.notices);
        out.number("warnings", report.warnings);
        out.number("blocked", report.blocked);
        break;
    }
    case Tool::config:
    case Tool::nodes:
    case Tool::routes:
        if (!s.config) return error("unavailable");
        config(reply.data(), *s.config, req, s.status.applied_revision);
        break;
    case Tool::propose: {
        const auto& v = s.versions;
        if (req.revision != std::to_string(v.revision)) return error("stale");
        if (outcome_ == Outcome::pending || outcome_ == Outcome::submitting) return error("busy");
        if (!enabled(v, req.action)) return error("not_ready");
        proposal_ = Proposal{random_id(), req.action, v, target(v, req.action), now_() + 120s};
        outcome_ = Outcome::pending;
        proposal(reply.data(), *proposal_, outcome_);
        break;
    }
    default: return error("forbidden");
    }
    return auth_.sign(reply.finish());
}

} // namespace fc::mcp
