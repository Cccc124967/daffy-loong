#include "desktop_mcp.h"
#include <host/desktop.h>
#include <host/pairing.h>
#include "mcp_preview.h"
#include <windows.h>
#include <yyjson.h>

#include <filesystem>
#include <memory>
#include <utility>

namespace fc {
#ifdef FC_MCP_OFFLINE
// The isolated test binary has no core, proxy, updater or transport linked.
mcp::Snapshot mcp_test_sample(mcp::Grants, const Home&, const GroupSheet&);
bool mcp_test_submit(mcp::Service&, std::string_view);
#endif
namespace {
using namespace std::chrono_literals;
using Clock = mcp::Clock;
using Wire = mcp::desktop::WireReview;

std::string permissions(McpOptions options) {
    constexpr std::string_view keys[]{"traffic", "conflicts", "config", "updates",
                                      "topology", "drafts", "edits", "history"};
    std::string csv;
    for (int i = 0; i < std::size(keys); ++i) {
        if (!options.enabled(i)) continue;
        if (!csv.empty()) csv += ',';
        csv += keys[i];
    }
    return csv;
}

std::filesystem::path client_script() {
    std::wstring module(32768, 0);
    const auto n = GetModuleFileNameW(nullptr, module.data(), static_cast<DWORD>(module.size()));
    if (!n || n >= module.size()) return {};
    module.resize(n);
    const auto dir = std::filesystem::path(module).parent_path() / L"mcp";
    std::error_code ec;
    for (auto file : {L"server.mjs", L"catalog.mjs", L"rpc.mjs", L"pipe.mjs", L"demo.mjs", L"board-demo.mjs"})
        if (!std::filesystem::is_regular_file(dir / file, ec)) return {};
    return dir / L"server.mjs";
}

struct Review {
    std::string ticket;
    Clock::time_point open_at{}, deadline{};
    std::optional<Wire> wire;
    McpReview preview;
    bool shown{};
};

// All fields are accessed only on the desktop thread. Pipe workers know
// only the snapshots and pending proposals owned by Service.
struct Session {
    McpView view;
    mcp::Grants grants;
    std::unique_ptr<mcp::Pairing> pairing;
    std::unique_ptr<mcp::Service> service;
    Clock::time_point published{};
    bool manual_open{};
    std::string authorized, offered, notified;
    Review review;

    void end(const char* status = "mcpSession.off") {
        service.reset();
        pairing.reset();
        *this = Session{};
        view.status_key = status;
    }
    bool live() {
        if (!pairing) return false;
        if (pairing->alive()) return true;
        end("mcpSession.ended");
        return false;
    }
    bool connected() { return live() && service && pairing->connected(); }
    std::string pending() const {
        if (auto plan = service->pending_plan()) return plan->ticket;
        if (auto update = service->pending()) return update->ticket;
        return {};
    }
    bool waiting(std::string_view ticket) const {
        if (ticket.empty()) return false;
        if (auto plan = service->pending_plan(); plan && plan->ticket == ticket) return true;
        if (auto update = service->pending()) return update->ticket == ticket;
        return false;
    }
    void publish(const Home& home, const GroupSheet& sheet) {
        manual_open = sheet.page != GroupSheet::Page::closed;
#ifdef FC_MCP_OFFLINE
        service->publish(mcp_test_sample(grants, home, sheet));
#else
        service->publish(mcp::desktop::capture(grants, home, sheet));
#endif
        published = Clock::now();
    }
    bool activate(const Home& home, const GroupSheet& sheet) {
        // A client may issue a query immediately after ready. Publish the
        // first snapshot before releasing its private pipe credentials.
        service = std::make_unique<mcp::Service>(grants);
        publish(home, sheet);
        auto secret = service->start();
        return secret && pairing->approve(std::exchange(authorized, {}), std::move(*secret));
    }
    void cancel() {
        if (service && !review.ticket.empty() && !service->decline_plan(review.ticket))
            service->decide(review.ticket, false, {});
        review = {};
    }
    bool prepare(const Home& home, const GroupSheet& sheet, bool blocked) {
        if (auto update = service->pending(); update && update->ticket == review.ticket) {
            review.preview = mcp_preview(*update);
            review.deadline = update->deadline;
            return true;
        }
        if (blocked || manual_open || !home.saved || home.proxy_request) return false;
        review.wire = Wire::prepare(*service, home, sheet);
        if (!review.wire || review.wire->plan().ticket != review.ticket) return false;
        review.preview = mcp_preview(*review.wire);
        review.deadline = review.wire->plan().deadline;
        return true;
    }
};

Session session;
} // namespace

std::string mcp_client_config(McpOptions options) {
    auto path = client_script().u8string();
    if (path.empty()) return {};
    auto csv = permissions(options);
    auto doc = std::unique_ptr<yyjson_mut_doc, decltype(&yyjson_mut_doc_free)>(
        yyjson_mut_doc_new(nullptr), yyjson_mut_doc_free);
    auto* d = doc.get();
    auto* root = yyjson_mut_obj(d);
    auto* servers = yyjson_mut_obj_add_obj(d, root, "mcpServers");
    auto* client = yyjson_mut_obj_add_obj(d, servers, "daffy-loong");
    yyjson_mut_doc_set_root(d, root);
    yyjson_mut_obj_add_str(d, client, "command", "node");
    auto* args = yyjson_mut_obj_add_arr(d, client, "args");
    yyjson_mut_arr_add_str(d, args, reinterpret_cast<const char*>(path.c_str()));
    yyjson_mut_arr_add_str(d, args, "--desktop");
    if (!csv.empty()) {
        csv.insert(0, "--allow=");
        yyjson_mut_arr_add_str(d, args, csv.c_str());
    }
    std::unique_ptr<char, decltype(&std::free)> json(yyjson_mut_write(d, YYJSON_WRITE_PRETTY, nullptr), std::free);
    return json ? json.get() : "";
}

bool mcp_start(McpOptions options) {
    auto& s = session;
    if (s.live()) return false;
    if (client_script().empty()) {
        s.end("mcpSettings.missing");
        return false;
    }
    s.pairing = std::make_unique<mcp::Pairing>();
    if (!s.pairing->start(permissions(options))) {
        s.end("mcpSession.failed");
        return false;
    }
    s.grants = {options.enabled(0), options.enabled(1), options.enabled(2), options.enabled(3),
                options.enabled(4), options.enabled(5), options.enabled(6), options.enabled(7)};
    s.view.options = options;
    s.view.active = true;
    s.view.status_key = "mcpSession.listening";
    return true;
}

void mcp_stop() { session.end(); }

McpView mcp_view() {
    auto& s = session;
    if (!s.live() || !s.authorized.empty()) return s.view;
    if (auto request = s.pairing->pending()) {
        s.view.image = request->image;
        s.view.pid = request->pid;
        s.view.pair_ticket = request->ticket;
        s.view.status_key = "mcpSession.pair";
    } else if (s.connected()) {
        s.view.connected = true;
        s.offered = s.pending();
        s.view.pending = !s.offered.empty() && s.review.ticket.empty();
        s.view.status_key = s.view.pending ? "mcpSession.pending" : "mcpSession.connected";
    }
    return s.view;
}

bool mcp_pair(std::string ticket, bool approve) {
    auto& s = session;
    if (!s.live() || s.service || ticket.empty() || ticket != s.view.pair_ticket) return false;
    if (!approve) {
        s.end("mcpSession.denied");
        return true;
    }
    s.authorized = std::move(ticket);
    s.view.pair_ticket.clear();
    s.view.status_key = "mcpSession.pairing";
    return true;
}

bool mcp_open_review() {
    auto& s = session;
    if (!s.connected() || !s.review.ticket.empty() || !s.waiting(s.offered)) return false;
    s.review.ticket = std::exchange(s.offered, {});
    s.review.open_at = Clock::now() + 350ms; // retire the settings dialog first
    return true;
}

void mcp_background(const Home& home) try {
    auto& s = session;
    // The tray timer can continue while the window is hidden. Never invent
    // a closed editor if the manual graph may still be on screen.
    if (s.connected() && !s.manual_open && Clock::now() - s.published > 2s)
        s.publish(home, {});
} catch (...) { session.end("mcpSession.failed"); }

McpTick mcp_poll(const Home& home, const GroupSheet& sheet, bool blocked) try {
    auto& s = session;
    McpTick tick;
    if (!s.live()) return tick;
    if (!s.authorized.empty() && !s.activate(home, sheet)) {
        s.end("mcpSession.failed");
        tick.notice = s.view.status_key;
        return tick;
    }
    tick.active = true;
    if (!s.connected()) {
        if (auto req = s.pairing->pending(); req && req->ticket != s.notified) {
            tick.notice = "mcpSession.pair";
            s.notified = req->ticket;
        }
        return tick;
    }
    if (Clock::now() - s.published >= 1s) s.publish(home, sheet);
    auto& r = s.review;
    if (r.ticket.empty()) {
        auto ticket = s.pending();
        if (!ticket.empty() && ticket != s.notified) {
            tick.notice = "mcpSession.pending";
            s.notified = std::move(ticket);
        }
        return tick;
    }
    if (Clock::now() < r.open_at) return tick;
    if (r.preview.ticket.empty()) s.publish(home, sheet);
    if (!s.waiting(r.ticket)) {
        tick.notice = "mcpSession.stale";
        s.cancel();
    } else if (r.preview.ticket.empty() && !s.prepare(home, sheet, blocked)) {
        tick.notice = blocked || s.manual_open || !home.saved || home.proxy_request ?
            "mcpSession.blocked" : "mcpSession.stale";
        s.cancel();
    } else {
        tick.review = r.preview;
        tick.review.seconds = static_cast<int>(std::chrono::ceil<std::chrono::seconds>(r.deadline - Clock::now()).count());
    }
    return tick;
} catch (...) {
    session.end("mcpSession.failed");
    return {{}, session.view.status_key};
}

bool mcp_shown(const std::string& ticket, const Home& home, const GroupSheet& sheet, bool blocked) try {
    auto& s = session;
    auto& r = s.review;
    if (!s.connected() || ticket.empty() || ticket != r.preview.ticket || r.shown) return false;
    s.publish(home, sheet);
    if (!s.waiting(ticket) || (r.wire && (blocked || !r.wire->shown(*s.service, home, sheet)))) {
        s.cancel();
        return false;
    }
    r.shown = true;
    return true;
} catch (...) {
    session.end("mcpSession.failed");
    return false;
}

McpDecision mcp_decide(const std::string& ticket, bool approve, Home& home, const GroupSheet& sheet, bool blocked) try {
    auto& s = session;
    if (!s.connected() || ticket.empty() || ticket != s.review.preview.ticket) return {};
    if (!approve) {
        s.cancel();
        return {"mcpSession.denied", true};
    }
    if (!s.review.shown) return {};
    s.publish(home, sheet);
    if (!s.waiting(ticket) || !s.connected()) {
        s.cancel();
        return {};
    }
    if (s.review.wire && (blocked || s.manual_open || !home.saved || home.proxy_request)) {
        s.cancel();
        return {"mcpSession.blocked"};
    }
    auto review = std::exchange(s.review, {});
    if (review.wire) {
        const auto result = review.wire->confirm(*s.service, home, sheet);
        if (result == mcp::PlanState::unknown_result) return {"mcpSession.unknown"};
        if (result == mcp::PlanState::stale) return {};
        if (result != mcp::PlanState::applied) return {"mcpSession.rejected"};
        // A snapshot error must not keep an already verified save out of the GUI.
        try { s.publish(home, sheet); } catch (...) { s.end("mcpSession.failed"); }
        return {"mcpSession.applied", true, true};
    }
#ifdef FC_MCP_OFFLINE
    const bool accepted = mcp_test_submit(*s.service, ticket);
#else
    const bool accepted = mcp::desktop::on_decision(*s.service, ticket, true);
#endif
    return accepted ? McpDecision{"mcpSession.submitted", true} : McpDecision{"mcpSession.rejected"};
} catch (...) {
    session.end("mcpSession.failed");
    return {"mcpSession.failed"};
}
} // namespace fc
