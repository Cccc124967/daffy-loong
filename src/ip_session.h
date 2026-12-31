#pragma once
#include "ip_report.h"
#include "home_model.h"
#include "title_feedback.h"

namespace fc::ip {
struct Mailbox {
    std::mutex lock;
    std::optional<Result> result;
    std::stop_source cancel;
    ~Mailbox() { cancel.request_stop(); }
};
using Ticket = std::shared_ptr<Mailbox>;
Ticket start(Request job);
void stop();
} // namespace fc::ip

namespace fc {

// One session lives above the page router. Only this session may publish a
// completed reading. Changing the input or route retires its pending ticket.
struct IpSession {
    std::optional<ip::Reading> outlet, lookup;
    std::time_t outlet_at = 0, lookup_at = 0;
    std::string query;
    int revision = 0;
    bool operator==(const IpSession&) const = default;

    bool busy() const { return bool(ticket_); }
    bool can_check() const { return core_.has_value(); }
    bool retrying() const { return busy() && mode_ == ip::Mode::connectivity; }
    bool stale(const Home& home) const { return outlet && (route(home) != checked_ || checked_core_ != core_); }
    const ip::Reading& reading() const {
        static const ip::Reading empty;
        if (lookup) return *lookup;
        return outlet ? *outlet : empty;
    }
    std::time_t checked_at() const { return lookup ? lookup_at : outlet_at; }

    void set_dns_policy(const ip::DnsPolicy& policy) {
        if (outlet) outlet->policy = policy;
        // A pending worker may already have read the old settings.
        if (busy() && mode_ == ip::Mode::exit) pending_policy_ = policy;
    }
    void edit(std::string text) {
        if (mode_ == ip::Mode::lookup && text != query) cancel();
        query = std::move(text);
        if (query.empty()) {
            lookup.reset();
            lookup_at = 0;
        }
    }
    void cancel() {
        if (ticket_) ticket_->cancel.request_stop();
        ticket_.reset();
        pending_policy_.reset();
        automatic_ = false;
    }
    template<class Submit>
    bool begin(ip::Mode mode, std::string text, const Home& home, Submit submit) {
        if (!core_) return false;
        // A service-only retry updates an existing outlet. Never graft the
        // new route's responses onto a previous exit or a manual IP lookup.
        if (mode == ip::Mode::connectivity && (!outlet || lookup || stale(home))) return false;
        if (mode == ip::Mode::lookup) {
            text = ip::public_ip(text);
            if (text.empty()) return false;
            edit(text);
        }
        cancel();
        mode_ = mode;
        requested_ = route(home);
        ticket_ = submit(ip::Request{mode, std::move(text), timeout_ms_, core_});
        return true;
    }

    // One automatic check per activation, shared by both switches. Losing
    // the route briefly during reload invalidates its results, not the latch.
    template<class Submit>
    void sync(const Home& home, std::optional<SpeedRoute> current, Submit submit, bool verified_tun = false) {
        const bool active = current && (home.system_proxy || verified_tun);
        if (busy() && (core_ != current || (automatic_ && !active) ||
                       (mode_ != ip::Mode::lookup && requested_ != route(home)))) cancel();
        core_ = current;
        if (!home.system_proxy && !home.tun && !verified_tun) checked_activation_ = false;
        if (!active || checked_activation_) return;
        // A manual exit already underway fulfils the check. Let a manual IP
        // query finish before starting an automatic exit in the background.
        if (busy() && mode_ != ip::Mode::exit) return;
        if (!busy()) automatic_ = begin(ip::Mode::exit, {}, home, submit);
        checked_activation_ = true;
    }
    bool poll(const TitleFeedback& feedback, std::time_t now = std::time(nullptr)) {
        if (!ticket_) return false;
        ip::Result result;
        {
            std::lock_guard lock(ticket_->lock);
            if (!ticket_->result) return false;
            result = std::move(*ticket_->result);
        }
        ticket_.reset();
        automatic_ = false;
        if (pending_policy_) {
            result.reading.policy = std::move(*pending_policy_);
            pending_policy_.reset();
        }
        if (!result.success) {
            feedback.error(result.issue.empty() ? "ip.unavailable" : result.issue);
            return true;
        }
        if (mode_ == ip::Mode::connectivity) {
            if (outlet) outlet->services = result.reading.services;
        } else {
            if (mode_ == ip::Mode::lookup) {
                lookup = std::move(result.reading);
                lookup_at = now;
            } else {
                outlet = std::move(result.reading);
                outlet_at = now;
                checked_ = requested_;
                checked_core_ = core_;
            }
            ++revision;
        }
        if (mode_ == ip::Mode::exit && outlet && outlet->dns_hits()) feedback.error("ip.dns_alert");
        else if (mode_ == ip::Mode::exit && outlet && outlet->policy.unreadable) feedback.warning("ip.dns_read_error");
        else if (!result.issue.empty()) feedback.warning(result.issue);
        else feedback.success(mode_ == ip::Mode::connectivity ? "ip.refreshed" : "notice.ip_checked");
        return true;
    }

    template<class Core, class Submit = decltype(&ip::start)>
    void update(const Home& home, const Core& core, int timeout, Submit submit = ip::start) {
        timeout_ms_ = timeout;
        auto current = core.speed_route();
        bool tun = false;
        if (current) {
            // The snapshots can straddle a child replacement. Only trust an
            // adapter confirmed by the same live child and applied revision.
            const auto state = core.snapshot();
            if (state.pid != current->pid || state.instance != current->instance ||
                state.applied != current->applied) current.reset();
            else tun = state.tun_known && state.tun && state.tun->instance == current->instance;
        }
        sync(home, current, submit, tun);
    }
    bool submit(std::string text, const Home& home, bool retry = false) {
        const auto mode = retry ? ip::Mode::connectivity : text.empty() ? ip::Mode::exit : ip::Mode::lookup;
        return begin(mode, std::move(text), home, ip::start);
    }
private:
    int timeout_ms_ = 5000;
    bool checked_activation_ = false, automatic_ = false;
    std::optional<SpeedRoute> core_, checked_core_;
    ip::Mode mode_ = ip::Mode::exit;
    ip::Ticket ticket_;
    std::optional<ip::DnsPolicy> pending_policy_;
    std::vector<std::string> requested_, checked_;
    static std::vector<std::string> route(const Home& home) {
        std::vector<std::string> ids{std::to_string(int(home.mode))};
        if (!home.yaml_target.empty()) {
            ids.push_back("yaml:" + home.yaml_target);
            return ids;
        }
        const auto& nodes = endpoints();
        auto add = [&](int id) {
            if (id >= 0 && size_t(id) < nodes.size() && !nodes[id].retired) ids.push_back(nodes[id].id);
        };
        for (int hop : home.relays) add(hop);
        add(home.selected);
        return ids;
    }
};

} // namespace fc
