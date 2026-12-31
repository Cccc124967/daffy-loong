#pragma once

#include "desktop_hooks.h"
#include "home_proxy.h"
#include "service_model.h"
#include <chrono>

namespace fc::hook_detail {

enum class Loss { none, network, core, tunnel, protection_probe, route };

// Runs on the desktop thread. All network I/O belongs to the existing
// cancellable speed workers. Each round owns only its own three tickets.
class RouteWatch {
public:
    using Clock = std::chrono::steady_clock;
    bool matches(const ServiceRoute& route) const { return route_ && *route_ == route; }
    void reset() {
        cancel();
        route_.reset();
        reachable_ = false;
        failures_ = 0;
        due_ = {};
    }

    enum class Result { unknown, online, lost };
    Result poll(const ServiceRoute& route, Clock::time_point now, const SpeedSubmit& submit) {
        using namespace std::chrono_literals;
        if (!matches(route)) {
            reset();
            route_ = route;
        }
        if (!pending_) {
            if (now < due_) return Result::unknown;
            due_ = now + 60s;
            try {
                for (size_t i = 0; i < tickets_.size(); ++i) {
                    tickets_[i] = submit({SpeedTarget::Kind::managed_https, services[sites[i]].host,
                                          443, 6000, route.listener, true});
                    if (!tickets_[i]) return inconclusive();
                }
            } catch (...) { return inconclusive(); }
            deadline_ = now + 15s;
            pending_ = true;
        }
        // Slow queues, sleep/resume and cancelled work are not outages.
        if (now >= deadline_) return inconclusive();
        bool waiting = false, unknown = false;
        for (const auto& ticket : tickets_) {
            if (ticket->cancellation().stop_requested()) return inconclusive();
            const auto reply = ticket->load();
            if (reply.success()) {
                cancel();
                failures_ = 0;
                reachable_ = true;
                return Result::online;
            }
            if (reply.waiting()) waiting = true;
            else if (reply.status != SpeedStatus::failed && reply.status != SpeedStatus::timeout)
                unknown = true;
        }
        if (waiting) return Result::unknown;
        if (unknown) return inconclusive();
        cancel();
        if (reachable_ && ++failures_ >= 2) {
            reachable_ = false;
            return Result::lost;
        }
        return Result::unknown;
    }

private:
    static constexpr std::array sites{0, 1, 4}; // Google, GitHub, Cloudflare
    static_assert(std::string_view(services[sites[0]].host) == "www.google.com" &&
                  std::string_view(services[sites[1]].host) == "github.com" &&
                  std::string_view(services[sites[2]].host) == "www.cloudflare.com");
    std::array<SpeedTicket, sites.size()> tickets_{};
    std::optional<ServiceRoute> route_;
    Clock::time_point due_{}, deadline_{};
    bool pending_ = false, reachable_ = false;
    unsigned failures_ = 0;

    void cancel() {
        for (auto& ticket : tickets_) {
            if (ticket) ticket->cancellation().request_stop();
            ticket.reset();
        }
        pending_ = false;
    }
    Result inconclusive() {
        cancel();
        failures_ = 0;
        return Result::unknown;
    }
};

// An interruption may surface through several signals. Latch it until
// recovery or a new verified session, even if launching the hook fails.
class DisconnectWatch {
public:
    bool armed() const { return instance_ != 0; }
    void reset() {
        instance_ = applied_ = 0;
        tunnel_ = system_ = false;
        path_.set_enabled(false);
        offline_ = route_lost_ = false;
        probes_.reset();
    }

    Loss observe(const DesktopCore& core, const HomeProxy& proxy) {
        const auto* controller = core.network_controller();
        if (!controller) {
            reset();
            return Loss::none;
        }
        const auto net = controller->snapshot();
        const auto state = core.snapshot();
        return observe(state, net, proxy.active() && core.owns_system_proxy(state.instance),
                       proxy.activity().pending);
    }

    Loss observe(const core::Snapshot& state, const network::Snapshot& net,
                 bool system, bool changing) {
        using enum network::Operation;
        if (changing || protection_transition(net) || net.pending == tun_on || net.pending == tun_off ||
            net.pending == core_start || net.pending == core_restart || net.pending == core_reload ||
            net.pending == core_stop) {
            reset();
            return Loss::none;
        }
        // Cleanup can already have cleared pid, applied, TUN and the OS
        // claim by the next frame. Only the manager's health failure counts.
        const auto& fault = state.last_fault;
        if (armed() && fault.instance == instance_ && fault.applied == applied_) {
            const auto reason = offline_ || route_lost_ ? Loss::none :
                fault.tunnel_lost ? Loss::tunnel :
                fault.error == core::Error::probe_failed ? Loss::protection_probe : Loss::core;
            reset();
            return reason;
        }
        const bool tunnel = state.tun_known && state.tun.has_value();
        if ((!system && !tunnel) || state.phase != core::Phase::running || !state.instance ||
            !state.applied || state.applied != state.last_verified) {
            reset();
        } else if (instance_ != state.instance || applied_ != state.applied ||
                   system_ != system || tunnel_ != tunnel) {
            reset();
            instance_ = state.instance;
            applied_ = state.applied;
            system_ = system;
            tunnel_ = tunnel;
            path_.set_enabled(true);
        }
        return Loss::none;
    }

    Loss sample(std::optional<bool> online, const ServiceRoute* route,
                RouteWatch::Clock::time_point now, const SpeedSubmit& submit) {
        if (!armed()) return Loss::none;
        if (online) {
            const bool lost = path_.disconnected(*online);
            if (!*online) {
                probes_.reset();
                const bool notify = lost && !offline_ && !route_lost_;
                // A route alert followed by an OS outage is one incident.
                // Keep it latched while offline, even if path data goes stale.
                offline_ |= lost || route_lost_;
                if (notify) return Loss::network;
                return Loss::none;
            }
            offline_ = false;
        }
        if (!route || !route->listener || !route->listener->pid || !route->listener->port ||
            route->listener->instance != instance_ ||
            route->listener->applied != applied_ || route->selection.mode == ProxyMode::direct) {
            probes_.reset();
            route_lost_ = false;
            return Loss::none;
        }
        if (offline_) return Loss::none;
        if (route_lost_ && !probes_.matches(*route)) route_lost_ = false;
        const auto result = probes_.poll(*route, now, submit);
        if (result == RouteWatch::Result::online) route_lost_ = false;
        if (result != RouteWatch::Result::lost || route_lost_) return Loss::none;
        route_lost_ = true;
        return Loss::route;
    }

private:
    std::uint64_t instance_ = 0, applied_ = 0;
    bool system_ = false, tunnel_ = false, offline_ = false, route_lost_ = false;
    ProxyHookState path_;
    RouteWatch probes_;
};
} // namespace fc::hook_detail
