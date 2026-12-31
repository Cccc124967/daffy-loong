#include "system_proxy.h"
#include <chrono>
#if defined(_WIN32)
#include <wininet.h>
#endif

namespace fc {
namespace {
using namespace proxy_detail;

#if defined(_WIN32)
// A disabled manual server or PAC URL is still part of the user's settings.
// Accept Windows' default auto-detection, but never replace a manual proxy,
// active PAC script, or an unknown configuration.
bool available(const Settings& s) {
    return s.flags && !(s.flags & ~(PROXY_TYPE_DIRECT | PROXY_TYPE_AUTO_DETECT));
}
Settings applied(const Record& r) {
    return {PROXY_TYPE_DIRECT | PROXY_TYPE_PROXY, L"127.0.0.1:" + std::to_wstring(r.port),
            L"localhost;127.*;[::1];<local>", r.before.pac};
}
#endif
} // namespace

std::string SystemProxy::recover() {
    if (active()) return {};
    if (!record_) {
        std::optional<Record> saved;
        if (!platform_.load(saved)) return "sysproxy.journal";
        if (!saved) return {};
        if (!saved->port || !available(saved->before)) return "sysproxy.journal";
        record_ = std::move(saved);
    }
    return disable();
}

std::string SystemProxy::preflight() {
    if (active()) return {};
    if (auto error = recover(); !error.empty()) return error;
    const auto current = platform_.read();
    if (!current) return "sysproxy.read";
    if (!available(*current)) return "sysproxy.conflict";
    return {};
}

std::string SystemProxy::enable(const SpeedRoute& route) {
    if (active()) return poll(route);
    if (!route.pid || !route.port || !route.instance || !route.applied || !platform_.owns(route, false))
        return "sysproxy.listener";
    if (auto error = recover(); !error.empty()) return error;
    const auto before = platform_.read();
    if (!before) return "sysproxy.read";
    if (!available(*before)) return "sysproxy.conflict";

    Record record{*before, route.port};
    if (!platform_.save(record)) return "sysproxy.journal";
    record_ = std::move(record);
    if (!platform_.watch(route)) return release("sysproxy.guard");
    // Starting the worker and flushing the journal can take time. Recheck
    // both sides before the first change, even after a successful preflight.
    if (!platform_.owns(route, false)) return release("sysproxy.listener");
    const auto desired = applied(*record_);
    const auto current = platform_.read();
    if (!current) return release("sysproxy.read");
    if (*current != *before) return release("sysproxy.changed");
    const bool written = platform_.write(desired);
    const auto actual = platform_.read();
    // Even a failed API call can have changed the settings. Keep the core
    // alive and retry recovery if the result cannot yet be established.
    route_ = route;
    if (actual && *actual != desired) {
        if (*actual == *before) return release("sysproxy.apply");
#if defined(__APPLE__)
        return restore("sysproxy.changed");
#else
        return release("sysproxy.changed");
#endif
    }
    if (!written || !actual) return restore("sysproxy.apply");
    return poll(route);
}

std::string SystemProxy::release(std::string result) {
    retry_ = false;
    route_.reset();
    record_.reset();
    if (!platform_.clear()) return "sysproxy.journal";
    return result;
}

std::string SystemProxy::restore(std::string result) {
    if (!record_) return result;
    retry_ = true;
#if defined(__APPLE__)
    bool changed = false;
    if (!platform_.restore_managed(*record_, changed)) return "sysproxy.restore";
    return release(changed ? "sysproxy.changed" : result);
#else
    const auto desired = applied(*record_);
    auto current = platform_.read();
    if (!current) return "sysproxy.restore";
    if (*current == desired) {
        platform_.write(record_->before);
        current = platform_.read();
        if (!current || *current == desired) return "sysproxy.restore";
    }
    // A later change belongs to the user or another client. Relinquish our
    // claim without replacing any of their settings.
    return release(*current == record_->before ? result : "sysproxy.changed");
#endif
}

std::string SystemProxy::disable() { return restore({}); }

std::string SystemProxy::poll(std::optional<SpeedRoute> route, bool busy, bool hold) {
    if (retry_) return disable();
    if (!active()) return {};
    if (!platform_.watching()) return restore("sysproxy.guard");
    // A core rebuild (TUN toggle or restart) temporarily withholds the route
    // and replaces the child. Keep Windows pointed at our same local port
    // while that transition is in flight instead of clearing the proxy.
    if (!route) {
        if (hold) return {};
        if (busy) {
            if (!platform_.owns(*route_, true)) return restore("sysproxy.listener");
            return {};
        }
        return restore("sysproxy.listener");
    }
    if (!route->applied || route->port != route_->port) return restore("sysproxy.listener");
    if (route->pid != route_->pid || route->instance != route_->instance) {
        // Re-pin the listener and recovery guard to the replacement child.
        // Confirm the replacement owns the same loopback port before replacing
        // the recovery guards; an unrelated process is still a conflict.
        if (!platform_.owns(*route, false)) return restore("sysproxy.listener");
        if (!platform_.watch(*route)) return restore("sysproxy.guard");
        route_ = route;
    } else if (!platform_.owns(*route, false)) return restore("sysproxy.listener");
    const auto current = platform_.read();
    if (!current) return restore("sysproxy.read");
    if (*current != applied(*record_)) {
#if defined(__APPLE__)
        return restore("sysproxy.changed");
#else
        return release("sysproxy.changed");
#endif
    }
    return {};
}

bool AsyncSystemProxy::begin_enable(SpeedRoute route) { return begin(Action::enable, route); }
bool AsyncSystemProxy::begin_disable() { return begin(Action::disable); }
bool AsyncSystemProxy::begin_recover() { return begin(Action::recover); }
bool AsyncSystemProxy::begin_watch(std::optional<SpeedRoute> route) { return begin(Action::watch, route); }

bool AsyncSystemProxy::begin(Action action, std::optional<SpeedRoute> route) {
    if (busy()) return false;
    try {
        job_ = std::async(std::launch::async, [&proxy = proxy_, action, route]() -> std::string {
            try {
                if (action == Action::recover) return proxy.recover();
                if (action == Action::disable) return proxy.disable();
                if (action == Action::watch) return proxy.poll(route);
                return proxy.enable(*route);
            } catch (...) {
                // A platform call can fail after writing the system settings.
                // Use the same ownership-aware recovery path on this worker.
                if (auto issue = proxy.disable(); !issue.empty()) return issue;
                return action == Action::enable ? "sysproxy.apply" : "sysproxy.restore";
            }
        });
        return true;
    } catch (...) {
        return false;
    }
}

std::optional<std::string> AsyncSystemProxy::poll() {
    if (!busy() || job_.wait_for(std::chrono::milliseconds(0)) != std::future_status::ready)
        return std::nullopt;
    try { return job_.get(); }
    catch (...) { return "sysproxy.restore"; }
}

void AsyncSystemProxy::wait() {
    if (busy()) {
        job_.wait();
        job_ = {};
    }
}
} // namespace fc
