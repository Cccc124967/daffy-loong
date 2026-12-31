#include "desktop_core.h"
#include "service_model.h"
#include "speed_address.h"
#include "mac_probe.h"
#include <dispatch/dispatch.h>
#include <fcntl.h>
#include <future>
#include <netdb.h>
#include <poll.h>
#include <unistd.h>

namespace fc {
namespace {
using Clock = std::chrono::steady_clock;
using namespace std::chrono_literals;

// Detached system resolution owns all input and output while the caller
// observes its own deadline. Cap late callbacks even if DNS is unresponsive.
using Addresses = std::unique_ptr<addrinfo, decltype(&freeaddrinfo)>;
struct Lookup {
    std::string host, service;
    std::promise<Addresses> promise;
    static inline std::atomic<unsigned> active = 0;
    static void resolve(void* pointer) noexcept {
        std::unique_ptr<Lookup> job(static_cast<Lookup*>(pointer));
        addrinfo hints{}, *addresses = nullptr;
        hints.ai_socktype = SOCK_STREAM;
        hints.ai_protocol = IPPROTO_TCP;
        hints.ai_flags = AI_NUMERICSERV;
        if (getaddrinfo(job->host.c_str(), job->service.c_str(), &hints, &addresses)) addresses = nullptr;
        --active;
        job->promise.set_value(Addresses(addresses, freeaddrinfo));
    }
};

SpeedResult tcp(const SpeedTarget& target, std::stop_token stop) {
    const bool feed = target.kind == SpeedTarget::Kind::subscription_tcp;
    if (!target.port || target.route || target.host.empty() || target.host.find('\0') != target.host.npos ||
        (feed && !subscription_host(target.host))) return {SpeedStatus::failed};
    const auto start = Clock::now(), end = start + std::chrono::milliseconds(target.timeout_ms);
    const auto active = [&]{ return !stop.stop_requested() && Clock::now() < end; };
    const auto failed = [&]{ return SpeedResult{Clock::now() >= end ? SpeedStatus::timeout : SpeedStatus::failed}; };
    auto lookup = std::make_unique<Lookup>();
    lookup->host = target.host;
    if (lookup->host.starts_with('[') && lookup->host.ends_with(']'))
        lookup->host = lookup->host.substr(1, lookup->host.size() - 2);
    lookup->service = std::to_string(target.port);
    auto resolved = lookup->promise.get_future();
    if (Lookup::active.fetch_add(1) >= 16) {
        --Lookup::active;
        return failed();
    }
    dispatch_async_f(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), lookup.release(), Lookup::resolve);
    while (resolved.wait_until(std::min(end, Clock::now() + 25ms)) != std::future_status::ready)
        if (!active()) return failed();
    auto addresses = resolved.get();
    for (auto* item = addresses.get(); item && active(); item = item->ai_next) {
        if (item->ai_family != AF_INET && item->ai_family != AF_INET6) continue;
        if (feed && !subscription_address(item->ai_addr, item->ai_addrlen)) continue;
        const int fd = socket(item->ai_family, SOCK_STREAM, IPPROTO_TCP);
        if (fd < 0) continue;
        struct Close { int fd; ~Close() { ::close(fd); } } close{fd};
        if (fcntl(fd, F_SETFD, FD_CLOEXEC) || fcntl(fd, F_SETFL, O_NONBLOCK)) continue;
        bool connected = connect(fd, item->ai_addr, item->ai_addrlen) == 0;
        if (!connected && errno == EINPROGRESS) {
            pollfd event{fd, POLLOUT, 0};
            while (active()) {
                const auto remaining = std::chrono::ceil<std::chrono::milliseconds>(end - Clock::now());
                const int count = poll(&event, 1, int(std::clamp(remaining, 0ms, 25ms).count()));
                if (count == 0 || (count < 0 && errno == EINTR)) continue;
                int error = 0;
                socklen_t size = sizeof error;
                connected = count > 0 && !getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &size) && !error;
                break;
            }
        }
        if (connected && active()) {
            const auto elapsed = std::chrono::ceil<std::chrono::milliseconds>(Clock::now() - start);
            return {SpeedStatus::ok, std::max(1, int(elapsed.count()))};
        }
    }
    return failed();
}

SpeedResult probe(const SpeedTarget& target, std::stop_token stop) {
    if (stop.stop_requested()) return target.local_failure();
    if (target.kind != SpeedTarget::Kind::managed_https) return tcp(target, stop);
    if (!target.route || target.port != 443 ||
        !std::ranges::any_of(services, [&](const auto& item) { return item.host == target.host; }))
        return {SpeedStatus::offline};
    const auto method = target.monitoring() ? mac_probe::Method::monitor_head : mac_probe::Method::head;
    const auto reply = mac_probe::request(*target.route, target.host, "/", method, target.timeout_ms, stop);
    if (!owns_speed_listener(*target.route)) return {SpeedStatus::offline};
    if (target.monitoring() && stop.stop_requested()) return target.local_failure();
    if (reply.timed_out) return {SpeedStatus::timeout};
    if (target.monitoring()) {
        if (reply.connection_failed) return {SpeedStatus::failed};
        return monitor_response(reply.code, reply.ms);
    }
    if (reply.code >= 200 && reply.code < 400) return {SpeedStatus::ok, reply.ms};
    return {SpeedStatus::failed};
}
} // namespace

SpeedTicket submit_speed(SpeedTarget target) {
    (void)desktop_core();
    static SpeedQueue queue(probe);
    return queue.submit(std::move(target));
}

} // namespace fc
