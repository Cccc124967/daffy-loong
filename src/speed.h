#pragma once
#include "i18n.h"
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <thread>
#include <vector>

namespace fc {

struct SpeedRoute {
    std::uint32_t pid;
    std::uint16_t port;
    std::uint64_t instance, applied;
    bool lan = false;
    bool operator==(const SpeedRoute&) const = default;
};

bool owns_speed_listener(const SpeedRoute& route);
// PID and loopback socket only. During a hot reload the committed route is
// unavailable, but a previously verified system proxy still needs monitoring.
bool has_loopback_listener(const SpeedRoute& route);

enum class SpeedStatus { idle, pending, ok, timeout, failed, unsupported, offline };
struct SpeedResult {
    SpeedStatus status = SpeedStatus::idle;
    int ms = 0;
    bool operator==(const SpeedResult&) const = default;
    bool waiting() const { return status == SpeedStatus::pending; }
    bool success() const { return status == SpeedStatus::ok; }
    std::string label(Language lang) const {
        switch (status) {
        case SpeedStatus::ok: return std::to_string(ms) + " ms";
        case SpeedStatus::pending: return tr(lang, "home.checking");
        case SpeedStatus::timeout: return tr(lang, "home.timeout");
        case SpeedStatus::failed: return tr(lang, "speed.failed");
        case SpeedStatus::unsupported: return tr(lang, "speed.skip");
        case SpeedStatus::offline: return tr(lang, "speed.offline");
        default: return tr(lang, "speed.idle");
        }
    }
};

// Each job has one atomic mailbox. Only timer ticks copy results into JMN
// state. A released page no longer owns its queued work.
class SpeedMailbox {
public:
    explicit SpeedMailbox(SpeedResult result) : result_(result) {}
    ~SpeedMailbox() { cancel_.request_stop(); }
    SpeedResult load() const { return result_.load(); }
    void store(SpeedResult result) { result_.store(result); }
    std::stop_source cancellation() const { return cancel_; }
private:
    std::atomic<SpeedResult> result_;
    std::stop_source cancel_;
};
using SpeedTicket = std::shared_ptr<SpeedMailbox>;
struct SpeedSample {
    SpeedResult result{};
    int timeout_ms = 0;
    SpeedTicket ticket;
    bool operator==(const SpeedSample&) const = default;
    void poll() {
        if (!ticket) return;
        result = ticket->load();
        if (!result.waiting()) ticket.reset();
    }
};

struct SpeedTarget {
    enum class Kind { node_tcp, subscription_tcp, managed_https };
    Kind kind;
    std::string host;
    std::uint16_t port;
    int timeout_ms;
    std::optional<SpeedRoute> route;
    bool monitor = false;
    bool monitoring() const { return monitor && kind == Kind::managed_https; }
    SpeedResult local_failure() const {
        return {monitoring() ? SpeedStatus::unsupported : SpeedStatus::failed};
    }
};

// A response from the HTTPS destination is evidence of connectivity even
// when the site rejects HEAD. A proxy authentication challenge proves none.
inline SpeedResult monitor_response(long code, int ms) {
    if (code < 200 || code >= 600 || code == 407) return {SpeedStatus::unsupported};
    return {SpeedStatus::ok, std::max(1, ms)};
}
using SpeedSubmit = std::function<SpeedTicket(SpeedTarget)>;
inline SpeedSample measure(SpeedTarget target, const SpeedSubmit& submit) {
    if (target.timeout_ms < 1 || target.timeout_ms > 60000)
        return {target.local_failure(), target.timeout_ms, {}};
    const int timeout = target.timeout_ms;
    return {{SpeedStatus::pending}, timeout, submit(std::move(target))};
}

class SpeedQueue {
public:
    using Probe = std::function<SpeedResult(const SpeedTarget&, std::stop_token)>;
    explicit SpeedQueue(Probe probe);
    ~SpeedQueue();
    SpeedTicket submit(SpeedTarget target);
private:
    struct Work { SpeedTarget target; std::weak_ptr<SpeedMailbox> ticket; };
    void run(std::stop_token stop);
    Probe probe_;
    std::mutex mutex_;
    std::condition_variable_any ready_;
    std::deque<Work> jobs_;
    std::vector<std::jthread> workers_;
};

SpeedTicket submit_speed(SpeedTarget target);

} // namespace fc
