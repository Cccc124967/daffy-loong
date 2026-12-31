#pragma once
#include "traffic_stats.h"

#include <chrono>
#include <cmath>
#include <deque>
#include <map>
#include <optional>

namespace fc {
using MeterClock = std::chrono::steady_clock;
using AdapterTotals = std::map<std::uint64_t, TrafficBytes>;

inline std::uint64_t add_bytes(std::uint64_t a, std::uint64_t b) {
    return a + (std::min)(UINT64_MAX - a, b);
}
inline void accumulate_bytes(TrafficBytes& dst, TrafficBytes delta) {
    dst = {add_bytes(dst.down, delta.down), add_bytes(dst.up, delta.up)};
}
inline TrafficBytes counter_delta(TrafficBytes current, TrafficBytes last) {
    return {current.down >= last.down ? current.down - last.down : 0,
            current.up >= last.up ? current.up - last.up : 0};
}

// Interface counters predate the app. Baseline each LUID independently,
// including newly connected adapters, and never subtract across interfaces.
class AdapterMeter {
    AdapterTotals previous;
public:
    TrafficBytes advance(AdapterTotals current) {
        TrafficBytes delta;
        for (const auto& [luid, value] : current)
            if (auto it = previous.find(luid); it != previous.end())
                accumulate_bytes(delta, counter_delta(value, it->second));
        previous = std::move(current);
        return delta;
    }
};

struct RatePoint {
    double seconds{}, down{}, up{};
};
struct StreamMeter {
    TrafficBytes session;
    std::deque<RatePoint> series;
    std::optional<std::uint32_t> connections;
    bool available = false;

    void append(double now, TrafficBytes delta, double elapsed, bool valid) {
        accumulate_bytes(session, delta);
        available = valid;
        // A suspended PC must not draw a line through hours of missing data.
        if (!series.empty() && now - series.back().seconds > 4.) {
            series.push_back({series.back().seconds + 1});
            series.push_back({now - 1});
        }
        const bool last = !series.empty() && series.back().seconds == now;
        const double divisor = valid && elapsed > 0 ? 1. / elapsed : 0.;
        RatePoint point{now, delta.down * divisor, delta.up * divisor};
        if (last) series.back() = point;
        else series.push_back(point);
        while (series.size() > 1 && series[1].seconds <= now - 3600.) series.pop_front();
    }
};

struct OwnedCounters {
    std::uint64_t instance{};
    TrafficBytes bytes;
    std::uint32_t connections{};
    MeterClock::time_point sampled_at;
};

// Both timelines run independently. A reset of the persisted counters never
// touches session totals or the baselines used for the next rate calculation.
class TrafficMeter {
    std::optional<OwnedCounters> previous;
    AdapterMeter interfaces;
    std::optional<MeterClock::time_point> last_network;
    MeterClock::time_point origin;
public:
    StreamMeter adapters, mihomo;
    explicit TrafficMeter(MeterClock::time_point start) : origin(start) {}

    void network(MeterClock::time_point now, std::optional<AdapterTotals> totals,
                 std::optional<std::uint32_t> tcp) {
        adapters.connections = tcp;
        const double seconds = std::chrono::duration<double>(now - origin).count();
        if (!totals) {
            adapters.append(seconds, {}, 0, false);
            return;
        }
        const double elapsed = last_network ? std::chrono::duration<double>(now - *last_network).count() : 0.;
        const bool available = !totals->empty();
        adapters.append(seconds, interfaces.advance(std::move(*totals)), elapsed, available);
        last_network = now;
    }

    void core(MeterClock::time_point now, const std::optional<OwnedCounters>& current) {
        if (!current || now - current->sampled_at > std::chrono::seconds(4)) {
            mihomo.connections.reset();
            mihomo.append(std::chrono::duration<double>(now - origin).count(), {}, 0, false);
            return;
        }
        // The child was started by this app, so include bytes already counted
        // at its first snapshot. Never manufacture a rate for this interval.
        const bool first = !previous || current->instance != previous->instance;
        if (!first && current->sampled_at <= previous->sampled_at) return;
        const auto delta = first ? current->bytes : counter_delta(current->bytes, previous->bytes);
        const double elapsed = first ? 0. :
            std::chrono::duration<double>(current->sampled_at - previous->sampled_at).count();
        mihomo.connections = current->connections;
        mihomo.append(std::chrono::duration<double>(now - origin).count(), delta, elapsed, true);
        previous = current;
    }
};

struct MemoryReading {
    std::optional<std::uint64_t> app, core;
    bool running = false;
    std::optional<std::uint64_t> total() const {
        if (!app || (running && !core)) return {};
        return add_bytes(*app, running ? *core : 0);
    }
};

} // namespace fc
