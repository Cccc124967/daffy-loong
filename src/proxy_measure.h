#pragma once
#include "speed_address.h"
#include "speed.h"
#include "home_model.h"
#include <charconv>
#include <map>

namespace fc::measurement {

// Screen feed literals in either test mode. The proxy's own transport
// (including QUIC) is then handled by mihomo, not by the TCP probe.
inline bool eligible(const Endpoint& node) {
    const auto& o = node.options;
    if (node.retired) return false;
    if (node.subscription_node) {
        std::uint16_t port{};
        const auto end = o.port.data() + o.port.size();
        const auto parsed = std::from_chars(o.port.data(), end, port);
        return parsed.ec == std::errc{} && parsed.ptr == end && port && subscription_host(o.server);
    }
    if (node.source != local_source || !node_problem(node.protocol, o).empty()) return false;
    auto host = o.server;
    if (host.ends_with('.')) host.pop_back();
    for (auto& c : host) if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
    return !host.ends_with(".invalid") && !host.ends_with(".example") &&
           !host.starts_with("192.0.2.") && !host.starts_with("198.51.100.") &&
           !host.starts_with("203.0.113.");
}

// Only opaque catalog IDs cross the UI boundary. Distinct profiles can
// share a server and port, yet differ in their credentials or protocol.
using Paths = std::map<std::string, std::vector<std::string>>;
using Samples = std::map<std::string, SpeedSample>;
Samples submit(const Paths& paths, int timeout_ms);

inline std::string fastest(const Samples& samples) {
    std::string best;
    int minimum = 0;
    for (const auto& [id, sample] : samples) {
        const auto result = sample.result;
        if (result.waiting()) return {};
        if (result.success() && result.ms > 0 && (!minimum || result.ms < minimum)) {
            best = id;
            minimum = result.ms;
        }
    }
    return best;
}

} // namespace fc::measurement
