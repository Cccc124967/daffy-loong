#pragma once

#include <chrono>
#include <cstdint>
#include <string>
#include <vector>

namespace fc::core {

// Metadata only. An absent, malformed or withheld value stays empty (or 0
// for a port). It must never stand in for a successful probe association.
struct TraceRow {
    std::string id, host, process, network, inbound, source_ip, rule, payload;
    std::vector<std::string> chains; // In mihomo's original order.
    std::uint16_t source_port = 0, destination_port = 0;
    std::uint64_t upload = 0, download = 0;
    bool operator==(const TraceRow&) const = default;
};

struct TraceFrame {
    std::uint64_t instance = 0, applied = 0;
    std::chrono::steady_clock::time_point sampled{};
    std::vector<TraceRow> rows;
    bool valid = false, truncated = false;
};

} // namespace fc::core
