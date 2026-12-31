#pragma once
#include "diagnostics.h"
#include "speed.h"
#include <fc/core_trace.h>

namespace fc::diag {
using Clock = std::chrono::steady_clock;
inline constexpr std::string_view hosts[]{"www.cloudflare.com", "chatgpt.com"};
Row display(const core::TraceRow& row);
bool current(const core::TraceFrame& frame, const SpeedRoute& route, Clock::time_point now);

// The local endpoint is only needed while correlating this request. Keep it
// out of the display row and of the completed report.
struct Evidence {
    struct Candidate {
        Row row;
        std::string source;
    };
    SpeedRoute route;
    int site;
    Clock::time_point started;
    Path path = Path::mixed;
    std::vector<Candidate> candidates;
    bool incomplete = false;
    void observe(const core::TraceFrame& frame, Clock::time_point now);
    View finish(std::string_view line) const;
};
} // namespace fc::diag
