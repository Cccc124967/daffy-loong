#pragma once

#include "mcp_review.h"
#include <cstdint>
#include <string>

namespace fc {
struct Home;
struct GroupSheet;

// UI values only. Never place session credentials or a writable service in
// reactive state, preferences, clipboard data or a child process environment.
class McpOptions {
    unsigned flags_{};
public:
    bool operator==(const McpOptions&) const = default;
    bool enabled(int i) const { return i >= 0 && i < 8 && (flags_ & (1u << i)); }
    McpOptions toggled(int i) const {
        auto next = *this;
        if (i < 0 || i >= 8) return next;
        next.flags_ ^= 1u << i;
        if (i > 4 && next.enabled(i)) next.flags_ |= 1u << 4;
        if (!next.enabled(4)) next.flags_ &= 15;
        return next;
    }
};

struct McpView {
    McpOptions options;
    bool active{}, connected{}, pending{};
    std::string pair_ticket, image, status_key = "mcpSession.off";
    std::uint32_t pid{};
    bool operator==(const McpView&) const = default;
};
struct McpTick {
    McpReview review;
    std::string notice;
    bool active{};
};
struct McpDecision {
    std::string key = "mcpSession.stale";
    bool ok{}, changed{};
};

#ifdef _WIN32
inline constexpr bool mcp_supported = true;
McpView mcp_view();
bool mcp_start(McpOptions options);
void mcp_stop();
bool mcp_pair(std::string ticket, bool approve);
std::string mcp_client_config(McpOptions options);
bool mcp_open_review();
McpTick mcp_poll(const Home&, const GroupSheet&, bool blocked);
void mcp_background(const Home&);
bool mcp_shown(const std::string& ticket, const Home&, const GroupSheet&, bool blocked);
McpDecision mcp_decide(const std::string& ticket, bool approve, Home&, const GroupSheet&, bool blocked);
#else
inline constexpr bool mcp_supported = false;
inline McpView mcp_view() { return {}; }
inline bool mcp_start(McpOptions) { return false; }
inline void mcp_stop() {}
inline bool mcp_pair(std::string, bool) { return false; }
inline std::string mcp_client_config(McpOptions) { return {}; }
inline bool mcp_open_review() { return false; }
inline McpTick mcp_poll(const Home&, const GroupSheet&, bool) { return {}; }
inline void mcp_background(const Home&) {}
inline bool mcp_shown(const std::string&, const Home&, const GroupSheet&, bool) { return false; }
inline McpDecision mcp_decide(const std::string&, bool, Home&, const GroupSheet&, bool) { return {}; }
#endif
} // namespace fc
