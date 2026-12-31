#pragma once

#include <array>
#include <optional>
#include <string>
#include <string_view>

namespace fc::mcp {

std::string random_id();

// Create one instance per launch. Keep it alive until PipeHost::stop returns.
class Auth final {
public:
    Auth();
    ~Auth();
    Auth(const Auth&) = delete;
    Auth& operator=(const Auth&) = delete;

    // Pass only through an approved private handoff to the trusted client.
    // The caller owns that copy and should erase it after delivery.
    std::string secret() const;
    std::string channel() const;
    // Local-only alias binding. Never transmitted to the MCP client.
    std::array<unsigned char, 32> board_identity(std::string_view ordered_ids) const;

    // Wire lines exclude LF. The returned view borrows the original line.
    // Authentication covers the exact JSON bytes; parsing and replay policy
    // belong to the caller.
    std::optional<std::string_view> verify(std::string_view line) const;
    std::string sign(std::string_view json) const;

private:
    std::array<unsigned char, 32> key_{};
};

} // namespace fc::mcp
