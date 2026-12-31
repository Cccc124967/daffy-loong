#pragma once

#include <array>
#include <cstdint>
#include <functional>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <vector>

namespace fc {

// Only the confirmed runtime settings. Never carry YAML or credentials
// into the sampler, and never infer the owner from a saved port.
struct LanListener {
    std::uint32_t pid = 0;
    std::uint16_t port = 0;
    std::uint64_t instance = 0, applied = 0;
    std::string bind_address;
    std::vector<std::string> allowed, denied;
    bool operator==(const LanListener&) const = default;
};

struct LanSample {
    LanListener listener;
    std::set<std::string> clients;
    bool operator==(const LanSample&) const = default;
};

// A missing listener or unavailable data is not an empty roster.
std::optional<LanSample> read_lan_clients(const LanListener& listener) noexcept;

namespace lan_detail {
// Normalize IPv4 to IPv4-mapped bytes for local-address and connection matching.
using Address = std::array<unsigned char, 16>;
struct TcpRow {
    std::uint32_t pid;
    std::uint16_t port;
    Address local;
    std::optional<Address> peer; // absent for LISTEN, present for ESTABLISHED
    std::uint32_t local_scope = 0, peer_scope = 0;
};
using ImageLookup = std::function<std::optional<std::wstring>(std::uint32_t)>;
std::optional<LanSample> select_clients(const LanListener& listener, std::span<const TcpRow> rows,
                                       const std::set<Address>& own, const ImageLookup& image);
} // namespace lan_detail
} // namespace fc
