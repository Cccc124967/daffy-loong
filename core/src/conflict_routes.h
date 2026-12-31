#pragma once

#include <fc/core_conflicts.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <span>
#include <vector>

namespace fc::core::conflict::routing {

// Only connected interfaces and live routes enter the snapshot. A non-hardware
// Ethernet link (e.g. Hyper-V) by itself says nothing about VPN use.
enum class Link { physical, other, point_to_point, tunnel };
struct Address {
    bool v6 = false;
    std::array<std::uint8_t, 16> bytes{}; // network order; IPv4 occupies bytes [0, 4)
};
struct Route {
    Address network;
    unsigned prefix = 0;
    std::uint64_t luid = 0;
    Link link = Link::physical;
    std::uint32_t metric = 0, interface_metric = 0;
};
struct Dns {
    Address server;
    std::uint64_t luid = 0;
    Link link = Link::physical;
};

inline bool bit(const Address& address, unsigned pos) noexcept {
    return (address.bytes[pos / 8] & (0x80u >> (pos % 8))) != 0;
}

inline bool includes(const Route& route, const Address& address) noexcept {
    if (route.network.v6 != address.v6) return false;
    for (unsigned i = 0; i < route.prefix; ++i)
        if (bit(route.network, i) != bit(address, i)) return false;
    return true;
}

// Does this block intersect ordinary public unicast space? Exclude private,
// shared, link-local, loopback, documentation, benchmark and multicast blocks.
inline bool public_block(const Address& network, unsigned prefix) noexcept {
    const auto& b = network.bytes;
    if (network.v6) {
        if (prefix == 0) return true;
        const auto mask = 0xffu << (8 - std::min(3u, prefix));
        if ((b[0] & mask) != (0x20u & mask)) return false; // 2000::/3
        if (prefix >= 32 && b[0] == 0x20 && b[1] == 1 && b[2] == 0x0d && b[3] == 0xb8) return false;
        if (prefix >= 20 && b[0] == 0x3f && b[1] == 0xff && b[2] < 16) return false;
        if (prefix >= 48 && b[0] == 0x20 && b[1] == 1 && !b[2] && b[3] == 2 && !b[4] && !b[5])
            return false;
        return true;
    }
    if (prefix >= 3 && b[0] >= 224) return false;
    if (prefix >= 8 && (b[0] == 0 || b[0] == 10 || b[0] == 127)) return false;
    if (prefix >= 10 && b[0] == 100 && b[1] >= 64 && b[1] < 128) return false;
    if (prefix >= 12 && b[0] == 172 && b[1] >= 16 && b[1] < 32) return false;
    if (prefix >= 15 && b[0] == 198 && (b[1] == 18 || b[1] == 19)) return false;
    if (prefix >= 16 && ((b[0] == 169 && b[1] == 254) || (b[0] == 192 && b[1] == 168))) return false;
    if (prefix >= 24 && ((b[0] == 192 && !b[1] && (b[2] == 0 || b[2] == 2)) ||
                         (b[0] == 198 && b[1] == 51 && b[2] == 100) ||
                         (b[0] == 203 && !b[1] && b[2] == 113))) return false;
    return true;
}

struct Winner {
    int prefix = -1;
    std::uint64_t cost = 0, luid = 0;
    bool tied = false, tunnel = false, possible = false, own = false;

    void consider(const Route& r, std::uint64_t own_luid = 0) noexcept {
        const auto len = static_cast<int>(r.prefix);
        const auto sum = static_cast<std::uint64_t>(r.metric) + r.interface_metric;
        if (len < prefix || (len == prefix && sum > cost)) return;
        if (len > prefix || sum < cost) *this = {len, sum, r.luid};
        tied |= luid != r.luid;
        tunnel |= r.link == Link::tunnel;
        own |= r.luid == own_luid && r.link == Link::tunnel;
        // PPP includes ordinary ISP connections. A virtual Ethernet split
        // covering large public ranges can be TAP but does not prove it.
        possible |= r.link == Link::point_to_point ||
                    (r.link == Link::other && r.prefix > 0 && r.prefix <= (r.network.v6 ? 8u : 4u));
    }
};

// Walk the sorted prefixes as a binary tree without allocating a node per bit.
// A route hidden in both halves by more specific routes cannot trigger a hit.
// Recursion is bounded by the family width (32 or 128).
struct Paths {
    Winner external, actual;
};

inline bool visit(std::span<const Route> rows, Address network, unsigned depth, Paths paths,
                  const Target& target, Routes& out) {
    if (!public_block(network, depth)) return false;
    while (!rows.empty() && rows.front().prefix == depth) {
        const auto& r = rows.front();
        if (r.luid != target.own_tun_luid) paths.external.consider(r);
        paths.actual.consider(r, target.own_tun_luid);
        rows = rows.subspan(1);
    }
    if (rows.empty()) {
        const auto& best = paths.external;
        out.foreign_tun |= best.tunnel && !best.tied;
        out.ambiguous |= best.possible || (best.tunnel && best.tied);
        // An isolated host or connected subnet is not a TUN default. Count
        // /0, /1 pairs and broad public splits (including IPv6 2000::/3).
        if (!paths.actual.own || paths.actual.prefix > (network.v6 ? 8 : 4)) return false;
        out.ambiguous |= paths.actual.tied;
        return true;
    }
    const auto split = std::partition_point(rows.begin(), rows.end(),
        [depth](const Route& r) { return !bit(r.network, depth); });
    const auto n = static_cast<std::size_t>(split - rows.begin());
    const bool low = visit(rows.first(n), network, depth + 1, paths, target, out);
    network.bytes[depth / 8] |= static_cast<std::uint8_t>(0x80u >> (depth % 8));
    const bool high = visit(rows.subspan(n), network, depth + 1, paths, target, out);
    return low || high;
}

inline void check_dns(const Dns& dns, std::span<const Route> rows, const Target& target, Routes& out) {
    const auto& ip = dns.server;
    const auto& b = ip.bytes;
    const auto zeros = [&](int count) { return std::all_of(b.begin(), b.begin() + count,
        [](std::uint8_t v) { return v == 0; }); };
    if (!ip.v6 ? b[0] == 127 : (zeros(15) && b[15] == 1) ||
        (zeros(10) && b[10] == 255 && b[11] == 255 && b[12] == 127)) {
        out.local_dns = true;
        return;
    }
    // Ignore unspecified addresses and Windows' old site-local placeholders.
    if (zeros(ip.v6 ? 16 : 4)) return;
    if (ip.v6 && b[0] == 0xfe && b[1] == 0xc0 && !b[2] && !b[3] && !b[4] && !b[5] &&
        b[6] == 0xff && b[7] == 0xff && b[15] >= 1 && b[15] <= 3 &&
        std::all_of(b.begin() + 8, b.begin() + 15, [](std::uint8_t v) { return v == 0; })) return;
    if (dns.link == Link::tunnel) {
        out.tunnel_dns = true;
        return;
    }
    // Link-local DNS is scoped to this adapter. Do not attribute another
    // adapter's route to the same numeric address to it.
    if (ip.v6 ? b[0] == 0xfe && (b[1] & 0xc0u) == 0x80u : b[0] == 169 && b[1] == 254) return;
    Winner best;
    for (const auto& r : rows)
        if (r.luid != target.own_tun_luid && includes(r, ip)) best.consider(r);
    out.tunnel_dns |= best.tunnel && !best.tied;
    out.ambiguous |= best.tunnel && best.tied;
}

inline Routes assess(const Target& target, std::vector<Route> rows, std::span<const Dns> servers) {
    Routes out;
    out.known = out.dns_known = true;
    std::erase_if(rows, [](const Route& r) {
        return !r.luid || r.prefix > (r.network.v6 ? 128u : 32u);
    });
    unsigned v4_coverage = 0, v6_coverage = 0;
    for (auto& r : rows) {
        // Canonical network ordering keeps every prefix before its children.
        auto& bytes = r.network.bytes;
        if (r.prefix % 8 != 0) bytes[r.prefix / 8] &= static_cast<std::uint8_t>(0xffu << (8 - r.prefix % 8));
        std::fill(bytes.begin() + (r.prefix + 7) / 8, bytes.end(), std::uint8_t{});
        if (r.luid == target.uplink_luid && r.link == Link::physical && r.prefix <= 1) {
            auto& coverage = r.network.v6 ? v6_coverage : v4_coverage;
            coverage |= r.prefix == 0 ? 3u : (bit(r.network, 0) ? 2u : 1u);
        }
    }
    // A bound socket can use a valid but higher-cost physical default.
    // The proxy server's address family need not equal the payload's family.
    out.uplink_mismatch = target.uplink_luid && v4_coverage != 3 && v6_coverage != 3;
    std::sort(rows.begin(), rows.end(), [](const Route& a, const Route& b) {
        if (a.network.v6 != b.network.v6) return !a.network.v6;
        if (a.network.bytes != b.network.bytes) return a.network.bytes < b.network.bytes;
        return a.prefix < b.prefix;
    });
    const std::span<const Route> all(rows);
    const auto split = std::partition_point(all.begin(), all.end(), [](const Route& r) { return !r.network.v6; });
    const auto n = static_cast<std::size_t>(split - all.begin());
    const bool own_v4 = visit(all.first(n), {}, 0, {}, target, out);
    const bool own_v6 = !target.ipv6 || visit(all.subspan(n), Address{true}, 0, {}, target, out);
    out.own_tun_missing = target.running && target.tun && target.own_tun_luid && (!own_v4 || !own_v6);
    for (const auto& dns : servers)
        if (dns.luid && dns.luid != target.own_tun_luid) check_dns(dns, all, target, out);
    return out;
}

} // namespace fc::core::conflict::routing
