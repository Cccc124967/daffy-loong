#pragma once

#include "mihomo_profile.h"
#include <algorithm>
#include <array>
#include <charconv>
#include <compare>
#include <optional>
#include <set>
#include <span>
#include <string_view>
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#endif

namespace fc::mihomo::lan {

// The form, launch compiler and client table must interpret the same
// literals. Never resolve host names or truncate escaped NULs at inet_pton.
inline bool literal(std::string_view text, bool v6, void* bytes) {
    if (text.empty() || text.size() >= 64 ||
        text.find_first_not_of(v6 ? "0123456789abcdefABCDEF:." : "0123456789.") != text.npos)
        return false;
    return inet_pton(v6 ? AF_INET6 : AF_INET, std::string(text).c_str(), bytes) == 1;
}

struct Network {
    bool v6 = false;
    int prefix = 0;
    alignas(in6_addr) std::array<unsigned char, 16> bytes{};
    auto operator<=>(const Network&) const = default;
};

inline std::optional<Network> parse_network(std::string_view s, bool* host_bits = nullptr) {
    const auto slash = s.find('/');
    if (slash == s.npos) return {};
    const auto bits = s.substr(slash + 1);
    if (bits.empty() || bits.size() > 3 || (bits.size() > 1 && bits.front() == '0') ||
        bits.find_first_not_of("0123456789") != bits.npos) return {};
    Network net;
    net.v6 = s.find(':') != s.npos;
    std::from_chars(bits.data(), bits.data() + bits.size(), net.prefix);
    const int width = net.v6 ? 128 : 32;
    if (net.prefix > width || !literal(s.substr(0, slash), net.v6, net.bytes.data())) return {};
    // Existing routing rules may contain host bits. LAN access rules must
    // instead reject a single-device address written with a wider prefix.
    const auto raw = net.bytes;
    for (int bit = net.prefix; bit < width; ++bit)
        net.bytes[bit / 8] &= static_cast<unsigned char>(~(0x80 >> (bit % 8)));
    if (host_bits) *host_bits = raw != net.bytes;
    return net;
}

inline bool matches(std::span<const unsigned char> address, const Network& net) {
    if (address.size() != (net.v6 ? 16U : 4U) || net.prefix < 0 ||
        net.prefix > (net.v6 ? 128 : 32)) return false;
    const int whole = net.prefix / 8, tail = net.prefix % 8;
    return std::equal(address.begin(), address.begin() + whole, net.bytes.begin()) &&
        (!tail || (address[whole] >> (8 - tail)) == (net.bytes[whole] >> (8 - tail)));
}

inline bool mapped(std::span<const unsigned char> bytes) {
    constexpr std::array<unsigned char, 12> prefix{0,0,0,0,0,0,0,0,0,0,0xff,0xff};
    return bytes.size() == 16 && std::equal(prefix.begin(), prefix.end(), bytes.begin());
}

inline bool loopback_only(std::string_view cidr) {
    bool host_bits = false;
    const auto net = parse_network(cidr, &host_bits);
    if (!net || host_bits) return false;
    if (!net->v6) return net->prefix >= 8 && net->bytes[0] == 127;
    constexpr std::array<unsigned char, 16> localhost{0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1};
    return net->prefix == 128 && net->bytes == localhost;
}

struct Issue {
    std::string_view key, field;
    explicit operator bool() const { return !key.empty(); }
};

inline Issue validate(const Profile& p) {
    std::string_view bind = p.bind_address;
    if (bind != "*") {
        alignas(in6_addr) std::array<unsigned char, 16> addr{};
        const bool v6 = bind.starts_with('[') && bind.ends_with(']');
        if (!literal(v6 ? bind.substr(1, bind.size() - 2) : bind, v6, addr.data()))
            return {"config.error.bind_address", "bind-address"};
        if (v6 && mapped(addr)) return {"config.error.lan_mapped", "bind-address"};
    }
    if (p.lan_allowed_ips.empty()) return {"config.error.lan_empty", "lan-allowed-ips"};
    constexpr std::array<unsigned char, 4> localhost{127,0,0,1};
    std::set<Network> ranges;
    for (const auto* list : {&p.lan_allowed_ips, &p.lan_disallowed_ips}) {
        const bool allowed = list == &p.lan_allowed_ips;
        const auto field = allowed ? "lan-allowed-ips" : "lan-disallowed-ips";
        for (const auto& s : *list) {
            bool host_bits = false;
            auto net = parse_network(s, &host_bits);
            if (!net) return {allowed ? "config.error.allowed" : "config.error.blocked", field};
            if (allowed && net->prefix == 0) return {"config.error.lan_all", field};
            if (host_bits) return {"config.error.lan_network", field};
            if (net->v6 && mapped(net->bytes)) return {"config.error.lan_mapped", field};
            if (!allowed && matches(localhost, *net)) return {"config.error.lan_loopback", field};
            if (!ranges.insert(*net).second) return {"config.error.cidr_duplicate", field};
        }
    }
    return {};
}

// Preserve the desktop's local client without adding its network or any
// extra LAN addresses to the user's allowlist. Shared with live readback.
inline std::vector<std::string> runtime_allowed(const Profile& p) {
    auto result = p.lan_allowed_ips;
    if (std::ranges::find(result, "127.0.0.1/32") == result.end()) result.emplace_back("127.0.0.1/32");
    return result;
}

} // namespace fc::mihomo::lan
