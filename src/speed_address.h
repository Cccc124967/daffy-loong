#pragma once

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#endif
#include <algorithm>
#include <cstddef>
#include <string>
#include <string_view>

namespace fc {

// Feed data can point at arbitrary hosts. Apply the same checks to literals
// and, immediately before connect(), each concrete address returned by DNS.
// Explicit manual entries can still point to the user's private network.
inline bool subscription_address(const sockaddr* address, std::size_t length) noexcept {
    if (!address || length < offsetof(sockaddr, sa_family) + sizeof(address->sa_family)) return false;
    if (address->sa_family == AF_INET && length >= sizeof(sockaddr_in)) {
        const auto* a = reinterpret_cast<const unsigned char*>(&reinterpret_cast<const sockaddr_in*>(address)->sin_addr);
        const unsigned x = a[0], y = a[1], z = a[2];
        if (!x || x == 10 || x == 127 || x >= 224) return false;
        if (x == 100 && y >= 64 && y <= 127) return false;
        if (x == 169 && y == 254) return false;
        if (x == 172 && y >= 16 && y <= 31) return false;
        if (x == 192 && (y == 168 || (y == 0 && (z == 0 || z == 2)) ||
                         (y == 31 && z == 196) || (y == 52 && z == 193) ||
                         (y == 88 && z == 99) || (y == 175 && z == 48))) return false;
        if (x == 198 && (y == 18 || y == 19 || (y == 51 && z == 100))) return false;
        return !(x == 203 && y == 0 && z == 113);
    }
    if (address->sa_family == AF_INET6 && length >= sizeof(sockaddr_in6)) {
        const auto& v6 = *reinterpret_cast<const sockaddr_in6*>(address);
        const auto* a = v6.sin6_addr.s6_addr;
        // Unscoped global unicast (2000::/3), excluding IETF assignments,
        // documentation, 6to4 and AS112. IPv4-mapped addresses fail closed.
        if (v6.sin6_scope_id || (a[0] & 0xe0) != 0x20) return false;
        if (a[0] == 0x20 && a[1] == 1 && (a[2] < 2 || (a[2] == 0x0d && a[3] == 0xb8))) return false;
        if (a[0] == 0x20 && a[1] == 2) return false;
        if (a[0] == 0x3f && a[1] == 0xff && a[2] < 0x10) return false;
        return !(a[0] == 0x26 && a[1] == 0x20 && !a[2] && a[3] == 0x4f && a[4] == 0x80 && !a[5]);
    }
    return false;
}

// Syntactic screening only. Brackets may surround IPv6. Avoid single-label
// searches, scoped addresses and legacy numeric forms like 127.1 or 0x7f000001.
inline bool subscription_host(std::string host) {
    if (host.empty() || host.size() > 254 || host.find('\0') != host.npos) return false;
    if (host.find(':') != host.npos) {
        if (host.starts_with('[') && host.ends_with(']')) host = host.substr(1, host.size() - 2);
        sockaddr_in6 v6{};
        v6.sin6_family = AF_INET6;
        return inet_pton(AF_INET6, host.c_str(), &v6.sin6_addr) == 1 &&
               subscription_address(reinterpret_cast<const sockaddr*>(&v6), sizeof(v6));
    }
    if (host.ends_with('.')) host.pop_back();
    if (host.size() > 253 || host.ends_with('.') || host.find('.') == host.npos) return false;
    sockaddr_in v4{};
    v4.sin_family = AF_INET;
    if (inet_pton(AF_INET, host.c_str(), &v4.sin_addr) == 1)
        return subscription_address(reinterpret_cast<const sockaddr*>(&v4), sizeof(v4));

    for (auto& c : host) if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
    for (const auto suffix : {".localhost", ".local", ".invalid", ".example", ".test", ".lan",
                              ".home", ".internal", ".corp", ".arpa", ".onion"})
        if (host.ends_with(suffix)) return false;
    std::string_view remaining(host);
    for (;;) {
        const auto label = remaining.substr(0, remaining.find('.'));
        if (label.empty() || label.size() > 63 || label.starts_with('-') || label.ends_with('-') ||
            label.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789-") != label.npos) return false;
        if (label.size() == remaining.size())
            return label.find_first_not_of("0123456789") != label.npos &&
                   !(label.starts_with("0x") && label.find_first_not_of("0123456789abcdef", 2) == label.npos);
        remaining.remove_prefix(label.size() + 1);
    }
}

} // namespace fc
