#pragma once

#include <array>
#include <cstdint>
#include <span>

namespace fc::core::routes {

struct Link {
    std::uint64_t luid = 0;
    std::uint32_t index = 0;
    bool operator==(const Link&) const = default;
};

// Both the selected route and its usable source address must belong to the
// intended interface. An index alone may be reused after adapter removal.
inline bool selected(Link expected, Link route, Link source) noexcept {
    return expected.luid && expected.index && route == expected && source == expected;
}

struct Route {
    Link link;
    bool ipv6 = false;
    unsigned prefix = 0;
    bool upper = false; // first network bit, significant for /1
    std::uint32_t route_metric = 0, interface_metric = 0;
};

// Input contains usable routes only. Check both halves independently so a
// split default wins over /0 regardless of cost. Refuse cross-interface ties
// instead of relying on an implementation-dependent tie breaker.
inline bool covers_defaults(std::span<const Route> routes, Link tun, bool ipv6) noexcept {
    if (!tun.luid || !tun.index) return false;
    struct Best {
        int prefix = -1;
        std::uint64_t cost = 0;
        bool exclusive = false;
    };
    std::array<Best, 4> best{};
    for (const auto& route : routes) {
        if (route.prefix > 1 || (route.ipv6 && !ipv6)) continue;
        if (!route.link.luid || !route.link.index) return false;
        const auto cost = static_cast<std::uint64_t>(route.route_metric) + route.interface_metric;
        const int prefix = static_cast<int>(route.prefix);
        for (unsigned half = 0; half < 2; ++half) {
            if (prefix == 1 && route.upper != (half != 0)) continue;
            auto& winner = best[(route.ipv6 ? 2 : 0) + half];
            if (prefix > winner.prefix || (prefix == winner.prefix && cost < winner.cost))
                winner = {prefix, cost, route.link == tun};
            else if (prefix == winner.prefix && cost == winner.cost && route.link != tun)
                winner.exclusive = false;
        }
    }
    return best[0].exclusive && best[1].exclusive && (!ipv6 || (best[2].exclusive && best[3].exclusive));
}

} // namespace fc::core::routes
