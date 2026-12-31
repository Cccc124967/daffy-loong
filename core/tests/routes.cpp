#include "../src/routes.h"

#include <iostream>
#include <limits>
#include <vector>

using namespace fc::core::routes;

#define CHECK(expr) do { if (!(expr)) { \
    std::cerr << "routes.cpp:" << __LINE__ << " failed: " #expr << '\n'; return 1; \
} } while (false)

int main() {
    constexpr Link tun{101, 11}, uplink{202, 22}, stale{101, 33}, reused{303, 11};
    constexpr Route v4{tun, false, 0, false, 2, 3}, v6{tun, true, 0, false, 2, 3};
    constexpr Route low{tun, false, 1, false, 80, 20}, high{tun, false, 1, true, 80, 20};
    constexpr Route physical{uplink, false, 0, false, 0, 1};
    using Table = std::vector<Route>;
    const auto covers = [&](const Table& table, bool ipv6 = false) {
        return covers_defaults(table, tun, ipv6);
    };

    CHECK(!covers({}));
    CHECK(!covers({v6}, true));
    CHECK(!covers({v4}, true));
    CHECK(covers({v4, v6}, true));
    CHECK(covers({v4, {uplink, true}}));
    CHECK(!covers({v4, v6, {uplink, true}}, true));
    CHECK(!covers_defaults(Table{v4}, Link{}, false));
    CHECK(!covers_defaults(Table{v4}, Link{tun.luid, 0}, false));
    CHECK(!covers({v4, {Link{0, 1}}}));
    CHECK(!covers({{stale}}));
    CHECK(!covers({{reused}}));

    CHECK(!covers({low}));
    CHECK(!covers({high}));
    CHECK(!covers({physical, low}));
    CHECK(!covers({physical, high}));
    CHECK(covers({physical, low, high}));
    CHECK(covers({low, high, physical}));
    CHECK(covers({v4, low}));
    CHECK(covers({v4, high}));
    CHECK(!covers({v4, {uplink, false, 1, true, 500, 500}}));
    CHECK(!covers({v4, {uplink, false, 1, false, 500, 500}}));
    CHECK(!covers({v4, {tun, true, 1, false}}, true));
    CHECK(covers({v4, {tun, true, 1, false}, {tun, true, 1, true}}, true));
    CHECK(!covers({v4, v6, {uplink, true, 1, true}}, true));
    // More specific exceptions are outside this test of default coverage.
    CHECK(covers({v4, {uplink, false, 2}, {uplink, false, 32}}));

    CHECK(!covers({v4, physical}));
    CHECK(covers({v4, {uplink, false, 0, false, 0, 6}}));
    CHECK(!covers({v4, {uplink, false, 0, false, 4, 0}}));
    constexpr Route tie{uplink, false, 0, false, 4, 1};
    CHECK(!covers({tie, v4}));
    CHECK(!covers({v4, tie, v4}));
    CHECK(covers({v4, v4}));
    CHECK(covers({v4, tie, low, high}));
    CHECK(!covers({low, high, {uplink, false, 1, true, 0, 100}}));
    CHECK(covers({v4, {uplink, false, 0, false, std::numeric_limits<std::uint32_t>::max(), 2}}));

    // The OS must return both a route and a usable source on the right link.
    CHECK(selected(tun, tun, tun));
    CHECK(selected(uplink, uplink, uplink));
    CHECK(!selected(tun, uplink, tun));
    CHECK(!selected(uplink, uplink, tun));
    CHECK(!selected(tun, stale, tun));
    CHECK(!selected(tun, tun, reused));
    CHECK(!selected({}, {}, {}));
    return 0;
}
