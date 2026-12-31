#include "../src/conflict_routes.h"

#include <iostream>
#include <limits>
#include <utility>

using namespace fc::core::conflict;
using namespace fc::core::conflict::routing;

#define CHECK(expr) do { if (!(expr)) { \
    std::cerr << "conflict_routes.cpp:" << __LINE__ << " failed: " #expr << '\n'; return 1; \
} } while (false)

int main() {
    Target target;
    auto survey = [&](std::vector<Route> rows, const std::vector<Dns>& servers = {}) {
        return assess(target, std::move(rows), servers);
    };
    constexpr Link vpn = Link::tunnel;
    constexpr Address v4{}, v6{true}, upper{false, {128}};
    constexpr Route lan{v4, 0, 1, Link::physical, 5, 10};
    constexpr Route wifi{v4, 0, 2, Link::physical, 5, 15};
    constexpr Route external{v4, 0, 3, vpn, 5, 5};
    constexpr Route split1{v4, 1, 3, vpn, 999, 5}, split2{upper, 1, 3, vpn, 999, 5};
    constexpr Route own{v4, 0, 4, vpn, 1, 1}, own6{v6, 0, 4, vpn, 1, 1};
    constexpr Route tied{v4, 0, 3, vpn, 10, 5};
    constexpr Route private_net{{false, {10}}, 8, 3, vpn};
    constexpr Address resolver{false, {8, 8, 8, 8}};
    constexpr Address resolver6{true, {0x26, 0x06, 0x47, 0x00, 0x47, 0x00}};

    const auto normal = survey({lan, wifi, private_net});
    CHECK(normal.known && normal.dns_known && !normal.foreign_tun && !normal.ambiguous);
    CHECK(!normal.uplink_mismatch && !normal.own_tun_missing);
    CHECK(!survey({{v4, 0, 5, Link::other}}).ambiguous); // ordinary vEthernet
    CHECK(survey({lan, {v4, 1, 5, Link::other}}).ambiguous);
    CHECK(survey({lan, {v4, 0, 5, Link::point_to_point}}).ambiguous);
    CHECK(!survey({lan, {v4, 0, 5, Link::point_to_point}}).foreign_tun);
    CHECK(survey({lan, external}).foreign_tun);
    CHECK(!survey({lan, {v4, 0, 3, vpn, 0, 16}}).foreign_tun);
    CHECK(!survey({lan, {v4, 0, 3, vpn, std::numeric_limits<std::uint32_t>::max(), 2}}).foreign_tun);
    CHECK(survey({lan, tied}).ambiguous && !survey({tied, lan}).foreign_tun);
    CHECK(survey({external, external}).foreign_tun && !survey({external, external}).ambiguous);
    CHECK(survey({lan, split1}).foreign_tun);
    CHECK(survey({lan, split2, split1}).foreign_tun);
    CHECK(!survey({external, {v4, 1, 1}, {upper, 1, 1}}).foreign_tun);
    CHECK(survey({lan, {{false, {64}}, 2, 3, vpn}}).foreign_tun);
    CHECK(survey({lan, {resolver, 32, 3, vpn}}).foreign_tun);
    CHECK(!survey({lan, {resolver, 32, 3, vpn, 10}, {resolver, 32, 1, Link::physical, 5}}).foreign_tun);
    CHECK(!survey({lan, {{false, {172, 31, 1}}, 12, 3, vpn}, {{false, {192, 168}}, 16, 3, vpn},
                   {{false, {198, 18}}, 15, 3, vpn}, {{false, {224}}, 4, 3, vpn},
                   {{false, {100, 64}}, 10, 3, vpn}, {{false, {169, 254}}, 16, 3, vpn}}).foreign_tun);

    target.uplink_luid = 2;
    CHECK(!survey({lan, wifi}).uplink_mismatch); // explicit binding may use a higher-cost link
    CHECK(survey({lan}).uplink_mismatch);
    CHECK(survey({{v4, 0, 2, Link::other}}).uplink_mismatch);
    CHECK(survey({{v4, 1, 2}}).uplink_mismatch);
    CHECK(!survey({{v4, 1, 2}, {upper, 1, 2}}).uplink_mismatch);
    target.uplink_luid = 0;

    CHECK(!survey({lan, own6}).foreign_tun);
    target.ipv6 = true;
    CHECK(survey({lan, own6}).foreign_tun);
    CHECK(survey({lan, {resolver6, 48, 3, vpn}}).foreign_tun);
    CHECK(survey({lan, {resolver6, 128, 3, vpn}}).foreign_tun);
    CHECK(!survey({lan, {{true, {0xfc}}, 7, 3, vpn}, {{true, {0xfe, 0x80}}, 10, 3, vpn},
                   {{true, {0x20, 1, 0xd, 0xb8}}, 32, 3, vpn}}).foreign_tun);

    target.own_tun_luid = 4;
    CHECK(!survey({own, own6}).foreign_tun);
    CHECK(!survey({}).own_tun_missing);
    target.tun = target.running = true;
    CHECK(survey({own, lan}).own_tun_missing); // IPv6 missing
    CHECK(survey({own6, lan}).own_tun_missing);
    CHECK(!survey({own, own6, lan}).own_tun_missing);
    CHECK(survey({own, own6, split1, split2}).own_tun_missing);
    CHECK(!survey({own, own6, split1}).own_tun_missing);
    CHECK(survey({own, own6, external}).foreign_tun); // independent of our own default
    CHECK(survey({own, own6, {v4, 0, 1, Link::physical, 0, 2}}).ambiguous);
    CHECK(survey({own6, {resolver, 32, 4, vpn}}).own_tun_missing);
    target.ipv6 = false;
    CHECK(!survey({own, lan}).own_tun_missing);
    target.running = false;
    CHECK(!survey({lan}).own_tun_missing);

    constexpr Dns local{{false, {127, 0, 2, 1}}, 1};
    constexpr Dns local6{{true, {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}}, 1};
    CHECK(survey({lan}, {local}).local_dns);
    CHECK(survey({lan}, {local6}).local_dns);
    CHECK(!survey({lan}, {{local.server, 4, vpn}}).local_dns);
    CHECK(!survey({lan, own}, {{resolver, 4, vpn}, {resolver, 1}}).tunnel_dns);
    CHECK(survey({lan}, {{resolver, 3, vpn}}).tunnel_dns);
    CHECK(survey({lan, private_net}, {{{false, {10, 0, 0, 1}}, 1}}).tunnel_dns);
    CHECK(!survey({lan, private_net}, {{resolver, 1}}).tunnel_dns);
    CHECK(!survey({lan, external}, {{{true, {0xfe, 0x80}}, 1}}).tunnel_dns);
    CHECK(!survey({lan}, {{{true, {0xfe, 0xc0, 0, 0, 0, 0, 255, 255, 0, 0, 0, 0, 0, 0, 0, 2}}, 3, vpn}})
          .tunnel_dns);
    CHECK(survey({lan, {resolver6, 128, 3, vpn}}, {{resolver6, 1}}).tunnel_dns);
    return 0;
}
