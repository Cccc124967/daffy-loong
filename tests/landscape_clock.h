#pragma once

#include "../src/landscape_clock.h"

static void landscape_checks() {
    constexpr std::time_t winter = 1736899200; // 2025-01-15 00:00 UTC
    constexpr std::time_t summer = 1752537600; // 2025-07-15 00:00 UTC
    auto key = [](const char* code, std::time_t instant, const char* name = "") {
        return fc::landscape_key(fc::Endpoint{"", name, code, "", 0}, instant);
    };

    const char* codes[] = {"AE", "AR", "BR", "CA", "CH", "CN", "DE", "ES", "FR", "GB", "HK", "IN",
                           "IT", "JP", "KR", "MX", "MY", "NL", "SE", "SG", "TH", "TW", "US", "VN"};
    for (int i = 0; i < int(std::size(codes)); ++i) {
        const int first = key(codes[i], winter);
        CHECK(first / 2 == i && key(codes[i], winter + 12 * 3600) == (first ^ 1));
    }
    CHECK(key("AU", winter) == -1 && key("", winter) == -1);
    CHECK(key("JP", winter + 21 * 3600 - 1) == 27);
    CHECK(key("JP", winter + 21 * 3600) == 26); // 06:00 next day
    CHECK(key("JP", winter + 9 * 3600 - 1) == 26);
    CHECK(key("JP", winter + 9 * 3600) == 27);  // 18:00
    CHECK(key("IN", winter + 1799) == 23 && key("IN", winter + 1800) == 22);
    CHECK(key("GB", winter + 5 * 3600) == 19 && key("GB", summer + 5 * 3600) == 18);
    CHECK(key("US", winter + 13 * 3600) == 45 && key("US", summer + 13 * 3600) == 44);
    CHECK(key("US", winter + 12 * 3600, "纽约 01") == 44);
    CHECK(key("US", winter + 12 * 3600, "洛杉矶 01") == 45);
    CHECK(key("CA", winter + 12 * 3600, "TORONTO") == 6 && key("CA", winter + 12 * 3600) == 7);
}
