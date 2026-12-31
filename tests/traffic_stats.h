#pragma once

#include "../src/traffic.h"
#include "../src/ip_card.h"
#include <iterator>

static void traffic_layout_checks() {
    for (float width : {596.f, 714.f, 760.f, 864.f, 1204.f, 1322.f}) {
        for (float height : {586.f, 689.f, 690.f, 760.f, 960.f}) {
            const bool tight = height < 690;
            const TrafficMetrics stats(width, height, tight);
            CHECK(stats.info + stats.gap + stats.ip_width + 2 * stats.pad == width);
            CHECK(206 + stats.gap + stats.below == height - (tight ? 67 : 88));
            const IpLayout ip(stats.ip_width, stats.below, tight);
            const auto details = stats.below - (tight ? 22 : 30) - ip.header - ip.photo - ip.details_gap;
            CHECK(ip.dial <= ip.photo - 10 && ip.address_width >= 145);
            CHECK(details >= (ip.stacked ? 300 : 128));
            CHECK(ip.stacked ? ip.risk_width == stats.ip_width : ip.risk_width >= 90);
            if (width == 596) CHECK(ip.stacked == (height == 960));
        }
    }
}

static void traffic_range_checks() {
    CHECK(traffic_minutes == std::array{1, 5, 15, 30, 60});
    CHECK(range_title(1) == "1 分钟");
    CHECK(range_title(60) == "1 小时");
    CHECK(time_label(1, 1) == "45 秒前");
    CHECK(time_label(5, 1) == "3 分 45 秒前");
    CHECK(time_label(15, 3) == "3 分 45 秒前");
    CHECK(time_label(30, 1) == "22 分 30 秒前");
    CHECK(time_label(60, 0) == "1 小时前");
    CHECK(time_label(60, 2) == "30 分钟前");
    const TrafficZoom initial;
    for (int minutes : traffic_minutes) {
        CHECK(time_label(minutes, 4) == "现在");
        CHECK(initial.advance(zoom_width(minutes), minutes) == TrafficZoom{minutes * 60.f});
    }
    const auto middle = initial.advance((zoom_width(1) + zoom_width(60)) / 2, 60);
    CHECK(std::abs(middle.seconds - 60 * std::sqrt(60.f)) < .001f);
    CHECK(middle.step == middle.seconds - 60);
    const auto reversed = middle.advance(zoom_width(5), 1);
    CHECK(std::abs(reversed.seconds - 300) < .001f);
    CHECK(reversed.step == middle.seconds - reversed.seconds);
    CHECK(reversed.advance(zoom_width(1), 1) == initial);
    CHECK(initial.advance(0, 60).seconds == 60);
    CHECK(initial.advance(zoom_width(60) + 1, 60).seconds == 3600);
}

static void traffic_stats_checks() {
    constexpr auto file = ini::File::stats;
    const auto path = ini::path(file);
    const auto preview = ini::read(ini::File::preview);
    CHECK(path == ini::path(ini::File::preview).parent_path() / "stats.ini");
    CHECK(!fs::exists(path));
    constexpr std::time_t first = 1736899200;
    constexpr std::time_t later = first + 86400;
    constexpr TrafficBytes seed{8'420'000'000, 1'760'000'000};
    auto bytes = [=](unsigned down, unsigned up) {
        return TrafficBytes{seed.down + down, seed.up + up};
    };
    auto persisted = [=] { return TrafficHistory(seed, later).sample(seed, 0); };

    // Display every sample but only checkpoint once per minute and on exit.
    TrafficHistory history(seed, first);
    CHECK(persisted() == Usage{seed, first});
    CHECK(history.sample(bytes(200, 10), 59) == Usage{bytes(200, 10), first});
    CHECK(persisted() == Usage{seed, first});
    CHECK(history.sample(bytes(250, 11), 60) == Usage{bytes(250, 11), first});
    CHECK(persisted() == Usage{bytes(250, 11), first});
    CHECK(history.sample(bytes(300, 20), 62, true) == Usage{bytes(300, 20), first});

    // A new session starts with the same simulated seed. Never count it twice.
    TrafficHistory resumed(seed, later);
    CHECK(resumed.sample(seed, 0) == Usage{bytes(300, 20), first});
    CHECK(resumed.sample(bytes(100, 3), 2) == Usage{bytes(400, 23), first});
    const Usage empty{{}, later + 2};
    CHECK(resumed.reset(bytes(100, 3), 2, later + 2) == empty);
    CHECK(persisted() == empty);
    CHECK(resumed.sample(bytes(107, 8), 4) == Usage{{7, 5}, empty.since});
    CHECK(resumed.sample(bytes(125, 12), 6, true) == Usage{{25, 9}, empty.since});
    CHECK(persisted() == Usage{{25, 9}, empty.since});

    // Deny both reopening the file and replacing it. Keep the good checkpoint
    // and the in-memory delta if a reset or an automatic write fails.
    const HANDLE locked = CreateFileW(path.c_str(), GENERIC_READ, 0, nullptr,
                                      OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    CHECK(locked != INVALID_HANDLE_VALUE);
    TrafficHistory blocked(seed, later);
    const auto failed = resumed.reset(bytes(130, 13), 8, later + 8);
    const auto unsaved = resumed.sample(bytes(150, 20), 66);
    CHECK(CloseHandle(locked));
    CHECK(failed == Usage{{30, 10}, empty.since, false});
    CHECK(unsaved == Usage{{50, 17}, empty.since, false});
    CHECK(!blocked.sample(seed, 0, true).saved);
    CHECK(persisted() == Usage{{25, 9}, empty.since});
    CHECK(resumed.sample(bytes(150, 20), 66, true) == Usage{{50, 17}, empty.since});
    CHECK(persisted() == Usage{{50, 17}, empty.since});

    for (const auto* invalid : {"[stats]\nsince=1\ndownload_bytes=2\n",
                                "[stats]\nsince=0\ndownload_bytes=2\nupload_bytes=3\n",
                                "[stats]\nsince=1\ndownload_bytes=-2\nupload_bytes=3\n",
                                "[stats]\nsince=1\ndownload_bytes=2\nupload_bytes=3x\n",
                                "[stats]\nsince=1\ndownload_bytes=18446744073709551616\nupload_bytes=3\n"}) {
        CHECK(ini::write(file, invalid));
        TrafficHistory damaged(seed, first);
        CHECK(!damaged.sample(bytes(100, 10), 60, true).saved);
        CHECK(!damaged.reset(seed, 62, later).saved);
        std::ifstream raw(path, std::ios::binary);
        CHECK(std::string(std::istreambuf_iterator<char>(raw), {}) == invalid);
    }
    CHECK(fs::remove(path));
    CHECK(ini::read(ini::File::preview) == preview);
}
