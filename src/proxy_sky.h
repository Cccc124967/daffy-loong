#pragma once

#include "sky_flow.h"
#include <include/ui_image_source.h>
#include <chrono>
#include <cstdint>
#include <vector>

namespace fc {

// One small, reusable texture per mounted switch. The timer is owned by the
// view, so removing the animated background also releases all its buffers.
class ProxySky {
    using Bytes = std::vector<std::uint8_t>;
    using Clock = std::chrono::steady_clock;
    saya::jmn::ImageSource image;
    SkyFlow flow;
    Clock::time_point last{};
    double time = 0;
    int width = 0, height = 0, frame = -1;
    bool night = false;
    int violet = -1, rose = -1;
    Bytes blue_sky, violet_sky, rose_sky, background, pixels;

    void prepare();
    void mix();
    void stars(float scale);
public:
    saya::jmn::ImageSource snapshot(int tick, SkyMode mode, float w, float h, float scale, bool dark);
};

} // namespace fc
