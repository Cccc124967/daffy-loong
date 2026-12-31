#include "proxy_sky.h"
#include <algorithm>
#include <array>
#include <cmath>

namespace fc {
namespace {

float unit(float x) { return std::clamp(x, 0.f, 1.f); }
float smooth(float x) { x = unit(x); return x * x * (3 - 2 * x); }
float square(float x) { return x * x; }

struct Star {
    float x, y, depth, phase, rate, brightness;
};

// Stable seeds and independent depths. Motion, theme and mode never reroll
// the field. Each star drifts in a narrow lane, with a subtle vertical swell.
const auto starscape = [] {
    std::array<Star, 132> stars{};
    std::uint32_t seed = 0xa72652d1;
    auto random = [&] {
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        return float(seed >> 8) / 16777216.f;
    };
    for (auto& star : stars) {
        star = {random(), random(), .35f + random(), 6.283185f * random(),
                .65f + 1.45f * random(), .45f + .55f * random()};
    }
    return stars;
}();

struct Palette { int left, middle, right, light; };
// Hold the left edge close to the theme's panel color. Most of the hue
// lives on the right, where it can still silhouette the white stars.
constexpr Palette day[] = {
    {0xEEF5FF, 0xC7E0FC, 0xAFCBF6, 0xDAF4FF},
    {0xF1EFFF, 0xD4CBFD, 0xBFADF7, 0xECDFFF},
    {0xFFF0F0, 0xFACCD1, 0xF5B1BB, 0xFFE3CF}
};
constexpr Palette dark_sky[] = {
    {0x1B263A, 0x273B61, 0x254674, 0x3E7699},
    {0x22243D, 0x393564, 0x493379, 0x7860A3},
    {0x2E2236, 0x5C3049, 0x732F45, 0xA25C5D}
};

} // namespace

void ProxySky::prepare() {
    const auto bytes = width * height * 4;
    blue_sky.resize(bytes);
    violet_sky.resize(bytes);
    rose_sky.resize(bytes);
    background.resize(bytes);
    violet = -1;

    // Soft diagonal pools of light. Keep the text end close to the panel tone
    // while the more saturated part of the sky sits behind the stars.
    const auto* palette = night ? dark_sky : day;
    for (int x = 0; x < width; ++x) {
        const float u = (x + .5f) / width;
        const float arc = .9f - .81f * u + .16f * std::sin(7.3f * u);
        for (int y = 0; y < height; ++y) {
            const float v = (y + .5f) / height;
            const float t = u * .94f + .1f * v - .13f * smooth((.72f - u) * 7) * smooth((.46f - std::abs(.5f - v)) * 4);
            const float left = 1 - smooth((t - .10f) * 1.78f);
            const float right = smooth((t - .57f) * 2.45f);
            const float bloom = .49f * square(unit(1 - square((u - .64f) * 3.3f) - square((v - arc) * 1.38f)))
                              + .30f * square(unit(1 - square((u - .28f) * 3.8f) - square((v - 1.1f) * 1.6f)));
            const auto shade = [&](Bytes& sky, Palette colors) {
                auto p = sky.data() + (y * width + x) * 4;
                for (int shift : {16, 8, 0}) {
                    const auto channel = [shift](int rgb) { return float((rgb >> shift) & 255); };
                    const float base = channel(colors.left) * left + channel(colors.middle) * (1 - left - right)
                                     + channel(colors.right) * right;
                    *p++ = std::uint8_t(base + (channel(colors.light) - base) * bloom + .5f);
                }
                *p = 255;
            };
            shade(blue_sky, palette[0]);
            shade(violet_sky, palette[1]);
            shade(rose_sky, palette[2]);
        }
    }
}

void ProxySky::mix() {
    constexpr int steps = 1024;
    // The cyan and peach highlights cancel to grey on a straight RGB fade.
    // Bend only the idle/global mix toward lavender, continuously at both ends.
    const double bend = .78 * flow.rose * (1 - flow.violet - flow.rose);
    const int purple = int((flow.violet + 2 * bend) * steps + .5);
    const int red = std::min(steps - purple, int((flow.rose - bend) * steps + .5));
    if (violet == purple && rose == red) return;
    violet = purple;
    rose = red;
    const int blue = steps - violet - rose;
    for (size_t i = 0; i < background.size(); ++i)
        background[i] = std::uint8_t((blue_sky[i] * blue + violet_sky[i] * violet + rose_sky[i] * rose + steps / 2) / steps);
}

void ProxySky::stars(float scale) {
    pixels = background;
    const float area = width * height / (scale * scale);
    for (size_t i = 0; i < starscape.size(); ++i) {
        const float density = unit((area / 355.f + 20.f - float(i)) / 12.f);
        if (!density) break;
        const auto& star = starscape[i];
        const float x = float(std::fmod(star.x + flow.distance * star.depth / 310., 1.));
        const float y = star.y + .038f * float(std::sin(star.phase + time * .28 + flow.distance * .018));
        const float pulse = .79f + .21f * float(std::sin(star.phase + time * star.rate));
        const float edge = smooth(30 * std::min(x, 1 - x));
        const float text = smooth((30.f - std::abs(y - .5f) * height / scale) / 10.f)
                         * smooth((193.f - x * width / scale) / 34.f);
        const float opacity = density * edge * (1 - .90f * text) * star.brightness * pulse;
        if (opacity < .01f) continue;

        const bool flare = i % 17 == 0;
        const float radius = (.48f + .68f * star.depth + (flare ? .36f : 0.f)) * scale;
        const float extent = radius * (flare ? 4.6f : 2.9f);
        const float cx = x * width, cy = y * height;
        for (int py = std::max(0, int(cy - extent)); py < std::min(height, int(cy + extent + 1)); ++py) {
            for (int px = std::max(0, int(cx - extent)); px < std::min(width, int(cx + extent + 1)); ++px) {
                const float dx = std::abs(px + .5f - cx), dy = std::abs(py + .5f - cy);
                const float dist = std::sqrt(dx * dx + dy * dy);
                const float core = smooth(radius + .5f - dist);
                const float glow = square(unit(1 - dist / extent));
                float light = core + glow * (flare ? .6f : .29f);
                if (flare) light += .86f * glow * unit(1 - std::min(dx, dy) / (.62f * scale));
                const float alpha = unit(opacity * light * (night ? 1.02f : 1.34f));
                auto p = pixels.data() + 4 * (py * width + px);
                for (int c = 0; c < 3; ++c) p[c] += std::uint8_t((255 - p[c]) * alpha + .5f);
            }
        }
    }
}

saya::jmn::ImageSource ProxySky::snapshot(int tick, SkyMode mode, float w, float h, float scale, bool dark) {
    if (w < 2 || h < 2) return {};
    scale = std::clamp(scale, 1.f, 2.f);
    const int tw = int(std::round(w * scale)), th = int(std::round(h * scale));
    const bool resized = tw != width || th != height || night != dark;
    if (frame == tick && !resized) return image;
    const auto now = Clock::now();
    if (!image) flow = SkyFlow(mode);
    else {
        // Do not catch up a long pause (tray, hidden card or a blocked UI).
        const double dt = std::clamp(std::chrono::duration<double>(now - last).count(), 0., .064);
        flow.step(mode, dt);
        time += dt;
    }
    last = now;
    frame = tick;
    if (resized) {
        width = tw;
        height = th;
        night = dark;
        prepare();
    }
    mix();
    stars(scale);
    if (image) image.replace_rgba8(width, height, pixels);
    else image = saya::jmn::ImageSource::rgba8(width, height, pixels);
    return image;
}

} // namespace fc
