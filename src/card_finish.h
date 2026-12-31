#pragma once

#include <include/ui_image_source.h>
#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>

namespace fc {

// Compact cards crop away some of the panorama's shaded left margin.
inline saya::jmn::ImageSource compact_scene_shade() {
    static const auto shade = [] {
        constexpr int w = 192;
        std::array<std::uint8_t, w * 4> pixels{};
        for (int x = 0; x < w; ++x) {
            const float t = std::clamp((float(x) / w - 0.51f) / 0.39f, 0.f, 1.f);
            const float a = 0.48f * (1.f - t * t * (3.f - 2.f * t));
            pixels[x * 4 + 0] = std::uint8_t(4 * a);
            pixels[x * 4 + 1] = std::uint8_t(19 * a);
            pixels[x * 4 + 2] = std::uint8_t(43 * a);
            pixels[x * 4 + 3] = std::uint8_t(255 * a);
        }
        return saya::jmn::ImageSource::rgba8(w, 1, pixels);
    }();
    return shade;
}

inline saya::jmn::ImageSource proxy_power() {
    static const auto mask = [] {
        constexpr int side = 96;
        std::array<std::uint8_t, side * side * 4> pixels;
        for (int j = 0; j < side; ++j) for (int i = 0; i < side; ++i) {
            const float x = std::abs(i + 0.5f - 48.f), y = j + 0.5f - 51.f;
            // Distance to a round-capped arc and its central power stroke.
            const float arc = x * 4 < -y * 3 ? std::hypot(x - 20.4f, y + 27.2f)
                                               : std::abs(std::hypot(x, y) - 34.f);
            const float stem = std::hypot(x, y - std::clamp(y, -40.f, -4.f));
            const float coverage = std::clamp(4.5f - (std::min)(arc, stem), 0.f, 1.f);
            // Premultiplied white has R = G = B = A.
            std::fill_n(pixels.data() + 4 * (j * side + i), 4, std::uint8_t(255 * coverage + 0.5f));
        }
        return saya::jmn::ImageSource::rgba8(side, side, pixels);
    }();
    return mask;
}

} // namespace fc
