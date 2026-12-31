#pragma once

#include <include/ui_image_source.h>
#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <vector>

namespace fc {
namespace marks {

// Centered 24-unit canvas. Each sample is opaque RGB or transparent (zero).
inline unsigned sample(int mark, float x, float y) {
    const float u = std::abs(x), v = std::abs(y);
    const float r2 = x * x + y * y;
    switch (mark) {
    case 0: // Google
        if (r2 > 125.f || x > 10.8f) return 0;
        if (x >= 0 && v <= 2.1f) return 0x4285F4;
        if (r2 < 46.f || (x > 0 && y < 0 && y > -1.08f * x)) return 0;
        if (y < 0 && y < 0.76f * x + 2.7f) return 0xEA4335;
        if (x < 0 && y < -0.76f * x - 2.7f) return 0xFBBC05;
        return y > 0.84f * x ? 0x34A853 : 0x4285F4;
    case 1: // GitHub, light surface
    case 4: { // GitHub, dark surface
        if (r2 > 127.f) return 0;
        const float a = u / 6.6f, b = (y + 0.7f) / 5.f;
        const bool head = a * a * a + b * b < 1;
        const bool ears = y > -7.4f && y < -2.f && u < 5.7f && u > -1.7f * y - 7.4f;
        const bool body = y > 3.f && u < 2.85f;
        const float t = x + 5.4f;
        const bool tail = x < -2 && x > -8 &&
            std::abs(y - 5.7f - 1.85f * t / std::sqrt(1.f + t * t)) < 0.65f;
        if (head || ears || body || tail) return 0;
        return mark == 1 ? 0x171C26 : 0xF1F5FD;
    }
    case 2: { // YouTube
        const float dx = (std::max)(0.f, u - 8.f), dy = (std::max)(0.f, v - 4.4f);
        if (dx * dx + dy * dy + 0.02f * u * u > 16.f) return 0;
        return x >= -2.8f && v < (4.2f - x) * 0.56f ? 0xFFFFFF : 0xFF0033;
    }
    case 3: // Microsoft
        if (u < 0.6f || v < 0.6f || u > 10.6f || v > 10.6f) return 0;
        if (y < 0) return x < 0 ? 0xF25022 : 0x7FBA00;
        return x < 0 ? 0x00A4EF : 0xFFB900;
    default: return 0;
    }
}

// Average coverage at the device's actual pixel density in premultiplied RGBA.
inline std::vector<std::uint8_t> raster(int mark, unsigned w, unsigned h) {
    constexpr unsigned n = 6;
    std::vector<std::uint8_t> out(std::size_t(w) * h * 4);
    for (unsigned y = 0; y < h; ++y) for (unsigned x = 0; x < w; ++x) {
        unsigned total[4]{};
        for (unsigned j = 0; j < n; ++j) for (unsigned i = 0; i < n; ++i) {
            const auto rgb = sample(mark, 24.f * (x * n + i + 0.5f) / (w * n) - 12.f,
                                          24.f * (y * n + j + 0.5f) / (h * n) - 12.f);
            total[0] += rgb >> 16;
            total[1] += (rgb >> 8) & 255;
            total[2] += rgb & 255;
            if (rgb) total[3] += 255;
        }
        for (unsigned c = 0; c < 4; ++c)
            out[4 * (y * w + x) + c] = std::uint8_t((total[c] + n * n / 2) / (n * n));
    }
    return out;
}

} // namespace marks

inline saya::jmn::ImageSource service_mark(int index, bool dark) {
    using saya::jmn::ImageSource;
    static const auto icons = [] {
        std::array<ImageSource, 5> result;
        for (int i = 0; i < 5; ++i)
            result[i] = ImageSource::generated(24, 24, [i](unsigned w, unsigned h) {
                return marks::raster(i, w, h);
            });
        return result;
    }();
    if (index < 0 || index > 3) return {};
    return icons[index == 1 && dark ? 4 : index];
}

} // namespace fc
