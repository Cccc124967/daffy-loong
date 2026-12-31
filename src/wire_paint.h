#pragma once

#include <include/ui_image_source.h>
#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <vector>

namespace fc {

// Coordinates are relative to the output port. Both the wire and its travelling
// lights use the same polyline, sampled at equal distances along the curve.
class WireArt {
    using Image = saya::jmn::ImageSource;
    using Pixels = std::vector<std::uint8_t>;

public:
    struct Box { float x, y, w, h; };
    struct Point { float x, y, angle; }; // Clockwise degrees in screen space.

    static Image background(bool dark) {
        static const auto light_grid = dots(false), dark_grid = dots(true);
        return dark ? dark_grid : light_grid;
    }

    static Box box(float x, float y, bool below = false) {
        return path(x, y, below).bounds;
    }

    static float length(float x, float y, bool below = false) {
        return path(x, y, below).nodes.back().s;
    }

    static Point point(float x, float y, float t, bool below = false) {
        const auto& samples = path(x, y, below).nodes;
        if (samples.size() < 2) return {};
        const float distance = std::clamp(t, 0.f, 1.f) * samples.back().s;
        const auto it = std::lower_bound(samples.begin() + 1, samples.end(), distance,
            [](const auto& p, float d) { return p.s < d; });
        const auto& a = *(it - 1);
        const auto& b = *it;
        const float f = (distance - a.s) / (b.s - a.s);
        return {std::lerp(a.x, b.x, f), std::lerp(a.y, b.y, f),
                std::atan2(b.y - a.y, b.x - a.x) * 57.29578f};
    }

    static Image line(float x, float y, bool live, bool preview, bool dark, bool below = false) {
        auto& curve = path(x, y, below);
        const int style = preview ? 2 : live ? 1 : 0;
        if (curve.dark != dark) {
            curve.images = {};
            curve.dark = dark;
        }
        auto& image = curve.images[style];
        if (!image) image = stroke(curve, live && !preview, preview, dark);
        return image;
    }

    static Image star(bool dark) {
        static const auto light_star = spark(false), dark_star = spark(true);
        return dark ? dark_star : light_star;
    }

private:
    struct Knot { float x, y, s; };
    struct Curve {
        float dx{}, dy{};
        bool below{}, dark{};
        std::uint64_t used{};
        std::vector<Knot> nodes;
        Box bounds{};
        std::array<Image, 3> images;

        void append(float x, float y) {
            const auto& p = nodes.back();
            const float step = std::hypot(x - p.x, y - p.y);
            if (step > 0.0001f) nodes.push_back({x, y, p.s + step});
        }

        void cubic(float x1, float y1, float x2, float y2, float x3, float y3) {
            const auto a = nodes.back();
            const int n = std::clamp(int(std::hypot(x3 - a.x, y3 - a.y) * 0.38f), 20, 128);
            for (int i = 1; i <= n; ++i) {
                const float t = float(i) / n, u = 1.f - t;
                const float c0 = u*u*u, c1 = 3*u*u*t, c2 = 3*u*t*t, c3 = t*t*t;
                append(c0*a.x + c1*x1 + c2*x2 + c3*x3, c0*a.y + c1*y1 + c2*y2 + c3*y3);
            }
        }

        void build(float x, float y, bool under) {
            dx = x;
            dy = y;
            below = under;
            images = {};
            nodes.clear();
            nodes.push_back({0, 0, 0});
            if (x > 0 || (x == 0 && y == 0)) {
                const float arm = std::min(x * 0.65f, x * 0.46f + std::abs(y) * 0.10f);
                cubic(arm, 0, x - arm, y, x, y);
            } else {
                // Keep both bends outside the cards. For ports on the same
                // row, take a detour beyond the higher or lower card edge.
                const float lane = std::abs(y) >= 64.f ? y * 0.5f :
                                   under ? std::max(0.f, y) + 42.f : std::min(0.f, y) - 42.f;
                cubic(22, 0, 22, lane, 0, lane);
                append(x, lane);
                cubic(x - 22, lane, x - 22, y, x, y);
            }
            float l = 0, r = 0, top = 0, bottom = 0;
            for (const auto& p : nodes) {
                l = std::min(l, p.x); r = std::max(r, p.x);
                top = std::min(top, p.y); bottom = std::max(bottom, p.y);
            }
            bounds = {l - 5, top - 5, r - l + 10, bottom - top + 10};
        }
    };

    // Retain only a small working set, including temporary curves while dragging.
    // Moving a node and its neighbor together reuses the same relative geometry.
    static Curve& path(float x, float y, bool below) {
        static thread_local std::array<Curve, 12> cache;
        static thread_local std::uint64_t sequence = 0;
        below = below && x <= 0 && std::abs(y) < 64.f;
        Curve* entry = &cache.front();
        for (auto& c : cache) {
            if (c.used && c.dx == x && c.dy == y && c.below == below) {
                c.used = ++sequence;
                return c;
            }
            if (c.used < entry->used) entry = &c;
        }
        entry->build(x, y, below);
        entry->used = ++sequence;
        return *entry;
    }

    static void pixel(std::uint8_t* dst, unsigned rgb, float coverage) {
        const unsigned a = unsigned(std::clamp(coverage, 0.f, 1.f) * 255.f + 0.5f);
        if (a <= dst[3]) return;
        for (unsigned i = 0; i != 3; ++i)
            dst[i] = std::uint8_t((((rgb >> (16 - 8*i)) & 255) * a + 127) / 255);
        dst[3] = std::uint8_t(a);
    }

    // Rasterize in a narrow band around each segment, including its round
    // caps. Max coverage avoids bright seams where neighboring segments meet.
    static Image stroke(const Curve& curve, bool live, bool preview, bool dark) {
        const auto& rect = curve.bounds;
        const int w = int(std::ceil(rect.w * 2)), h = int(std::ceil(rect.h * 2));
        Pixels pixels(std::size_t(w) * h * 4);
        const float sx = w / rect.w, sy = h / rect.h;
        const unsigned start = dark ? 0x548AFF : 0x3375F5, end = dark ? 0x44EAD5 : 0x00A8B8;
        const float radius = live ? 1.1f : 0.87f, reach = live ? 4.5f : 1.4f;
        for (std::size_t i = 1; i < curve.nodes.size(); ++i) {
            const auto& a = curve.nodes[i-1];
            const auto& b = curve.nodes[i];
            const float dx = b.x - a.x, dy = b.y - a.y;
            const float inv = 1.f / (dx*dx + dy*dy);
            const int left = int((std::min(a.x, b.x) - rect.x - reach) * sx);
            const int top = int((std::min(a.y, b.y) - rect.y - reach) * sy);
            const int right = int((std::max(a.x, b.x) - rect.x + reach) * sx);
            const int bottom = int((std::max(a.y, b.y) - rect.y + reach) * sy);
            for (int py = top; py <= bottom; ++py) for (int px = left; px <= right; ++px) {
                const float x = (px + 0.5f) / sx + rect.x - a.x;
                const float y = (py + 0.5f) / sy + rect.y - a.y;
                const float t = std::clamp((x*dx + y*dy) * inv, 0.f, 1.f);
                const float u = x - t*dx, v = y - t*dy;
                const float d2 = u*u + v*v;
                if (d2 > reach*reach) continue;
                const float s = std::lerp(a.s, b.s, t);
                float opacity = std::clamp((radius - std::sqrt(d2)) * 2.f + 0.5f, 0.f, 1.f);
                unsigned color = dark ? 0x718AB0 : 0x84A1CD;
                if (live) {
                    const float f = s / curve.nodes.back().s;
                    color = 0;
                    for (int shift = 0; shift <= 16; shift += 8)
                        color |= unsigned(std::lerp(float((start >> shift) & 255), float((end >> shift) & 255), f)) << shift;
                    opacity += (1 - opacity) * (dark ? 0.34f : 0.22f) * std::exp(-0.18f * d2);
                } else if (preview) {
                    const float phase = std::fmod(s, 9.f);
                    opacity *= std::clamp(2.f * std::min(phase, 5.5f - phase) + 0.5f, 0.f, 1.f);
                    color = start;
                }
                pixel(pixels.data() + (py*w + px)*4, color, opacity);
            }
        }
        return Image::rgba8(w, h, pixels);
    }

    static Image dots(bool dark) {
        return Image::generated(576, 360, [dark](unsigned w, unsigned h) {
            Pixels pixels(std::size_t(w) * h * 4);
            const float sx = w / 32.f, sy = h / 20.f;
            const float radius = std::min(sx, sy) * 0.052f;
            for (unsigned j = 0; j < h; ++j) for (unsigned i = 0; i < w; ++i) {
                const float x = std::fmod(i + 0.5f, sx) - sx * 0.5f;
                const float y = std::fmod(j + 0.5f, sy) - sy * 0.5f;
                const float alpha = std::clamp(radius + 0.5f - std::sqrt(x*x + y*y), 0.f, 1.f);
                pixel(pixels.data() + (j*w + i)*4, dark ? 0x6480AC : 0x8AA4CA, 0.42f * alpha);
            }
            return pixels;
        });
    }

    static Image spark(bool dark) {
        constexpr int size = 56;
        Pixels pixels(size * size * 4);
        for (int j = 0; j < size; ++j) for (int i = 0; i < size; ++i) {
            auto* dst = pixels.data() + (j*size + i)*4;
            const float x = (i + 0.5f) * 0.5f - 14, y = (j + 0.5f) * 0.5f - 14;
            const float r2 = x*x + y*y;
            const float tail = x < 0 ? (1 + x/14.f) * std::exp(-0.38f*y*y) : 0.f;
            pixel(dst, dark ? 0x1BDEFF : 0x008AF8, 0.87f * std::exp(-r2/25.f));
            pixel(dst, dark ? 0x78F6FF : 0x69ECFF, tail);
            // Composite the white core and tapered rays over the coloured glow.
            const float streak = 0.8f * (x < 0 ? 1 + x/14.f : 1 - x/5.f) * std::exp(-y*y);
            const float flare = (1 - std::abs(y)/5.5f) * std::exp(-1.4f*x*x);
            const float shine = std::clamp(std::max({1.9f - r2 * 0.4f, flare, streak}), 0.f, 1.f);
            for (int c = 0; c < 4; ++c)
                dst[c] = std::uint8_t(std::lerp(float(dst[c]), 255.f, shine) + 0.5f);
        }
        return Image::rgba8(size, size, pixels);
    }
};

} // namespace fc
