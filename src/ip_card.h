#pragma once
#include "platform_text.h"
#include "i18n.h"

#include <include/ui_image_source.h>
#include <algorithm>
#include <cmath>
#include <cstdint>
#include <ctime>
#include <format>
#include <numbers>
#include <string>
#include <vector>

namespace fc {

struct IpLayout {
    float header, photo, inset, dial, address_width, details_gap, details_height, gutter, risk_width, info_size;
    bool narrow, short_photo, stacked, brief;
    bool operator==(const IpLayout&) const = default;

    static float dial_size(float width, float photo) {
        return std::round(std::min(photo - 10, std::clamp(width * .23f, 76.f, 126.f)));
    }

    IpLayout(float width = 463, float height = 451, bool tight = false, bool expanded = false) {
        header = tight ? 32.f : 37.f;
        const float space = height - header - (tight ? 22.f : 30.f);
        narrow = width < 375;
        photo = std::round(std::min(space * .44f, width * .62f));
        // Leave room for the report below the artwork at the default size.
        if (expanded) photo = std::round(std::clamp(std::min(space * .31f, space - 454.f), 136.f, 246.f));
        details_gap = expanded ? 12.f : std::clamp(std::round(space * .04f), 9.f, 20.f);
        details_height = space - photo - details_gap;
        // In a tall, slim window both lists fit at full width, with full labels.
        stacked = width < 400 && space - photo - details_gap >= 300;
        brief = width < 400 && !stacked;
        gutter = brief ? 10.f : 18.f;
        risk_width = stacked ? width : std::round((width - 1 - 2 * gutter) * (brief ? .35f : .44f));
        short_photo = photo < 128;
        info_size = brief ? 12.f : short_photo ? 12.5f : 13.5f;
        inset = narrow || short_photo ? 11.f : 18.f;
        dial = dial_size(width, photo);
        address_width = width - 2 * inset - dial - 35;
    }
};

struct IpReportLayout {
    float exits, chat, dns, guard_height;
    bool compact;
    bool operator==(const IpReportLayout&) const = default;

    IpReportLayout(float width = 828, float height = 442, float font_scale = 1) {
        // One comparison strip, two columns and one shared protection status row. The
        // middle column gap is included in the height of the facing report.
        compact = width < 725.f * font_scale;
        const float scale = std::max(font_scale, 1.f);
        exits = std::round(70.f * scale);
        guard_height = std::round(62.f * scale);
        const float center = std::max(310.f * scale, height - exits - guard_height - 33.f);
        chat = std::round(center * .54f);
        dns = center - chat;
    }

    float report() const { return chat + 11.f + dns; }
};

inline std::string ip_update_time(Language lang, std::time_t when) {
    std::tm local{};
    if (!platform_text::local_time(when, local)) return {};
    return tf(lang, "ip.update", local.tm_hour, local.tm_min);
}

inline int ip_accent(int score) {
    if (score < 0) return 0xC6E0FF;
    return score >= 80 ? 0x6DFFCB : score >= 60 ? 0xFFD578 : 0xFF9989;
}

// The arc and its round leading edge are drawn at the display pixel density.
// Keep a single texture per dial as the host advances the width transition.
class ScoreDial {
    using Image = saya::jmn::ImageSource;
    Image image;
    float last = -1;
    int last_score = -1;

    static std::vector<std::uint8_t> draw(unsigned w, unsigned h, float fraction, int score) {
        constexpr float turn = std::numbers::pi_v<float> * 2;
        const float side = float(std::min(w, h));
        const float radius = side * .432f, half = side * .030f;
        const float end = turn * fraction;
        const float head_x = radius * std::sin(end), head_y = -radius * std::cos(end);
        const int start_color = score >= 80 ? 0x25C7ED : score >= 60 ? 0xFF9646 : 0xF24D76;
        const int color = ip_accent(score);
        std::vector<std::uint8_t> pixels(std::size_t(w) * h * 4);
        for (unsigned y = 0; y < h; ++y) for (unsigned x = 0; x < w; ++x) {
            const float dx = x + .5f - w * .5f, dy = y + .5f - h * .5f;
            const float radial = std::abs(std::sqrt(dx * dx + dy * dy) - radius);
            if (radial > 2 * half + 1) continue;
            float angle = std::atan2(dx, -dy);
            if (angle < 0) angle += turn;
            const float head = std::hypot(dx - head_x, dy - head_y);
            const float tail = std::hypot(dx, dy + radius);
            const float dist = angle <= end ? radial : std::min(head, tail);
            const auto cover = [](float d) { return std::clamp(.5f - d, 0.f, 1.f); };
            const float track = .21f * cover(radial - half);
            const float arc = fraction > 0 ? cover(dist - half) : 0;
            const float point = fraction > 0 ? cover(head - half * .72f) : 0;
            const float t = angle <= end ? angle / std::max(end, .001f) : head < tail ? 1.f : 0.f;
            auto* p = pixels.data() + (std::size_t(y) * w + x) * 4;
            for (int c = 0; c < 3; ++c) {
                const int shift = 16 - c * 8;
                const float band = std::lerp(float(start_color >> shift & 255), float(color >> shift & 255), t);
                const float ink = std::lerp(band, 255.f, point);
                p[c] = std::uint8_t(std::lerp(255 * track, ink, arc) + .5f);
            }
            p[3] = std::uint8_t(255 * (track + arc * (1 - track)) + .5f);
        }
        return pixels;
    }
public:
    Image snapshot(float value, int score) {
        const float fraction = std::clamp(value / 100.f, 0.f, 1.f);
        if (!image || last != fraction || last_score != score) {
            auto paint = [fraction, score](unsigned w, unsigned h) { return draw(w, h, fraction, score); };
            if (image) image.replace_generated(128, 128, paint);
            else image = Image::generated(128, 128, paint);
            last = fraction;
            last_score = score;
        }
        return image;
    }
};
}
