#pragma once
#include "i18n.h"

#include <algorithm>
#include <array>
#include <cmath>
#include <format>
#include <string>

namespace fc {

inline constexpr std::array traffic_minutes{1, 5, 15, 30, 60};

inline std::string range_title(Language lang, int minutes) {
    return minutes == 60 ? tr(lang, "stat.range_hour") : tf(lang, "stat.range_min", minutes);
}

inline std::string time_label(Language lang, int minutes, int quarter) {
    const int seconds = minutes * 15 * (4 - quarter);
    if (seconds == 0) return tr(lang, "stat.now");
    if (seconds <= 60) return tf(lang, "stat.seconds", seconds);
    if (seconds % 60 == 0) return tf(lang, "stat.ago", range_title(lang, seconds / 60));
    return tf(lang, "stat.minutes_seconds", seconds / 60, seconds % 60);
}

inline std::string range_title(int minutes) { return range_title(current_language(), minutes); }
inline std::string time_label(int minutes, int quarter) { return time_label(current_language(), minutes, quarter); }

// One doubling occupies 32 DIP on the invisible JMN tween. The entire
// 1–60 minute span fits inside even the narrowest plot.
inline float zoom_width(int minutes) {
    return 1.f + 32.f * std::log2(float(minutes));
}

struct TrafficZoom {
    float seconds = 60;
    float step = 0;
    bool operator==(const TrafficZoom&) const = default;

    TrafficZoom advance(float width, int target_minutes) const {
        if (std::abs(width - zoom_width(target_minutes)) < .001f)
            return {target_minutes * 60.f};
        const float next = std::clamp(60.f * std::exp2((width - 1.f) / 32.f), 60.f, 3600.f);
        return {next, std::abs(next - seconds)};
    }
};

}
