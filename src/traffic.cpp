#include "traffic.h"
#include "traffic_live.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <format>
#include <vector>

namespace fc {
namespace {
using Bytes = std::vector<std::uint8_t>;
using Rgb = std::array<int, 3>;

struct PlotColors {
    Rgb download, upload, grid, background;
    float fill;
};
constexpr PlotColors night{{88, 150, 255}, {57, 215, 178}, {168, 197, 236}, {24, 31, 45}, .245f};
constexpr PlotColors day{{35, 103, 217}, {0, 137, 112}, {86, 103, 130}, {255, 255, 255}, .18f};

// Compose into JMN's premultiplied RGBA8 buffer.
void over(std::uint8_t* pixel, Rgb rgb, float alpha) {
    for (int c = 0; c < 3; ++c)
        pixel[c] = std::uint8_t(pixel[c] + (rgb[c] - pixel[c]) * alpha + .5f);
    pixel[3] = std::uint8_t(pixel[3] + (255 - pixel[3]) * alpha + .5f);
}

double chart_ceiling(const StreamMeter& data, double seconds) {
    double peak = 1000;
    for (auto it = data.series.rbegin(); it != data.series.rend(); ++it) {
        peak = std::max({peak, it->down, it->up});
        if (it->seconds <= data.series.back().seconds - seconds) break;
    }
    const double step = std::pow(10., std::floor(std::log10(peak)));
    return step * (peak <= step ? 1. : peak <= 2 * step ? 2. : peak <= 5 * step ? 5. : 10.);
}

Bytes raster(int width, int height, float scale, const TrafficFrame& frame, TrafficZoom zoom, const PlotColors& colors) {
    if (width < 2 || height < 2) return {};
    Bytes rgba(std::size_t(width) * height * 4, 0);
    auto pixel = [&](int x, int y) { return &rgba[(std::size_t(y) * width + x) * 4]; };
    // The series ends at the "now" tick. Leave room for the marker halo.
    const int end = (std::max)(1, width - int(std::ceil(6 * scale)) - 1);
    constexpr int intervals = 2;
    const int dash = (std::max)(1, int(std::round(4 * scale)));
    for (int i = 0; i < intervals; ++i) {
        const int y = i * (height - 1) / intervals;
        for (int x = 1; x <= end; ++x)
            if (x / dash % 2 == 0) over(pixel(x, y), colors.grid, .20f);
    }
    for (int i = 1; i <= 4; ++i) {
        const int x = i * end / 4;
        for (int y = 0; y < height - 1; ++y)
            if (y / dash % 2 == 0) over(pixel(x, y), colors.grid, .20f);
    }
    for (int i = 0; i < int(std::ceil(scale)); ++i) {
        const float opacity = .42f * (std::min)(1.f, scale - i);
        if (i <= end) for (int y = 0; y < height; ++y) over(pixel(i, y), colors.grid, opacity);
        if (i < height) for (int x = 0; x <= end; ++x) over(pixel(x, height - 1 - i), colors.grid, opacity);
    }

    const auto& points = frame.stream.series;
    if (points.empty()) return rgba;
    const double period = zoom.seconds;
    const double ceiling = chart_ceiling(frame.stream, period);
    const double span = period / end;
    const float radius = scale + .5f;
    const int pad = int(std::ceil(radius));
    std::vector<float> stroke(std::size_t(width) * height);
    auto plot = [&](double RatePoint::*field, Rgb color) {
        std::fill(stroke.begin(), stroke.end(), 0.f);
        float previous = static_cast<float>(height - 1);
        auto next = points.begin();
        for (int x = 0; x <= end; ++x) {
            const double t = points.back().seconds - (end - x) * span;
            double peak = 0;
            while (next != points.end() && next->seconds < t) {
                if (next->seconds >= t - span) peak = std::max(peak, (*next).*field);
                ++next;
            }
            // Interpolate short spans, keep brief peaks when several readings
            // fall within one pixel, and preserve the actual last sample.
            double rate = 0;
            if (next != points.end() && next->seconds == t) rate = (*next).*field;
            else if (next != points.begin() && next != points.end()) {
                const auto& a = *std::prev(next);
                rate = std::lerp(a.*field, (*next).*field, (t - a.seconds) / (next->seconds - a.seconds));
            }
            const double value = (x == end || span <= 1 ? rate : std::max(rate, peak)) / ceiling;
            float top = float((1 - std::clamp(value, 0., 1.)) * (height - 1));
            for (int y = int(top) + 1; y < height; ++y) {
                float fade = (height - y) / (height - top);
                over(pixel(x, y), color, colors.fill * fade * fade);
            }
            if (x > 0) {
                // Distance to the segment gives the same stroke weight on steep slopes.
                float dy = top - previous;
                int y0 = (std::max)(0, int((std::min)(top, previous)) - pad);
                int y1 = (std::min)(height - 1, int((std::max)(top, previous)) + pad);
                for (int y = y0; y <= y1; ++y) {
                    for (int i = (std::max)(0, x - pad); i <= (std::min)(width - 1, x + pad); ++i) {
                        float dx = float(i - x + 1), py = y - previous;
                        float t = std::clamp((dx + py * dy) / (1 + dy * dy), 0.f, 1.f);
                        dx -= t;
                        py -= t * dy;
                        float& coverage = stroke[std::size_t(y) * width + i];
                        coverage = (std::max)(coverage, radius - std::sqrt(dx * dx + py * py));
                    }
                }
            }
            previous = top;
        }
        for (std::size_t i = 0; i < stroke.size(); ++i)
            if (stroke[i] > 0) over(&rgba[i * 4], color, (std::min)(stroke[i], 1.f));

        int halo = int(std::ceil(6 * scale + .5f));
        for (int y = (std::max)(0, int(previous) - halo); y <= int(previous) + halo && y < height; ++y) {
            for (int x = (std::max)(0, end - halo); x < width; ++x) {
                float d = std::hypot(float(x - end), y - previous);
                auto disc = [&](float r) { return std::clamp(r * scale + .5f - d, 0.f, 1.f); };
                over(pixel(x, y), color, .2f * disc(6));
                over(pixel(x, y), colors.background, disc(4));
                over(pixel(x, y), color, disc(2.8f));
            }
        }
    };
    plot(&RatePoint::down, colors.download);
    plot(&RatePoint::up, colors.upload);
    return rgba;
}
}

saya::jmn::ImageSource TrafficPlot::snapshot(int tick, TrafficZoom zoom, int width, int height, bool dark) {
    if (width < 2 || height < 2) return {};
    auto key = std::tuple{tick, zoom, width, height, dark};
    if (!image || key != last) {
        auto draw = [=, frame = traffic_frame()](std::uint32_t w, std::uint32_t h) {
            return raster(int(w), int(h), std::clamp(float(w) / width, .5f, 4.f), frame, zoom, dark ? night : day);
        };
        if (image) image.replace_generated(width, height, draw);
        else image = saya::jmn::ImageSource::generated(width, height, draw);
        last = key;
    }
    return image;
}

namespace {
struct Quantity { std::string value, unit; };
Quantity quantity(double value, bool speed = false) {
    constexpr const char* units[]{"B", "KB", "MB", "GB", "TB", "PB", "EB"};
    std::size_t i = 0;
    while (value >= 999.5 && i + 1 < std::size(units)) { value /= 1000; ++i; }
    return {std::format("{:.{}f}", value, i == 0 || value >= 100 ? 0 : value >= 10 ? 1 : 2),
            std::string(units[i]) + (speed ? "/s" : "")};
}
Quantity speed(bool down) {
    const auto& stream = traffic_frame().stream;
    if (!stream.available || stream.series.empty()) return {"—", ""};
    return quantity(down ? stream.series.back().down : stream.series.back().up, true);
}
Quantity total(bool down) {
    auto data = traffic_frame().stream.session;
    return quantity(double(down ? data.down : data.up));
}
}

std::string download_speed(int) { return speed(true).value; }
std::string upload_speed(int) { return speed(false).value; }
std::string speed_unit(int, bool down) { return speed(down).unit; }
std::string download_total(int) { return total(true).value; }
std::string upload_total(int) { return total(false).value; }
std::string total_unit(int, bool down) { return total(down).unit; }
std::string traffic_total(int) {
    const auto& v = traffic_frame().stream.session;
    return format_traffic(add_bytes(v.down, v.up));
}
float download_share(int) {
    const auto& v = traffic_frame().stream.session;
    const double total = double(v.down) + double(v.up);
    return total ? float(v.down / total) : 0.f;
}
int session_percent(int tick, bool down) {
    const auto& v = traffic_frame().stream.session;
    if (!v.down && !v.up) return 0;
    const int p = int(std::round(download_share(tick) * 100));
    return down ? p : 100 - p;
}
std::string speed_axis(int, int minutes, bool middle) {
    auto n = chart_ceiling(traffic_frame().stream, minutes * 60.) / (middle ? 2. : 1.);
    const char* suffix = "";
    for (auto unit : {"K", "M", "G", "T", "P", "E"}) {
        if (n < 1000.) break;
        n /= 1000.;
        suffix = unit;
    }
    return std::format("{:g}{}", n, suffix);
}

std::string uptime(int seconds, Language lang) {
    auto clock = std::format("{:02}:{:02}:{:02}", seconds / 3600 % 24, seconds / 60 % 60, seconds % 60);
    return seconds < 86400 ? clock : tf(lang, "stat.days", seconds / 86400, clock);
}

std::string format_traffic(std::uint64_t bytes) {
    auto q = quantity(double(bytes));
    return q.value + " " + q.unit;
}
} // namespace fc
