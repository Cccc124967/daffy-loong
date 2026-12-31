#pragma once
#include "traffic_range.h"
#include "traffic_stats.h"

#include <include/ui_image_source.h>
#include <cmath>
#include <string>
#include <tuple>

namespace fc {
struct TrafficMetrics {
    static constexpr float top = 206;
    float gap, pad, session, info, below, ip_width, info_size;
    bool narrow;
    bool operator==(const TrafficMetrics&) const = default;
    float board_width() const { return info + gap + ip_width + 2 * pad; }
    float board_height() const { return top + gap + below; }

    TrafficMetrics(float width = 864, float height = 760, bool tight = false) {
        narrow = width < 760;
        gap = tight ? 11.f : 15.f;
        pad = narrow ? 13.f : 18.f;
        session = std::clamp(std::round(width * .30f), 206.f, 330.f);
        info = std::max(274.f, std::round(width * .405f));
        below = height - (tight ? 67 : 88) - top - gap;
        info_size = below < 350 ? 12.f : narrow || below < 410 ? 12.5f : 13.5f;
        ip_width = width - info - gap - 2 * pad;
    }
};

// Each mounted chart keeps its own last frame, even while two pages overlap.
class TrafficPlot {
    saya::jmn::ImageSource image;
    std::tuple<int, TrafficZoom, int, int, bool> last;
public:
    saya::jmn::ImageSource snapshot(int tick, TrafficZoom zoom, int width, int height, bool dark);
};
std::string download_speed(int tick);
std::string upload_speed(int tick);
std::string download_total(int tick);
std::string upload_total(int tick);
std::string traffic_total(int tick);
float download_share(int tick);
std::string speed_unit(int tick, bool download);
std::string total_unit(int tick, bool download);
int session_percent(int tick, bool download);
std::string connections(int tick);
std::string memory_mb(int tick);
std::string memory_tip(Language lang, int tick);
std::string traffic_source(Language lang, int tick);
std::string traffic_tip(Language lang, int tick);
std::string speed_axis(int tick, int minutes, bool middle);
bool using_core(int tick);
int elapsed_seconds();
int next_traffic_tick(int tick);
std::string uptime(int seconds, Language lang = current_language());
std::string format_traffic(std::uint64_t bytes);
Usage current_usage(int tick);
Usage reset_usage(int tick);
void flush_usage();
void start_traffic();
}
