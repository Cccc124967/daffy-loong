#pragma once
#include <include/ui_image_source.h>
#include <kit/saya_math/saya_color.hpp>
#include <ctime>
#include <string>
#include <string_view>

namespace fc {
enum class Glyph {
    logo, home, plane, server, pulse, sliders, panel, minus,
    maximize, close, swap, right, down, up, chip, connections,
    monitor, shield, globe, signal, check, copy, file, info,
    bars, flask, calendar, restore, gear, palette, type, reload,
    location, search, logs, pause, play, trash
};

saya::jmn::ImageSource icon(Glyph glyph);
// 4:3 flags by two-letter country/region code, with a globe for unknown codes.
bool has_flag(std::string_view code);
saya::jmn::ImageSource flag(std::string_view code);
saya::jmn::ImageSource landscape();
saya::jmn::ImageSource theme_landscape(bool dark);
int destination_key(int exit_index, std::time_t utc);
int ip_landscape(const std::string& code, const std::string& city, std::time_t utc);
saya::jmn::ImageSource node_landscape(int key);
saya::jmn::ImageSource node_sky(int key);
saya::jmn::ImageSource thumbnail();
saya::jmn::ImageSource sky();

inline saya::ColorF rgb(unsigned color, float opacity = 1.f) {
    return {((color >> 16) & 255) / 255.f, ((color >> 8) & 255) / 255.f,
            (color & 255) / 255.f, opacity};
}
} // namespace fc

