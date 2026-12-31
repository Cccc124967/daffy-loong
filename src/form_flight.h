#pragma once

#include "node_view.h"

namespace fc {

// Window-relative DIP offsets for the modal's three layers. The animated
// surface width supplies the easing. Interpolate both axes with the same
// progress so the launcher and title retrace straight lines on dismissal.
struct FormFlight {
    static constexpr float icon = 38.f, launch_width = 78.f, width = 480.f, pad = 22.f;
    float x{}, y{}, surface_y{}, height{}, header_x{}, header_y{};
    float title_x{}, title_y{}, title_scale{}, progress{}, body{}, tile_alpha{1.f};
    bool operator==(const FormFlight&) const = default;

    FormFlight() = default;
    FormFlight(float w, float h, const NodeMetrics& metrics, bool local, bool empty,
               float extent, float measured_height, float font_scale) {
        const bool tight = h < 690;
        const float tab_height = metrics.height - (tight ? 34.f : 40.f);
        const float gap = tight ? 4.f : 6.f;
        // The tools row ends at the page gutter plus the card's inner pad.
        const float source_x = empty
            ? w - 24.f - (metrics.info + metrics.gap + metrics.tools) * .5f
            : w - 32.f - (metrics.tools - 16.f) * (local ? 1.f / 6.f : .5f);
        const float row_center = empty
            ? h - (tight ? 13.f : 22.f) - metrics.pane * .5f + 53.f * .5f + (56 + 24 + 12 * 2) * .5f
            : (tight ? 54.f : 66.f) + tab_height * .5f;
        const float source_y = row_center - (20.f + gap) * .5f;
        const float t = std::clamp((extent - launch_width) / (width - launch_width), 0.f, 1.f);
        const float u = 1.f - t;
        progress = t;
        x = u * (source_x - w * .5f);
        y = u * (source_y - h * .5f);
        // Start with room for the caption, shielding it from neighboring
        // labels while crossing the toolbar in either direction.
        surface_y = y + u * (row_center - source_y);
        height = u * 74.f + t * measured_height;
        // Keep the icon unscaled as the card expands from behind it.
        header_x = x + u * (width * .5f - pad - icon * .5f);
        header_y = y + u * (measured_height * .5f - pad - icon * .5f);
        title_x = -(icon * .5f + 11.f + 2.f * 17.f * font_scale) * u;
        title_y = (icon * .5f + gap + 10.f) * u;
        title_scale = t + u * ((!empty && metrics.tools < 232.f) ? 12.5f : 13.f) / 17.f;
        // The straight caption path crosses the tile's lower right corner.
        // Fade only the tile there, keeping the glyph fully visible.
        tile_alpha = 1.f - smooth(.08f, .32f, t) + smooth(.76f, .96f, t);
        body = smooth(.57f, .96f, t);
    }

private:
    static float smooth(float start, float end, float t) {
        const float p = std::clamp((t - start) / (end - start), 0.f, 1.f);
        return p * p * (3.f - 2.f * p);
    }
};

} // namespace fc
