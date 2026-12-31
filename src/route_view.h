#pragma once

#include "local_ini.h"
#include <array>

namespace fc {

// The presentation preference is independent of the selected route and its YAML.
inline constexpr std::array<std::string_view, 3> route_views{"large", "small", "list"};

inline std::optional<int> read_route_view() {
    const auto fields = ini::read(ini::File::route_view);
    if (!fields || fields->size() > 1) return std::nullopt;
    if (fields->empty()) return 0;
    const auto mode = fields->find("layout");
    if (mode == fields->end()) return std::nullopt;
    for (int i = 0; i < int(route_views.size()); ++i)
        if (mode->second == route_views[i]) return i;
    return std::nullopt;
}

inline int load_route_view() {
    return read_route_view().value_or(0);
}

inline bool save_route_view(int mode) {
    if (mode < 0 || mode >= int(route_views.size()) || !read_route_view()) return false;
    return ini::write(ini::File::route_view, "[route-view]\nlayout=" + std::string(route_views[mode]) + "\n");
}

} // namespace fc
