#pragma once
#include "i18n.h"
#include <array>
#include <vector>

namespace fc {

enum class LogStyle { center, right, side, off };
inline constexpr std::array log_style_labels{"logs.style_center", "logs.style_right", "logs.style_side", "logs.style_off"};
inline std::string log_style_name(Language lang, int index) { return tr(lang, log_style_labels.at(index)); }
inline std::string log_style_name(Language lang, LogStyle style) { return log_style_name(lang, int(style)); }
inline std::vector<std::string> log_style_names(Language lang) {
    std::vector<std::string> result;
    for (auto key : log_style_labels) result.push_back(tr(lang, key));
    return result;
}

} // namespace fc
