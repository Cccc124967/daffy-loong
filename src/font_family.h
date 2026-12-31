#pragma once
#include <string>

namespace fc {
inline std::string font_family(const std::string& family) {
#ifdef __APPLE__
    // Let JMN choose the native UI font and its CJK fallbacks.
    if (family == "Segoe UI") return {};
    if (family == "Consolas") return "Menlo";
#endif
    return family;
}
} // namespace fc
