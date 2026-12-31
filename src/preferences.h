#pragma once
#include "i18n.h"
#include "log_style.h"
#include "protection_mode.h"
#include <string>
#include <string_view>

namespace fc {

enum class Theme { dark, light, system };

// Stored settings are independent of JMN's ABI. The first three values
// also define the order of the renderer selector.
enum class Renderer { software, vulkan, metal, unknown };
#ifdef __APPLE__
inline constexpr bool metal_available = true;
#else
inline constexpr bool metal_available = false;
#endif
inline constexpr Renderer default_renderer = metal_available ? Renderer::metal : Renderer::software;
inline constexpr bool renderer_available(Renderer value) {
    return value == Renderer::software || value == Renderer::vulkan || (metal_available && value == Renderer::metal);
}

// Shared by the title bar and settings for this window only.
struct WindowOptions {
    bool compact_sidebar = false;
    bool pinned = false;
    bool operator==(const WindowOptions&) const = default;
};

struct Preferences {
    Language language = Language::system;
    Language lang = resolve_language(language);
    Theme theme = Theme::dark;
    bool dark = true; // Resolved palette. Only the theme choice is persisted.
    int size = 1; // 0 small, 1 standard, 2 large
    bool animations = true;
    bool daffy_loong = false;
    Renderer renderer = default_renderer;
    bool close_to_tray = false;
    LogStyle log_style = LogStyle::side;
    bool auto_update = false;
    bool core_auto_update = false;
    int test_timeout_ms = 5000;
    // Only the next mode is a preference. Activation belongs to the live host.
    ProtectionMode protection_mode = ProtectionMode::smart;
    bool lan_join_notice = true;
    bool lan_leave_notice = true;
    bool saved = true;
    bool operator==(const Preferences&) const = default;
};

Preferences load_preferences();
Preferences refresh_preferences(Preferences previous, const Preferences& file);

// Snapshot taken before JMN creates a window. Later changes affect the next launch.
inline const Preferences& initial_preferences() {
    static const auto state = load_preferences();
    return state;
}
inline Renderer using_renderer = Renderer::unknown;
inline std::string renderer_name(Language lang, Renderer value) {
    switch (value) {
    case Renderer::software: return tr(lang, "settings.about.renderCpu");
    case Renderer::vulkan: return "Vulkan";
    case Renderer::metal: return "Metal";
    default: return "—";
    }
}
inline bool renderer_pending(Renderer active, Renderer requested) {
    return active != requested && requested != initial_preferences().renderer;
}
inline std::string renderer_note(Renderer active, Renderer requested, Language lang = current_language()) {
    if (active == Renderer::unknown) return "—";
    const auto name = renderer_name(lang, active);
    if (requested == active) return tf(lang, "app.renderer_active", name);
    if (renderer_pending(active, requested))
        return tf(lang, "app.next_renderer", name, renderer_name(lang, requested));
    return tf(lang, "app.renderer_fallback", renderer_name(lang, requested), name);
}
Preferences set_language(Preferences current, Language language);
Preferences set_theme(Preferences current, Theme theme);
Preferences set_size(Preferences current, int size);
Preferences set_animations(Preferences current, bool enabled);
Preferences set_daffy_loong(Preferences current, bool enabled);
Preferences set_log_style(Preferences current, LogStyle style);
Preferences set_renderer(Preferences current, Renderer renderer);
Preferences set_close_to_tray(Preferences current, bool enabled);
Preferences set_auto_update(Preferences current, bool enabled);
Preferences set_core_auto_update(Preferences current, bool enabled);
int parse_test_timeout(std::string_view value);
Preferences set_test_timeout(Preferences current, int milliseconds);
Preferences set_protection_mode(Preferences current, ProtectionMode mode);
Preferences set_lan_join_notice(Preferences current, bool enabled);
Preferences set_lan_leave_notice(Preferences current, bool enabled);
bool open_data_directory() noexcept;

} // namespace fc
