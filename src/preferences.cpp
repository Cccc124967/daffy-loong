#include "preferences.h"

#include "local_ini.h"
#ifdef __APPLE__
#import <AppKit/AppKit.h>
#else
#include <shellapi.h>
#endif
#include <algorithm>
#include <charconv>
#include <filesystem>
#include <format>

namespace fc {
namespace {

constexpr std::array log_style_keys{"center", "right", "side", "off"};
constexpr std::array language_keys{"system", "zh-CN", "en-US"};
constexpr std::array renderer_keys{"software", "vulkan", "metal"};
static_assert(renderer_keys.size() == int(Renderer::unknown));
constexpr std::string_view mac_renderer_policy = "metal_v1";
constexpr Renderer restore_renderer(Renderer stored, bool has_policy, bool mac) {
    if (mac && !has_policy) return Renderer::metal;
    if (!mac && stored == Renderer::metal) return Renderer::software;
    return stored;
}
static_assert(restore_renderer(Renderer::vulkan, false, true) == Renderer::metal);
static_assert(restore_renderer(Renderer::vulkan, true, true) == Renderer::vulkan);
static_assert(restore_renderer(Renderer::software, true, true) == Renderer::software);
static_assert(restore_renderer(Renderer::vulkan, false, false) == Renderer::vulkan);
static_assert(log_style_keys.size() == log_style_labels.size());
constexpr std::string_view core_update_policy = "managed_v1";

bool resolve_dark(Theme theme) {
    if (theme != Theme::system) return theme == Theme::dark;

#ifdef __APPLE__
    return [[NSUserDefaults.standardUserDefaults stringForKey:@"AppleInterfaceStyle"] isEqualToString:@"Dark"];
#else
    // Windows may use different colors for applications and the taskbar.
    DWORD light = 1, bytes = sizeof light;
    const auto result = RegGetValueW(HKEY_CURRENT_USER,
        L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",
        L"AppsUseLightTheme", RRF_RT_REG_DWORD, nullptr, &light, &bytes);
    return result == ERROR_SUCCESS && light == 0;
#endif
}

bool write_preferences(const Preferences& p) {
    return ini::write(ini::File::ui, std::format(
        "[ui]\ntheme={}\ntext_size={}\nanimations={}\ndaffy_loong={}\nrenderer={}\nclose_action={}\nlog_style={}\n"
        "auto_update={}\ncore_auto_update={}\ncore_update_policy={}\ntest_timeout_ms={}\nprotection_mode={}\n"
        "lan_join_notice={}\nlan_leave_notice={}\nlanguage={}\n{}",
        p.theme == Theme::system ? "system" : p.theme == Theme::dark ? "dark" : "light",
        p.size == 0 ? "small" : p.size == 1 ? "standard" : "large",
        p.animations, p.daffy_loong, renderer_keys[int(p.renderer)], p.close_to_tray ? "tray" : "exit",
        log_style_keys[int(p.log_style)], p.auto_update, p.core_auto_update, core_update_policy,
        p.test_timeout_ms, p.protection_mode == ProtectionMode::strict ? "strict" : "smart",
        p.lan_join_notice, p.lan_leave_notice, language_keys[int(p.language)],
        metal_available ? std::format("mac_renderer_policy={}\n", mac_renderer_policy) : std::string{}));
}

// Merge just this edit into the last valid file. Never overwrite an invalid file.
template<class T>
Preferences change(Preferences current, T Preferences::*field, T value, bool verify_disk = false) {
    if (current.*field == value && !verify_disk) return current;
    auto next = load_preferences();
    if (next.saved) {
        if (next.*field == value) return next;
        next.*field = value;
        if (write_preferences(next)) return next;
    }
    current.saved = false;
    return current;
}
} // namespace

int parse_test_timeout(std::string_view value) {
    if (value.empty() || value.size() > 5) return 0;
    int n = 0;
    const auto end = value.data() + value.size();
    const auto result = std::from_chars(value.data(), end, n);
    return result.ec == std::errc{} && result.ptr == end && n >= 1 && n <= 60000 ? n : 0;
}

Preferences load_preferences() {
    const Preferences invalid{.saved = false};
    auto fields = ini::read(ini::File::ui);
    if (!fields) return invalid;
    if (fields->empty()) return {};
    // Supply defaults for older files without rewriting them on load.
    fields->try_emplace("language", "system");
    const auto language = std::ranges::find(language_keys, fields->at("language"));
    if (language == language_keys.end()) return invalid;
    fields->try_emplace("close_action", "exit");
    fields->try_emplace("daffy_loong", "false");
    // Old macOS builds could not select Metal. Use it until the first save
    // records a choice from the three-option selector. Loading stays read-only.
    const auto mac_policy = fields->find("mac_renderer_policy");
    const bool has_mac_policy = mac_policy != fields->end();
    if (has_mac_policy) {
        if (mac_policy->second != mac_renderer_policy) return invalid;
        fields->erase(mac_policy);
    }
    fields->try_emplace("log_style", log_style_keys[int(Preferences{}.log_style)]);
    fields->try_emplace("auto_update", "false");
    fields->try_emplace("core_auto_update", "false");
    fields->try_emplace("test_timeout_ms", std::to_string(Preferences{}.test_timeout_ms));
    // An old preview switch is not permission to change the Windows firewall.
    // Accept legacy files without rewriting them or restoring an enabled state.
    if (const auto old = fields->find("leak_protection"); old != fields->end()) {
        if (old->second != "true" && old->second != "false") return invalid;
        fields->erase(old);
    }
    fields->try_emplace("protection_mode", "smart");
    fields->try_emplace("lan_join_notice", "true");
    fields->try_emplace("lan_leave_notice", "true");
    // Preview builds saved the switch without contacting a release server.
    // Validate the old value below, but require a fresh opt-in for downloads.
    const auto policy = fields->find("core_update_policy");
    const bool managed = policy != fields->end();
    if ((managed && policy->second != core_update_policy) ||
        fields->size() != (managed ? 15u : 14u)) return invalid;
    const auto& protection = (*fields)["protection_mode"];
    const auto& join = (*fields)["lan_join_notice"];
    const auto& leave = (*fields)["lan_leave_notice"];
    if ((protection != "smart" && protection != "strict") ||
        (join != "true" && join != "false") ||
        (leave != "true" && leave != "false")) return invalid;
    const int timeout = parse_test_timeout((*fields)["test_timeout_ms"]);
    if (!timeout) return invalid;

    const auto style = std::find(log_style_keys.begin(), log_style_keys.end(), (*fields)["log_style"]);
    if (style == log_style_keys.end()) return invalid;
    const auto& theme = (*fields)["theme"];
    const auto& size = (*fields)["text_size"];
    const auto& motion = (*fields)["animations"];
    const auto& daffy_loong = (*fields)["daffy_loong"];
    const auto requested = std::ranges::find(renderer_keys, (*fields)["renderer"]);
    if (requested == renderer_keys.end()) return invalid;
    // Reading a Mac preferences file elsewhere should not discard other settings.
    const auto renderer = static_cast<Renderer>(requested - renderer_keys.begin());
    const auto& action = (*fields)["close_action"];
    const auto& auto_update = (*fields)["auto_update"];
    const auto& core_auto_update = (*fields)["core_auto_update"];
    if ((theme != "dark" && theme != "light" && theme != "system") ||
        (size != "small" && size != "standard" && size != "large") ||
        (motion != "true" && motion != "false") ||
        (daffy_loong != "true" && daffy_loong != "false") ||
        (action != "exit" && action != "tray") ||
        (auto_update != "true" && auto_update != "false") ||
        (core_auto_update != "true" && core_auto_update != "false")) return invalid;
    const auto mode = theme == "system" ? Theme::system : theme == "dark" ? Theme::dark : Theme::light;
    return {.language = static_cast<Language>(language - language_keys.begin()),
            .theme = mode, .dark = resolve_dark(mode),
            .size = size == "small" ? 0 : size == "standard" ? 1 : 2,
            .animations = motion == "true", .daffy_loong = daffy_loong == "true",
            .renderer = restore_renderer(renderer, has_mac_policy, metal_available),
            .close_to_tray = action == "tray",
            .log_style = static_cast<LogStyle>(style - log_style_keys.begin()),
            .auto_update = auto_update == "true", .core_auto_update = managed && core_auto_update == "true",
            .test_timeout_ms = timeout,
            .protection_mode = protection == "strict" ? ProtectionMode::strict : ProtectionMode::smart,
            .lan_join_notice = join == "true", .lan_leave_notice = leave == "true"};
}

Preferences refresh_preferences(Preferences previous, const Preferences& file) {
    if (file.saved) return file;
    previous.saved = false;
    previous.dark = resolve_dark(previous.theme);
    previous.lang = resolve_language(previous.language);
    return previous;
}

Preferences set_language(Preferences current, Language language) {
    if (language < Language::system || language > Language::en) return current;
    auto next = change(current, &Preferences::language, language);
    next.lang = resolve_language(next.language);
    return next;
}
Preferences set_theme(Preferences current, Theme theme) {
    auto next = change(current, &Preferences::theme, theme);
    next.dark = resolve_dark(next.theme);
    return next;
}
Preferences set_size(Preferences current, int size) {
    if (size < 0 || size > 2) return current;
    return change(current, &Preferences::size, size);
}
Preferences set_animations(Preferences current, bool enabled) {
    return change(current, &Preferences::animations, enabled);
}
Preferences set_daffy_loong(Preferences current, bool enabled) {
    return change(current, &Preferences::daffy_loong, enabled);
}
Preferences set_log_style(Preferences current, LogStyle style) {
    if (style < LogStyle::center || style > LogStyle::off) return current;
    return change(current, &Preferences::log_style, style);
}
Preferences set_renderer(Preferences current, Renderer renderer) {
    if (!renderer_available(renderer)) return current;
    return change(current, &Preferences::renderer, renderer);
}
Preferences set_close_to_tray(Preferences current, bool enabled) {
    return change(current, &Preferences::close_to_tray, enabled);
}
Preferences set_auto_update(Preferences current, bool enabled) {
    return change(current, &Preferences::auto_update, enabled);
}
Preferences set_core_auto_update(Preferences current, bool enabled) {
    // A rollback must persist the opt-out even when the view is one poll behind.
    return change(current, &Preferences::core_auto_update, enabled, true);
}
Preferences set_test_timeout(Preferences current, int milliseconds) {
    if (milliseconds < 1 || milliseconds > 60000) return current;
    return change(current, &Preferences::test_timeout_ms, milliseconds);
}
Preferences set_protection_mode(Preferences current, ProtectionMode mode) {
    if (mode != ProtectionMode::smart && mode != ProtectionMode::strict) return current;
    return change(current, &Preferences::protection_mode, mode);
}
Preferences set_lan_join_notice(Preferences current, bool enabled) {
    return change(current, &Preferences::lan_join_notice, enabled);
}
Preferences set_lan_leave_notice(Preferences current, bool enabled) {
    return change(current, &Preferences::lan_leave_notice, enabled);
}

bool open_data_directory() noexcept try {
    const auto directory = ini::path(ini::File::ui).parent_path();
    if (directory.empty()) return false;
    std::filesystem::create_directories(directory);
    if (!std::filesystem::is_directory(directory)) return false;
#ifdef __APPLE__
    return [NSWorkspace.sharedWorkspace openURL:[NSURL fileURLWithPath:[NSString stringWithUTF8String:directory.c_str()]]];
#else
    const auto result = ShellExecuteW(nullptr, L"open", directory.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
    return reinterpret_cast<INT_PTR>(result) > 32;
#endif
} catch (...) {
    return false;
}

} // namespace fc
