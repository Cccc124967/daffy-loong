#pragma once

#include <algorithm>
#include <atomic>
#include <format>
#include <iterator>
#include <string>
#include <string_view>
#ifdef _WIN32
#include <windows.h>
#elif defined(__APPLE__)
#include <CoreFoundation/CoreFoundation.h>
#endif

namespace fc {

enum class Language { system, zh, en };

#ifdef _WIN32
inline Language resolve_language(Language choice, LANGID ui = GetUserDefaultUILanguage()) {
    if (choice != Language::system) return choice;
    return PRIMARYLANGID(ui) == LANG_CHINESE ? Language::zh : Language::en;
}
#elif defined(__APPLE__)
inline Language resolve_language(Language choice) {
    if (choice != Language::system) return choice;
    const auto languages = CFLocaleCopyPreferredLanguages();
    if (!languages) return Language::en;
    bool zh = false;
    if (CFArrayGetCount(languages)) {
        const auto first = static_cast<CFStringRef>(CFArrayGetValueAtIndex(languages, 0));
        zh = CFStringHasPrefix(first, CFSTR("zh-")) || CFEqual(first, CFSTR("zh"));
    }
    CFRelease(languages);
    return zh ? Language::zh : Language::en;
}
#else
// The standalone profile validator also builds without the Windows desktop.
inline Language resolve_language(Language choice) {
    return choice == Language::system ? Language::en : choice;
}
#endif

namespace translations {
// JMN gets an explicit context. Native menus and background services read
// the last applied language, never a transient preference being validated.
inline std::atomic<Language> active{Language::zh};
struct Entry { std::string_view key, zh, en; };
inline constexpr Entry catalog[]{
#include <fc_locale_catalog.inc>
};
} // namespace translations

inline Language current_language() { return translations::active.load(std::memory_order_relaxed); }
inline void apply_language(Language lang) {
    translations::active.store(resolve_language(lang), std::memory_order_relaxed);
}

inline std::string tr(Language lang, std::string_view key) {
    using namespace translations;
    auto it = std::lower_bound(std::begin(catalog), std::end(catalog), key,
        [](const Entry& item, std::string_view k) { return item.key < k; });
    if (it == std::end(catalog) || it->key != key) return std::string(key);
    const bool zh = (lang == Language::system ? resolve_language(lang) : lang) == Language::zh;
#ifdef __APPLE__
    // Keep platform-only instructions accurate without altering the Windows
    // catalog or changing placeholders used by the shared views.
    static constexpr Entry mac[] = {
        {"appUpdate.disabled", "此版本暂不支持应用内更新", "In-app updates unavailable"},
        {"appUpdate.disabledHint", "macOS 版仅保存偏好，不会检查或下载桌面更新。", "This Mac build saves the preference only. It cannot check for or download app updates."},
        {"appUpdate.image", "发布包不是有效的 macOS 应用。", "The release is not a valid macOS application."},
        {"appUpdate.missing", "此版本缺少 macOS 应用包。", "This release is missing the macOS app bundle."},
        {"maintenance.disabled", "请在系统设置的登录项中允许启动", "Allow this app in System Settings → Login Items"},
        {"meter.device", "本机网卡", "Mac network"},
        {"meter.deviceHint", "本机以太网与 Wi-Fi 网卡流量，整机 TCP 连接数不可用", "Ethernet and Wi-Fi on this Mac · System TCP count unavailable"},
        {"meter.netDown", "网卡下行", "Mac down"},
        {"meter.netUp", "网卡上行", "Mac up"},
        {"settings.about.note", "首页和菜单栏的开关会更改系统代理设置或通过 TUN 调整系统路由。", "Home and menu bar controls change the system proxy or enable TUN routing."},
        {"settings.close.hint", "点击关闭窗口按钮时", "When the close button is clicked"},
        {"settings.close.short", "关闭窗口时", "On close"},
        {"settings.hook.python", "未找到 /usr/bin/python3", "Cannot find /usr/bin/python3."},
        {"settings.hook.types", "仅支持 .py、.sh 脚本和 .app 应用", "Choose a .py or .sh script or a .app application."},
        {"settings.lan.sent", "已显示测试横幅", "Test banner shown"},
        {"settings.lan.windows", "macOS 菜单栏通知", "macOS menu bar alerts"},
    };
    const auto match = std::lower_bound(std::begin(mac), std::end(mac), key,
        [](const Entry& item, std::string_view k) { return item.key < k; });
    if (match != std::end(mac) && match->key == key) return std::string(zh ? match->zh : match->en);
    std::string text(zh ? it->zh : it->en);
    if (const auto pos = text.find("Windows"); pos != text.npos) text.replace(pos, 7, "macOS");
    return text;
#else
    return std::string(zh ? it->zh : it->en);
#endif
}
inline std::string tr(std::string_view key) { return tr(current_language(), key); }

template<class... Args>
inline std::string tf(Language lang, std::string_view key, Args&&... args) {
    return std::vformat(tr(lang, key), std::make_format_args(args...));
}
template<class... Args>
inline std::string tf(std::string_view key, Args&&... args) {
    return tf(current_language(), key, args...);
}

#ifdef _WIN32
inline std::wstring trw(Language lang, std::string_view key) {
    const auto text = tr(lang, key);
    std::wstring wide(text.size(), L'\0');
    const int count = MultiByteToWideChar(CP_UTF8, 0, text.data(), int(text.size()), wide.data(), int(wide.size()));
    wide.resize(count);
    return wide;
}
inline std::wstring trw(std::string_view key) { return trw(current_language(), key); }
#endif

} // namespace fc
