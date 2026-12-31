#include "preferences.h"
#include "local_ini.h"
#include <stdexcept>
#include <utility>

using namespace fc;
namespace fs = std::filesystem;

#define CHECK(...) do { if (!(__VA_ARGS__)) throw std::runtime_error( \
    "log_preferences.cpp " + std::to_string(__LINE__) + ": " #__VA_ARGS__); } while (false)

void test_log_preferences() {
    wchar_t previous[32768]{};
    SetLastError(ERROR_SUCCESS);
    const auto size = GetEnvironmentVariableW(L"LOCALAPPDATA", previous, 32768);
    const auto error = GetLastError();
    CHECK(size < 32768 && (size || error == ERROR_SUCCESS || error == ERROR_ENVVAR_NOT_FOUND));
    const auto root = fs::temp_directory_path() /
        (L"fc-log-prefs-" + std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64()));
    CHECK(fs::create_directory(root));
    struct Cleanup {
        const fs::path& root;
        const wchar_t* previous;
        ~Cleanup() {
            SetEnvironmentVariableW(L"LOCALAPPDATA", previous);
            std::error_code ec;
            fs::remove(root / "FuckingClash" / "ui.ini", ec);
            fs::remove(root / "FuckingClash", ec);
            fs::remove(root, ec);
        }
    } cleanup{root, !size && error == ERROR_ENVVAR_NOT_FOUND ? nullptr : previous};
    CHECK(SetEnvironmentVariableW(L"LOCALAPPDATA", root.c_str()));

    constexpr auto ui = ini::File::ui;
    const auto defaults = load_preferences();
    CHECK(defaults.saved && defaults.log_style == LogStyle::side);
    CHECK(defaults.renderer == Renderer::software && !metal_available);
    CHECK(set_renderer(defaults, Renderer::metal) == defaults);
    CHECK(set_renderer(defaults, Renderer::unknown) == defaults);
    CHECK(defaults.language == Language::system && defaults.lang == resolve_language(Language::system));
    CHECK(resolve_language(Language::system, 0x0804) == Language::zh);
    CHECK(resolve_language(Language::system, 0x0404) == Language::zh);
    CHECK(resolve_language(Language::system, 0x0409) == Language::en);
    CHECK(resolve_language(Language::system, 0x0411) == Language::en);
    CHECK(resolve_language(Language::en, 0x0804) == Language::en);
    CHECK(resolve_language(Language::zh, 0x0409) == Language::zh);
    CHECK(!defaults.auto_update && !defaults.core_auto_update);
    CHECK(defaults.protection_mode == ProtectionMode::smart);
    CHECK(defaults.lan_join_notice && defaults.lan_leave_notice);
    const std::string legacy = "[ui]\ntheme=light\ntext_size=large\nanimations=true\nrenderer=software\n";
    CHECK(ini::write(ui, legacy));
    auto prefs = load_preferences();
    CHECK(prefs.saved && prefs.log_style == LogStyle::side && !prefs.close_to_tray);
    CHECK(!prefs.auto_update && !prefs.core_auto_update && prefs.protection_mode == ProtectionMode::smart);
    CHECK(prefs.lan_join_notice && prefs.lan_leave_notice);
    CHECK(!ini::read(ui).value().contains("lan_join_notice") && !ini::read(ui).value().contains("lan_leave_notice"));
    CHECK(prefs.language == Language::system && !ini::read(ui).value().contains("language"));
    CHECK(prefs.renderer == Renderer::software);
    const auto gpu = set_renderer(prefs, Renderer::vulkan);
    CHECK(gpu.saved && gpu.renderer == Renderer::vulkan && load_preferences() == gpu);
    CHECK(ini::read(ui)->at("renderer") == "vulkan" && !ini::read(ui)->contains("mac_renderer_policy"));
    CHECK(set_renderer(gpu, Renderer::metal) == gpu && load_preferences() == gpu);
    CHECK(set_renderer(gpu, Renderer::software) == prefs);
    const auto imported = legacy.substr(0, legacy.find("renderer=")) + "renderer=metal\nmac_renderer_policy=metal_v1\n";
    CHECK(ini::write(ui, imported));
    CHECK(load_preferences() == prefs && ini::read(ui)->at("renderer") == "metal");
    CHECK(ini::write(ui, legacy + "mac_renderer_policy=unknown\n"));
    CHECK(!load_preferences().saved);
    CHECK(ini::write(ui, legacy));
    for (const auto& [choice, code] : {std::pair{Language::en, "en-US"}, std::pair{Language::zh, "zh-CN"},
                                       std::pair{Language::system, "system"}}) {
        auto selected = set_language(prefs, choice);
        CHECK(selected.saved && selected.language == choice && selected.lang == resolve_language(choice));
        CHECK(load_preferences() == selected && ini::read(ui).value().at("language") == code);
        const auto resized = set_size(prefs, 0);
        CHECK(resized.language == choice && resized == load_preferences());
        prefs = set_size(resized, 2);
        CHECK(prefs == selected && prefs == load_preferences());
    }
    CHECK(ini::write(ui, legacy + "close_action=tray\n"));
    prefs = load_preferences();
    CHECK(prefs.saved && prefs.log_style == LogStyle::side && prefs.close_to_tray);
    CHECK(!ini::read(ui).value().contains("log_style"));

    constexpr std::pair<LogStyle, const char*> modes[] = {
        {LogStyle::center, "center"}, {LogStyle::right, "right"},
        {LogStyle::off, "off"}, {LogStyle::side, "side"}};
    for (const auto& [style, name] : modes) {
        prefs = set_log_style(prefs, style);
        CHECK(prefs.saved && prefs.log_style == style && prefs.animations);
        CHECK(load_preferences() == prefs && ini::read(ui).value().at("log_style") == name);
    }
    // A stale view editing the log style must preserve a newer global animation setting.
    CHECK(set_animations(prefs, false).saved);
    prefs = set_log_style(prefs, LogStyle::right);
    CHECK(prefs.saved && !prefs.animations && prefs.log_style == LogStyle::right);
    CHECK(!prefs.dark && prefs.size == 2 && prefs.close_to_tray && load_preferences() == prefs);
    prefs = set_animations(prefs, true);
    CHECK(prefs.saved && prefs.animations && load_preferences().log_style == LogStyle::right);

    // A pre-update ui.ini stays untouched until an explicit preference change.
    const auto prior = legacy + "close_action=tray\nlog_style=right\n";
    CHECK(ini::write(ui, prior));
    CHECK(load_preferences() == prefs && !prefs.auto_update && !prefs.core_auto_update);
    CHECK(!ini::read(ui).value().contains("auto_update"));
    auto expected = prefs;
    expected.auto_update = true;
    CHECK(set_auto_update(prefs, true) == expected);
    CHECK(load_preferences() == expected && ini::read(ui).value().at("auto_update") == "true");
    // Files containing only the app update preference must leave mihomo updates off.
    CHECK(ini::write(ui, prior + "auto_update=true\n"));
    CHECK(load_preferences() == expected && !ini::read(ui).value().contains("core_auto_update"));
    CHECK(ini::write(ui, prior + "auto_update=true\ncore_update_policy=managed_v1\n"));
    CHECK(load_preferences() == expected);

    // A preview switch never opted the user into downloads. Reading it is
    // non-mutating, and an unrelated edit migrates it as disabled.
    const auto preview = prior + "auto_update=true\ncore_auto_update=true\n";
    CHECK(ini::write(ui, preview));
    const auto original = ini::read(ui);
    CHECK(load_preferences() == expected && ini::read(ui) == original);
    const auto migrated = set_size(expected, 0);
    CHECK(migrated.saved && migrated.auto_update && !migrated.core_auto_update && migrated.size == 0);
    CHECK(load_preferences() == migrated);
    CHECK(ini::read(ui).value().at("core_update_policy") == "managed_v1");
    CHECK(ini::read(ui).value().at("core_auto_update") == "false");

    // Explicitly enabling from an unmigrated preview writes both fields.
    CHECK(ini::write(ui, preview));
    const auto both = set_core_auto_update(prefs, true); // Stale view must preserve the app preference.
    CHECK(both.saved && both.auto_update && both.core_auto_update && load_preferences() == both);
    CHECK(ini::read(ui).value().at("core_update_policy") == "managed_v1");
    CHECK(ini::read(ui).value().at("core_auto_update") == "true");
    const auto opt_out = set_core_auto_update(expected, false);
    CHECK(opt_out.saved && opt_out == expected && load_preferences() == expected);
    CHECK(set_core_auto_update(opt_out, true) == both);
    prefs = set_size(prefs, 1);
    CHECK(prefs.auto_update && prefs.core_auto_update && prefs.size == 1 && load_preferences() == prefs);
    prefs = set_auto_update(prefs, false);
    CHECK(prefs.saved && !prefs.auto_update && prefs.core_auto_update && load_preferences() == prefs);
    CHECK(ini::read(ui).value().at("auto_update") == "false");
    prefs = set_core_auto_update(prefs, false);
    CHECK(prefs.saved && !prefs.auto_update && !prefs.core_auto_update && load_preferences() == prefs);
    CHECK(ini::read(ui).value().at("core_auto_update") == "false");
    CHECK(ini::read(ui).value().at("core_update_policy") == "managed_v1");

    CHECK(prefs.test_timeout_ms == 5000);
    for (int limit : {1, 60000, 2500}) {
        prefs = set_test_timeout(prefs, limit);
        CHECK(prefs.saved && prefs.test_timeout_ms == limit && load_preferences() == prefs);
        CHECK(ini::read(ui).value().at("test_timeout_ms") == std::to_string(limit));
    }
    CHECK(set_test_timeout(prefs, 60001) == prefs && set_test_timeout(prefs, 0) == prefs);
    // Upgrading or reloading a preview opt-in can never arm real protection.
    CHECK(ini::write(ui, prior));
    const auto no_preview = load_preferences();
    CHECK(ini::write(ui, prior + "leak_protection=true\n"));
    prefs = load_preferences();
    CHECK(prefs.saved && prefs == no_preview && prefs.protection_mode == ProtectionMode::smart);
    CHECK(ini::read(ui)->at("leak_protection") == "true" && !ini::read(ui)->contains("protection_mode"));
    CHECK(ini::write(ui, prior + "leak_protection=true\nprotection_mode=strict\n"));
    const auto from_file = refresh_preferences(prefs, load_preferences());
    CHECK(from_file.saved && from_file.protection_mode == ProtectionMode::strict);
    CHECK(ini::write(ui, prior + "leak_protection=true\n"));
    const auto strict_mode = set_protection_mode(prefs, ProtectionMode::strict);
    CHECK(strict_mode.saved && strict_mode == from_file && strict_mode.protection_mode == ProtectionMode::strict);
    CHECK(strict_mode == load_preferences() && ini::read(ui)->at("protection_mode") == "strict");
    CHECK(!ini::read(ui)->contains("leak_protection"));
    CHECK(set_test_timeout(prefs, 800).protection_mode == ProtectionMode::strict);
    prefs = set_protection_mode(strict_mode, ProtectionMode::smart);
    CHECK(prefs.saved && prefs.test_timeout_ms == 800 && prefs == load_preferences());
    CHECK(prefs.protection_mode == ProtectionMode::smart && ini::read(ui)->at("protection_mode") == "smart");
    CHECK(set_protection_mode(prefs, static_cast<ProtectionMode>(9)) == prefs);
    // Changing the other notification from a stale view must preserve the first edit.
    const auto leave_only = set_lan_join_notice(prefs, false);
    CHECK(leave_only.saved && !leave_only.lan_join_notice && leave_only.lan_leave_notice && load_preferences() == leave_only);
    const auto silent = set_lan_leave_notice(prefs, false);
    CHECK(silent.saved && !silent.lan_join_notice && !silent.lan_leave_notice && load_preferences() == silent);
    const auto join_only = set_lan_join_notice(silent, true);
    CHECK(join_only.saved && join_only.lan_join_notice && !join_only.lan_leave_notice && load_preferences() == join_only);
    CHECK(set_lan_leave_notice(join_only, true) == prefs && load_preferences() == prefs);
    CHECK(ini::write(ui, prior + "lan_leave_notice=false\n"));
    const auto partial = load_preferences();
    CHECK(partial.saved && partial.lan_join_notice && !partial.lan_leave_notice);
    CHECK(!ini::read(ui).value().contains("lan_join_notice"));
    for (const auto* s : {"", "-1", "0", "1.1", "100ms", "60001", "1234567890123"})
        CHECK(!parse_test_timeout(s));

    for (const auto* field : {"language=zz-ZZ\n", "auto_update=invalid\n", "auto_update=true\ncore_auto_update=invalid\n",
                              "core_update_policy=managed_v1\ncore_auto_update=invalid\n",
                              "core_update_policy=managed_v2\ncore_auto_update=true\n",
                              "core_update_policy=unknown\n", "daffy_loong=on\n",
                              "test_timeout_ms=60001\n", "test_timeout_ms=oops\n", "leak_protection=maybe\n",
                              "protection_mode=unknown\n", "lan_join_notice=on\n", "lan_leave_notice=0\n"}) {
        CHECK(ini::write(ui, prior + field));
        const auto invalid = ini::read(ui);
        CHECK(!load_preferences().saved);
        CHECK(!set_language(prefs, Language::en).saved && ini::read(ui) == invalid);
        CHECK(!set_daffy_loong(prefs, true).saved && ini::read(ui) == invalid);
        CHECK(!set_auto_update(prefs, true).saved && ini::read(ui) == invalid);
        CHECK(!set_core_auto_update(prefs, true).saved && ini::read(ui) == invalid);
        CHECK(!set_test_timeout(prefs, 100).saved && ini::read(ui) == invalid);
        CHECK(!set_protection_mode(prefs, ProtectionMode::strict).saved && ini::read(ui) == invalid);
        CHECK(!set_lan_join_notice(prefs, false).saved && ini::read(ui) == invalid);
        CHECK(!set_lan_leave_notice(prefs, false).saved && ini::read(ui) == invalid);
    }

    CHECK(ini::write(ui, legacy + "log_style=unknown\n"));
    CHECK(!load_preferences().saved);
    const auto failed = set_log_style(prefs, LogStyle::off);
    CHECK(!failed.saved && failed.log_style == prefs.log_style);
    CHECK(ini::read(ui).value().at("log_style") == "unknown");
}
