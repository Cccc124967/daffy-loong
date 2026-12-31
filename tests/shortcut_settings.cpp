#include "shortcut_settings.h"
#include "local_ini.h"
#include <iostream>
#include <map>
#include <stdexcept>

using namespace fc;
using saya::Key;
using saya::Modifiers;

#define CHECK(...) do { if (!(__VA_ARGS__)) throw std::runtime_error( \
    std::to_string(__LINE__) + ": " #__VA_ARGS__); } while (false)

// This host never registers anything with Windows. Tests affect only this
// private map even if a desktop instance is running in the same session.
struct OfflineHost final : ShortcutHost {
    struct Item { unsigned modifiers, key; };
    std::map<int, Item> keys;
    unsigned busy = 0;
    int acquired = 0;
    bool acquire(int token, unsigned mods, unsigned key) noexcept override {
        if (key == busy || keys.contains(token)) return false;
        ++acquired;
        return keys.emplace(token, Item{mods, key}).second;
    }
    void release(int token) noexcept override { keys.erase(token); }
    int token_for(unsigned key) const {
        for (const auto& [token, item] : keys) if (item.key == key) return token;
        return -1;
    }
};

int main() try {
    namespace fs = std::filesystem;
    const auto root = fs::temp_directory_path() /
        (L"fc-shortcuts-" + std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64()));
    CHECK(fs::create_directory(root));
    struct Cleanup {
        fs::path root;
        ~Cleanup() {
            std::error_code ec;
            fs::remove(root / "FuckingClash" / "shortcuts.ini", ec);
            fs::remove(root / "FuckingClash", ec);
            fs::remove(root, ec);
        }
    } cleanup{root};
    CHECK(SetEnvironmentVariableW(L"LOCALAPPDATA", root.c_str()));
    constexpr auto file = ini::File::shortcuts;
    CHECK(ini::path(file) == root / "FuckingClash" / "shortcuts.ini");
    constexpr auto ctrl = Modifiers::Control;
    constexpr auto shifted = Modifiers::Shift | ctrl;
    const auto defaults = load_shortcuts();
    CHECK(defaults == ShortcutBindings{} && !fs::exists(ini::path(file)));
    CHECK(defaults.keys[6].empty() && defaults.keys[7].empty());
    int last = -1;
    bind_shortcuts([&](int id) { last = id; });
    for (int i = 0; i < 6; ++i) {
        CHECK(dispatch_shortcut({Key(int(Key::Num1) + i), ctrl}));
        CHECK(last == i);
    }
    CHECK(dispatch_shortcut({Key::B, ctrl}) && last == 8);
    for (auto key : {Key::A, Key::C, Key::V, Key::X, Key::Y, Key::Z, Key::Escape, Key::Tab})
        CHECK(shortcut_chord(key, ctrl).empty());
    CHECK(!dispatch_shortcut({Key::Num1, ctrl, true}) && last == 8);
    CHECK(!dispatch_shortcut({Key::B, shifted}) && !dispatch_shortcut({Key::B}));
    CHECK(!dispatch_shortcut({Key::B, ctrl | Modifiers::Alt}));
    CHECK(!dispatch_shortcut({Key::B, ctrl | Modifiers::Super}));
    CHECK(shortcut_chord(Key::F12, Modifiers::None) == "F12");

    ShortcutDraft form;
    CHECK(!assign_shortcut(form.edited, 6, "").empty());
    CHECK(!assign_shortcut(form.edited, 6, "Ctrl + 2").empty() && form.edited == defaults);
    CHECK(assign_shortcut(form.edited, 6, shortcut_chord(Key::P, shifted)).empty());
    CHECK(assign_shortcut(form.edited, 7, "F12").empty());
    form.edited.keys[0].clear();
    CHECK(!dispatch_shortcut({Key::P, shifted}) && load_shortcuts() == defaults);
    CHECK(save_shortcuts(form.initial, form.edited).empty());
    CHECK(load_shortcuts() == form.edited);
    CHECK(!dispatch_shortcut({Key::Num1, ctrl}));
    CHECK(dispatch_shortcut({Key::P, shifted}) && last == 6);
    CHECK(dispatch_shortcut({Key::F12}) && last == 7);
    CHECK(!save_shortcuts(form.initial, defaults).empty()); // stale editor
    auto duplicate = form.edited;
    duplicate.keys[0] = duplicate.keys[1];
    CHECK(!save_shortcuts(form.edited, duplicate).empty());
    CHECK(load_shortcuts() == form.edited);
    CHECK(save_shortcuts(form.edited, defaults).empty());
    CHECK(!dispatch_shortcut({Key::F12}));

    OfflineHost backend;
    set_shortcut_host(&backend);
    CHECK(backend.keys.empty());
    const std::string legacy = "[shortcuts]\nhome=Ctrl + 1\nnodes=Ctrl + 2\ntraffic=Ctrl + 3\n"
                               "config=Ctrl + 4\nlogs=Ctrl + 5\nsettings=Ctrl + 6\nproxy=none\ntun=none\nsidebar=Ctrl + B\n";
    CHECK(ini::write(file, legacy));
    CHECK(load_shortcuts() == defaults);
    for (const auto* mask : {"bad", "00000000", "00000000x", "000000100", "0000000000"}) {
        CHECK(ini::write(file, legacy + "global=" + mask + "\n"));
        CHECK(!load_shortcuts().readable);
    }
    CHECK(ini::write(file, legacy));
    auto global = defaults;
    CHECK(!toggle_global_shortcut(global, 6).empty() && !global.global[6]);
    CHECK(assign_shortcut(global, 8, "F12").empty());
    CHECK(!toggle_global_shortcut(global, 8).empty() && !global.global[8]);
    CHECK(assign_shortcut(global, 8, "Ctrl + Shift + B").empty());
    CHECK(toggle_global_shortcut(global, 8).empty());
    CHECK(!assign_shortcut(global, 8, "Ctrl + F12").empty());
    CHECK(save_shortcuts(defaults, global).empty());
    CHECK(load_shortcuts() == global && backend.keys.size() == 1);
    const auto sidebar = backend.token_for('B');
    CHECK(sidebar > 0);
    constexpr unsigned mods = MOD_CONTROL | MOD_SHIFT;
    CHECK(backend.keys.at(sidebar).modifiers == (mods | MOD_NOREPEAT));
    CHECK(global_shortcut_action(sidebar, mods, 'B') == 8);
    CHECK(global_shortcut_action(sidebar, MOD_CONTROL, 'B') == -1);
    CHECK(global_shortcut_action(sidebar, mods, 'P') == -1);
    CHECK(global_shortcut_action(0, mods, 'B') == -1);
    CHECK(!dispatch_shortcut({Key::B, shifted})); // No double firing in the foreground.
    last = -1;
    std::string captured;
    bind_shortcut_recorder([&](std::string value) { captured = value; });
    dispatch_global_shortcut(8, true);
    CHECK(last == -1 && captured == "Ctrl + Shift + B");
    dispatch_global_shortcut(8, false);
    CHECK(last == 8);

    auto extra = global;
    CHECK(toggle_global_shortcut(extra, 0).empty());
    CHECK(assign_shortcut(extra, 1, "F9").empty());
    CHECK(toggle_global_shortcut(extra, 1).empty());
    backend.busy = VK_F9;
    const auto failure = save_shortcuts(global, extra);
    CHECK(failure.find("F9") != failure.npos && load_shortcuts() == global);
    CHECK(backend.keys.size() == 1 && backend.keys.contains(sidebar)); // Roll back Ctrl+1.
    backend.busy = 0;
    // Simulate a failed atomic replacement after reservations succeeded.
    auto tmp = ini::path(file);
    tmp += L".tmp." + std::to_wstring(GetCurrentProcessId());
    CHECK(fs::create_directory(tmp));
    const auto io_error = save_shortcuts(global, extra);
    CHECK(fs::remove(tmp));
    CHECK(!io_error.empty() && load_shortcuts() == global);
    CHECK(backend.keys.size() == 1 && backend.keys.contains(sidebar));
    CHECK(save_shortcuts(global, extra).empty() && backend.keys.size() == 3);
    CHECK(global_shortcut_action(backend.token_for('1'), MOD_CONTROL, '1') == 0);
    CHECK(global_shortcut_action(backend.token_for(VK_F9), 0, VK_F9) == 1);
    auto swapped = extra;
    std::swap(swapped.keys[0], swapped.keys[1]);
    const int acquired = backend.acquired;
    CHECK(save_shortcuts(extra, swapped).empty() && backend.acquired == acquired);
    CHECK(global_shortcut_action(backend.token_for(VK_F9), 0, VK_F9) == 0);

    // Shutdown, restart with a conflict and retry when the other owner leaves.
    set_shortcut_host(nullptr);
    CHECK(backend.keys.empty() && global_shortcut_action(sidebar, mods, 'B') == -1);
    backend.busy = VK_F9;
    set_shortcut_host(&backend);
    bind_shortcuts([&](int id) { last = id; });
    CHECK(global_shortcut_conflict().find("F9") != std::string::npos);
    CHECK(backend.keys.size() == 2 && load_shortcuts() == swapped);
    CHECK(dispatch_shortcut({Key::F9}) && last == 0);
    backend.busy = 0;
    reload_detail::apply_shortcuts(load_shortcuts());
    CHECK(global_shortcut_conflict().empty() && backend.keys.size() == 3);
    CHECK(!dispatch_shortcut({Key::F9}));
    CHECK(save_shortcuts(swapped, defaults).empty() && backend.keys.empty());
    CHECK(!ini::read(file)->contains("global")); // Local-only files keep their original format.
    CHECK(global_shortcut_action(sidebar, mods, 'B') == -1);
    CHECK(dispatch_shortcut({Key::B, ctrl}) && last == 8);
    set_shortcut_host(nullptr);

    CHECK(ini::write(file, "[shortcuts]\nhome=Ctrl + C\n"));
    const auto damaged = ini::read(file);
    CHECK(!load_shortcuts().readable && !save_shortcuts(defaults, form.edited).empty());
    CHECK(ini::read(file) == damaged);
    bind_shortcuts([&](int id) { last = id; });
    CHECK(!dispatch_shortcut({Key::Num1, ctrl}));
    std::cout << "Shortcut settings tests passed\n";
    return 0;
} catch (const std::exception& ex) {
    std::cerr << ex.what() << '\n';
    return 1;
}
