#include "shortcut_settings.h"
#include "local_ini.h"
#include <algorithm>
#include <map>
#include <set>
#include <utility>

namespace fc {
namespace {
using saya::Key;
using saya::Modifiers;
#ifdef __APPLE__
// ShortcutHost uses the same logical key codes on both platforms. Only the
// native registration step translates them to the Carbon key map.
constexpr unsigned MOD_CONTROL = 2, MOD_SHIFT = 4, MOD_NOREPEAT = 0x4000;
constexpr unsigned VK_F1 = 0x70;
#endif
constexpr bool reserved_global_key(unsigned key) {
#ifdef __APPLE__
    (void)key;
    return false;
#else
    return key == VK_F12;
#endif
}
constexpr auto file = ini::File::shortcuts;
constexpr const char* fields[] = {
    "home", "nodes", "traffic", "config", "logs", "settings", "proxy", "tun", "sidebar"};
constexpr const char* actions[] = {
    "nav.home", "nav.nodes", "nav.traffic", "nav.config", "nav.logs", "nav.preferences",
    "settings.shortcut.system", "settings.shortcut.tun", "settings.shortcut.sidebar"};
static_assert(std::size(fields) == std::size(actions) && std::size(fields) == ShortcutBindings{}.keys.size());
ShortcutBindings active;
std::function<void(int)> run;
std::function<void(std::string)> recorder;
ShortcutHost* host = nullptr;
using Registrations = std::array<int, std::size(fields)>;
Registrations installed{};

// Keep a stable, application-owned Win32 ID per chord, independent of which
// action it is assigned to. This also permits swapping two bindings in place.
struct NativeChord {
    unsigned modifiers = 0;
    unsigned key = 0;
    int token() const { return int(0x4800u | (modifiers << 8) | key); }
};

NativeChord native_chord(const std::string& chord) {
    static const auto allowed = [] {
        std::map<std::string, NativeChord> choices;
        for (const auto mods : {Modifiers::None, Modifiers::Shift, Modifiers::Control,
                                Modifiers::Control | Modifiers::Shift}) {
            const unsigned flags = (saya::any(mods, Modifiers::Control) ? MOD_CONTROL : 0) |
                                   (saya::any(mods, Modifiers::Shift) ? MOD_SHIFT : 0);
            for (int key = int(Key::A); key <= int(Key::F12); ++key) {
                auto text = shortcut_chord(Key(key), mods);
                if (text.empty()) continue;
                const unsigned vk = key >= int(Key::F1) ? VK_F1 + key - int(Key::F1) :
                                    key >= int(Key::Num0) ? '0' + key - int(Key::Num0) :
                                    'A' + key - int(Key::A);
                choices.emplace(std::move(text), NativeChord{flags, vk});
            }
        }
        return choices;
    }();
    const auto found = allowed.find(chord);
    return found == allowed.end() ? NativeChord{} : found->second;
}

bool valid(const ShortcutBindings& bindings) {
    std::set<std::string> seen;
    for (size_t i = 0; i < bindings.keys.size(); ++i) {
        const auto& key = bindings.keys[i];
        if (key.empty() && !bindings.global[i]) continue;
        const auto native = native_chord(key);
        if (!native.key || (bindings.global[i] && reserved_global_key(native.key)) || !seen.insert(key).second)
            return false;
    }
    return bindings.readable;
}

void release_except(const Registrations& before, const Registrations& keep) noexcept {
    if (!host) return;
    for (int token : before)
        if (token && std::ranges::find(keep, token) == keep.end()) host->release(token);
}

// Reserve additions before writing. On a conflict or a disk error the
// destructor releases only additions and leaves every old binding intact.
struct RegistrationChange {
    Registrations next{};
    int conflict = -1;
    explicit RegistrationChange(const ShortcutBindings& bindings) {
        if (!bindings.readable) return;
        for (size_t i = 0; i < next.size(); ++i) {
            if (!bindings.global[i]) continue;
            const auto native = native_chord(bindings.keys[i]);
            const auto token = native.token();
            if (std::ranges::find(installed, token) != installed.end() ||
                (host && host->acquire(token, native.modifiers | MOD_NOREPEAT, native.key)))
                next[i] = token;
            else if (conflict < 0) conflict = int(i);
        }
    }
    ~RegistrationChange() { release_except(next, installed); }
    void commit() const noexcept {
        release_except(installed, next);
        installed = next;
    }
};
} // namespace

std::string shortcut_action(int id, Language lang) { return tr(lang, actions[id]); }

std::string shortcut_chord(Key key, Modifiers modifiers) {
    if (saya::any(modifiers, Modifiers::Alt | Modifiers::Super)) return {};
    const bool ctrl = saya::any(modifiers, Modifiers::Control);
    const bool shift = saya::any(modifiers, Modifiers::Shift);
    std::string chord;
    if (ctrl) chord += "Ctrl + ";
    if (shift) chord += "Shift + ";
    if (key >= Key::F1 && key <= Key::F12)
        return chord + "F" + std::to_string(int(key) - int(Key::F1) + 1);
    if (!ctrl) return {};
    if (key >= Key::Num0 && key <= Key::Num9) return chord + char('0' + int(key) - int(Key::Num0));
    if (key < Key::A || key > Key::Z) return {};
    const char letter = char('A' + int(key) - int(Key::A));
    if (!shift && std::string_view("ACVXYZ").find(letter) != std::string_view::npos) return {};
    return chord + letter;
}

std::string assign_shortcut(ShortcutBindings& draft, int id, const std::string& chord) {
    const auto native = native_chord(chord);
    if (!native.key) return tr("settings.shortcut.invalid");
    if (draft.global[id] && reserved_global_key(native.key)) return tr("settings.shortcut.reserved");
    for (int i = 0; i < int(draft.keys.size()); ++i)
        if (i != id && draft.keys[i] == chord) return tf("settings.shortcut.conflict", chord, shortcut_action(i));
    draft.keys[id] = chord;
    return {};
}

std::string toggle_global_shortcut(ShortcutBindings& draft, int id) {
    if (draft.keys[id].empty()) return tr("settings.shortcut.bindFirst");
    if (!draft.global[id] && reserved_global_key(native_chord(draft.keys[id]).key))
        return tr("settings.shortcut.reserved");
    draft.global[id] = !draft.global[id];
    return {};
}

std::string global_shortcut_conflict() {
    for (size_t i = 0; i < installed.size(); ++i)
        if (active.global[i] && !installed[i])
            return tf("settings.shortcut.fallback", active.keys[i]);
    return {};
}

ShortcutBindings load_shortcuts() {
    const auto data = ini::read(file);
    ShortcutBindings result, invalid;
    invalid.readable = false;
    if (!data) return invalid;
    if (data->empty()) return result;
    // Old files omit this mask. Never silently claim their keys system-wide.
    const auto scope = data->find("global");
    if (data->size() != std::size(fields) + (scope != data->end())) return invalid;
    if (scope != data->end()) {
        const auto& mask = scope->second;
        if (mask.size() != std::size(fields) || mask.find_first_not_of("01") != mask.npos)
            return invalid;
        for (size_t i = 0; i < mask.size(); ++i) result.global[i] = mask[i] == '1';
    }
    for (size_t i = 0; i < std::size(fields); ++i) {
        const auto it = data->find(fields[i]);
        if (it == data->end()) return invalid;
        result.keys[i] = it->second == "none" ? "" : it->second;
    }
    return valid(result) ? result : invalid;
}

std::string save_shortcuts(const ShortcutBindings& initial, const ShortcutBindings& draft) {
    if (!initial.readable || load_shortcuts() != initial)
        return tr("settings.shortcut.changed");
    if (!valid(draft)) return tr("settings.shortcut.duplicate");
    std::string text = "[shortcuts]\n";
    for (size_t i = 0; i < std::size(fields); ++i) {
        text += fields[i];
        text += "=" + (draft.keys[i].empty() ? "none" : draft.keys[i]) + "\n";
    }
    if (std::ranges::find(draft.global, true) != draft.global.end()) {
        text += "global=";
        for (bool enabled : draft.global) text += enabled ? '1' : '0';
        text += '\n';
    }
    auto saved = draft;
    RegistrationChange change(saved);
    if (change.conflict >= 0)
        return tf("settings.shortcut.inUse", saved.keys[change.conflict]);
    if (!ini::write(file, text)) return tr("settings.shortcut.saveFailed");
    change.commit();
    active = std::move(saved);
    return {};
}

void set_shortcut_host(ShortcutHost* next) noexcept {
    release_except(installed, {});
    installed = {};
    host = next;
    if (host && run) RegistrationChange(active).commit();
    if (!host) { run = {}; recorder = {}; }
}

void bind_shortcuts(std::function<void(int)> callback) {
    run = std::move(callback);
    reload_detail::apply_shortcuts(load_shortcuts());
}

void bind_shortcut_recorder(std::function<void(std::string)> callback) {
    recorder = std::move(callback);
}

void reload_detail::apply_shortcuts(ShortcutBindings&& bindings) noexcept {
    // At startup or reload, only keys now owned by another program fall
    // back to local dispatch. Keep the user's preference for a later retry.
    RegistrationChange(bindings).commit();
    active = std::move(bindings);
}

bool dispatch_shortcut(const saya::WindowKeyPressedEvent& event) {
    if (event.repeated || !run || !active.readable) return false;
    const auto chord = shortcut_chord(event.key, event.modifiers);
    if (chord.empty()) return false;
    const auto pos = std::find(active.keys.begin(), active.keys.end(), chord);
    if (pos == active.keys.end()) return false;
    const int action = int(pos - active.keys.begin());
    if (installed[action]) return false; // WM_HOTKEY owns even foreground delivery.
    run(action);
    return true;
}

int global_shortcut_action(std::uintptr_t token, unsigned modifiers, unsigned key) noexcept {
    if (!token || token > 0xbfff || !run) return -1;
    const auto pos = std::ranges::find(installed, int(token));
    if (pos == installed.end()) return -1;
    const int action = int(pos - installed.begin());
    const auto native = native_chord(active.keys[action]);
    return native.key == key && native.modifiers == (modifiers & ~MOD_NOREPEAT) ? action : -1;
}

void dispatch_global_shortcut(int action, bool record_only) {
    if (action < 0 || action >= int(installed.size()) || !installed[action]) return;
    if (record_only) {
        if (recorder) recorder(active.keys[action]);
    } else if (run) {
        run(action);
    }
}
} // namespace fc
