#pragma once
#include "i18n.h"

#include <kit/saya_window/saya_window.h>
#include <array>
#include <cstdint>
#include <functional>
#include <string>

namespace fc {

// The first six IDs match Route. The others are proxy, TUN and sidebar.
struct ShortcutBindings {
    std::array<std::string, 9> keys{
        "Ctrl + 1", "Ctrl + 2", "Ctrl + 3", "Ctrl + 4", "Ctrl + 5", "Ctrl + 6", "", "", "Ctrl + B"};
    std::array<bool, 9> global{};
    bool readable = true;
    bool operator==(const ShortcutBindings&) const = default;
};

std::string shortcut_action(int id, Language lang = current_language());
std::string shortcut_chord(saya::Key key, saya::Modifiers modifiers);
std::string assign_shortcut(ShortcutBindings& draft, int id, const std::string& chord);
std::string toggle_global_shortcut(ShortcutBindings& draft, int id);
std::string global_shortcut_conflict();
ShortcutBindings load_shortcuts();
std::string save_shortcuts(const ShortcutBindings& initial, const ShortcutBindings& draft);

struct ShortcutDraft {
    ShortcutBindings initial = load_shortcuts();
    ShortcutBindings edited = initial;
    bool operator==(const ShortcutDraft&) const = default;
};

// The native window owns registrations. Both delivery paths run on its UI thread.
class ShortcutHost {
public:
    virtual bool acquire(int token, unsigned modifiers, unsigned key) noexcept = 0;
    virtual void release(int token) noexcept = 0;
protected:
    ~ShortcutHost() = default;
};
void set_shortcut_host(ShortcutHost* host) noexcept;
void bind_shortcuts(std::function<void(int)> callback);
void bind_shortcut_recorder(std::function<void(std::string)> callback);
bool dispatch_shortcut(const saya::WindowKeyPressedEvent& event);
int global_shortcut_action(std::uintptr_t token, unsigned modifiers, unsigned key) noexcept;
void dispatch_global_shortcut(int action, bool record_only);

namespace reload_detail {
void apply_shortcuts(ShortcutBindings&& bindings) noexcept;
}

} // namespace fc
