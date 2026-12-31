#pragma once

#include <array>
#include <cstddef>
#include <string>

namespace fc {

inline std::string hook_extensions() {
#ifdef __APPLE__
    return ".py   .sh   .app";
#else
    return ".py   .bat   .ps1   .exe";
#endif
}

enum class HookEvent { startup, proxy_on, disconnected, shutdown };

struct HookFile {
    std::string path;
    bool enabled = false;
    bool operator==(const HookFile&) const = default;
};

struct HookConfig {
    std::array<HookFile, 4> items{};
    bool readable = true;
    bool probe_route = false;
    bool operator==(const HookConfig&) const = default;

    void set_item(std::size_t index, const HookFile& item) {
        auto& previous = items.at(index);
        if (index == std::size_t(HookEvent::disconnected) &&
            (!item.enabled || previous.path != item.path)) probe_route = false;
        previous = item;
    }
};

HookConfig load_hooks() noexcept;
// Empty result means success. A cancelled file dialog leaves the draft intact.
std::string browse_hook(HookFile& draft);
std::string save_hooks(const HookConfig& draft);

// One-off tasks don't read or modify event bindings. The enabled flag belongs
// to an event only. A scheduled file must still be valid when the timer fires.
std::string validate_hook_file(const HookFile& file);
bool run_hook_file(const HookFile& file) noexcept;

// Returns immediately after process creation. Disabled events are successful no-ops.
bool trigger_hook(HookEvent event) noexcept;

namespace hook_detail {
struct Command {
#ifdef __APPLE__
    std::string program, script, directory;
    bool app_bundle = false;
#else
    std::wstring program, command_line, directory;
#endif
};
#ifdef __APPLE__
std::string make_command(const std::string& path, Command& command);
bool start_process(Command command);
#endif
// Tests intercept the final launch without executing any selected file.
bool dispatch(const HookFile& file, bool (*start)(Command)) noexcept;
bool dispatch(HookEvent event, bool (*start)(Command)) noexcept;
}

} // namespace fc
