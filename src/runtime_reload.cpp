#include "runtime_reload.h"
#include "log_settings.h"
#include "shortcut_settings.h"
#include <utility>

namespace fc {

std::optional<RuntimeSettings> reload_runtime_settings() {
    auto prefs = load_preferences();
    auto bindings = load_shortcuts();
    auto logs = load_log_options();
    if (!prefs.saved || !bindings.readable || !logs) return std::nullopt;

    // Home also synchronizes the node catalog. Leave it until all other
    // settings have passed validation, before changing any UI bindings.
    auto home = load_home();
    if (!home.saved) return std::nullopt;

    reload_detail::apply_log_options(std::move(*logs));
    reload_detail::apply_shortcuts(std::move(bindings));
    return RuntimeSettings{std::move(home), prefs};
}

} // namespace fc
