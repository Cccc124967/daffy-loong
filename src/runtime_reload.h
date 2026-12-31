#pragma once

#include "home_model.h"
#include "preferences.h"
#include <optional>

namespace fc {

struct RuntimeSettings {
    Home home;
    Preferences prefs;
};

// UI thread only. Reading settings never writes to disk or restarts services.
// On success the existing shortcut dispatcher and journal use the new settings.
std::optional<RuntimeSettings> reload_runtime_settings();

} // namespace fc
