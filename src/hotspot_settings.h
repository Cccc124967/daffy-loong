#pragma once

#include <string>

namespace fc {

// Only the edit dialog and an explicit start request need these credentials.
struct HotspotDraft {
    std::string ssid, passphrase;
    bool readable = true, configured = false;
    bool operator==(const HotspotDraft&) const = default;
};

HotspotDraft load_hotspot() noexcept;
// Save the two fields together. Clearing both restores the backend defaults.
// An empty return value means success.
std::string save_hotspot(const HotspotDraft& draft);

} // namespace fc
