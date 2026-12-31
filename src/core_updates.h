#pragma once
#include "i18n.h"

#include <fc/core_update.h>

namespace fc {

enum class CoreTask { inspect, check, download, install, rollback, cancel };

// Only presentation data leaves the desktop update service.
struct CoreView {
    std::uint64_t revision = 0;
    std::string current, previous, latest, downloaded, next_check;
    std::string completion_key; // Only manual operations, never a startup inventory scan.
    std::string installed = tr("settings.core.reading"), summary = tr("settings.core.reading"), detail, transfer;
    std::string action = tr("settings.core.read");
    bool busy = true, cancellable = false, automatic = false, error = false;
    bool available = false, can_download = false, can_install = false, can_rollback = false;
    float progress = 0;
    bool operator==(const CoreView&) const = default;
};

// Owned on the application thread. All checks, network and installation work
// run on Updater's worker. Tests supply a memory source instead of WinHTTP.
class CoreUpdates {
public:
    void start(std::shared_ptr<core::update::Updater> updater, bool automatic);
    void stop();
    void configure(bool automatic);
    bool request(CoreTask);
    CoreView view() const;
    // The desktop host consumes the verified selection without initiating a check.
    std::shared_ptr<const core::update::Catalog> catalog() const { return updater_; }
private:
    std::shared_ptr<core::update::Updater> updater_;
    core::update::Status local_;
    bool cancelling_ = false;
};

CoreUpdates& desktop_updates();
void start_desktop_updates(bool automatic);

} // namespace fc
