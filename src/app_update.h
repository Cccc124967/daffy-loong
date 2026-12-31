#pragma once

#include <fc/core_update.h>

namespace fc {

struct AppUpdateView {
    bool configured = false, busy = false, available = false, ready = false;
    bool error = false, automatic = false, cancelled = false, no_release = false;
    float progress = 0;
    std::string latest, summary, action, detail;
    std::uint64_t revision = 0;
    bool operator==(const AppUpdateView&) const = default;
};

// Staged only in memory. Installation requires a separate, explicit UI action.
struct AppPackage {
    std::string version, sha256, bytes;
};

class AppUpdates {
public:
    AppUpdates(std::string repository, std::string current_tag, std::unique_ptr<core::update::Source> source);
    ~AppUpdates();
    void configure(bool automatic);
    void stop();
    AppUpdateView view() const;
    // The action displayed at this revision is check, download, or cancel.
    bool request(std::uint64_t revision);
    std::shared_ptr<const AppPackage> package(std::uint64_t revision) const;
    std::shared_ptr<const AppPackage> package() const;
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

AppUpdates& app_updates();

} // namespace fc
