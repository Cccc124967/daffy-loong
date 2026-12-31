#include "desktop_core.h"
#include "home_proxy.h"
#include "app_update.h"
#include "core_updates.h"
#include "local_ini.h"
#include <atomic>
#include <filesystem>
#include <future>

namespace fc {
namespace core { std::unique_ptr<Platform> make_mac_platform(); }
namespace {
constexpr char version[]="v1.19.36";
struct InstalledCore final : core::update::Catalog {
    enum class State { scanning, present, missing };
    std::atomic<State> state{State::scanning};
    std::future<void> worker;
    InstalledCore() { inspect(); }
    bool inspect() {
        if (worker.valid() && worker.wait_for(std::chrono::seconds(0)) != std::future_status::ready)
            return false;
        state = State::scanning;
        try {
            worker = std::async(std::launch::async, [this] {
                std::error_code ec;
                constexpr auto image = "/Library/Application Support/daffy-loong/mihomo";
                constexpr auto guard = "/Library/Application Support/daffy-loong/daffy-core-guard";
                state = std::filesystem::is_regular_file(image, ec) && std::filesystem::is_regular_file(guard, ec)
                    ? State::present : State::missing;
            });
            return true;
        } catch (...) {
            state = State::missing;
            return false;
        }
    }
    core::update::Result<core::update::Installed> selected() const override {
        constexpr auto path=L"/Library/Application Support/daffy-loong/mihomo";
        if (state != State::present) return {{core::update::Error::not_installed}};
        return {{},{version,"99e1faf1a7500a71e2dcde2c5a97877d19ec7a01d98f46528c9d8763ca73ffe2",path}};
    }
};
const std::shared_ptr<InstalledCore>& installed_core() {
    static const auto inventory = std::make_shared<InstalledCore>();
    return inventory;
}
}

std::shared_ptr<const core::update::Catalog> measurement_catalog() { return installed_core(); }

HomeProxy& home_proxy() {
    static HomeProxy service(desktop_core(), system_proxy(), route_nodes, std::chrono::seconds(10), snapshot_routes);
    return service;
}
DesktopCore& desktop_core() {
    static DesktopCore service([]{
        DesktopCoreEnvironment env;
        env.catalog=installed_core();
        env.home=(ini::path(ini::File::ui).parent_path()/"mihomo-runtime").wstring();
        env.platform=core::make_mac_platform();
        return env;
    }, [] { return installed_core()->state == InstalledCore::State::missing; });
    return service;
}

// No Windows executable installer on Darwin. Report only the pinned local image.
CoreUpdates& desktop_updates() { static CoreUpdates service; return service; }
void start_desktop_updates(bool) { (void)installed_core(); }
void CoreUpdates::stop() {}
void CoreUpdates::configure(bool) {}
bool CoreUpdates::request(CoreTask task) {return task == CoreTask::inspect && installed_core()->inspect();}
CoreView CoreUpdates::view() const {
    CoreView v;
    const auto state = installed_core()->state.load();
    if (state == InstalledCore::State::scanning) return v;
    v.busy=false;
    if (state == InstalledCore::State::present) {
        // The inventory scan only checked for files. Verification happens
        // when the core starts, so do not call the pinned version detected.
        v.current = version;
        v.installed = tf("settings.core.expected", version);
        v.summary = tr("settings.core.filesFound");
    } else v.summary = v.installed = tr("settings.core.missing");
    v.action = tr("shell.rescan");
    v.detail = tr("shell.installMac");
    return v;
}
struct AppUpdates::Impl {};
AppUpdates::AppUpdates(std::string,std::string,std::unique_ptr<core::update::Source>) {}
AppUpdates::~AppUpdates()=default;
void AppUpdates::configure(bool) {}
void AppUpdates::stop() {}
bool AppUpdates::request(std::uint64_t) {return false;}
std::shared_ptr<const AppPackage> AppUpdates::package(std::uint64_t) const {return {};}
std::shared_ptr<const AppPackage> AppUpdates::package() const {return {};}
AppUpdateView AppUpdates::view() const {
    AppUpdateView v;
    v.summary = v.action = tr("appUpdate.disabled");
    v.detail = tr("appUpdate.disabledHint");
    return v;
}
AppUpdates& app_updates() {static AppUpdates service("","",{}); return service;}
} // namespace fc
