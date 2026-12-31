#include "core_updates.h"
#include "desktop_core.h"
#include "home_proxy.h"
#include "local_ini.h"
#include "tun_service_client.h"

namespace fc {

HomeProxy& home_proxy() {
    static HomeProxy connection(desktop_core(), system_proxy(), route_nodes, std::chrono::seconds(10), snapshot_routes);
    return connection;
}

DesktopCore& desktop_core() {
    static DesktopCore service([] {
        DesktopCoreEnvironment env;
        env.catalog = desktop_updates().catalog();
        if (!env.catalog || !env.catalog->selected().ok()) {
            env.catalog.reset();
            return env;
        }
        const auto parent = ini::path(ini::File::ui).parent_path();
        if (parent.empty() || parent.root_name().native().size() != 2 || !parent.has_root_directory()) return env;
        // The network worker creates this directory before native precheck.
        env.home = (parent / L"mihomo-runtime").wstring();
        env.platform = core::make_windows_platform(tun_service::make_backend());
        // The controller creates the service only on an explicit share
        // request, after verifying ownership of this session's TUN.
        env.hotspot = hotspot::make_windows_service;
        attach_windows_protection(env);
        return env;
    }, [] {
        const auto catalog = desktop_updates().catalog();
        return !catalog || !catalog->selected().ok();
    });
    return service;
}

void start_desktop_updates(bool automatic) try {
    // Never search PATH, other clients' directories or the working directory.
    const auto parent = ini::path(ini::File::ui).parent_path();
    if (parent.empty() || parent.root_name().native().size() != 2 || !parent.has_root_directory()) return;
    // Storage permits a missing leaf only. An untouched profile may not have
    // a settings directory yet. The worker validates and pins all components.
    std::error_code ec;
    std::filesystem::create_directory(parent, ec);
    if (ec) return;
    core::update::Options options;
    options.directory = (parent / L"mihomo").wstring();
    desktop_updates().start(core::update::make_windows_updater(std::move(options)), automatic);
} catch (...) {
    desktop_updates().stop();
}

} // namespace fc
