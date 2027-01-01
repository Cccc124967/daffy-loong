#include "jmn_application.jmn.h"
#include "desktop_hooks.h"
#include "desktop_core.h"
#include "desktop_mcp.h"
#include "diagnostics.h"
#include "core_log_view.h"
#include "home_proxy.h"
#include "network_settings.h"
#ifdef _WIN32
#include "test_watchdog.h"
#include "tun_service_client.h"
#ifdef DAFFY_WIN_ACCEPTANCE
int windows_acceptance(std::string_view args);
#endif
#endif
#include "core_updates.h"
#include "app_update.h"
#include "relaunch.h"
#ifdef _WIN32
#include "process_handoff.h"
#endif
#include "feeds.h"
#include "tray.h"
#include "traffic.h"
#include <dsl/runtime/application.h>
#include <memory>
#ifdef _WIN32
#include <windows.h>
#else
#include <csignal>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#include "local_ini.h"
#ifdef DAFFY_MAC_ACCEPTANCE
int mac_acceptance(int argc, char** argv);
#endif
#endif

// Keep JMN's window loop, selecting the device before the first session opens.
// Query the real backend once the session exists, including software fallback.
namespace {
void select_renderer() {
    using namespace saya::jmn;
    fc::apply_language(fc::initial_preferences().lang);
    const auto requested = fc::initial_preferences().renderer;
    const auto backend = requested == fc::Renderer::metal ? RenderBackend::Metal :
                         requested == fc::Renderer::vulkan ? RenderBackend::Vulkan : RenderBackend::Software;
    set_application_render({backend, RenderFallback::Software});
}

struct Desktop {
    JmnApplicationEntry app;
    bool initialized = false;
    ~Desktop() {
        if (initialized) {
            fc::mcp_stop();
#ifdef __APPLE__
            fc::uninstall_tray();
#endif
            fc::diag::shutdown();
            fc::home_proxy().shutdown();
            fc::ip::stop();
            fc::feed::service().stop();
            fc::flush_usage();
            fc::desktop_core().shutdown();
            fc::flush_core_logs(fc::desktop_core().logs());
            fc::desktop_updates().stop();
            fc::app_updates().stop();
            fc::stop_desktop_hooks();
        }
    }

    void update(jmn::dsl_runtime::ApplicationWindows& windows) {
        app.update(windows);
        if (initialized) return;
        const auto open = windows.list_windows();
        if (open.empty()) return;
        auto* session = windows.find_session(open.front());
        if (!session) return;
        using saya::jmn::RenderBackend;
        switch (session->active_backend()) {
        case RenderBackend::Metal: fc::using_renderer = fc::Renderer::metal; break;
        case RenderBackend::Vulkan: fc::using_renderer = fc::Renderer::vulkan; break;
        case RenderBackend::Software: fc::using_renderer = fc::Renderer::software; break;
        default: fc::using_renderer = fc::Renderer::unknown; break;
        }
        fc::install_tray(*session);
        const auto& prefs = fc::initial_preferences();
        fc::app_updates().configure(prefs.saved && prefs.auto_update);
        fc::start_traffic();
        initialized = true;
    }
};
}

#ifdef _WIN32
int WINAPI WinMain(HINSTANCE, HINSTANCE, LPSTR args, int) {
    if (fc::run_proxy_recovery(args ? args : "")) return 0;
    if (!fc::await_predecessor(args)) return 1;
    // All builds in this Windows session share the lock, including renamed
    // previews. Acquire it before loading preferences, JMN or the tray icon.
    const std::unique_ptr<void, decltype(&CloseHandle)> instance(
        CreateMutexW(nullptr, FALSE, fc::handoff::desktop_mutex), &CloseHandle);
    DWORD result = instance ? WaitForSingleObject(instance.get(), 0) : WAIT_FAILED;
    // A simultaneous launch can win the mutex before its HWND is ready.
    // If it exits during startup, the waiter can take over instead.
    for (int retry = 0; result == WAIT_TIMEOUT; ++retry) {
        if (fc::request_main_window() || retry == 40) return 0;
        result = WaitForSingleObject(instance.get(), 50);
    }
    if (result != WAIT_OBJECT_0 && result != WAIT_ABANDONED) {
        MessageBoxW(nullptr, fc::trw(fc::initial_preferences().lang, "app.instance_error").c_str(), L"daffy-loong", MB_OK | MB_ICONERROR);
        return 1;
    }

    // Only remote test builds start a two-minute watchdog. In other builds
    // this is a no-op. Keep crash recovery independent of the test deadline.
    fc::test_watchdog::start();

#else
int main(int argc, char** argv) {
    std::signal(SIGPIPE, SIG_IGN);
    umask(0077);
    if (argc == 2) {
        const int code = fc::mac_proxy_helper(argv[1]);
        if (code >= 0) return code;
    }
    if (argc == 3 && std::string_view(argv[1]) == "--fc-wait" && !fc::await_predecessor(argv[2])) return 1;
    const auto directory = fc::ini::path(fc::ini::File::ui).parent_path();
    std::error_code ec;
    if (directory.empty()) return 1;
    std::filesystem::create_directories(directory, ec);
    if (ec) return 1;
    const int instance = open((directory / "desktop.lock").c_str(), O_CLOEXEC|O_NOFOLLOW|O_CREAT|O_RDWR, 0600);
    if (instance < 0) return 1;
    if (flock(instance, LOCK_EX | LOCK_NB) != 0) return fc::request_main_window() ? 0 : 1;
#endif
    fc::feed::install_catalog_validation();
    fc::set_network_controller_source([]() -> fc::network::Controller* {
        return fc::desktop_core().network_controller();
    });
#ifdef _WIN32
    fc::set_network_maintenance(fc::windows_network_maintenance());
#ifdef DAFFY_WIN_ACCEPTANCE
    if (args && std::string_view(args).starts_with("--accept-"))
        return windows_acceptance(args);
#endif
    fc::read_update_resume(args ? args : "");
    fc::set_tun_service_provider([](fc::DesktopCore& core) {
        const auto selected = core.tun_image();
        if (!selected) return fc::TunServiceResult::mismatch;
        switch (fc::tun_service::ensure_service(*selected)) {
        case fc::tun_service::EnsureResult::ok: return fc::TunServiceResult::ok;
        case fc::tun_service::EnsureResult::cancelled: return fc::TunServiceResult::cancelled;
        case fc::tun_service::EnsureResult::missing: return fc::TunServiceResult::missing;
        case fc::tun_service::EnsureResult::mismatch: return fc::TunServiceResult::mismatch;
        case fc::tun_service::EnsureResult::busy: return fc::TunServiceResult::busy;
        default: return fc::TunServiceResult::failed;
        }
    });
#elif defined(DAFFY_MAC_ACCEPTANCE)
    if (argc > 1 && std::string_view(argv[1]).starts_with("--accept-")) return mac_acceptance(argc, argv);
#endif
    select_renderer();
    const auto& prefs = fc::initial_preferences();
    fc::start_desktop_updates(prefs.saved && prefs.core_auto_update);
    const int code = jmn::dsl_runtime::run_application<Desktop>();
#ifdef _WIN32
    ReleaseMutex(instance.get());
#else
    close(instance);
#endif
    return code;
}
