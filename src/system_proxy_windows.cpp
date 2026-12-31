#include "system_proxy.h"
#include "system_proxy_store.h"
#include "local_ini.h"
#include "process_handoff.h"
#include "system_proxy_wininet.h"

namespace fc {
namespace {
using namespace proxy_detail;

std::filesystem::path journal_path() {
    const auto ui = ini::path(ini::File::ui);
    if (ui.empty()) return {};
    return ui.parent_path() / L"system-proxy.bin";
}

struct WindowsProxy final : Platform {
    Journal journal{journal_path()};
    handoff::Peer guard;
    handoff::Handle core{nullptr, CloseHandle};
    DWORD core_pid = 0;

    LanOptions lan{InternetQueryOptionW, InternetSetOptionW};

    static bool per_user() {
        // Administrators can redirect WinINet settings to machine scope.
        // The desktop switch never takes over a machine-wide policy.
        DWORD enabled = 0, size = sizeof(enabled);
        const auto result = RegGetValueW(HKEY_LOCAL_MACHINE,
            LR"(SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings)",
            L"ProxySettingsPerUser", RRF_RT_REG_DWORD, nullptr, &enabled, &size);
        return result == ERROR_FILE_NOT_FOUND || result == ERROR_PATH_NOT_FOUND ||
               (result == ERROR_SUCCESS && enabled == 1);
    }
    std::optional<Settings> read() override { return per_user() ? lan.read() : std::nullopt; }
    bool write(const Settings& value) override { return per_user() && lan.write(value); }
    bool load(std::optional<Record>& result) override { return journal.load(result); }
    bool save(const Record& record) override { return journal.save(record); }
    bool clear() override {
        const bool ok = journal.clear();
        if (guard.signal) SetEvent(guard.signal.get());
        guard = {};
        core.reset();
        core_pid = 0;
        return ok;
    }
    bool watch(const SpeedRoute& route) override {
        core.reset(OpenProcess(SYNCHRONIZE, FALSE, route.pid));
        if (!core) return false;
        core_pid = route.pid;
        std::wstring path(32768, L'\0');
        const auto n = GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size()));
        if (!n || n >= path.size()) return false;
        path.resize(n);
        // Retire the previous recovery worker before replacing our handle to
        // it. The worker exits on its signal; the new one watches the new child.
        if (guard.signal) SetEvent(guard.signal.get());
        return handoff::spawn(guard, path, L"--fc-restore", 3000);
    }
    bool watching() override {
        return guard.process && WaitForSingleObject(guard.process.get(), 0) == WAIT_TIMEOUT;
    }
    bool owns(const SpeedRoute& route, bool reloading) override {
        if (core && core_pid == route.pid && WaitForSingleObject(core.get(), 0) != WAIT_TIMEOUT) return false;
        return reloading ? (core && has_loopback_listener(route)) : owns_speed_listener(route);
    }
};
} // namespace

SystemProxy& system_proxy() {
    static WindowsProxy platform;
    static SystemProxy controller{platform};
    return controller;
}

bool run_proxy_recovery(std::string_view args) {
    constexpr std::string_view option = "--fc-restore ";
    if (!args.starts_with("--fc-restore")) return false;
    handoff::Peer parent;
    if (!args.starts_with(option) || !handoff::accept(parent, args.substr(option.size()))) return true;
    // No JMN, network services or core. A graceful release signals us to
    // exit. A crash drops the parent's file lock and wakes this worker.
    HANDLE waits[]{parent.signal.get(), parent.process.get()};
    if (WaitForMultipleObjects(2, waits, FALSE, INFINITE) != WAIT_OBJECT_0 + 1) return true;
    // The renderer relaunch and the guard may wake on the same parent exit.
    // If a successor already owns the session, let its startup recovery run.
    handoff::Handle lock(CreateMutexW(nullptr, FALSE, handoff::desktop_mutex), CloseHandle);
    const auto acquired = lock ? WaitForSingleObject(lock.get(), 0) : WAIT_FAILED;
    if (acquired == WAIT_OBJECT_0 || acquired == WAIT_ABANDONED) {
        system_proxy().recover();
        ReleaseMutex(lock.get());
    }
    return true;
}
} // namespace fc
