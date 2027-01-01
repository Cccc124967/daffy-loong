#include "relaunch.h"
#ifdef __APPLE__
#include <charconv>
#include <chrono>
#include <crt_externs.h>
#include <mach-o/dyld.h>
#include <spawn.h>
#include <string>
#include <thread>
#include <unistd.h>

namespace fc {
namespace {
bool accepted = false;
bool pending = false;
}

bool await_predecessor(std::string_view args) {
    pid_t previous = 0;
    const auto [end, error] = std::from_chars(args.data(), args.data() + args.size(), previous);
    if (error != std::errc{} || end != args.data() + args.size() || previous <= 1) return false;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::minutes(2);
    while (getppid() == previous) {
        if (std::chrono::steady_clock::now() >= deadline) return false;
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    return getppid() == 1;
}

bool begin_relaunch(std::shared_ptr<const AppPackage> package) {
    if (package || pending || accepted) return false;
    uint32_t size = 0;
    _NSGetExecutablePath(nullptr, &size);
    if (!size) return false;
    std::string path(size, '\0');
    if (_NSGetExecutablePath(path.data(), &size)) return false;
    char option[] = "--fc-wait";
    auto parent = std::to_string(getpid());
    char* args[]{path.data(), option, parent.data(), nullptr};
    pid_t child;
    posix_spawnattr_t attr;
    if (posix_spawnattr_init(&attr)) return false;
    pending = posix_spawnattr_setflags(&attr, POSIX_SPAWN_CLOEXEC_DEFAULT) == 0 &&
              posix_spawn(&child, path.c_str(), nullptr, &attr, args, *_NSGetEnviron()) == 0;
    posix_spawnattr_destroy(&attr);
    return pending;
}

Relaunch poll_relaunch() {
    if (!pending) return Relaunch::idle;
    pending = false;
    accepted = true;
    return Relaunch::accepted;
}
bool preparing_relaunch() { return pending; }
bool restarting() { return accepted; }
} // namespace fc
#else
#include "app_update.h"
#include "setup_run.h"
#include "update_resume.h"
#include "local_ini.h"
#include "process_handoff.h"
#include <future>

namespace fc {
namespace {
using handoff::Handle;
constexpr std::string_view option = "--fc-wait ";

bool launch_successor(const std::wstring& image) {
    handoff::Peer child;
    return handoff::spawn(child, image, L"--fc-wait") && SetEvent(child.signal.get());
}

Handle start_setup(const std::filesystem::path& path, const std::wstring& argument) {
    // Inno's asInvoker loader handles UAC itself and remembers the original
    // user for the launch checkbox. No shell, command file or URL arguments.
    auto command = L"\"" + path.wstring() + L"\" " + argument;
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION process{};
    if (!CreateProcessW(path.c_str(), command.data(), nullptr, nullptr, FALSE, 0,
                        nullptr, path.parent_path().c_str(), &startup, &process))
        return Handle(nullptr, CloseHandle);
    CloseHandle(process.hThread);
    return Handle(process.hProcess, CloseHandle);
}

setup::Handoff launch(const std::shared_ptr<const AppPackage>& package) {
    if (package) {
        try {
            return setup::run(ini::path(ini::File::ui).parent_path(), *package,
                              "v" FC_APP_VERSION, start_setup);
        } catch (...) { return Relaunch::setup_failed; }
    }
    std::wstring image(32768, L'\0');
    const auto length = GetModuleFileNameW(nullptr, image.data(), static_cast<DWORD>(image.size()));
    if (!length || length >= image.size()) return Relaunch::failed;
    image.resize(length);
    return launch_successor(image) ? Relaunch::accepted : Relaunch::failed;
}
std::future<setup::Handoff> work;
std::optional<setup::Handoff> pending;
std::optional<UpdateNetworkState> startup;
bool saved = false;
bool accepted = false;
bool installing = false;
} // namespace

void cleanup_previous_setup() noexcept {
    try { setup::cleanup(ini::path(ini::File::ui).parent_path()); } catch (...) {}
}

void read_update_resume(std::string_view args) {
    const auto base = ini::path(ini::File::ui).parent_path();
    startup = resume::take(base, args, "v" FC_APP_VERSION);
    resume::cleanup(base);
}

std::optional<UpdateNetworkState> take_update_resume() {
    return std::exchange(startup, {});
}

bool await_predecessor(std::string_view args) {
    if (!args.starts_with("--fc-wait")) return true;
    if (!args.starts_with(option)) return false;
    args.remove_prefix(option.size());
    handoff::Peer parent;
    return handoff::accept(parent, args) &&
           WaitForSingleObject(parent.signal.get(), handoff::startup_ms) == WAIT_OBJECT_0 &&
           WaitForSingleObject(parent.process.get(), 120000) == WAIT_OBJECT_0;
}

bool begin_relaunch(std::shared_ptr<const AppPackage> package) {
    if (accepted || preparing_relaunch()) return false;
    installing = bool(package);
    try { work = std::async(std::launch::async, launch, std::move(package)); }
    catch (...) { return false; }
    return true;
}
Relaunch poll_relaunch() {
    if (pending) return Relaunch::setup_ready;
    if (!work.valid()) return Relaunch::idle;
    if (work.wait_for(std::chrono::seconds(0)) != std::future_status::ready) return Relaunch::preparing;
    try {
        auto handoff = work.get();
        if (handoff.permit) {
            pending.emplace(std::move(handoff));
            return Relaunch::setup_ready;
        }
        const auto result = handoff.result;
        accepted = result == Relaunch::accepted;
        return result;
    } catch (...) { return installing ? Relaunch::setup_failed : Relaunch::failed; }
}
bool setup_waiting() { return pending && pending->live(); }
bool save_update_resume(UpdateNetworkState state) {
    if (saved || !setup_waiting()) return false;
    saved = resume::save(ini::path(ini::File::ui).parent_path(), pending->token, pending->target, state);
    return saved && setup_waiting();
}
Relaunch finish_setup(bool allow) {
    if (!pending) return Relaunch::setup_failed;
    auto handoff = std::move(*pending);
    pending.reset();
    const bool staged = std::exchange(saved, false);
    const auto result = std::move(handoff).finish(allow && staged);
    accepted = result == Relaunch::accepted;
    if (staged && !accepted) resume::discard(ini::path(ini::File::ui).parent_path(), handoff.token);
    return result;
}
bool preparing_relaunch() { return work.valid() || pending.has_value(); }
bool restarting() { return accepted; }
} // namespace fc
#endif
