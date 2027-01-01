#pragma once

#include "app_update.h"
#include "process_handoff.h"
#include "relaunch.h"
#include "setup_image.h"
#include "update_pin.h"
#include <bcrypt.h>
#include <sddl.h>
#include <filesystem>

namespace fc::setup {
namespace fs = std::filesystem;
using handoff::Handle;
inline constexpr wchar_t filename[] = L"daffy-loong-setup.exe";
inline constexpr wchar_t event_prefix[] = L"Local\\daffy-loong.Update.";
inline constexpr wchar_t permit_prefix[] = L"Local\\daffy-loong.Permit.";
inline constexpr wchar_t digits[] = L"0123456789ABCDEF";

inline std::wstring nonce() {
    UCHAR random[16];
    if (BCryptGenRandom(nullptr, random, sizeof(random), BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0) return {};
    std::wstring value;
    for (auto byte : random) {
        value += digits[byte >> 4];
        value += digits[byte & 15];
    }
    return value;
}

// Only this process and the elevated installer need to share this one-shot
// signal. UAC may select a different administrator in the same session.
inline Handle create_event(const std::wstring& token, bool permit = false) {
    const auto name = (permit ? permit_prefix : event_prefix) + token;
    Handle event(nullptr, CloseHandle);
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            permit ? L"D:P(A;;GA;;;OW)(A;;GA;;;SY)(A;;0x00100000;;;BA)" :
                     L"D:P(A;;GA;;;OW)(A;;GA;;;SY)(A;;0x0002;;;BA)",
            SDDL_REVISION_1, &descriptor, nullptr)) return event;
    SECURITY_ATTRIBUTES sa{sizeof(sa), descriptor, FALSE};
    event.reset(CreateEventW(&sa, TRUE, FALSE, name.c_str()));
    const auto error = GetLastError();
    LocalFree(descriptor);
    if (error == ERROR_ALREADY_EXISTS) event.reset();
    return event;
}

// Hold each component below LocalAppData against renames, and never follow
// a junction when staging or cleaning up an old, already-consumed setup.
inline Handle directory(const fs::path& path, bool create = false) {
    Handle dir(nullptr, CloseHandle);
    if (create && !CreateDirectoryW(path.c_str(), nullptr) && GetLastError() != ERROR_ALREADY_EXISTS) return dir;
    const auto h = CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (h == INVALID_HANDLE_VALUE) return dir;
    dir.reset(h);
    BY_HANDLE_FILE_INFORMATION info{};
    if (!GetFileInformationByHandle(h, &info) || !(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ||
        (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) dir.reset();
    return dir;
}

inline void cleanup(const fs::path& base) noexcept try {
    if (!base.is_absolute()) return;
    auto app = directory(base);
    if (!app) return;
    const auto root = base / L"updates";
    auto updates = directory(root);
    if (!updates) return;
    for (const auto& entry : fs::directory_iterator(root)) {
        const auto id = entry.path().filename().wstring();
        if (id.size() != 32 || id.find_first_not_of(digits) != id.npos) continue;
        auto dir = directory(entry.path());
        if (!dir) continue;
        const auto path = entry.path() / filename;
        const DWORD attr = GetFileAttributesW(path.c_str());
        if (attr != INVALID_FILE_ATTRIBUTES && !(attr & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)))
            DeleteFileW(path.c_str()); // An active loader or a pinned candidate denies deletion.
        dir.reset();
        RemoveDirectoryW(entry.path().c_str()); // Empty only. Never remove other files.
    }
} catch (...) { /* Stale files can be retried next time. */ }

// The GUI makes the final decision with a fresh snapshot of core activity.
// A later manual exit must never be mistaken for approval by the wizard.
struct Handoff {
    Relaunch result;
    Handle permit{nullptr, CloseHandle};
    Handle loader{nullptr, CloseHandle};
    ULONGLONG requested = 0;
    std::wstring token;
    std::string target;
    Handoff(Relaunch status) : result(status) {}
    Handoff(Handle signal, Handle process, std::wstring nonce, std::string version)
        : result(Relaunch::accepted), permit(std::move(signal)), loader(std::move(process)),
          requested(GetTickCount64()), token(std::move(nonce)), target(std::move(version)) {}
    bool live() const {
        // Keep a margin inside Inno's 55 s window, including a stalled UI.
        return permit && GetTickCount64() - requested < 45000 &&
               WaitForSingleObject(loader.get(), 0) == WAIT_TIMEOUT;
    }
    Relaunch finish(bool allowed) && {
        if (!permit) return result;
        if (!allowed) return Relaunch::setup_blocked;
        if (!live()) return Relaunch::setup_failed;
        return SetEvent(permit.get()) ? Relaunch::accepted : Relaunch::setup_failed;
    }
};

// The injected launcher lets offline tests exercise the exact staging and
// event protocol with inert bytes, without running any downloaded program.
template<class Start>
Handoff run(const fs::path& base, const AppPackage& package, std::string_view current,
            Start start, DWORD timeout = 15 * 60 * 1000) {
    namespace update = core::update;
    if (!base.is_absolute() || !update::valid_version(current) ||
        !validate_setup_image(package.bytes, package.version).ok() ||
        update::compare_versions(package.version, current) <= 0 || !update::valid_sha256(package.sha256))
        return Relaunch::setup_failed;

    auto app = directory(base, true);
    if (!app) return Relaunch::setup_failed;
    auto updates = directory(base / L"updates", true);
    if (!updates) return Relaunch::setup_failed;
    const auto token = nonce();
    if (token.empty()) return Relaunch::setup_failed;
    auto ready = create_event(token);
    auto permit = create_event(token, true);
    if (!ready || !permit) return Relaunch::setup_failed;

    const auto folder = base / L"updates" / token, path = folder / filename;
    if (!CreateDirectoryW(folder.c_str(), nullptr)) return Relaunch::setup_failed;
    auto dir = directory(folder);
    if (!dir) return Relaunch::setup_failed;
    const auto h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return Relaunch::setup_failed;
    struct Staging {
        const fs::path& path;
        const fs::path& folder;
        Handle& dir;
        bool loader_active = false;
        ~Staging() {
            if (loader_active) return; // Inno still needs its source until extraction finishes.
            DeleteFileW(path.c_str());
            dir.reset();
            RemoveDirectoryW(folder.c_str());
        }
    } staging{path, folder, dir};
    Handle output(h, CloseHandle);
    DWORD written = 0;
    if (!WriteFile(h, package.bytes.data(), static_cast<DWORD>(package.bytes.size()), &written, nullptr) ||
        written != package.bytes.size() || !FlushFileBuffers(h)) return Relaunch::setup_failed;
    output.reset();

    const auto in = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                                FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (in == INVALID_HANDLE_VALUE) return Relaunch::setup_failed;
    Handle pinned(in, CloseHandle);
    BY_HANDLE_FILE_INFORMATION info{};
    if (!GetFileInformationByHandle(in, &info) || (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) ||
        !update::verify_file(in, package.sha256).ok()) return Relaunch::setup_failed;
    auto child = start(path, L"/DAFFYUPDATE=" + token);
    if (!child) return Relaunch::setup_failed;
    staging.loader_active = true;
    HANDLE events[]{ready.get(), child.get()};
    switch (WaitForMultipleObjects(2, events, FALSE, timeout)) {
    case WAIT_OBJECT_0: return Handoff(std::move(permit), std::move(child), token, package.version);
    case WAIT_OBJECT_0 + 1:
        staging.loader_active = false;
        return Relaunch::setup_closed;
    default: return Relaunch::setup_failed;
    }
}
} // namespace fc::setup
