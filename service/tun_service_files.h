#pragma once

#include "tun_service_paths.h"
#include "../core/src/windows_process.h"
#include "../core/src/update_detail.h"

#include <array>
#include <chrono>
#include <utility>

namespace fc::tun_service::install_detail {

struct File {
    HANDLE h = INVALID_HANDLE_VALUE;
    explicit File(HANDLE handle) : h(handle) {}
    File(const File&) = delete;
    File(File&& f) noexcept : h(std::exchange(f.h, INVALID_HANDLE_VALUE)) {}
    explicit operator bool() const noexcept { return h != INVALID_HANDLE_VALUE && h != nullptr; }
    ~File() { if (*this) CloseHandle(h); }
};

inline bool regular(HANDLE h, bool directory) {
    BY_HANDLE_FILE_INFORMATION info{};
    return GetFileType(h) == FILE_TYPE_DISK && GetFileInformationByHandle(h, &info) &&
           !(info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_OFFLINE)) &&
           bool(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == directory &&
           (directory || info.nNumberOfLinks == 1);
}

inline auto pin(const std::wstring& image, const std::string& digest) {
    return core::win::pin_image(image, digest, std::chrono::seconds(5));
}

inline std::wstring legacy_command(const InstallPaths& paths) {
    return L"\"" + paths.exe + L"\" --service \"" + paths.core + L"\" \"" + paths.home +
           L"\"";
}
inline std::wstring command(const InstallPaths& paths, const std::string& digest) {
    if (paths.root.empty() || !core::update::valid_sha256(digest)) return {};
    return legacy_command(paths) + L" " + std::wstring(digest.begin(), digest.end());
}

// A newly closed executable can still have a short-lived reader. Bound
// retries to file replacement and cleanup, never to service ownership.
template<class Operation>
bool retry_file_change(Operation change) {
    for (DWORD delay = 5; ; delay *= 2) {
        if (change()) return true;
        const auto error = GetLastError();
        if (delay > 80 || (error != ERROR_SHARING_VIOLATION && error != ERROR_LOCK_VIOLATION &&
                           error != ERROR_ACCESS_DENIED && error != ERROR_USER_MAPPED_FILE)) return false;
        Sleep(delay);
    }
}
inline bool replace_file(const std::wstring& from, const std::wstring& to) {
    return retry_file_change([&] {
        return MoveFileExW(from.c_str(), to.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
    });
}
inline bool remove_file(const std::wstring& path) {
    return retry_file_change([&] { return DeleteFileW(path.c_str()); });
}

// Write into an exclusively created sibling. Copying file data instead of
// source ACLs keeps an ordinary user's writable desktop image out of SCM.
struct Replacement {
    const std::wstring target, staged, backup;
    bool pending = false, saved = false, published = false;

    Replacement(const std::wstring& path, const std::wstring& suffix)
        : target(path), staged(path + suffix + L".exe"), backup(path + suffix + L".bak") {}
    Replacement(const Replacement&) = delete;
    ~Replacement() {
        if (pending) remove_file(staged);
        // Keep the backup for manual recovery if restoring it failed.
        if (saved && !published) remove_file(backup);
    }

    bool stage(const std::wstring& source, SECURITY_ATTRIBUTES* access) {
        File in(CreateFileW(source.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                            FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
        if (!in || !regular(in.h, false)) return false;
        File out(CreateFileW(staged.c_str(), GENERIC_WRITE, 0, access, CREATE_NEW,
                             FILE_ATTRIBUTE_NORMAL, nullptr));
        if (!out) return false;
        pending = true;
        std::array<unsigned char, 65536> bytes;
        DWORD got = 0, written = 0;
        for (;;) {
            if (!ReadFile(in.h, bytes.data(), DWORD(bytes.size()), &got, nullptr)) return false;
            if (!got) return FlushFileBuffers(out.h) != FALSE;
            if (!WriteFile(out.h, bytes.data(), got, &written, nullptr) || written != got) return false;
        }
    }

    bool publish() {
        if (!pending) return false;
        {
            File prior(CreateFileW(target.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                                   OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
            if (prior) {
                if (!regular(prior.h, false) || !CopyFileW(target.c_str(), backup.c_str(), TRUE)) return false;
                saved = true;
            } else if (GetLastError() != ERROR_FILE_NOT_FOUND) return false;
        }
        // Both paths are on the same volume. Do not inherit a legacy
        // destination ACL that would prevent the desktop pinning the core.
        if (!replace_file(staged, target)) return false;
        pending = false;
        published = true;
        return true;
    }

    bool rollback() {
        if (!published) return true;
        const bool ok = saved ? replace_file(backup, target) : remove_file(target);
        if (ok) saved = published = false;
        return ok;
    }
};

// Stop the previous service only after both replacements have been staged
// and checked. The prior configuration stays available through SCM startup.
template<class Host>
int activate(Replacement& helper, Replacement& image, const std::string& digest, Host& host) {
    if (!helper.pending || !image.pending || !pin(image.staged, digest).ok()) return 6;
    if (!host.stop_previous()) return 5;
    int error = 6;
    if (helper.publish() && image.publish()) {
        auto installed = pin(image.target, digest);
        if (installed.ok()) {
            error = host.start_replacement();
            if (!error) {
                helper.published = image.published = false;
                return 0;
            }
            if (!host.stop_replacement()) return 9;
        }
    }
    const bool restored = image.rollback();
    if (!helper.rollback() || !restored || !host.restore()) return 9;
    return error;
}

} // namespace fc::tun_service::install_detail
