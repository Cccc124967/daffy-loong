#include "log_settings.h"
#include "i18n.h"

#include "local_ini.h"
#ifdef __APPLE__
#import <AppKit/AppKit.h>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>
#else
#include <shobjidl.h>
#include <shellapi.h>
#include <wrl/client.h>
#endif
#include <algorithm>
#include <cstdint>
#include <memory>

namespace fc {
namespace {
namespace fs = std::filesystem;

constexpr auto prefs_file = ini::File::logs;
struct LogTarget {
    const char* name;
    std::string_view signature;
};
constexpr LogTarget current_log{"daffy-loong.log", "# daffy-loong desktop log v1\r\n"};
constexpr LogTarget legacy_log{"FuckingClash.log", "# FuckingClash desktop log v1\r\n"};
constexpr std::size_t log_limit = 10 * 1024 * 1024;
constexpr auto folder_error = "settings.log.folderError";
constexpr auto file_error = "settings.log.fileError";
constexpr auto foreign_file = "settings.log.foreign";
constexpr auto config_error = "settings.log.unreadable";

std::string utf8(const fs::path& path) {
    const auto bytes = path.u8string();
    return {reinterpret_cast<const char*>(bytes.data()), bytes.size()};
}

fs::path directory(const std::string& folder) {
    if (folder.empty() || folder.size() > 1024) return {};
#ifdef __APPLE__
    if (folder.front() != '/' || folder.back() == ' ' || !platform_text::utf8(folder) ||
        std::ranges::any_of(folder, [](unsigned char ch) { return ch < 32; })) return {};
    const fs::path path(folder);
    if (path.lexically_normal() != path || path == path.root_path()) return {};
    // macOS exposes these system directories through root-owned aliases.
    // Resolve only those aliases, without following links in the chosen path.
    if (folder == "/tmp" || folder.starts_with("/tmp/") || folder == "/var" ||
        folder.starts_with("/var/")) return "/private" + folder;
    return path;
#else
    std::wstring name(folder.size(), 0);
    int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, folder.data(),
                                int(folder.size()), name.data(), int(name.size()));
    if (n < 3 || name[1] != L':' || (name[2] != L'\\' && name[2] != L'/') ||
        !((name[0] >= L'A' && name[0] <= L'Z') || (name[0] >= L'a' && name[0] <= L'z'))) return {};
    name.resize(n);
    if (name.find_first_of(L":*?\"<>|", 2) != name.npos ||
        std::ranges::any_of(name, [](wchar_t c) { return c < 32; })) return {};
    fs::path path(name);
    for (const auto& part : path.relative_path()) {
        if (!part.empty() && (part.native().back() == L'.' || part.native().back() == L' ')) return {};
    }
    return path.make_preferred();
#endif
}

LogOptions defaults() {
    const auto file = ini::path(prefs_file);
    return {file.empty() ? std::string{} : utf8(file.parent_path() / "logs")};
}

struct DesktopLog {
    LogOptions options = load_log_options().value_or(defaults());
    std::string_view warning_key;
};

// Desktop events and the settings dialog share the UI thread. Keep file I/O
// completely out of ordinary Logbook construction, e.g. animation previews.
DesktopLog& desktop() {
    static DesktopLog state;
    return state;
}

#ifndef __APPLE__
using Handle = std::unique_ptr<void, decltype(&CloseHandle)>;
#endif
enum class Operation { open, write, clear, identify };

// The caller owns the verified, locked file throughout. Never reopen by path,
// touch the signature or read an entire oversized log from an older version.
bool append_bounded(std::uint64_t size, std::size_t header, std::string_view lines,
                    auto read_at, auto write_at, auto truncate_at) {
    if (lines.empty()) return true; // Saving settings only checks the destination.
    if (lines.size() > log_limit - header) {
        const auto cut = lines.find('\n', lines.size() - (log_limit - header) - 1);
        if (cut == lines.npos || cut + 1 == lines.size()) return false;
        lines.remove_prefix(cut + 1);
    }
    if (size <= log_limit - lines.size()) return write_at(size, lines);

    // Include the preceding byte so an exact line boundary keeps the first
    // whole row. Discard an incomplete final row left by an interrupted write.
    const auto keep = (std::min)(log_limit / 2, log_limit - header - lines.size());
    std::string tail(keep + 1, '\0');
    if (!read_at(size - tail.size(), tail)) return false;
    const auto first = tail.find('\n');
    const auto last = tail.rfind('\n');
    std::size_t offset = header;
    if (first != last) {
        const auto retained = std::string_view(tail).substr(first + 1, last - first);
        if (!write_at(offset, retained)) return false;
        offset += retained.size();
    }
    return write_at(offset, lines) && truncate_at(offset + lines.size());
}

// Return a catalog key so a deferred write warning uses the language of the dialog.
std::string_view access_log(const std::string& folder, Operation op, std::string_view line = {},
                            std::string_view expected = {}, const LogTarget** target = nullptr) {
    const auto path = directory(folder);
    if (path.empty()) return folder_error;
#ifdef __APPLE__
    const bool clearing = op == Operation::clear;
    const bool create = op == Operation::open || op == Operation::write;
    struct File {
        int fd;
        ~File() { if (fd >= 0) ::close(fd); }
    };
    constexpr int dir_flags = O_DIRECTORY | O_RDONLY | O_CLOEXEC | O_NOFOLLOW;
    File dir{::open("/", dir_flags)};
    if (dir.fd < 0) return folder_error;
    for (const auto& part : path.relative_path()) {
        if (part.empty()) continue;
        int next = ::openat(dir.fd, part.c_str(), dir_flags);
        if (next < 0 && errno == ENOENT && create) {
            if (::mkdirat(dir.fd, part.c_str(), 0700) && errno != EEXIST) return folder_error;
            next = ::openat(dir.fd, part.c_str(), dir_flags);
        }
        if (next < 0) return clearing && errno == ENOENT ? "" : folder_error;
        ::close(dir.fd);
        dir.fd = next;
        struct statfs mount{};
        if (::fstatfs(dir.fd, &mount) || !(mount.f_flags & MNT_LOCAL)) return folder_error;
    }
    if (op == Operation::open) {
        NSURL* url = [NSURL fileURLWithFileSystemRepresentation:path.c_str() isDirectory:YES relativeToURL:nil];
        if (!url || ![NSWorkspace.sharedWorkspace openURL:url]) return "settings.log.openFailed";
        return {};
    }
    const auto* selected = &current_log;
    struct stat entry{};
    bool exists = ::fstatat(dir.fd, current_log.name, &entry, AT_SYMLINK_NOFOLLOW) == 0;
    if (!exists) {
        if (errno != ENOENT) return file_error;
        exists = ::fstatat(dir.fd, legacy_log.name, &entry, AT_SYMLINK_NOFOLLOW) == 0;
        if (exists) selected = &legacy_log;
        else if (errno != ENOENT) return file_error;
    }
    if (op == Operation::identify) {
        if (target) *target = selected;
        return {};
    }
    if (clearing && !expected.empty() && expected != selected->name) return "settings.log.changed";
    if (clearing && !exists) return {};
    auto safe = [](const struct stat& st) {
        return S_ISREG(st.st_mode) && st.st_nlink == 1 && st.st_uid == ::geteuid();
    };
    if (exists && !safe(entry)) return foreign_file;
    const int flags = O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK | (clearing ? O_RDONLY : O_RDWR) |
                      (exists ? 0 : O_CREAT | O_EXCL);
    File file{::openat(dir.fd, selected->name, flags, 0600)};
    if (file.fd < 0 || ::flock(file.fd, LOCK_EX | LOCK_NB)) return file_error;
    struct stat st{};
    if (::fstat(file.fd, &st) || !safe(st)) return foreign_file;
    if (exists && (st.st_dev != entry.st_dev || st.st_ino != entry.st_ino)) return "settings.log.changed";
    auto read_at = [&](std::uint64_t offset, std::string& bytes) {
        std::size_t done = 0;
        while (done < bytes.size()) {
            const auto count = ::pread(file.fd, bytes.data() + done, bytes.size() - done, off_t(offset + done));
            if (count < 0 && errno == EINTR) continue;
            if (count <= 0) return false;
            done += static_cast<std::size_t>(count);
        }
        return true;
    };
    auto write_at = [&](std::uint64_t offset, std::string_view bytes) {
        while (!bytes.empty()) {
            const auto count = ::pwrite(file.fd, bytes.data(), bytes.size(), off_t(offset));
            if (count < 0 && errno == EINTR) continue;
            if (count <= 0) return false;
            offset += static_cast<std::size_t>(count);
            bytes.remove_prefix(static_cast<std::size_t>(count));
        }
        return true;
    };
    auto truncate_at = [&](std::size_t size) { return ::ftruncate(file.fd, off_t(size)) == 0; };
    const auto signature = selected->signature;
    if (exists) {
        std::string header(signature.size(), '\0');
        if (!read_at(0, header) || header != signature) return foreign_file;
    } else if (!write_at(0, signature)) return file_error;
    if (clearing) {
        if (::fstatat(dir.fd, selected->name, &entry, AT_SYMLINK_NOFOLLOW) || !safe(entry) ||
            entry.st_dev != st.st_dev || entry.st_ino != st.st_ino) return "settings.log.changed";
        if (::unlinkat(dir.fd, selected->name, 0)) return file_error;
    } else if (!append_bounded(exists ? std::uint64_t(st.st_size) : signature.size(), signature.size(),
                               line, read_at, write_at, truncate_at)) return file_error;
    return {};
#else
    auto parent = path.root_path();
    auto type = GetDriveTypeW(parent.c_str());
    if (type != DRIVE_FIXED && type != DRIVE_REMOVABLE && type != DRIVE_RAMDISK) return folder_error;

    // Check and pin every directory, including junctions above the chosen
    // folder. Never follow a link to append to or clear an unrelated file.
    std::vector<Handle> parents;
    for (const auto& part : path.relative_path()) {
        if (part.empty()) continue;
        parent /= part;
        if ((op == Operation::write || op == Operation::open) && !CreateDirectoryW(parent.c_str(), nullptr) &&
            GetLastError() != ERROR_ALREADY_EXISTS) return folder_error;
        HANDLE raw = CreateFileW(parent.c_str(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                 nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, nullptr);
        if (raw == INVALID_HANDLE_VALUE) {
            if (op == Operation::clear && GetLastError() == ERROR_FILE_NOT_FOUND) return {};
            return folder_error;
        }
        parents.emplace_back(raw, CloseHandle);
        BY_HANDLE_FILE_INFORMATION info{};
        if (!GetFileInformationByHandle(raw, &info) || !(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ||
            (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) return folder_error;
    }

    if (op == Operation::open) {
        auto result = ShellExecuteW(GetActiveWindow(), L"open", path.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
        if (reinterpret_cast<INT_PTR>(result) <= 32) return "settings.log.openFailed";
        return {};
    }

    // Existing installations can keep appending to their original log.
    // If both names exist, only use the new one. Never create a legacy log.
    const bool clearing = op == Operation::clear;
    const auto* selected = &current_log;
    const auto preferred = path / current_log.name;
    if (GetFileAttributesW(preferred.c_str()) == INVALID_FILE_ATTRIBUTES &&
        GetLastError() == ERROR_FILE_NOT_FOUND &&
        GetFileAttributesW((path / legacy_log.name).c_str()) != INVALID_FILE_ATTRIBUTES)
        selected = &legacy_log;
    if (op == Operation::identify) {
        if (target) *target = selected;
        return {};
    }
    if (clearing && !expected.empty() && expected != selected->name) return "settings.log.changed";
    const auto file = path / selected->name;
    const bool must_exist = clearing || selected == &legacy_log;
    HANDLE raw = CreateFileW(file.c_str(), GENERIC_READ | (clearing ? DELETE : GENERIC_WRITE),
                             FILE_SHARE_READ, nullptr, must_exist ? OPEN_EXISTING : OPEN_ALWAYS,
                             FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    const auto error = GetLastError();
    if (raw == INVALID_HANDLE_VALUE) {
        if (clearing && error == ERROR_FILE_NOT_FOUND) return {};
        return file_error;
    }
    Handle owned(raw, CloseHandle);
    BY_HANDLE_FILE_INFORMATION info{};
    if (!GetFileInformationByHandle(raw, &info) || info.nNumberOfLinks != 1 ||
        (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))) return foreign_file;

    auto seek = [raw](std::uint64_t offset) {
        LARGE_INTEGER position{};
        position.QuadPart = static_cast<LONGLONG>(offset);
        return SetFilePointerEx(raw, position, nullptr, FILE_BEGIN);
    };
    auto read_at = [&](std::uint64_t offset, std::string& bytes) {
        DWORD count = 0;
        return seek(offset) && ReadFile(raw, bytes.data(), DWORD(bytes.size()), &count, nullptr) && count == bytes.size();
    };
    auto write_at = [&](std::uint64_t offset, std::string_view text) {
        DWORD count = 0;
        return seek(offset) && WriteFile(raw, text.data(), DWORD(text.size()), &count, nullptr) && count == text.size();
    };
    auto truncate_at = [&](std::size_t size) { return seek(size) && SetEndOfFile(raw); };
    const auto signature = selected->signature;
    const bool exists = must_exist || error == ERROR_ALREADY_EXISTS;
    if (exists) {
        std::array<char, (std::max)(current_log.signature.size(), legacy_log.signature.size())> header{};
        DWORD size = 0;
        if (!ReadFile(raw, header.data(), DWORD(signature.size()), &size, nullptr)) return file_error;
        if (std::string_view(header.data(), size) != signature) return foreign_file;
    } else if (!write_at(0, signature)) return file_error;

    if (clearing) {
        // Delete exactly the verified file, never reopen by path or enumerate
        // other .log files in the user's directory.
        FILE_DISPOSITION_INFO remove{TRUE};
        if (!SetFileInformationByHandle(raw, FileDispositionInfo, &remove, sizeof remove)) return file_error;
    } else {
        const auto size = (std::uint64_t(info.nFileSizeHigh) << 32) | info.nFileSizeLow;
        if (!append_bounded(exists ? size : signature.size(), signature.size(), line,
                            read_at, write_at, truncate_at)) return file_error;
    }
    return {};
#endif
}
} // namespace

Logbook make_desktop_logbook() {
    Logbook book;
    book.accept = [](LogLevel level) { return desktop().options.includes(int(level)); };
    book.record = [](const std::deque<LogRecord>& rows, std::size_t count) {
        auto& state = desktop();
        if (!state.options.write) return;
        std::string batch;
        constexpr auto max_header = (std::max)(current_log.signature.size(), legacy_log.signature.size());
        bool skipped = false;
        while (count) {
            const auto row = rows[--count].line();
            if (row.size() > log_limit - max_header - 2) {
                skipped = true;
                continue;
            }
            batch.append(row).append("\r\n");
        }
        state.warning_key = access_log(state.options.folder, Operation::write, batch);
        if (skipped && state.warning_key.empty()) state.warning_key = file_error;
    };
    return book;
}

std::optional<LogOptions> load_log_options() {
    auto fields = ini::read(prefs_file);
    if (!fields) return std::nullopt;
    if (fields->empty()) return defaults();
    if (fields->size() != 3) return std::nullopt;
    const auto& folder = (*fields)["folder"];
    const auto& write = (*fields)["write"];
    const auto& levels = (*fields)["levels"];
    if (directory(folder).empty() || (write != "true" && write != "false") ||
        levels.size() != 4 || levels.find_first_not_of("01") != levels.npos) return std::nullopt;
    LogOptions options{folder, 0, write == "true"};
    for (int i = 0; i < 4; ++i) if (levels[i] == '1') options.levels |= 1 << i;
    return options;
}

LogOptions log_options() { return desktop().options; }

std::string log_settings_warning() {
    if (!load_log_options()) return tr(config_error);
    return tr(desktop().warning_key);
}

void reload_detail::apply_log_options(LogOptions options) {
    auto& state = desktop();
    state.options = std::move(options);
    state.warning_key = {};
}

std::string save_log_options(const LogOptions& options) {
    if (!load_log_options()) return tr(config_error);
    if (directory(options.folder).empty()) return tr(folder_error);
    if (options.levels < 0 || options.levels > 15) return tr("settings.log.invalid");
    if (options.write) {
        auto error = access_log(options.folder, Operation::write);
        if (!error.empty()) return tr(error);
    }
    std::string levels;
    for (int i = 0; i < 4; ++i) levels += options.includes(i) ? '1' : '0';
    if (!ini::write(prefs_file, std::format("[logs]\nfolder={}\nwrite={}\nlevels={}\n",
                                            options.folder, options.write, levels))) return tr("settings.log.saveFailed");
    reload_detail::apply_log_options(options);
    return {};
}

std::string log_filename() {
    const LogTarget* selected = &current_log;
    access_log(desktop().options.folder, Operation::identify, {}, {}, &selected);
    return selected->name;
}

std::string clear_log_file(std::string_view expected) {
    if (!load_log_options()) return tr(config_error);
    return tr(access_log(desktop().options.folder, Operation::clear, {}, expected));
}

std::string open_log_folder(const std::string& folder) {
    return tr(access_log(folder, Operation::open));
}

std::string pick_log_folder(std::string& folder) {
#ifdef __APPLE__
    NSOpenPanel* panel = [NSOpenPanel openPanel];
    if (!panel) return tr("settings.log.dialog");
    panel.message = [NSString stringWithUTF8String:tr("settings.log.dialogTitle").c_str()];
    panel.canChooseFiles = NO;
    panel.canChooseDirectories = YES;
    panel.canCreateDirectories = YES;
    panel.allowsMultipleSelection = NO;
    const auto current = directory(folder);
    if (!current.empty())
        panel.directoryURL = [NSURL fileURLWithFileSystemRepresentation:current.c_str() isDirectory:YES relativeToURL:nil];
    const auto response = [panel runModal];
    if (response == NSModalResponseCancel) return {};
    if (response != NSModalResponseOK || !panel.URL.isFileURL || !panel.URL.fileSystemRepresentation)
        return tr("settings.log.dialog");
    std::string selected = panel.URL.fileSystemRepresentation;
    if (directory(selected).empty()) return tr(folder_error);
    folder = std::move(selected);
    return {};
#else
    using Microsoft::WRL::ComPtr;
    struct Apartment {
        HRESULT status = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
        ~Apartment() { if (SUCCEEDED(status)) CoUninitialize(); }
    } apartment;
    const auto failure = tr("settings.log.dialog");
    ComPtr<IFileOpenDialog> picker;
    if (FAILED(apartment.status) ||
        FAILED(CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&picker))) ||
        FAILED(picker->SetOptions(FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST | FOS_DONTADDTORECENT)))
        return failure;
    picker->SetTitle(trw("settings.log.dialogTitle").c_str());
    const auto result = picker->Show(GetActiveWindow());
    if (result == HRESULT_FROM_WIN32(ERROR_CANCELLED)) return {};
    ComPtr<IShellItem> selected;
    PWSTR name = nullptr;
    if (FAILED(result) || FAILED(picker->GetResult(&selected)) ||
        FAILED(selected->GetDisplayName(SIGDN_FILESYSPATH, &name))) return failure;
    std::unique_ptr<void, decltype(&CoTaskMemFree)> owned(name, CoTaskMemFree);
    folder = utf8(name);
    return {};
#endif
}

} // namespace fc
