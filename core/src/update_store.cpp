#include "update_detail.h"
#include "paths.h"

#include <windows.h>
#include <bcrypt.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstring>
#include <utility>
#include <vector>

namespace fc::core::update {
namespace {

constexpr wchar_t manifest_name[] = L"fc-mihomo.manifest";
constexpr std::string_view magic = "FuckingClash-Mihomo-Store/1";
constexpr std::size_t manifest_limit = 2048;

[[noreturn]] void fail(Error error, DWORD code = 0) { throw Status{error, code}; }

[[noreturn]] void io_error(DWORD code = GetLastError()) {
    if (code == ERROR_SHARING_VIOLATION || code == ERROR_LOCK_VIOLATION) fail(Error::busy, code);
    if (code == ERROR_FILE_EXISTS || code == ERROR_ALREADY_EXISTS) fail(Error::conflict, code);
    fail(Error::storage, code);
}

struct Handle {
    HANDLE h = INVALID_HANDLE_VALUE;
    explicit Handle(HANDLE value = INVALID_HANDLE_VALUE) noexcept : h(value) {}
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
    Handle(Handle&& other) noexcept : h(std::exchange(other.h, INVALID_HANDLE_VALUE)) {}
    ~Handle() { if (*this) CloseHandle(h); }
    explicit operator bool() const noexcept { return h && h != INVALID_HANDLE_VALUE; }
};

// No path returned by the network or read from the manifest is used as a path.
std::wstring filename(std::string_view version, std::string_view hash) {
    if (!valid_version(version) || !valid_sha256(hash)) fail(Error::corrupt_install);
    return L"mihomo-" + std::wstring(version.begin(), version.end()) + L"-" +
           std::wstring(hash.begin(), hash.end()) + L".exe";
}

std::string digest(std::string_view bytes) {
    auto result = sha256(bytes);
    if (!result.ok()) throw result.status;
    if (!valid_sha256(result.value)) fail(Error::hash_failed);
    return std::move(result.value);
}

std::string_view arch_name(Architecture arch) {
    switch (arch) {
    case Architecture::amd64: return "amd64";
    case Architecture::arm64: return "arm64";
    default: fail(Error::invalid_options);
    }
}

BY_HANDLE_FILE_INFORMATION check_file(HANDLE file, const std::wstring& expected, bool folder) {
    BY_HANDLE_FILE_INFORMATION info{};
    if (!GetFileInformationByHandle(file, &info)) io_error();
    if (GetFileType(file) != FILE_TYPE_DISK ||
        (info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_OFFLINE)) ||
        ((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) != folder ||
        (!folder && info.nNumberOfLinks != 1)) fail(Error::invalid_path);
    std::wstring path(32768, L'\0');
    const auto count = GetFinalPathNameByHandleW(file, path.data(), static_cast<DWORD>(path.size()),
                                                FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    if (!count) io_error();
    if (count != expected.size() ||
        CompareStringOrdinal(path.data(), static_cast<int>(count), expected.c_str(),
                             static_cast<int>(count), TRUE) != CSTR_EQUAL) fail(Error::invalid_path);
    return info;
}

// Absence is only the specific "file not found" result. A broken junction,
// locked file or missing parent is never treated as an empty installation.
Handle open_file(const std::wstring& path) {
    Handle file{CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                            FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, nullptr)};
    if (!file) {
        const auto code = GetLastError();
        if (code != ERROR_FILE_NOT_FOUND) io_error(code);
        return file;
    }
    check_file(file.h, path, false);
    return file;
}

std::string read_bytes(HANDLE file, std::size_t limit) {
    LARGE_INTEGER length{};
    if (!GetFileSizeEx(file, &length)) io_error();
    if (length.QuadPart <= 0 || static_cast<ULONGLONG>(length.QuadPart) > limit)
        fail(Error::corrupt_install);
    std::string bytes(static_cast<std::size_t>(length.QuadPart), '\0');
    DWORD got = 0;
    if (!ReadFile(file, bytes.data(), static_cast<DWORD>(bytes.size()), &got, nullptr)) io_error();
    if (got != bytes.size()) fail(Error::corrupt_install);
    return bytes;
}

void require_empty_directory(const std::wstring& prefix) {
    WIN32_FIND_DATAW entry{};
    const HANDLE search = FindFirstFileW((prefix + L"*").c_str(), &entry);
    if (search == INVALID_HANDLE_VALUE) {
        const auto error = GetLastError();
        if (error != ERROR_FILE_NOT_FOUND) io_error(error);
        return;
    }
    do {
        const std::wstring_view name(entry.cFileName);
        if (name != L"." && name != L"..") {
            FindClose(search);
            fail(Error::conflict);
        }
    } while (FindNextFileW(search, &entry));
    const auto error = GetLastError();
    FindClose(search);
    if (error != ERROR_NO_MORE_FILES) io_error(error);
}

std::wstring temp_name() {
    std::array<UCHAR, 16> bytes{};
    const auto rc = BCryptGenRandom(nullptr, bytes.data(), static_cast<ULONG>(bytes.size()),
                                    BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    if (rc < 0) fail(Error::storage, static_cast<DWORD>(rc));
    std::wstring name = L".fc-stage-";
    for (const auto byte : bytes) {
        constexpr wchar_t hex[] = L"0123456789abcdef";
        name += hex[byte >> 4];
        name += hex[byte & 15];
    }
    return name + L".tmp";
}

// Only a handle opened successfully with CREATE_NEW can enter this class.
// An unpublished stage remains exclusively owned across its rename. On
// failure delete by that handle, never by a name that could have been reused.
class Stage {
    Handle file_;
    bool committed_ = false;
public:
    explicit Stage(const std::wstring& prefix)
        : file_(CreateFileW((prefix + temp_name()).c_str(), GENERIC_READ | GENERIC_WRITE | DELETE,
                            0, nullptr, CREATE_NEW, FILE_FLAG_WRITE_THROUGH, nullptr)) {
        if (!file_) io_error();
    }
    ~Stage() {
        if (!committed_) {
            FILE_DISPOSITION_INFO disposition{TRUE};
            SetFileInformationByHandle(file_.h, FileDispositionInfo, &disposition, sizeof(disposition));
        }
    }
    void write(std::string_view bytes) const {
        DWORD written = 0;
        if (!WriteFile(file_.h, bytes.data(), static_cast<DWORD>(bytes.size()), &written, nullptr))
            io_error();
        if (written != bytes.size()) fail(Error::storage, ERROR_WRITE_FAULT);
        if (!FlushFileBuffers(file_.h) || !SetFilePointerEx(file_.h, {}, nullptr, FILE_BEGIN)) io_error();
        std::array<char, 32768> buffer{};
        while (!bytes.empty()) {
            const auto count = static_cast<DWORD>((std::min)(bytes.size(), buffer.size()));
            DWORD got = 0;
            if (!ReadFile(file_.h, buffer.data(), count, &got, nullptr)) io_error();
            if (got != count || std::memcmp(bytes.data(), buffer.data(), got) != 0)
                fail(Error::storage, ERROR_CRC);
            bytes.remove_prefix(got);
        }
    }
    void publish(const std::wstring& target, bool replace) const {
        const auto bytes = target.size() * sizeof(wchar_t);
        std::vector<std::byte> memory(sizeof(FILE_RENAME_INFO) + bytes);
        auto& rename = *reinterpret_cast<FILE_RENAME_INFO*>(memory.data());
        rename.ReplaceIfExists = replace ? TRUE : FALSE;
        rename.RootDirectory = nullptr;
        rename.FileNameLength = static_cast<DWORD>(bytes);
        std::memcpy(rename.FileName, target.c_str(), bytes + sizeof(wchar_t));
        if (!SetFileInformationByHandle(file_.h, FileRenameInfo, &rename,
                                        static_cast<DWORD>(memory.size()))) io_error();
    }
    void commit() noexcept { committed_ = true; }
};

std::string encode(const Inventory& contents, Architecture arch) {
    const auto line = [](const Installed& app) { return app.version + " " + app.sha256 + "\n"; };
    std::string data(magic);
    data += "\n";
    data += arch_name(arch);
    data += "\n";
    data += line(*contents.current);
    data += contents.previous ? line(*contents.previous) : "-\n";
    data += digest(data) + "\n";
    if (data.size() > manifest_limit) fail(Error::invalid_release);
    return data;
}

class Directory {
    std::wstring directory_;
    std::wstring prefix_;
    Architecture arch_;
    Handle lock_;
    std::vector<Handle> pins_;
    std::string manifest_;
    bool missing_ = false;

    Installed entry(std::string_view version, std::string_view hash) const {
        return {std::string(version), std::string(hash), directory_ + L"\\" + filename(version, hash)};
    }

    bool verify(const Installed& file) {
        auto handle = open_file(prefix_ + filename(file.version, file.sha256));
        if (!handle) return false;
        const auto image = read_bytes(handle.h, max_image);
        if (digest(image) != file.sha256) fail(Error::corrupt_install);
        if (auto status = validate_image(image, arch_); !status.ok()) throw status;
        pins_.push_back(std::move(handle));
        return true;
    }

    Installed parse(std::string_view line) {
        const auto space = line.find(' ');
        if (space == line.npos) fail(Error::corrupt_install);
        const auto item = entry(line.substr(0, space), line.substr(space + 1));
        if (!verify(item)) fail(Error::corrupt_install);
        return item;
    }

    void commit(const Inventory& next, Stage* image = nullptr) const {
        const auto path = prefix_ + manifest_name;
        Stage staged(prefix_);
        staged.write(encode(next, arch_));
        if (image) image->publish(prefix_ + filename(next.current->version, next.current->sha256), false);
        // Recheck the original manifest while still owning the directory
        // lock. On a fresh install even an intervening manifest is a conflict.
        if (!manifest_.empty()) {
            auto old = open_file(path);
            if (!old || read_bytes(old.h, manifest_limit) != manifest_) fail(Error::conflict);
        }
        staged.publish(path, !manifest_.empty());
        staged.commit();
        if (image) image->commit();
    }

public:
    Directory(const std::wstring& path, Architecture arch, bool create) : directory_(path), arch_(arch) {
        (void)arch_name(arch_);
        if (!fc::core::valid_path(directory_, true) || directory_.size() > 32500)
            fail(Error::invalid_path);
        const wchar_t device[]{path[0], L':', 0};
        wchar_t target[4096]{};
        if (!QueryDosDeviceW(device, target, 4096)) fail(Error::invalid_path, GetLastError());
        if (!std::wstring_view(target).starts_with(L"\\Device\\HarddiskVolume") ||
            GetDriveTypeW(path.substr(0, 3).c_str()) != DRIVE_FIXED) fail(Error::invalid_path);
        BY_HANDLE_FILE_INFORMATION info{};
        for (auto end = path.find(L'\\', 3); ; end = path.find(L'\\', end + 1)) {
            const auto current = L"\\\\?\\" + path.substr(0, end);
            const auto open = [&] {
                return CreateFileW(current.c_str(), FILE_TRAVERSE | FILE_READ_ATTRIBUTES,
                    FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
            };
            Handle folder{open()};
            if (!folder) {
                const auto error = GetLastError();
                if (end != path.npos || pins_.empty() ||
                    (error != ERROR_FILE_NOT_FOUND && error != ERROR_PATH_NOT_FOUND))
                    fail(Error::invalid_path, error);
                // Only a first install can create the leaf. Checking,
                // downloading, inspecting and rolling back never create it.
                if (!create) { missing_ = true; return; }
                if (!CreateDirectoryW(current.c_str(), nullptr) && GetLastError() != ERROR_ALREADY_EXISTS)
                    io_error();
                folder.h = open();
                if (!folder) fail(Error::invalid_path, GetLastError());
            }
            info = check_file(folder.h, current, true);
            pins_.push_back(std::move(folder));
            if (end == path.npos) break;
        }
        prefix_ = L"\\\\?\\" + path + L"\\";
        // Even two differently cased paths to this directory share one lock.
        const auto name = L"Global\\FuckingClash.CoreStore.1." + std::to_wstring(info.dwVolumeSerialNumber) +
                          L"." + std::to_wstring(info.nFileIndexHigh) + L"." + std::to_wstring(info.nFileIndexLow);
        SetLastError(ERROR_SUCCESS);
        lock_.h = CreateMutexW(nullptr, FALSE, name.c_str());
        const auto code = GetLastError();
        if (!lock_ || code == ERROR_ALREADY_EXISTS) fail(Error::busy, code);
    }

    Inventory load() {
        if (missing_) return {};
        auto file = open_file(prefix_ + manifest_name);
        if (!file) {
            require_empty_directory(prefix_);
            return {};
        }
        manifest_ = read_bytes(file.h, manifest_limit);
        std::string_view data(manifest_);
        const auto line = [&]() {
            const auto end = data.find('\n');
            if (end == data.npos) fail(Error::corrupt_install);
            const auto value = data.substr(0, end);
            data.remove_prefix(end + 1);
            return value;
        };
        if (line() != magic) fail(Error::corrupt_install);
        const auto arch = line();
        const auto current = line();
        const auto previous = line();
        const auto payload = std::string_view(manifest_).substr(0, manifest_.size() - data.size());
        if (line() != digest(payload) || !data.empty()) fail(Error::corrupt_install);
        if (arch != arch_name(arch_)) fail(Error::wrong_architecture);
        Inventory contents;
        contents.current = parse(current);
        if (previous != "-") {
            contents.previous = parse(previous);
            if (contents.current->version == contents.previous->version) fail(Error::corrupt_install);
        }
        return contents;
    }

    Inventory install(const Inventory& expected, std::string_view version, std::string_view image) {
        const auto live = load();
        if (live != expected) fail(Error::conflict);
        const auto target = entry(version, digest(image));
        if (live.current) {
            const int ordering = compare_versions(version, live.current->version);
            if (ordering < 0) fail(Error::downgrade);
            if (!ordering) {
                if (target != *live.current) fail(Error::conflict);
                return live;
            }
        }
        if (live.previous && live.previous->version == version && *live.previous != target)
            fail(Error::conflict);
        Inventory next{target, live.current};
        if (verify(target)) {
            commit(next);
        } else {
            Stage binary(prefix_);
            binary.write(image);
            commit(next, &binary);
        }
        return next;
    }

    Inventory rollback(const Inventory& expected) {
        auto live = load();
        if (live != expected) fail(Error::conflict);
        if (!live.current) fail(Error::not_installed);
        if (!live.previous) fail(Error::no_previous);
        std::swap(live.current, live.previous);
        commit(live);
        return live;
    }
};

template<class F>
Result<Inventory> use(const std::wstring& path, Architecture arch, F action, bool create = false) {
    try {
        Directory directory(path, arch, create);
        return {{}, action(directory)};
    } catch (Status status) {
        return {status, {}};
    } catch (...) {
        return {{Error::internal}, {}};
    }
}

} // namespace

Storage::Storage(std::wstring directory, Architecture arch)
    : directory_(std::move(directory)), arch_(arch) {}

Result<Inventory> Storage::read() const {
    return use(directory_, arch_, [](Directory& store) { return store.load(); });
}

Result<Inventory> Storage::install(const Inventory& expected, std::string_view version,
                                  std::string_view image) const {
    if (!valid_version(version)) return {{Error::invalid_release}};
    if (auto status = validate_image(image, arch_); !status.ok()) return {status};
    return use(directory_, arch_, [&](Directory& store) { return store.install(expected, version, image); },
               !expected.current);
}

Result<Inventory> Storage::rollback(const Inventory& expected) const {
    return use(directory_, arch_, [&](Directory& store) { return store.rollback(expected); });
}

} // namespace fc::core::update
