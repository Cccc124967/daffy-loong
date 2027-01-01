#pragma once

#ifdef _WIN32
#include "update_network.h"
#include "protected_file.h"
#include "update_detail.h"
#include <optional>
#include <vector>

namespace fc::resume {
namespace detail {
namespace fs = std::filesystem;
using protected_file::File;
constexpr std::string_view option = "--fc-resume=";
constexpr std::uint64_t lifetime = 15ULL * 60 * 10000000; // FILETIME ticks
constexpr DWORD max_bytes = 4096;

template<class Char> bool valid_nonce(std::basic_string_view<Char> text) {
    if (text.size() != 32) return false;
    for (auto ch : text)
        if (!(ch >= '0' && ch <= '9') && !(ch >= 'A' && ch <= 'F')) return false;
    return true;
}

// Only the existing installer staging directory is eligible. Keep each
// component pinned while opening its child. Never follow a junction.
struct Directory {
    fs::path path;
    std::vector<File> pins;
    bool open(const fs::path& base, std::wstring_view nonce = {}) {
        if (!base.is_absolute() || base.root_name().native().size() != 2 ||
            base == base.root_path() || base.lexically_normal() != base) return false;
        path = base.root_path();
        auto parts = base.relative_path() / L"updates";
        if (!nonce.empty()) parts /= nonce;
        for (const auto& part : parts) {
            path /= part;
            const auto dir = CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
            if (dir == INVALID_HANDLE_VALUE) return false;
            File pin(dir, CloseHandle);
            BY_HANDLE_FILE_INFORMATION info{};
            if (!GetFileInformationByHandle(dir, &info) || !(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ||
                (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) return false;
            pins.push_back(std::move(pin));
        }
        return true;
    }
};

struct Record {
    Directory dir;
    File handle{nullptr, CloseHandle};
    BY_HANDLE_FILE_INFORMATION info{};
    bool open(const fs::path& base, std::wstring_view nonce, bool create) {
        if (!valid_nonce(nonce) || !dir.open(base, nonce)) return false;
        const auto file = CreateFileW((dir.path / L"resume.bin").c_str(),
            GENERIC_READ | DELETE | (create ? GENERIC_WRITE : 0), 0, nullptr,
            create ? CREATE_NEW : OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (file == INVALID_HANDLE_VALUE) return false;
        handle.reset(file);
        return GetFileType(file) == FILE_TYPE_DISK && GetFileInformationByHandle(file, &info) &&
               (info.nFileIndexHigh || info.nFileIndexLow) && info.nNumberOfLinks == 1 && !(info.dwFileAttributes &
               (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT));
    }
    bool consume() const {
        FILE_DISPOSITION_INFO remove{TRUE};
        return SetFileInformationByHandle(handle.get(), FileDispositionInfo, &remove, sizeof(remove)) != FALSE;
    }
    // Bind to the specific file as well as the user, version and nonce. A
    // copied ciphertext put back under the same name must not be replayable.
    std::string identity(std::wstring_view nonce, std::string_view target) const {
        std::string id = "daffy-loong/update-resume/v1";
        for (wchar_t ch : nonce) id += static_cast<char>(ch); // fixed 32 ASCII hex digits
        protected_file::put(id, target);
        protected_file::put(id, info.dwVolumeSerialNumber);
        protected_file::put(id, info.nFileIndexHigh);
        protected_file::put(id, info.nFileIndexLow);
        return id;
    }
};

inline std::uint64_t now() {
    FILETIME time{};
    GetSystemTimeAsFileTime(&time);
    return (std::uint64_t(time.dwHighDateTime) << 32) | time.dwLowDateTime;
}

inline bool valid_state(UpdateNetworkState state) {
    return state.core || (!state.proxy && !state.tun);
}
inline bool valid(std::uint64_t issued, std::uint64_t current, DWORD origin, DWORD session) {
    return origin == session && current >= issued && current - issued < lifetime;
}
} // namespace detail

inline bool save(const std::filesystem::path& base, std::wstring_view nonce, std::string_view target,
                 UpdateNetworkState state) noexcept try {
    DWORD session = 0;
    const auto issued = detail::now();
    if (!core::update::valid_version(target) || !ProcessIdToSessionId(GetCurrentProcessId(), &session) ||
        !detail::valid_state(state)) return false;
    detail::Record record;
    if (!record.open(base, nonce, true)) return false;
    struct Rollback {
        detail::Record& record;
        bool committed = false;
        ~Rollback() { if (!committed) record.consume(); }
    } rollback{record};
    auto plain = record.identity(nonce, target);
    protected_file::put(plain, session);
    protected_file::put(plain, issued);
    protected_file::put(plain, int(state.core) | (state.proxy << 1) | (state.tun << 2));
    auto input = protected_file::bytes(plain);
    protected_file::Blob sealed;
    if (!CryptProtectData(&input, nullptr, nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN,
                          &sealed.data) || sealed.data.cbData > detail::max_bytes) return false;
    DWORD written = 0;
    rollback.committed = WriteFile(record.handle.get(), sealed.data.pbData, sealed.data.cbData, &written, nullptr)
        && written == sealed.data.cbData && FlushFileBuffers(record.handle.get());
    return rollback.committed;
} catch (...) { return false; }

inline std::optional<UpdateNetworkState> take(const std::filesystem::path& base, std::string_view args,
                                              std::string_view current) noexcept try {
    if (!args.starts_with(detail::option)) return {};
    args.remove_prefix(detail::option.size());
    if (!detail::valid_nonce(args)) return {};
    const std::wstring nonce(args.begin(), args.end());
    detail::Record record;
    // Mark the exclusively held file for deletion *before* examining the
    // contents. Even a failed or interrupted attempt consumes this handoff.
    if (!record.open(base, nonce, false) || !record.consume() || !core::update::valid_version(current) ||
        record.info.nFileSizeHigh || !record.info.nFileSizeLow || record.info.nFileSizeLow > detail::max_bytes)
        return {};
    std::string raw(record.info.nFileSizeLow, '\0');
    DWORD read = 0, session = 0;
    if (!ReadFile(record.handle.get(), raw.data(), DWORD(raw.size()), &read, nullptr) ||
        read != raw.size() || !ProcessIdToSessionId(GetCurrentProcessId(), &session)) return {};
    auto input = protected_file::bytes(raw);
    protected_file::Blob plain;
    if (!CryptUnprotectData(&input, nullptr, nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &plain.data))
        return {};
    const auto expected = record.identity(nonce, current);
    if (!plain.view().starts_with(expected)) return {};
    protected_file::Input data{plain.view().substr(expected.size())};
    const auto origin = DWORD(data.number(MAXDWORD));
    const auto issued = data.number();
    const auto bits = data.number(7);
    UpdateNetworkState state{bool(bits & 1), bool(bits & 2), bool(bits & 4)};
    if (!data.data.empty() || !detail::valid_state(state) ||
        !detail::valid(issued, detail::now(), origin, session)) return {};
    return state;
} catch (...) { return {}; }

inline void discard(const std::filesystem::path& base, std::wstring_view nonce) noexcept try {
    detail::Record record;
    if (record.open(base, nonce, false)) record.consume();
} catch (...) {}

// Only at startup, after acquiring the single-instance mutex and attempting
// take(). A normal launch abandons any outstanding restore, never applies it.
inline void cleanup(const std::filesystem::path& base) noexcept try {
    detail::Directory root;
    if (!root.open(base)) return;
    for (const auto& entry : std::filesystem::directory_iterator(root.path))
        discard(base, entry.path().filename().native());
} catch (...) {}
} // namespace fc::resume
#endif
