#pragma once

#include "platform_text.h"
#ifdef __APPLE__
#include "mac_protection.h"
#include "mac_storage.h"
#else
#include <windows.h>
#include <wincrypt.h>
#endif
#include <cstdint>
#include <filesystem>
#include <memory>
#include <string>
#include <string_view>

// One binary codec and current-user protected storage for subscription snapshots
// and manual credentials. Each caller supplies its own signature and limits.
namespace fc::protected_file {
namespace fs = std::filesystem;
inline void put(std::string& out, std::uint64_t n) {
    for (int i = 0; i < 8; ++i) { out += static_cast<char>(n & 255); n >>= 8; }
}
inline void put(std::string& out, std::string_view value) {
    put(out, value.size());
    out += value;
}
struct InvalidSnapshot {};
struct Input {
    std::string_view data;
    std::uint64_t number(std::uint64_t max = UINT64_MAX) {
        if (data.size() < 8) throw InvalidSnapshot{};
        std::uint64_t n = 0;
        for (int i = 7; i >= 0; --i) n = (n << 8) | static_cast<unsigned char>(data[i]);
        data.remove_prefix(8);
        if (n > max) throw InvalidSnapshot{};
        return n;
    }
    std::string_view view(std::size_t limit) {
        const auto n = number(limit);
        if (n > data.size()) throw InvalidSnapshot{};
        const auto result = data.substr(0, n);
        data.remove_prefix(n);
        return result;
    }
    std::string text(std::size_t limit) { return std::string(view(limit)); }
};

#ifdef __APPLE__
struct Blob {
    Blob() = default;
    Blob(const Blob&) = delete;
    Blob& operator=(const Blob&) = delete;
    std::string data;
    std::string_view view() const { return data; }
    ~Blob() { platform_text::wipe(data.data(), data.size()); }
};
inline bool write_new(const fs::path& dest, std::string& data, std::size_t max_storage) {
    struct Cleanup {
        std::string& text;
        ~Cleanup() { platform_text::wipe(text.data(), text.size()); }
    } cleanup{data};
    if (dest.empty() || data.empty() || data.size() > max_storage) return false;
    const auto sealed = mac_protection::seal(data);
    return !sealed.empty() && sealed.size() <= max_storage && mac_storage::write(dest, sealed, false);
}
inline bool read(const fs::path& src, Blob& plain, std::size_t max_storage) {
    std::string sealed;
    if (!plain.data.empty() || mac_storage::read(src, sealed, max_storage) != mac_storage::Read::ok) return false;
    plain.data = mac_protection::open(sealed);
    return !plain.data.empty() && plain.data.size() <= max_storage;
}
#else
struct Blob {
    Blob() = default;
    Blob(const Blob&) = delete;
    Blob& operator=(const Blob&) = delete;
    std::string_view view() const {
        return {reinterpret_cast<const char*>(data.pbData), data.cbData};
    }
    DATA_BLOB data{};
    ~Blob() {
        if (data.pbData) { SecureZeroMemory(data.pbData, data.cbData); LocalFree(data.pbData); }
    }
};
inline DATA_BLOB bytes(std::string& buf) {
    return {static_cast<DWORD>(buf.size()), reinterpret_cast<BYTE*>(buf.data())};
}
using File = std::unique_ptr<void, decltype(&CloseHandle)>;

// Never replace an existing file. The caller publishes its index only after
// a successful write and can discard the new file if that commit fails.
inline bool write_new(const fs::path& dest, std::string& data, std::size_t max_storage) {
    if (dest.empty() || data.empty() || data.size() > max_storage) {
        SecureZeroMemory(data.data(), data.size());
        return false;
    }
    Blob sealed;
    auto raw = bytes(data);
    const bool protected_ok = CryptProtectData(&raw, nullptr, nullptr, nullptr, nullptr,
                                               CRYPTPROTECT_UI_FORBIDDEN, &sealed.data) != FALSE;
    SecureZeroMemory(data.data(), data.size());
    if (!protected_ok || sealed.data.cbData > max_storage) return false;
    std::error_code error;
    fs::create_directories(dest.parent_path(), error);
    if (error) return false;
    auto handle = CreateFileW(dest.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                              FILE_ATTRIBUTE_NOT_CONTENT_INDEXED, nullptr);
    if (handle == INVALID_HANDLE_VALUE) return false;
    File file(handle, CloseHandle);
    DWORD written = 0;
    if (WriteFile(handle, sealed.data.pbData, sealed.data.cbData, &written, nullptr) &&
        written == sealed.data.cbData && FlushFileBuffers(handle)) return true;
    file.reset();
    DeleteFileW(dest.c_str());
    return false;
}

inline bool read(const fs::path& src, Blob& plain, std::size_t max_storage) {
    if (src.empty() || plain.data.pbData) return false;
    const auto handle = CreateFileW(src.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                                    OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (handle == INVALID_HANDLE_VALUE) return false;
    File file(handle, CloseHandle);
    BY_HANDLE_FILE_INFORMATION info{};
    if (!GetFileInformationByHandle(handle, &info) || info.nFileSizeHigh || !info.nFileSizeLow ||
        (info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) ||
        info.nFileSizeLow > max_storage) return false;
    std::string encrypted(info.nFileSizeLow, '\0');
    DWORD count = 0;
    if (!ReadFile(handle, encrypted.data(), info.nFileSizeLow, &count, nullptr) || count != info.nFileSizeLow) return false;
    auto cipher = bytes(encrypted);
    if (!CryptUnprotectData(&cipher, nullptr, nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &plain.data)) return false;
    return plain.data.cbData > 0 && plain.data.cbData <= max_storage;
}
#endif
} // namespace fc::protected_file
