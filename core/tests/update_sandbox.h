#pragma once
#include "fake_package.h"
#include "update_detail.h"
#include <windows.h>
#include <bcrypt.h>
#include <array>
#include <vector>

namespace fc::core::update::test {

#define SANDBOX_CHECK(expr) do { if (!(expr)) throw __LINE__; } while (false)

struct File {
    HANDLE handle;
    File(const std::wstring& path, DWORD mode, DWORD disposition)
        : handle(CreateFileW(path.c_str(), mode, FILE_SHARE_READ, nullptr, disposition,
                             FILE_FLAG_OPEN_REPARSE_POINT, nullptr)) {
        SANDBOX_CHECK(handle != INVALID_HANDLE_VALUE);
    }
    File(const File&) = delete;
    ~File() { CloseHandle(handle); }
};

inline std::string get(const std::wstring& path) {
    File file(path, GENERIC_READ, OPEN_EXISTING);
    std::array<char, 4096> bytes{};
    DWORD got = 0;
    SANDBOX_CHECK(ReadFile(file.handle, bytes.data(), static_cast<DWORD>(bytes.size()), &got, nullptr));
    SANDBOX_CHECK(got < bytes.size());
    return {bytes.data(), got};
}

inline void put(const std::wstring& path, std::string_view data, DWORD disposition = CREATE_NEW) {
    File file(path, GENERIC_WRITE, disposition);
    DWORD count = 0;
    SANDBOX_CHECK(WriteFile(file.handle, data.data(), static_cast<DWORD>(data.size()), &count, nullptr));
    SANDBOX_CHECK(count == data.size());
}

// Each fixture requires a CMake test cwd, creates its own fresh child, and
// removes only its explicitly named fixtures. No shell, recursive cleanup,
// process creation or machine-wide temporary directory.
struct Sandbox {
    std::wstring dir;
    std::vector<std::wstring> files;
    std::wstring manifest;

    Sandbox() {
        std::wstring cwd(32768, L'\0');
        const auto n = GetCurrentDirectoryW(static_cast<DWORD>(cwd.size()), cwd.data());
        SANDBOX_CHECK(n > 3 && n < cwd.size());
        cwd.resize(n);
        SANDBOX_CHECK(cwd[1] == L':' && cwd[2] == L'\\');
        const auto cmake = GetFileAttributesW((cwd + L"\\CMakeFiles").c_str());
        const auto ctest = GetFileAttributesW((cwd + L"\\CTestTestfile.cmake").c_str());
        SANDBOX_CHECK(cmake != INVALID_FILE_ATTRIBUTES && (cmake & FILE_ATTRIBUTE_DIRECTORY));
        SANDBOX_CHECK(ctest != INVALID_FILE_ATTRIBUTES && !(ctest & FILE_ATTRIBUTE_DIRECTORY));
        std::array<UCHAR, 16> nonce{};
        SANDBOX_CHECK(BCryptGenRandom(nullptr, nonce.data(), static_cast<ULONG>(nonce.size()),
                              BCRYPT_USE_SYSTEM_PREFERRED_RNG) >= 0);
        dir = cwd + L"\\fc-store-test-";
        constexpr wchar_t digits[] = L"0123456789abcdef";
        for (const auto c : nonce) {
            dir += digits[c >> 4];
            dir += digits[c & 15];
        }
        SANDBOX_CHECK(CreateDirectoryW(dir.c_str(), nullptr));
        manifest = file(L"fc-mihomo.manifest");
    }
    Sandbox(const Sandbox&) = delete;
    ~Sandbox() {
        for (const auto& path : files) DeleteFileW(path.c_str());
        RemoveDirectoryW(dir.c_str());
    }
    std::wstring file(std::wstring_view leaf) {
        SANDBOX_CHECK(!leaf.empty() && leaf.find_first_of(L"/\\:") == leaf.npos);
        files.push_back(dir + L"\\" + std::wstring(leaf));
        return files.back();
    }
    std::wstring binary(std::wstring_view version, std::string_view image) {
        const auto hash = sha256(image);
        SANDBOX_CHECK(hash.ok());
        return file(L"mihomo-" + std::wstring(version) + L"-" +
                    std::wstring(hash.value.begin(), hash.value.end()) + L".exe");
    }
};
#undef SANDBOX_CHECK

} // namespace fc::core::update::test
