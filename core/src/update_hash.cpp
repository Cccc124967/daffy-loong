#include "update_detail.h"
#include "update_pin.h"
#include <bcrypt.h>
#include <array>

namespace fc::core::update {

bool valid_sha256(std::string_view hex) noexcept {
    return hex.size() == 64 && hex.find_first_not_of("0123456789abcdef") == hex.npos;
}

namespace {
std::string hex(const UCHAR (&hash)[32]) {
    constexpr char digits[] = "0123456789abcdef";
    std::string result;
    result.reserve(64);
    for (const auto byte : hash) {
        result.push_back(digits[byte >> 4]);
        result.push_back(digits[byte & 15]);
    }
    return result;
}
} // namespace

Result<std::string> sha256(std::string_view bytes) {
    if (bytes.size() > MAXDWORD) return {{Error::too_large}};
    UCHAR hash[32]{};
    const auto rc = BCryptHash(BCRYPT_SHA256_ALG_HANDLE, nullptr, 0,
        reinterpret_cast<PUCHAR>(const_cast<char*>(bytes.data())), static_cast<ULONG>(bytes.size()),
        hash, sizeof(hash));
    if (rc < 0) return {{Error::hash_failed, static_cast<std::uint32_t>(rc)}};
    return {{}, hex(hash)};
}

Status verify_file(HANDLE pinned, std::string_view expected) {
    if (!valid_sha256(expected)) return {Error::hash_mismatch};
    BY_HANDLE_FILE_INFORMATION info{};
    if (!GetFileInformationByHandle(pinned, &info)) return {Error::storage, GetLastError()};
    if (info.nNumberOfLinks != 1 || info.nFileSizeHigh || !info.nFileSizeLow ||
        info.nFileSizeLow > max_image) return {Error::corrupt_install};
    if (!SetFilePointerEx(pinned, {}, nullptr, FILE_BEGIN)) return {Error::storage, GetLastError()};
    struct Hash {
        BCRYPT_HASH_HANDLE value{};
        ~Hash() { if (value) BCryptDestroyHash(value); }
    } hash;
    auto rc = BCryptCreateHash(BCRYPT_SHA256_ALG_HANDLE, &hash.value, nullptr, 0, nullptr, 0, 0);
    if (rc < 0) return {Error::hash_failed, static_cast<std::uint32_t>(rc)};
    std::array<UCHAR, 64 * 1024> block;
    DWORD total = 0;
    while (total < info.nFileSizeLow) {
        DWORD count = 0;
        if (!ReadFile(pinned, block.data(), static_cast<DWORD>(block.size()), &count, nullptr))
            return {Error::storage, GetLastError()};
        if (!count || count > info.nFileSizeLow - total) return {Error::corrupt_install};
        rc = BCryptHashData(hash.value, block.data(), count, 0);
        if (rc < 0) return {Error::hash_failed, static_cast<std::uint32_t>(rc)};
        total += count;
    }
    UCHAR digest[32]{};
    rc = BCryptFinishHash(hash.value, digest, sizeof(digest), 0);
    if (rc < 0) return {Error::hash_failed, static_cast<std::uint32_t>(rc)};
    return hex(digest) == expected ? Status{} : Status{Error::hash_mismatch};
}

} // namespace fc::core::update
