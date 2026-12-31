#pragma once

#ifdef __APPLE__
#include "mac_protection.h"
namespace fc::protected_value {
inline std::string protect(std::string& data, const wchar_t*) {
    return mac_protection::encode(mac_protection::seal(data));
}
inline std::string unprotect(const std::string& encoded) {
    return mac_protection::open(mac_protection::decode(encoded));
}
} // namespace fc::protected_value
#else
#include <windows.h>
#include <dpapi.h>
#include <wincrypt.h>
#include <memory>
#include <string>

namespace fc::protected_value {

// Store one record under the current Windows account. Each caller verifies
// its own version marker inside the protected payload before using the data.
inline std::string protect(std::string& data, const wchar_t* description) {
    DATA_BLOB source{DWORD(data.size()), reinterpret_cast<BYTE*>(data.data())}, blob{};
    if (!CryptProtectData(&source, description, nullptr, nullptr, nullptr,
                          CRYPTPROTECT_UI_FORBIDDEN, &blob)) return {};
    std::unique_ptr<void, decltype(&LocalFree)> cleanup(blob.pbData, LocalFree);
    constexpr DWORD format = CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF;
    DWORD size = 0;
    if (!CryptBinaryToStringA(blob.pbData, blob.cbData, format, nullptr, &size)) return {};
    std::string result(size, '\0');
    if (!CryptBinaryToStringA(blob.pbData, blob.cbData, format, result.data(), &size)) return {};
    result.resize(size);
    return result;
}

inline std::string unprotect(const std::string& encoded) {
    std::string bytes(encoded.size(), '\0');
    DATA_BLOB source{DWORD(bytes.size()), reinterpret_cast<BYTE*>(bytes.data())}, blob{};
    if (!CryptStringToBinaryA(encoded.data(), DWORD(encoded.size()), CRYPT_STRING_BASE64 | CRYPT_STRING_STRICT,
                              source.pbData, &source.cbData, nullptr, nullptr) ||
        !CryptUnprotectData(&source, nullptr, nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &blob)) return {};
    const auto wipe = [size = blob.cbData](BYTE* p) {
        SecureZeroMemory(p, size);
        LocalFree(p);
    };
    std::unique_ptr<BYTE, decltype(wipe)> cleanup(blob.pbData, wipe);
    return {reinterpret_cast<char*>(blob.pbData), blob.cbData};
}

} // namespace fc::protected_value
#endif
