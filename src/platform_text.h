#pragma once
#include <ctime>
#include <filesystem>
#include <string_view>
#ifdef _WIN32
#include <windows.h>
#else
#include <unistd.h>
#endif

namespace fc::platform_text {
inline bool utf8(std::string_view text) {
#ifdef _WIN32
    return text.empty() || MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), int(text.size()), nullptr, 0) > 0;
#else
    // Reject overlong forms, isolated continuation bytes, surrogates, and
    // values beyond Unicode's last code point. No conversion or replacement.
    for (std::size_t i = 0; i < text.size();) {
        const auto lead = static_cast<unsigned char>(text[i++]);
        if (lead < 0x80) continue;
        if (lead < 0xc2 || lead > 0xf4) return false;
        const unsigned count = lead < 0xe0 ? 1 : lead < 0xf0 ? 2 : 3;
        if (text.size() - i < count) return false;
        const auto next = static_cast<unsigned char>(text[i]);
        if ((lead == 0xe0 && next < 0xa0) || (lead == 0xed && next > 0x9f) ||
            (lead == 0xf0 && next < 0x90) || (lead == 0xf4 && next > 0x8f)) return false;
        for (unsigned n = 0; n < count; ++n)
            if ((static_cast<unsigned char>(text[i++]) & 0xc0) != 0x80) return false;
    }
    return true;
#endif
}

inline void wipe(void* p, std::size_t length) noexcept {
#ifdef _WIN32
    SecureZeroMemory(p, length);
#else
    auto* bytes = static_cast<volatile unsigned char*>(p);
    while (length--) *bytes++ = 0;
#endif
}

inline bool local_time(std::time_t stamp, std::tm& out) {
#ifdef _WIN32
    return localtime_s(&out, &stamp) == 0;
#else
    return localtime_r(&stamp, &out) != nullptr;
#endif
}

inline bool remove_file(const std::filesystem::path& file) noexcept {
#ifdef _WIN32
    return DeleteFileW(file.c_str()) != FALSE;
#else
    return ::unlink(file.c_str()) == 0;
#endif
}
} // namespace fc::platform_text
