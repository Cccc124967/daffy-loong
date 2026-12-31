#pragma once

#include <string>
#include <string_view>
#include <vector>

namespace fc {

// Shared by the manual node form and catalog validation.
// https://wiki.metacubex.one/config/proxies/ss/#cipher
inline const std::vector<std::string>& shadowsocks_ciphers() {
    static const std::vector<std::string> ciphers{
        "aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305",
        "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305",
        "xchacha20-ietf-poly1305", "aes-192-gcm",
        "aes-128-ccm", "aes-192-ccm", "aes-256-ccm",
        "aes-128-gcm-siv", "aes-256-gcm-siv",
        "chacha8-ietf-poly1305", "xchacha8-ietf-poly1305",
        "lea-128-gcm", "lea-192-gcm", "lea-256-gcm",
        "rabbit128-poly1305", "aegis-128l", "aegis-256", "aez-384", "deoxys-ii-256-128",
        "aes-128-ctr", "aes-192-ctr", "aes-256-ctr",
        "aes-128-cfb", "aes-192-cfb", "aes-256-cfb",
        "chacha20-ietf", "chacha20", "xchacha20", "rc4-md5", "none"
    };
    return ciphers;
}

// SS2022 takes standard padded Base64. Check the encoded form without
// allocating a decoded copy of the secret. Only AES accepts chained keys.
inline int ss2022_key_bytes(std::string_view cipher) {
    if (cipher == "2022-blake3-aes-128-gcm") return 16;
    if (cipher == "2022-blake3-aes-256-gcm" || cipher == "2022-blake3-chacha20-poly1305") return 32;
    return 0;
}

inline bool valid_ss2022_password(std::string_view cipher, std::string_view text) {
    const auto bytes = ss2022_key_bytes(cipher);
    if (!bytes) return true;
    constexpr std::string_view alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for (;;) {
        const auto delimiter = text.find(':');
        const auto key = text.substr(0, delimiter);
        if (key.size() != (bytes == 16 ? 24u : 44u) ||
            key.find_first_not_of(alphabet) != (bytes == 16 ? 22u : 43u) ||
            !key.ends_with(bytes == 16 ? "==" : "=")) return false;
        if (delimiter == text.npos) return true;
        if (cipher == "2022-blake3-chacha20-poly1305") return false;
        text.remove_prefix(delimiter + 1);
    }
}

} // namespace fc
