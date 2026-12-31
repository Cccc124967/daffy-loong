#include "auth.h"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <bcrypt.h>

#include <span>
#include <stdexcept>

namespace fc::mcp {
namespace {
using Digest = std::array<unsigned char, 32>;
constexpr std::size_t tag_size = 64;

void random_bytes(std::span<unsigned char> output) {
    if (!BCRYPT_SUCCESS(BCryptGenRandom(nullptr, output.data(), static_cast<ULONG>(output.size()),
                                        BCRYPT_USE_SYSTEM_PREFERRED_RNG))) {
        SecureZeroMemory(output.data(), output.size());
        throw std::runtime_error("BCrypt random generation failed");
    }
}

std::string lowercase_hex(std::span<const unsigned char> bytes) {
    constexpr char digits[] = "0123456789abcdef";
    std::string text(2 * bytes.size(), '\0');
    for (std::size_t i = 0; i < bytes.size(); ++i) {
        text[2 * i] = digits[bytes[i] >> 4];
        text[2 * i + 1] = digits[bytes[i] & 15];
    }
    return text;
}

struct Hmac {
    BCRYPT_ALG_HANDLE algorithm = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    Hmac() = default;
    Hmac(const Hmac&) = delete;
    Hmac& operator=(const Hmac&) = delete;
    ~Hmac() {
        if (hash) BCryptDestroyHash(hash);
        if (algorithm) BCryptCloseAlgorithmProvider(algorithm, 0);
    }

    bool append(std::string_view data) const noexcept {
        if (data.empty()) return true;
        if (data.size() > MAXDWORD) return false;
        return BCRYPT_SUCCESS(BCryptHashData(hash, reinterpret_cast<PUCHAR>(const_cast<char*>(data.data())),
                                            static_cast<ULONG>(data.size()), 0));
    }
};

Digest mac(const Digest& key, std::string_view domain, std::string_view body = {}) {
    Hmac h;
    Digest digest{};
    // BCrypt input buffers are read-only despite their non-const declarations.
    if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&h.algorithm, BCRYPT_SHA256_ALGORITHM, nullptr,
                                                    BCRYPT_ALG_HANDLE_HMAC_FLAG)) ||
        !BCRYPT_SUCCESS(BCryptCreateHash(h.algorithm, &h.hash, nullptr, 0, const_cast<PUCHAR>(key.data()),
                                        static_cast<ULONG>(key.size()), 0)) ||
        !h.append(domain) || !h.append(body) ||
        !BCRYPT_SUCCESS(BCryptFinishHash(h.hash, digest.data(), static_cast<ULONG>(digest.size()), 0)))
        throw std::runtime_error("BCrypt HMAC failed");
    return digest;
}

bool single_line(std::string_view text) noexcept {
    return !text.empty() && text.find_first_of("\0\r\n", 0, 3) == text.npos;
}
} // namespace

std::string random_id() {
    std::array<unsigned char, 16> id{};
    random_bytes(id);
    return lowercase_hex(id);
}

Auth::Auth() { random_bytes(key_); }
Auth::~Auth() { SecureZeroMemory(key_.data(), key_.size()); }

std::string Auth::secret() const { return lowercase_hex(key_); }

std::array<unsigned char, 32> Auth::board_identity(std::string_view ordered_ids) const {
    return mac(key_, "board-identity\n", ordered_ids);
}

std::string Auth::channel() const {
    const auto digest = mac(key_, "FuckingClash.MCP.v1");
    return lowercase_hex(std::span(digest).first<16>());
}

std::optional<std::string_view> Auth::verify(std::string_view line) const {
    if (line.size() <= tag_size || line[tag_size] != ' ') return std::nullopt;
    const auto json = line.substr(tag_size + 1);
    if (!single_line(json)) return std::nullopt;
    const auto expected = lowercase_hex(mac(key_, "request\n", json));
    // Compare all 64 canonical lowercase hex characters. Volatile reduction
    // keeps the compiler from substituting an early-exit string comparison.
    volatile unsigned difference = 0;
    for (std::size_t i = 0; i < tag_size; ++i)
        difference = difference | (static_cast<unsigned char>(expected[i]) ^ static_cast<unsigned char>(line[i]));
    if (difference != 0) return std::nullopt;
    return json;
}

std::string Auth::sign(std::string_view json) const {
    if (!single_line(json)) return {};
    auto out = lowercase_hex(mac(key_, "response\n", json));
    out.push_back(' ');
    out.append(json);
    return out;
}

} // namespace fc::mcp
