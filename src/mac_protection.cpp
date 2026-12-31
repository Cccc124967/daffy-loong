#include "mac_protection.h"
#include "mac_storage.h"
#include "platform_text.h"
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <memory>
#include <mutex>
#include <type_traits>
#include <utility>

namespace fc::mac_protection {
namespace {
template<class T> using Owned = std::unique_ptr<std::remove_pointer_t<T>, decltype(&CFRelease)>;
template<class T> Owned<T> hold(T value) { return Owned<T>(value, &CFRelease); }

auto dictionary() {
    return hold(CFDictionaryCreateMutable(nullptr, 0, &kCFTypeDictionaryKeyCallBacks,
                                         &kCFTypeDictionaryValueCallBacks));
}
auto bytes(std::string_view text) {
    return hold(CFDataCreateWithBytesNoCopy(nullptr, reinterpret_cast<const UInt8*>(text.data()),
                                           CFIndex(text.size()), kCFAllocatorNull));
}
std::string_view contents(CFDataRef data) {
    return {reinterpret_cast<const char*>(CFDataGetBytePtr(data)), std::size_t(CFDataGetLength(data))};
}

constexpr auto marker = mac_storage::protection_marker;
#if defined(FC_MAC_DEVELOPMENT_KEYFILE) && FC_MAC_DEVELOPMENT_KEYFILE
// Explicitly selected only for disposable development builds where changing
// ad-hoc signatures or a locked SSH login keychain would prevent automation.
// The normal build never falls back to a key on disk.
Owned<SecKeyRef> private_key(bool create) {
    const auto dir = mac_storage::root();
    if (dir.empty()) return hold(SecKeyRef{});
    const auto file = dir / ".development-key";
    std::string raw;
    struct Cleanup {
        std::string& value;
        ~Cleanup() { platform_text::wipe(value.data(), value.size()); }
    } cleanup{raw};
    auto options = dictionary();
    CFDictionarySetValue(options.get(), kSecAttrKeyType, kSecAttrKeyTypeECSECPrimeRandom);
    const auto status = mac_storage::read(file, raw, 1024);
    if (status == mac_storage::Read::ok) {
        struct stat st{};
        if (::lstat(file.c_str(), &st) || (st.st_mode & 0777) != 0600) return hold(SecKeyRef{});
        CFDictionarySetValue(options.get(), kSecAttrKeyClass, kSecAttrKeyClassPrivate);
        return hold(SecKeyCreateWithData(bytes(raw).get(), options.get(), nullptr));
    }
    if (!create || status != mac_storage::Read::missing) return hold(SecKeyRef{});
    const int bits = 256;
    auto size = hold(CFNumberCreate(nullptr, kCFNumberIntType, &bits));
    CFDictionarySetValue(options.get(), kSecAttrKeySizeInBits, size.get());
    auto key = hold(SecKeyCreateRandomKey(options.get(), nullptr));
    if (!key) return key;
    auto data = hold(SecKeyCopyExternalRepresentation(key.get(), nullptr));
    if (!data || !mac_storage::write(file, contents(data.get()), false)) return hold(SecKeyRef{});
    return key;
}
#else
Owned<SecKeyRef> private_key(bool create) {
    auto tag = bytes("daffy-loong.profile.v1");
    auto query = dictionary();
    CFDictionarySetValue(query.get(), kSecClass, kSecClassKey);
    CFDictionarySetValue(query.get(), kSecAttrKeyType, kSecAttrKeyTypeECSECPrimeRandom);
    CFDictionarySetValue(query.get(), kSecAttrKeyClass, kSecAttrKeyClassPrivate);
    CFDictionarySetValue(query.get(), kSecAttrApplicationTag, tag.get());
    CFDictionarySetValue(query.get(), kSecReturnRef, kCFBooleanTrue);
    CFTypeRef ref = nullptr;
    const auto status = SecItemCopyMatching(query.get(), &ref);
    if (status == errSecSuccess && ref && CFGetTypeID(ref) == SecKeyGetTypeID())
        return hold(static_cast<SecKeyRef>(const_cast<void*>(ref)));
    if (ref) CFRelease(ref);
    // Never replace an unreadable or locked key, or create one on read.
    if (!create || status != errSecItemNotFound) return hold(SecKeyRef{});
    auto attributes = dictionary();
    CFDictionarySetValue(attributes.get(), kSecAttrApplicationTag, tag.get());
    CFDictionarySetValue(attributes.get(), kSecAttrLabel, CFSTR("daffy-loong"));
    CFDictionarySetValue(attributes.get(), kSecAttrIsPermanent, kCFBooleanTrue);
    auto options = dictionary();
    const int bits = 256;
    auto size = hold(CFNumberCreate(nullptr, kCFNumberIntType, &bits));
    CFDictionarySetValue(options.get(), kSecAttrKeyType, kSecAttrKeyTypeECSECPrimeRandom);
    CFDictionarySetValue(options.get(), kSecAttrKeySizeInBits, size.get());
    CFDictionarySetValue(options.get(), kSecPrivateKeyAttrs, attributes.get());
    return hold(SecKeyCreateRandomKey(options.get(), nullptr));
}
#endif
std::mutex key_lock;
} // namespace

std::string seal(std::string_view data) {
    if (data.empty() || !mac_storage::compatible_protection()) return {};
    std::lock_guard lock(key_lock);
    auto key = private_key(true);
    if (!key) return {};
    auto pub = hold(SecKeyCopyPublicKey(key.get()));
    if (!pub) return {};
    auto result = hold(SecKeyCreateEncryptedData(pub.get(),
        kSecKeyAlgorithmECIESEncryptionStandardVariableIVX963SHA256AESGCM, bytes(data).get(), nullptr));
    if (!result || !mac_storage::compatible_protection(true)) return {};
    return std::string(marker).append(contents(result.get()));
}
std::string open(std::string_view sealed) {
    if (!sealed.starts_with(marker) || sealed.size() == marker.size()) return {};
    sealed.remove_prefix(marker.size());
    std::lock_guard lock(key_lock);
    auto key = private_key(false);
    if (!key) return {};
    auto result = hold(SecKeyCreateDecryptedData(key.get(),
        kSecKeyAlgorithmECIESEncryptionStandardVariableIVX963SHA256AESGCM, bytes(sealed).get(), nullptr));
    return result ? std::string(contents(result.get())) : std::string{};
}

// Text-only settings use hexadecimal to keep every INI value on a single line.
std::string encode(std::string_view data) {
    static constexpr char digits[] = "0123456789abcdef";
    std::string value;
    value.reserve(data.size() * 2);
    for (unsigned char c : data) {
        value.push_back(digits[c >> 4]);
        value.push_back(digits[c & 15]);
    }
    return value;
}
std::string decode(std::string_view encoded) {
    constexpr std::string_view digits = "0123456789abcdef";
    if (encoded.size() % 2) return {};
    std::string value;
    value.reserve(encoded.size() / 2);
    while (!encoded.empty()) {
        auto hi = digits.find(encoded.front()), lo = digits.find(encoded[1]);
        if (hi == digits.npos || lo == digits.npos) return {};
        value.push_back(static_cast<char>(hi * 16 + lo));
        encoded.remove_prefix(2);
    }
    return value;
}
} // namespace fc::mac_protection
