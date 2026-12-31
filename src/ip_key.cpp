#include "ip_report.h"
#include "protected_value.h"
#include "local_ini.h"
#include "platform_text.h"

namespace fc::ip {
namespace {
constexpr std::string_view marker = "ipapi.is/v1:";
}
bool valid_key(std::string_view key) {
    return !key.empty() && key.size() <= 256 &&
        key.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.") == key.npos;
}

std::string read_key() {
    const auto fields = ini::read(ini::File::ip);
    if (!fields || !fields->contains("key")) return {};
    auto bytes = protected_value::unprotect(fields->at("key"));
    const auto value = std::string_view(bytes).substr(std::min(bytes.size(), marker.size()));
    std::string key;
    if (bytes.starts_with(marker) && valid_key(value)) key = value;
    platform_text::wipe(bytes.data(), bytes.size());
    return key;
}
bool has_key() {
    auto key = read_key();
    const bool found = !key.empty();
    platform_text::wipe(key.data(), key.size());
    return found;
}
namespace {
constexpr std::string_view dns_marker = "dns-policy/v1:";
bool save(std::optional<std::string_view> key, const DnsPolicy* policy) {
    auto fields = ini::read(ini::File::ip);
    if (!fields || (!fields->empty() && (*fields)["version"] != "1")) return false;
    if (key) {
        if (key->empty()) fields->erase("key");
        else {
            if (!valid_key(*key)) return false;
            std::string data(marker);
            data.append(*key);
            auto cipher = protected_value::protect(data, L"daffy-loong · ipapi.is");
            platform_text::wipe(data.data(), data.size());
            if (cipher.empty()) return false;
            (*fields)["key"] = std::move(cipher);
        }
    }
    if (policy) {
        if (policy->unreadable || parse_dns_policy(policy->lines()) != *policy) return false;
        if (policy->addresses.empty()) fields->erase("dns");
        else {
            std::string data = std::string(dns_marker) + policy->lines();
            auto cipher = protected_value::protect(data, L"daffy-loong · DNS");
            platform_text::wipe(data.data(), data.size());
            if (cipher.empty()) return false;
            (*fields)["dns"] = std::move(cipher);
        }
    }
    std::string text = "[ip]\nversion=1\n";
    for (const auto& [name, value] : *fields)
        if (name != "version") text += name + "=" + value + "\n";
    return ini::write(ini::File::ip, text);
}
} // namespace

DnsPolicy load_dns_policy() {
    const auto fields = ini::read(ini::File::ip);
    if (!fields || (!fields->empty() && (!fields->contains("version") || fields->at("version") != "1")))
        return {{}, true};
    if (!fields->contains("dns")) return {};
    auto bytes = protected_value::unprotect(fields->at("dns"));
    std::optional<DnsPolicy> policy;
    if (bytes.starts_with(dns_marker))
        policy = parse_dns_policy(std::string_view(bytes).substr(dns_marker.size()));
    platform_text::wipe(bytes.data(), bytes.size());
    return policy.value_or(DnsPolicy{{}, true});
}
bool save_key(std::string_view key) {
    return save(key, nullptr);
}
bool save_sources(std::string_view new_key, const DnsPolicy& policy) {
    // Empty input keeps the key. Only the separate remove action clears it.
    return save(new_key.empty() ? std::nullopt : std::optional(new_key), &policy);
}
} // namespace fc::ip
