#pragma once

#include "update_url.h"
#include <string>

namespace fc::core::update::url {

inline constexpr std::string_view app_asset = "daffy-loong-setup.exe";

inline bool app_repository(std::string_view repository) noexcept {
    const auto slash = repository.find('/');
    if (slash == repository.npos || !slash || slash > 39) return false;
    const auto owner = repository.substr(0, slash), name = repository.substr(slash + 1);
    if (owner.front() == '-' || owner.back() == '-' || name.empty() || name.size() > 100 ||
        name == "." || name == "..") return false;
    const auto common = [](char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-';
    };
    for (char c : owner) if (!common(c)) return false;
    for (char c : name) if (!common(c) && c != '_' && c != '.') return false;
    return true;
}

inline std::string app_metadata_url(std::string_view repo) {
    return "https://api.github.com/repos/" + std::string(repo) + "/releases/latest";
}

inline std::string app_download_url(std::string_view repo, std::string_view tag) {
    return "https://github.com/" + std::string(repo) + "/releases/download/" +
           std::string(tag) + "/" + std::string(app_asset);
}

// Desktop builds accept only their own repository and exact asset. Leave the
// core's initial URL allowlist separate. Both use the same signed CDN redirects.
inline std::optional<Target> app_initial(std::string_view input, std::string_view repo) {
    if (!app_repository(repo) || input.size() > max_length) return {};
    if (input == app_metadata_url(repo))
        return Target{Kind::metadata, "api.github.com", input.substr(sizeof("https://api.github.com") - 1)};
    constexpr std::string_view host = "https://github.com";
    if (!input.starts_with(host)) return {};
    const auto prefix = "/" + std::string(repo) + "/releases/download/";
    const auto path = input.substr(host.size());
    if (!path.starts_with(prefix)) return {};
    const auto tail = path.substr(prefix.size());
    const auto slash = tail.find('/');
    if (slash == tail.npos || !version(tail.substr(0, slash)) || tail.substr(slash + 1) != app_asset) return {};
    return Target{Kind::archive, "github.com", path};
}

} // namespace fc::core::update::url
