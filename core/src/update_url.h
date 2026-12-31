#pragma once

#include <cstddef>
#include <optional>
#include <string_view>

namespace fc::core::update::url {

inline constexpr std::size_t max_length = 8192;
inline constexpr unsigned max_redirects = 3;
enum class Kind { metadata, archive, asset };

// Views refer to the caller's input. The authority and request target go to
// separate WinHTTP functions. Never give a redirect URL to an automatic parser.
struct Target {
    Kind kind;
    std::string_view host, path;
};

inline bool decimal(std::string_view s, std::size_t limit) noexcept {
    if (s.empty() || s.size() > limit || (s[0] == '0' && s.size() != 1)) return false;
    for (const char c : s)
        if (c < '0' || c > '9') return false;
    return true;
}

inline bool version(std::string_view tag) noexcept {
    if (!tag.starts_with('v')) return false;
    tag.remove_prefix(1);
    for (int i = 0; i < 2; ++i) {
        const auto dot = tag.find('.');
        if (dot == tag.npos || !decimal(tag.substr(0, dot), 10)) return false;
        tag.remove_prefix(dot + 1);
    }
    return decimal(tag, 10);
}

inline bool metadata_path(std::string_view path) noexcept {
    constexpr std::string_view releases = "/repos/MetaCubeX/mihomo/releases/";
    constexpr std::string_view assets = "/assets?per_page=100&page=";
    if (!path.starts_with(releases)) return false;
    path.remove_prefix(releases.size());
    if (path == "latest") return true;
    const auto slash = path.find('/');
    if (slash == path.npos || !decimal(path.substr(0, slash), 20) || path.front() == '0') return false;
    path.remove_prefix(slash);
    return path.size() == assets.size() + 1 && path.starts_with(assets) &&
           path.back() >= '1' && path.back() <= '5';
}

inline bool archive_path(std::string_view path) noexcept {
    constexpr std::string_view prefix = "/MetaCubeX/mihomo/releases/download/";
    constexpr std::string_view filename = "mihomo-windows-";
    if (!path.starts_with(prefix)) return false;
    path.remove_prefix(prefix.size());
    const auto slash = path.find('/');
    const auto tag = path.substr(0, slash);
    if (slash == path.npos || !version(tag)) return false;
    path.remove_prefix(slash + 1);
    if (!path.starts_with(filename) || !path.ends_with(".zip")) return false;
    path.remove_prefix(filename.size());
    path.remove_suffix(4);
    if (!path.ends_with(tag)) return false;
    path.remove_suffix(tag.size());
    return path == "amd64-v1-" || path == "amd64-compatible-" || path == "arm64-";
}

inline int hex(char c) noexcept {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

// Signed release URLs contain escaped slashes, spaces, and base64 symbols.
// Validate the raw query and send it verbatim so its signature remains valid.
inline bool asset_query(std::string_view query) noexcept {
    if (query.empty()) return false;
    for (std::size_t i = 0; i < query.size(); ++i) {
        const auto c = query[i];
        if (c == '%') {
            if (i + 2 >= query.size()) return false;
            const int a = hex(query[i + 1]), b = hex(query[i + 2]);
            if (a < 0 || b < 0) return false;
            const int byte = 16 * a + b;
            if (byte < 32 || byte > 126 || byte == '\\' || byte == '%' || byte == '#') return false;
            i += 2;
        } else if (!(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') &&
                   !(c >= '0' && c <= '9') && std::string_view("-_.~=&+").find(c) == query.npos) {
            return false;
        }
    }
    return true;
}

inline bool asset_path(std::string_view host, std::string_view path) noexcept {
    constexpr std::string_view prefix = "/github-production-release-asset/";
    constexpr std::string_view legacy = "/github-production-release-asset-2e65be/";
    if (path.starts_with(prefix)) path.remove_prefix(prefix.size());
    else if (host == "objects.githubusercontent.com" && path.starts_with(legacy))
        path.remove_prefix(legacy.size());
    else return false;
    const auto slash = path.find('/');
    if (slash == path.npos || !decimal(path.substr(0, slash), 20) || path.front() == '0') return false;
    path.remove_prefix(slash + 1);
    const auto query = path.find('?');
    const auto id = path.substr(0, query);
    if (id.size() != 36) return false;
    for (std::size_t i = 0; i < id.size(); ++i) {
        const bool dash = i == 8 || i == 13 || i == 18 || i == 23;
        if (dash ? id[i] != '-' : hex(id[i]) < 0) return false;
    }
    return query == path.npos || asset_query(path.substr(query + 1));
}

inline std::optional<Target> parse(std::string_view input, bool redirect) noexcept {
    if (input.size() > max_length || !input.starts_with("https://")) return {};
    input.remove_prefix(8);
    const auto slash = input.find('/');
    if (slash == input.npos) return {};
    auto host = input.substr(0, slash);
    const auto path = input.substr(slash);
    if (host.ends_with(":443")) host.remove_suffix(4);
    if (redirect) {
        if ((host == "release-assets.githubusercontent.com" || host == "objects.githubusercontent.com" ||
             host == "github-releases.githubusercontent.com") && asset_path(host, path))
            return Target{Kind::asset, host, path};
    } else {
        if (host == "api.github.com" && metadata_path(path))
            return Target{Kind::metadata, host, path};
        if (host == "github.com" && archive_path(path))
            return Target{Kind::archive, host, path};
    }
    return {};
}

inline std::optional<Target> initial(std::string_view input) noexcept {
    return parse(input, false);
}

inline std::optional<Target> follow(Kind current, unsigned previous_redirects,
                                    std::string_view location) noexcept {
    if (current == Kind::metadata || previous_redirects >= max_redirects) return {};
    return parse(location, true);
}

} // namespace fc::core::update::url
