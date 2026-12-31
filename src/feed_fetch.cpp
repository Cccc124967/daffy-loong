#include "feed_fetch.h"
#include "speed_address.h"
#include <charconv>
#include <limits>
#include <utility>

namespace fc::feed {
namespace {
std::string_view trim(std::string_view s) {
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) s.remove_prefix(1);
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t')) s.remove_suffix(1);
    return s;
}

std::string lowercase(std::string_view value) {
    std::string result(value);
    for (char& c : result) if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
    return result;
}

template<class T>
bool decimal(std::string_view value, T& out) {
    if (value.empty()) return false;
    const auto end = value.data() + value.size();
    const auto parsed = std::from_chars(value.data(), end, out);
    return parsed.ec == std::errc{} && parsed.ptr == end;
}

constexpr std::size_t url_limit = 8192;
int hex(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

// Preserve existing escapes and query signatures. Escape raw UTF-8 bytes for
// WinHTTP without interpreting anything in the user-supplied query string.
bool request_path(std::string_view raw, std::string& path) {
    if (!raw.starts_with('/')) path = "/";
    if (raw.starts_with("//")) return false;
    constexpr char digits[] = "0123456789ABCDEF";
    for (std::size_t i = 0; i < raw.size(); ++i) {
        const auto ch = static_cast<unsigned char>(raw[i]);
        if (ch == '%') {
            if (i + 2 >= raw.size()) return false;
            const int a = hex(raw[i + 1]), b = hex(raw[i + 2]);
            if (a < 0 || b < 0) return false;
            const int byte = 16 * a + b;
            if (byte < 32 || byte == 127 || byte == '\\') return false;
            path.append(raw.substr(i, 3));
            i += 2;
        } else if (ch >= 128 || ch == '"' || ch == '<' || ch == '>') {
            path += '%';
            path += digits[ch >> 4];
            path += digits[ch & 15];
        } else path += static_cast<char>(ch);
    }
    return path.size() <= url_limit;
}
} // namespace

bool valid_url(std::string_view url) { return detail::target(url).has_value(); }

namespace detail {
std::string Target::origin() const {
    auto base = (secure ? "https://" : "http://") + host;
    if (port != (secure ? 443 : 80)) base += ":" + std::to_string(port);
    return base;
}

std::optional<Target> target(std::string_view url) {
    url = trim(url);
    if (url.empty() || url.size() > url_limit) return {};
    for (const unsigned char c : url) if (c <= 32 || c == 127 || c == '\\') return {};
    const auto separator = url.find("://");
    if (separator != 4 && separator != 5) return {};
    const auto scheme = lowercase(url.substr(0, separator));
    if (scheme != "https" && scheme != "http") return {};
    url.remove_prefix(separator + 3);
    url = url.substr(0, url.find('#')); // Fragments never leave the process.
    const auto authority = url.substr(0, url.find_first_of("/?"));
    if (authority.empty() || authority.find_first_of("@%") != authority.npos) return {};
    const bool ipv6 = authority.starts_with('[');
    const auto bracket = authority.find(']');
    if (ipv6 && (bracket == authority.npos || authority.find(':') > bracket ||
        (bracket + 1 != authority.size() && authority[bracket + 1] != ':'))) return {};
    const auto colon = authority.find(':', ipv6 ? bracket : 0);
    Target result{};
    result.host = lowercase(authority.substr(0, colon));
    if (!subscription_host(result.host)) return {};
    result.secure = scheme == "https";
    result.port = result.secure ? 443 : 80;
    if (colon != authority.npos) {
        const auto port = authority.substr(colon + 1);
        if (port.size() > 5 || !decimal(port, result.port) || !result.port) return {};
    }
    if (!request_path(url.substr(authority.size()), result.path)) return {};
    return result;
}

std::optional<Target> redirect(const Target& from, std::string_view location, unsigned redirects) {
    location = trim(location);
    if (redirects >= 3 || location.empty() || location.size() > url_limit ||
        location.starts_with("//") || location.starts_with('#')) return {};
    // Never forward an old query, referrer, credentials or origin-specific
    // headers to a new authority. PAC selection is repeated on each hop.
    std::string next;
    if (location.front() == '/') next = from.origin() + std::string(location);
    else if (location.front() == '?')
        next = from.origin() + from.path.substr(0, from.path.find('?')) + std::string(location);
    else if (location.substr(0, location.find_first_of("/?#")).find(':') == location.npos) {
        const auto base = from.path.substr(0, from.path.find('?'));
        next = from.origin() + base.substr(0, base.rfind('/') + 1) + std::string(location);
    } else next = location;
    auto result = target(next);
    if (!result || from.host != result->host || (from.secure && !result->secure)) return {};
    const bool upgrade = !from.secure && result->secure && result->port == 443;
    if (from.port != result->port && !upgrade) return {};
    if (from.secure == result->secure && from.port == result->port && from.path == result->path) return {};
    return result;
}

Usage userinfo(std::string_view header) {
    Usage result;
    if (header.size() > url_limit) return {};
    unsigned seen = 0;
    while (!header.empty()) {
        const auto sep = header.find(';');
        const auto field = trim(header.substr(0, sep));
        header = sep == header.npos ? std::string_view{} : header.substr(sep + 1);
        const auto equal = field.find('=');
        const auto key = lowercase(trim(field.substr(0, equal)));
        unsigned bit;
        std::uint64_t* out;
        if (key == "upload") { bit = 1; out = &result.upload; }
        else if (key == "download") { bit = 2; out = &result.download; }
        else if (key == "total") { bit = 4; out = &result.total; }
        else if (key == "expire") { bit = 8; out = &result.expire; }
        else continue;
        if ((seen & bit) || equal == field.npos || !decimal(trim(field.substr(equal + 1)), *out))
            return {}; // Ignore ambiguous metadata without discarding the feed.
        seen |= bit;
    }
    if (result.upload > std::numeric_limits<std::uint64_t>::max() - result.download) return {};
    if (result.expire > 32535215999ULL) result.expire = 0; // Windows time conversion limit
    result.known = (seen & 3) == 3;
    return result;
}

Response download(std::string_view url, std::stop_token stop, const Request& request) {
    auto current = target(url);
    if (!current) return {{}, {}, "feed.badUrl"};
    for (unsigned hops = 0; ; ++hops) {
        if (stop.stop_requested()) return {{}, {}, "feed.cancelled"};
        auto reply = request(*current);
        if (stop.stop_requested() || reply.failure == Failure::cancelled) return {{}, {}, "feed.cancelled"};
        if (reply.failure == Failure::timeout) return {{}, {}, "feed.timeout"};
        if (reply.failure == Failure::limit) return {{}, {}, "feed.limit"};
        if (reply.failure != Failure::none) return {{}, {}, "feed.transport"};
        if (reply.status == 200) {
            if (reply.body.empty()) return {{}, {}, "feed.empty"};
            if (reply.body.size() > max_body) return {{}, {}, "feed.limit"};
            return {std::move(reply.body), userinfo(reply.usage), {}};
        }
        if (reply.status != 301 && reply.status != 302 && reply.status != 303 &&
            reply.status != 307 && reply.status != 308) return {{}, {}, "feed.http"};
        current = redirect(*current, reply.location, hops);
        if (!current) return {{}, {}, "feed.redirect"};
    }
}
} // namespace detail
} // namespace fc::feed
