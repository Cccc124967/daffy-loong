#pragma once
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <stop_token>
#include <string>
#include <string_view>

namespace fc::feed {
struct Usage {
    std::uint64_t upload = 0, download = 0, total = 0, expire = 0;
    bool known = false;
    bool operator==(const Usage&) const = default;
};

struct Response {
    std::string body; // May contain secrets. Never pass to logging or status UI.
    Usage usage;
    std::string error; // Translation key only
};

bool valid_url(std::string_view url);
Response fetch(const std::string& url, std::stop_token stop);

// The offline tests compile these helpers without linking the HTTP transport.
namespace detail {
inline constexpr std::size_t max_body = 8 * 1024 * 1024;
struct Target {
    std::string host, path;
    std::uint16_t port;
    bool secure;
    std::string origin() const;
};
std::optional<Target> target(std::string_view url);
std::optional<Target> redirect(const Target& from, std::string_view location, unsigned redirects);
Usage userinfo(std::string_view header);

enum class Failure { none, transport, timeout, cancelled, limit };
struct Reply {
    Failure failure = Failure::none;
    unsigned status = 0;
    std::string location, body, usage;
};
using Request = std::function<Reply(const Target&)>;
Response download(std::string_view url, std::stop_token stop, const Request& request);
} // namespace detail
} // namespace fc::feed
