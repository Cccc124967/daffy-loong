#include "feed_fetch.h"
#include "windows_http.h"

namespace fc::feed {
namespace {
namespace http = core::update::http;
using namespace std::chrono_literals;
using detail::Failure;

Failure classify(core::update::Status status) {
    using core::update::Error;
    switch (status.error) {
    case Error::timeout: return Failure::timeout;
    case Error::cancelled: return Failure::cancelled;
    case Error::too_large: return Failure::limit;
    default: return Failure::transport;
    }
}

detail::Reply get(const detail::Target& target, const http::UserProxy& user, const http::Budget& budget) {
    // Request a Clash/Mihomo-compatible representation. Do not forward the
    // subscription path, token, or query to proxy auto-configuration scripts.
    constexpr wchar_t agent[] = L"mihomo/daffy-loong";
    constexpr wchar_t headers[] = L"Accept: */*\r\nCache-Control: no-cache\r\n";
    http::Exchange hop;
    const auto result = http::get(hop, user.value, budget, agent, target.origin() + "/",
        target.secure, target.host, target.port, target.path, headers, true);
    if (!result.ok()) return {classify(result)};
    detail::Reply reply;
    reply.status = hop.code;
    if (hop.code == 200) {
        auto info = http::header(hop.request.get(), WINHTTP_QUERY_CUSTOM, L"Subscription-Userinfo");
        if (info.ok() && info.value) reply.usage = std::move(*info.value);
        // Bound the decoded body, including chunked gzip and deflate responses.
        auto data = http::read_body(hop.request.get(), *hop.state, detail::max_body, budget, {});
        if (!data.ok()) return {classify(data.status)};
        reply.body = std::move(data.value);
    } else if (hop.code >= 300 && hop.code < 400) {
        auto next = http::header(hop.request.get(), WINHTTP_QUERY_LOCATION);
        if (next.ok() && next.value) reply.location = std::move(*next.value);
    }
    return reply;
}
} // namespace

Response fetch(const std::string& url, std::stop_token stop) try {
    if (stop.stop_requested()) return {{}, {}, "feed.cancelled"};
    if (!valid_url(url)) return {{}, {}, "feed.badUrl"};
    const core::update::Cancelled cancelled = [stop] { return stop.stop_requested(); };
    const http::Budget budget{http::Clock::now() + 30s, cancelled};
    http::UserProxy user;
    if (!WinHttpGetIEProxyConfigForCurrentUser(&user.value)) return {{}, {}, "feed.transport"};
    return detail::download(url, stop, [&](const detail::Target& target) {
        return get(target, user, budget);
    });
} catch (...) {
    return {{}, {}, "feed.transport"};
}
} // namespace fc::feed
