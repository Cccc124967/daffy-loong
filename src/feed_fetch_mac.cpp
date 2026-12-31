#include "feed_fetch.h"

#include <CFNetwork/CFNetwork.h>
#include <curl/curl.h>
#include <array>
#include <chrono>
#include <memory>
#include <strings.h>
#include <type_traits>
#include <utility>

namespace fc::feed {
namespace {
using Clock = std::chrono::steady_clock;
using namespace std::chrono_literals;
using detail::Failure;
using View = std::string_view;

struct Transfer {
    detail::Reply reply;
    std::stop_token stop;
    Clock::time_point deadline;
    bool cancelled() {
        if (stop.stop_requested()) reply.failure = Failure::cancelled;
        else if (Clock::now() >= deadline) reply.failure = Failure::timeout;
        return reply.failure != Failure::none;
    }
};
int progress(void* context, curl_off_t, curl_off_t, curl_off_t, curl_off_t) noexcept {
    return static_cast<Transfer*>(context)->cancelled();
}

size_t body(char* bytes, size_t size, size_t n, void* context) noexcept {
    auto& job = *static_cast<Transfer*>(context);
    const auto length = size * n;
    if (job.cancelled()) return 0;
    if (length > detail::max_body - job.reply.body.size()) {
        job.reply.failure = Failure::limit;
        return 0;
    }
    try { job.reply.body.append(bytes, length); }
    catch (...) { job.reply.failure = Failure::limit; return 0; }
    return length;
}
size_t header(char* bytes, size_t size, size_t n, void* context) noexcept {
    auto& job = *static_cast<Transfer*>(context);
    const View line(bytes, size * n);
    if (line.starts_with("HTTP/")) {
        job.reply.location.clear();
        job.reply.usage.clear();
    }
    auto colon = line.find(':');
    if (colon != line.npos) {
        std::string* field = nullptr;
        if (colon == 8 && !strncasecmp(bytes, "Location", colon)) field = &job.reply.location;
        if (colon == 21 && !strncasecmp(bytes, "Subscription-Userinfo", colon)) field = &job.reply.usage;
        if (field) {
            const auto value = line.substr(colon + 1, line.find_first_of("\r\n") - colon - 1);
            if (value.size() > 8192 || !field->empty()) return 0;
            try { field->assign(value); }
            catch (...) { return 0; }
        }
    }
    return line.size();
}

template<class T> auto owned(T value) {
    return std::unique_ptr<std::remove_pointer_t<T>, decltype(&CFRelease)>(value, &CFRelease);
}

// Resolve the macOS proxy decision against the origin only. A PAC or WPAD
// result requiring script evaluation is never silently retried via DIRECT.
bool choose_proxy(CURL* curl, const detail::Target& target) {
    const auto origin = target.origin() + "/";
    auto url = owned(CFURLCreateWithBytes(nullptr, reinterpret_cast<const UInt8*>(origin.data()),
                                         CFIndex(origin.size()), kCFStringEncodingUTF8, nullptr));
    auto settings = owned(CFNetworkCopySystemProxySettings());
    if (!settings || !url) return false;
    auto list = owned(CFNetworkCopyProxiesForURL(url.get(), settings.get()));
    if (!list || !CFArrayGetCount(list.get())) return false;
    auto proxy = static_cast<CFDictionaryRef>(CFArrayGetValueAtIndex(list.get(), 0));
    auto type = CFDictionaryGetValue(proxy, kCFProxyTypeKey);
    if (!type) return false;
    if (CFEqual(type, kCFProxyTypeNone)) return curl_easy_setopt(curl, CURLOPT_PROXY, "") == CURLE_OK;
    auto kind = CURLPROXY_HTTP;
    if (CFEqual(type, kCFProxyTypeSOCKS)) kind = CURLPROXY_SOCKS5_HOSTNAME;
    else if (!CFEqual(type, kCFProxyTypeHTTP) && !CFEqual(type, kCFProxyTypeHTTPS)) return false;
    auto name = static_cast<CFStringRef>(CFDictionaryGetValue(proxy, kCFProxyHostNameKey));
    auto number = static_cast<CFNumberRef>(CFDictionaryGetValue(proxy, kCFProxyPortNumberKey));
    std::array<char, 1024> host{};
    long port = 0;
    if (!name || !number || !CFStringGetCString(name, host.data(), host.size(), kCFStringEncodingUTF8) ||
        !host[0] || !CFNumberGetValue(number, kCFNumberLongType, &port) || port < 1 || port > 65535) return false;
    return curl_easy_setopt(curl, CURLOPT_PROXY, host.data()) == CURLE_OK &&
           curl_easy_setopt(curl, CURLOPT_PROXYTYPE, static_cast<long>(kind)) == CURLE_OK &&
           curl_easy_setopt(curl, CURLOPT_PROXYPORT, port) == CURLE_OK &&
           curl_easy_setopt(curl, CURLOPT_NOPROXY, "") == CURLE_OK;
}

detail::Reply get(const detail::Target& target, std::stop_token stop, Clock::time_point deadline) {
    Transfer job{{}, stop, deadline};
    if (job.cancelled()) return job.reply;
    const auto url = target.origin() + target.path;
    const auto timeout = std::chrono::ceil<std::chrono::milliseconds>(deadline - Clock::now()).count();
    if (timeout <= 0) return {Failure::timeout};
    auto handle = std::unique_ptr<CURL, decltype(&curl_easy_cleanup)>(curl_easy_init(), &curl_easy_cleanup);
    auto headers = std::unique_ptr<curl_slist, decltype(&curl_slist_free_all)>(
        curl_slist_append(nullptr, "Cache-Control: no-cache"), &curl_slist_free_all);
    CURL* curl = handle.get();
    if (!curl || !headers || !choose_proxy(curl, target) ||
        curl_easy_setopt(curl, CURLOPT_URL, url.c_str()) != CURLE_OK ||
        curl_easy_setopt(curl, CURLOPT_PATH_AS_IS, 1L) != CURLE_OK ||
        curl_easy_setopt(curl, CURLOPT_USERAGENT, "mihomo/daffy-loong") != CURLE_OK ||
        curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers.get()) != CURLE_OK ||
        curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L) != CURLE_OK ||
        curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L) != CURLE_OK ||
        curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, static_cast<long>(timeout)) != CURLE_OK ||
        curl_easy_setopt(curl, CURLOPT_ACCEPT_ENCODING, "") != CURLE_OK ||
        curl_easy_setopt(curl, CURLOPT_NOPROGRESS, 0L) != CURLE_OK ||
        curl_easy_setopt(curl, CURLOPT_XFERINFOFUNCTION, progress) != CURLE_OK ||
        curl_easy_setopt(curl, CURLOPT_XFERINFODATA, &job) != CURLE_OK ||
        curl_easy_setopt(curl, CURLOPT_HEADERFUNCTION, header) != CURLE_OK ||
        curl_easy_setopt(curl, CURLOPT_HEADERDATA, &job) != CURLE_OK ||
        curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, body) != CURLE_OK ||
        curl_easy_setopt(curl, CURLOPT_WRITEDATA, &job) != CURLE_OK) return {Failure::transport};
    const auto result = curl_easy_perform(curl);
    if (job.cancelled()) return {job.reply.failure};
    if (result == CURLE_OPERATION_TIMEDOUT) return {Failure::timeout};
    long status = 0;
    if (result != CURLE_OK || curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status) != CURLE_OK)
        return {Failure::transport};
    job.reply.status = static_cast<unsigned>(status);
    return std::move(job.reply);
}
} // namespace

Response fetch(const std::string& url, std::stop_token stop) try {
    if (stop.stop_requested()) return {{}, {}, "feed.cancelled"};
    static const auto initialized = curl_global_init(CURL_GLOBAL_DEFAULT);
    if (initialized != CURLE_OK) return {{}, {}, "feed.transport"};
    const auto deadline = Clock::now() + 30s;
    return detail::download(url, stop, [&](const detail::Target& target) {
        return get(target, stop, deadline);
    });
} catch (...) {
    return {{}, {}, "feed.transport"};
}
} // namespace fc::feed
