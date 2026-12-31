#pragma once
#include "speed.h"
#include "desktop_core.h"
#include "platform_text.h"
#include <chrono>
#include <cstring>
#include <curl/curl.h>

namespace fc::mac_probe {
enum class Method { get, status_only, head, monitor_head };

struct Reply {
    long code = 0;
    int ms = 0;
    std::string body;
    bool timed_out = false;
    bool connection_failed = false;
};

inline size_t receive(char* data, size_t size, size_t count, void* context) noexcept try {
    if (!context) return 0; // GET just the status. Stop at the first body chunk.
    auto& body = *static_cast<std::string*>(context);
    if (!size || count > (65536 - body.size()) / size) return 0;
    body.append(data, size * count);
    return size * count;
} catch (...) { return 0; }

inline int cancelled(void* context, curl_off_t, curl_off_t, curl_off_t, curl_off_t) noexcept {
    return static_cast<std::stop_token*>(context)->stop_requested();
}

// One fresh curl handle per fixed HTTPS probe. Suppress environment bypass
// rules and redirects. Never send the API token to the CONNECT proxy.
inline Reply request(const SpeedRoute& route, const std::string& host, const std::string& path,
                     Method method, long timeout, std::stop_token stop, std::string token = {}) {
    static const auto initialized = curl_global_init(CURL_GLOBAL_DEFAULT);
    if (initialized != CURLE_OK) {
        platform_text::wipe(token.data(), token.size());
        return {};
    }
    struct Headers {
        curl_slist* list = curl_slist_append(nullptr, "Cache-Control: no-store");
        ~Headers() {
            for (auto* item = list; item; item = item->next)
                platform_text::wipe(item->data, std::strlen(item->data));
            curl_slist_free_all(list);
        }
    } headers;
    if (!token.empty()) {
        auto auth = "Authorization: Bearer " + token;
        platform_text::wipe(token.data(), token.size());
        const bool ok = host == "api.ipapi.is" && headers.list && curl_slist_append(headers.list, auth.c_str());
        platform_text::wipe(auth.data(), auth.size());
        if (!ok) return {};
    }
    if (!headers.list || timeout <= 0 || stop.stop_requested() || !owns_speed_listener(route)) return {};
    auto handle = std::unique_ptr<CURL, decltype(&curl_easy_cleanup)>(curl_easy_init(), curl_easy_cleanup);
    auto* curl = handle.get();
    const auto url = "https://" + host + path;
    const auto proxy = "http://127.0.0.1:" + std::to_string(route.port);
    auto auth = desktop_core().proxy_auth(route);
    if (curl && !auth.empty()) {
        const bool ok = curl_easy_setopt(curl, CURLOPT_PROXYAUTH, long(CURLAUTH_BASIC)) == CURLE_OK &&
                        curl_easy_setopt(curl, CURLOPT_PROXYUSERPWD, auth.c_str()) == CURLE_OK;
        platform_text::wipe(auth.data(), auth.size());
        if (!ok) return {};
    }
    Reply reply;
    if (!curl ||
        curl_easy_setopt(curl, CURLOPT_URL, url.c_str()) != CURLE_OK ||
        curl_easy_setopt(curl, CURLOPT_PROXY, proxy.c_str()) != CURLE_OK ||
        curl_easy_setopt(curl, CURLOPT_NOPROXY, "") != CURLE_OK ||
        curl_easy_setopt(curl, CURLOPT_NOBODY, method == Method::head || method == Method::monitor_head ? 1L : 0L) != CURLE_OK ||
        curl_easy_setopt(curl, CURLOPT_HEADEROPT, long(CURLHEADER_SEPARATE)) != CURLE_OK ||
        curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers.list) != CURLE_OK ||
        curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L) != CURLE_OK ||
        curl_easy_setopt(curl, CURLOPT_USERAGENT, "daffy-loong/Connectivity") != CURLE_OK ||
        curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L) != CURLE_OK ||
        curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, timeout) != CURLE_OK ||
        curl_easy_setopt(curl, CURLOPT_NOPROGRESS, 0L) != CURLE_OK ||
        curl_easy_setopt(curl, CURLOPT_XFERINFOFUNCTION, cancelled) != CURLE_OK ||
        curl_easy_setopt(curl, CURLOPT_XFERINFODATA, &stop) != CURLE_OK ||
        curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, receive) != CURLE_OK ||
        curl_easy_setopt(curl, CURLOPT_WRITEDATA, method == Method::status_only ? nullptr : &reply.body) != CURLE_OK) return {};
    const auto start = std::chrono::steady_clock::now();
    const auto status = curl_easy_perform(curl);
    const auto duration = std::chrono::steady_clock::now() - start;
    if (stop.stop_requested() || !owns_speed_listener(route)) return {};
    // A proxy challenge can end CONNECT before an origin response exists.
    long connect_code = 0;
    if (method == Method::monitor_head) {
        if (curl_easy_getinfo(curl, CURLINFO_HTTP_CONNECTCODE, &connect_code) != CURLE_OK ||
            (connect_code != 0 && connect_code != 200)) return {};
        if (status == CURLE_COULDNT_CONNECT || (connect_code == 200 &&
            (status == CURLE_SEND_ERROR || status == CURLE_RECV_ERROR || status == CURLE_GOT_NOTHING)))
            return {.connection_failed = true};
        if (connect_code != 200 && status != CURLE_OPERATION_TIMEDOUT) return {};
    }
    if (status == CURLE_OPERATION_TIMEDOUT) return {.timed_out = true};
    if (method == Method::status_only &&
        curl_easy_getinfo(curl, CURLINFO_HTTP_CONNECTCODE, &connect_code) == CURLE_OK && connect_code == 407) {
        reply.code = connect_code;
    } else {
        if (status != CURLE_OK && !(status == CURLE_WRITE_ERROR && method == Method::status_only)) return {};
        if (curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &reply.code) != CURLE_OK) return {};
    }
    reply.ms = std::max(1, int(std::chrono::ceil<std::chrono::milliseconds>(duration).count()));
    return reply;
}
} // namespace fc::mac_probe
