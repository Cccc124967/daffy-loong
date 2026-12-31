#include <chrono>
#include <winsock2.h>
#include <ws2tcpip.h>
#include "windows_proxy_listener.h"
#include <winhttp.h>

#include "desktop_core.h"
#include "service_model.h"
#include "speed_address.h"
#include "windows_http.h"

namespace fc {
namespace {
using Clock = std::chrono::steady_clock;
using namespace std::chrono_literals;

struct Budget {
    std::stop_token stop;
    Clock::time_point start = Clock::now(), end;
    Budget(int ms, std::stop_token token) : stop(token), end(start + std::chrono::milliseconds(ms)) {}
    bool active() const { return !stop.stop_requested() && Clock::now() < end; }
    bool wait(HANDLE event) const {
        while (active()) {
            const auto left = std::chrono::ceil<std::chrono::milliseconds>(end - Clock::now());
            const auto status = WaitForSingleObject(event, static_cast<DWORD>(std::clamp(left, 0ms, 40ms).count()));
            if (status != WAIT_TIMEOUT) return status == WAIT_OBJECT_0 && active();
        }
        return false;
    }
    SpeedResult result(bool ok) const {
        const auto now = Clock::now();
        if (now >= end) return {SpeedStatus::timeout};
        if (!ok || stop.stop_requested()) return {SpeedStatus::failed};
        return {SpeedStatus::ok, std::max(1, int(std::chrono::duration_cast<std::chrono::milliseconds>(now-start).count()))};
    }
};

struct Winsock {
    WSADATA data{};
    bool ok = WSAStartup(MAKEWORD(2, 2), &data) == 0;
    ~Winsock() { if (ok) WSACleanup(); }
};

using Event = std::unique_ptr<void, decltype(&CloseHandle)>;
using Http = std::unique_ptr<void, decltype(&WinHttpCloseHandle)>;

// Cancellation can complete after the deadline. Retain every DNS argument
// until Winsock's completion callback, without holding a worker open.
struct Lookup : OVERLAPPED {
    Lookup() : OVERLAPPED{} {}
    std::shared_ptr<Lookup> pending;
    std::wstring host, service;
    ADDRINFOEXW hint{};
    ADDRINFOEXW* list = nullptr;
    Event ready{CreateEventW(nullptr, TRUE, FALSE, nullptr), CloseHandle};
    std::atomic<DWORD> status{};
    ~Lookup() { if (list) FreeAddrInfoExW(list); }
    static void CALLBACK complete(DWORD error, DWORD, OVERLAPPED* ptr) {
        const auto self = std::move(static_cast<Lookup*>(ptr)->pending);
        self->status = error;
        SetEvent(self->ready.get());
    }
};

// No payload, TLS negotiation or credentials. DNS and all address attempts
// share the user's per-node budget.
SpeedResult tcp(const SpeedTarget& target, const Budget& budget) {
    auto query = std::make_shared<Lookup>();
    const int size = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, target.host.c_str(), -1, nullptr, 0);
    if (!size || !query->ready) return {SpeedStatus::failed};
    query->host.resize(size);
    MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, target.host.c_str(), -1, query->host.data(), size);
    query->service = std::to_wstring(target.port);
    query->hint.ai_socktype = SOCK_STREAM;
    query->hint.ai_protocol = IPPROTO_TCP;
    HANDLE cancel = nullptr;
    query->pending = query;
    const int status = GetAddrInfoExW(query->host.c_str(), query->service.c_str(), NS_DNS, nullptr,
        &query->hint, &query->list, nullptr, query.get(), Lookup::complete, &cancel);
    if (status == WSA_IO_PENDING) {
        if (!budget.wait(query->ready.get())) {
            GetAddrInfoExCancel(&cancel);
            return budget.result(false);
        }
        if (query->status != 0) return budget.result(false);
    } else {
        query->pending.reset(); // synchronous completion has no callback
        if (status != 0) return budget.result(false);
    }
    Event event(CreateEventW(nullptr, TRUE, FALSE, nullptr), CloseHandle);
    if (!event) return {SpeedStatus::failed};
    for (auto a = query->list; a && budget.active(); a = a->ai_next) {
        if (a->ai_family != AF_INET && a->ai_family != AF_INET6) continue;
        // A subscription controls its host names. Recheck each resolved IP,
        // then connect to that exact sockaddr without a second DNS lookup.
        if (target.kind == SpeedTarget::Kind::subscription_tcp &&
            !subscription_address(a->ai_addr, a->ai_addrlen)) continue;
        SOCKET socket = ::socket(a->ai_family, SOCK_STREAM, IPPROTO_TCP);
        if (socket == INVALID_SOCKET) continue;
        ResetEvent(event.get());
        bool ok = false;
        if (WSAEventSelect(socket, event.get(), FD_CONNECT) == 0) {
            ok = connect(socket, a->ai_addr, int(a->ai_addrlen)) == 0;
            if (!ok && WSAGetLastError() == WSAEWOULDBLOCK && budget.wait(event.get())) {
                WSANETWORKEVENTS events{};
                ok = WSAEnumNetworkEvents(socket, event.get(), &events) == 0 &&
                     (events.lNetworkEvents & FD_CONNECT) && !events.iErrorCode[FD_CONNECT_BIT];
            }
        }
        closesocket(socket);
        if (ok) return budget.result(true);
    }
    return budget.result(false);
}

bool listener_matches(const SpeedRoute& route) {
    return fc::diag::owns_proxy_listener(route.pid, route.port, route.lan);
}

bool owns_listener(const SpeedRoute& route) {
    return desktop_core().speed_route() == route && listener_matches(route);
}

// Asynchronous WinHTTP lets the worker enforce one wall-clock deadline for
// CONNECT, TLS and response headers. The final close callback releases the
// extra reference, even when a timeout or app shutdown cancels the request.
struct Reply {
    Event ready{CreateEventW(nullptr, FALSE, FALSE, nullptr), CloseHandle};
    std::atomic<DWORD> status{}, error{};
    static void CALLBACK callback(HINTERNET, DWORD_PTR context, DWORD status, void* info, DWORD size) {
        auto ref = reinterpret_cast<std::shared_ptr<Reply>*>(context);
        if (!ref) return;
        if (status == WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING) {
            delete ref;
        } else if (status == WINHTTP_CALLBACK_STATUS_REQUEST_ERROR ||
                   status == WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE ||
                   status == WINHTTP_CALLBACK_STATUS_HEADERS_AVAILABLE) {
            const auto reply = *ref;
            if (status == WINHTTP_CALLBACK_STATUS_REQUEST_ERROR)
                reply->error = info && size >= sizeof(WINHTTP_ASYNC_RESULT)
                    ? static_cast<WINHTTP_ASYNC_RESULT*>(info)->dwError : ERROR_INVALID_DATA;
            reply->status = status;
            SetEvent(reply->ready.get());
        }
    }
};

SpeedResult https(const SpeedTarget& target, std::stop_token stop) {
    if (!target.route || target.port != 443 ||
        !std::ranges::any_of(services, [&](const auto& item) { return item.host == target.host; }) ||
        !owns_listener(*target.route)) return {SpeedStatus::offline};
    const auto proxy = L"127.0.0.1:" + std::to_wstring(target.route->port);
    const std::wstring host(target.host.begin(), target.host.end());
    Http session(WinHttpOpen(L"FC/Connectivity", WINHTTP_ACCESS_TYPE_NAMED_PROXY, proxy.c_str(),
                            WINHTTP_NO_PROXY_BYPASS, WINHTTP_FLAG_ASYNC), WinHttpCloseHandle);
    if (!session) return target.local_failure();
    Http connection(WinHttpConnect(session.get(), host.c_str(), 443, 0), WinHttpCloseHandle);
    if (!connection) return target.local_failure();
    Http request(WinHttpOpenRequest(connection.get(), L"HEAD", L"/", nullptr, WINHTTP_NO_REFERER,
                                   WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE), WinHttpCloseHandle);
    auto auth = desktop_core().proxy_auth(*target.route);
    DWORD disable = (auth.empty() ? WINHTTP_DISABLE_AUTHENTICATION : 0) | WINHTTP_DISABLE_REDIRECTS | WINHTTP_DISABLE_COOKIES;
    DWORD policy = WINHTTP_AUTOLOGON_SECURITY_LEVEL_HIGH;
    const bool ready = request && WinHttpSetOption(request.get(), WINHTTP_OPTION_DISABLE_FEATURE, &disable, sizeof(disable)) &&
        WinHttpSetOption(request.get(), WINHTTP_OPTION_AUTOLOGON_POLICY, &policy, sizeof(policy)) &&
        (auth.empty() || core::update::http::proxy_credentials(request.get(), auth));
    SecureZeroMemory(auth.data(), auth.size());
    if (!ready) return target.local_failure();
    auto reply = std::make_shared<Reply>();
    auto ref = std::make_unique<std::shared_ptr<Reply>>(reply);
    DWORD_PTR context = reinterpret_cast<DWORD_PTR>(ref.get());
    if (!reply->ready || !WinHttpSetOption(request.get(), WINHTTP_OPTION_CONTEXT_VALUE, &context, sizeof(context)) ||
        WinHttpSetStatusCallback(request.get(), Reply::callback, WINHTTP_CALLBACK_FLAG_ALL_COMPLETIONS |
            WINHTTP_CALLBACK_FLAG_HANDLES, 0) == WINHTTP_INVALID_STATUS_CALLBACK) return target.local_failure();
    ref.release(); // owned by HANDLE_CLOSING
    const Budget budget(target.timeout_ms, stop);
    DWORD status = 0, bytes = sizeof(status);
    // A synchronous call can fail before WinHTTP schedules a callback.
    // Only count a wall-clock timeout while waiting for an accepted request.
    bool expired = false;
    const auto completed = [&](BOOL accepted, DWORD expected) {
        if (!accepted) {
            reply->error = GetLastError();
            return false;
        }
        if (!budget.wait(reply->ready.get())) {
            expired = Clock::now() >= budget.end;
            return false;
        }
        return reply->status == expected;
    };
    const bool ok = budget.active() &&
        completed(WinHttpSendRequest(request.get(), WINHTTP_NO_ADDITIONAL_HEADERS, 0, nullptr, 0, 0, context),
                  WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE) &&
        completed(WinHttpReceiveResponse(request.get(), nullptr), WINHTTP_CALLBACK_STATUS_HEADERS_AVAILABLE) &&
        WinHttpQueryHeaders(request.get(), WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                            WINHTTP_HEADER_NAME_BY_INDEX, &status, &bytes, WINHTTP_NO_HEADER_INDEX);
    const auto result = budget.result(ok && (target.monitoring() || (status >= 200 && status < 400)));
    if (!owns_listener(*target.route)) return {SpeedStatus::offline};
    if (!target.monitoring()) return result;
    if (stop.stop_requested()) return target.local_failure();
    if (ok) return monitor_response(status, result.ms);
    if (reply->status == WINHTTP_CALLBACK_STATUS_HEADERS_AVAILABLE) return target.local_failure();
    switch (reply->error.load()) {
    case ERROR_WINHTTP_TIMEOUT: return {SpeedStatus::timeout};
    case ERROR_WINHTTP_CANNOT_CONNECT:
    case ERROR_WINHTTP_CONNECTION_ERROR: return {SpeedStatus::failed};
    case ERROR_SUCCESS:
        if (expired) return {SpeedStatus::timeout};
        break;
    }
    // Authentication, certificate, API and unclassified errors are inconclusive.
    return target.local_failure();
}

SpeedResult probe(const SpeedTarget& target, std::stop_token stop) {
    if (stop.stop_requested()) return target.local_failure();
    if (target.kind == SpeedTarget::Kind::managed_https) return https(target, stop);
    if (target.route) return {SpeedStatus::failed};
    return tcp(target, Budget(target.timeout_ms, stop));
}
} // namespace

bool owns_speed_listener(const SpeedRoute& route) { return owns_listener(route); }
bool has_loopback_listener(const SpeedRoute& route) { return listener_matches(route); }

SpeedTicket submit_speed(SpeedTarget target) {
    (void)desktop_core(); // construct before the queue, destroy after its workers join
    static Winsock sockets;
    if (!sockets.ok) return std::make_shared<SpeedMailbox>(target.local_failure());
    static SpeedQueue queue(probe);
    return queue.submit(std::move(target));
}

} // namespace fc
