#pragma once
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <winhttp.h>

#include <fc/core_update.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <utility>

// Shared, single-hop WinHTTP request primitives. The caller owns the URL,
// redirect policy, size limit, and the interpretation of every response.
namespace fc::core::update::http {
using namespace std::chrono_literals;
using Clock = std::chrono::steady_clock;
using Millis = std::chrono::milliseconds;
using Internet = std::unique_ptr<void, decltype(&WinHttpCloseHandle)>;
using Bytes = Result<std::string>;
inline constexpr DWORD session_flags = WINHTTP_FLAG_ASYNC | WINHTTP_FLAG_SECURE_DEFAULTS;

inline Status failure(DWORD code = GetLastError()) noexcept {
    return {code == ERROR_WINHTTP_TIMEOUT ? Error::timeout : Error::transport, code};
}

struct Budget {
    Clock::time_point end;
    const Cancelled& cancelled;

    Status check() const {
        if (cancelled && cancelled()) return {Error::cancelled};
        if (Clock::now() >= end) return {Error::timeout};
        return {};
    }
    int remaining(Millis cap) const {
        const auto left = std::chrono::ceil<Millis>(end - Clock::now());
        return static_cast<int>(std::clamp(left, 1ms, cap).count());
    }
};

// One outstanding operation at a time. All user callbacks run on the caller,
// never on a WinHTTP thread. Closing a request may trigger callbacks after
// get() returns, so WinHTTP retains the read buffer until HANDLE_CLOSING.
struct Signal {
    HANDLE event = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    DWORD notification = 0, error = 0, length = 0;
    ~Signal() { if (event) CloseHandle(event); }

    void complete(DWORD type, void* info, DWORD bytes) noexcept {
        if (type == WINHTTP_CALLBACK_STATUS_REQUEST_ERROR)
            error = info && bytes >= sizeof(WINHTTP_ASYNC_RESULT)
                  ? static_cast<WINHTTP_ASYNC_RESULT*>(info)->dwError : ERROR_INVALID_DATA;
        notification = type;
        length = bytes;
        SetEvent(event);
    }
    Status wait(DWORD expected, const Budget& budget) const {
        for (;;) {
            if (auto s = budget.check(); !s.ok()) return s;
            const auto rc = WaitForSingleObject(event, static_cast<DWORD>(budget.remaining(50ms)));
            if (rc == WAIT_TIMEOUT) continue;
            if (rc != WAIT_OBJECT_0) return failure();
            if (auto s = budget.check(); !s.ok()) return s;
            if (notification != expected) return failure(error ? error : ERROR_INVALID_DATA);
            return {};
        }
    }
};

struct Request final : Signal {
    std::array<char, 32 * 1024> buffer;
};

inline void CALLBACK on_request(HINTERNET, DWORD_PTR context, DWORD type, void* info, DWORD bytes) noexcept {
    auto* state = reinterpret_cast<Request*>(context);
    if (!state) return;
    if (type == WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING) delete state;
    else if (type != WINHTTP_CALLBACK_STATUS_HANDLE_CREATED) state->complete(type, info, bytes);
}

struct UserProxy {
    WINHTTP_CURRENT_USER_IE_PROXY_CONFIG value{};
    ~UserProxy() {
        GlobalFree(value.lpszAutoConfigUrl);
        GlobalFree(value.lpszProxy);
        GlobalFree(value.lpszProxyBypass);
    }
};

struct Proxy {
    std::wstring name;
    const wchar_t* bypass = nullptr;
};

// Select one proxy explicitly. An unsupported protocol map can otherwise
// make WinHTTP silently connect directly to the destination.
inline bool named_proxy(std::wstring_view value, Proxy& proxy, bool secure) {
    if (value.find(L'=') != value.npos) {
        const std::wstring_view key = secure ? L"https=" : L"http=";
        std::wstring_view selected;
        while (!value.empty()) {
            const auto end = value.find(L';');
            auto entry = value.substr(0, end);
            while (entry.starts_with(L' ')) entry.remove_prefix(1);
            if (entry.starts_with(key)) {
                if (!selected.empty()) return false;
                selected = entry.substr(key.size());
            }
            if (end == value.npos) break;
            value.remove_prefix(end + 1);
        }
        value = selected;
    }
    if (value.starts_with(L"http://")) value.remove_prefix(7);
    if (value.empty() || value.size() > 1024 ||
        CompareStringOrdinal(value.data(), static_cast<int>(value.size()), L"DIRECT", -1, TRUE) == CSTR_EQUAL)
        return false;
    for (auto c : value)
        if (!(c >= L'0' && c <= L'9') && !(c >= L'A' && c <= L'Z') && !(c >= L'a' && c <= L'z') &&
            std::wstring_view(L".-_:[]").find(c) == value.npos) return false;
    proxy.name.assign(value);
    return true;
}

struct Resolution final : Signal {
    std::wstring url, pac;
    WINHTTP_AUTOPROXY_OPTIONS options{}; // never send default credentials to a PAC server
};

// WinHttpGetProxyForUrlEx reports exactly one terminal completion or error.
// Its reference outlives cancellation of the resolver handle.
inline void CALLBACK on_proxy(HINTERNET, DWORD_PTR context, DWORD type, void* info, DWORD bytes) noexcept {
    if (!context || (type != WINHTTP_CALLBACK_STATUS_REQUEST_ERROR &&
                     type != WINHTTP_CALLBACK_STATUS_GETPROXYFORURL_COMPLETE)) return;
    std::unique_ptr<std::shared_ptr<Resolution>> held(reinterpret_cast<std::shared_ptr<Resolution>*>(context));
    (*held)->complete(type, info, bytes);
}

inline Status choose_proxy(const WINHTTP_CURRENT_USER_IE_PROXY_CONFIG& user, std::string_view address,
                           const Budget& budget, Proxy& proxy, bool secure, const wchar_t* agent) {
    const bool pac = user.lpszAutoConfigUrl && *user.lpszAutoConfigUrl;
    if (!pac && user.lpszProxy && *user.lpszProxy) {
        if (!named_proxy(user.lpszProxy, proxy, secure)) return failure(ERROR_NOT_SUPPORTED);
        if (user.lpszProxyBypass && *user.lpszProxyBypass) proxy.bypass = user.lpszProxyBypass;
        return {};
    }
    if (!pac && !user.fAutoDetect) return {}; // system configured for direct access
    // Resolve separately: automatic failover inside WinHttpSendRequest could
    // otherwise silently choose DIRECT after a proxy failed.
    Internet session(WinHttpOpen(agent, WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, nullptr, nullptr,
                                  session_flags), WinHttpCloseHandle);
    if (!session) return failure();
    const DWORD flags = WINHTTP_CALLBACK_FLAG_REQUEST_ERROR | WINHTTP_CALLBACK_FLAG_GETPROXYFORURL_COMPLETE;
    if (WinHttpSetStatusCallback(session.get(), on_proxy, flags, 0) == WINHTTP_INVALID_STATUS_CALLBACK)
        return failure();
    HINTERNET raw = nullptr;
    auto rc = WinHttpCreateProxyResolver(session.get(), &raw);
    if (rc != ERROR_SUCCESS) return failure(rc);
    Internet resolver(raw, WinHttpCloseHandle);
    auto state = std::make_shared<Resolution>();
    if (!state->event) return failure();
    state->url.assign(address.begin(), address.end());
    if (pac) {
        state->pac = user.lpszAutoConfigUrl;
        if (state->pac.find_first_of(L"@\\\r\n") != state->pac.npos) return failure(ERROR_INVALID_DATA);
        state->options.dwFlags = WINHTTP_AUTOPROXY_CONFIG_URL;
        state->options.lpszAutoConfigUrl = state->pac.c_str();
    } else {
        state->options.dwFlags = WINHTTP_AUTOPROXY_AUTO_DETECT;
        state->options.dwAutoDetectFlags = WINHTTP_AUTO_DETECT_TYPE_DHCP | WINHTTP_AUTO_DETECT_TYPE_DNS_A;
    }
    if (auto s = budget.check(); !s.ok()) return s;
    auto* held = new std::shared_ptr<Resolution>(state);
    rc = WinHttpGetProxyForUrlEx(raw, state->url.c_str(), &state->options, reinterpret_cast<DWORD_PTR>(held));
    if (rc != ERROR_IO_PENDING) {
        delete held;
        return failure(rc);
    }
    if (auto s = state->wait(WINHTTP_CALLBACK_STATUS_GETPROXYFORURL_COMPLETE, budget); !s.ok()) return s;
    WINHTTP_PROXY_RESULT result{};
    rc = WinHttpGetProxyResult(raw, &result);
    if (rc != ERROR_SUCCESS) return failure(rc);
    std::unique_ptr<WINHTTP_PROXY_RESULT, decltype(&WinHttpFreeProxyResult)> free_result(&result, WinHttpFreeProxyResult);
    if (!result.cEntries || !result.pEntries) return failure(ERROR_INVALID_DATA);
    const auto& first = result.pEntries[0];
    if (!first.fProxy) return {}; // PAC explicitly selected DIRECT first
    if (first.ProxyScheme != INTERNET_SCHEME_HTTP || !first.pwszProxy || !first.ProxyPort ||
        !named_proxy(first.pwszProxy, proxy, secure)) return failure(ERROR_NOT_SUPPORTED);
    proxy.name += L":" + std::to_wstring(first.ProxyPort);
    return {};
}

inline bool option(HINTERNET request, DWORD key, DWORD value) noexcept {
    return WinHttpSetOption(request, key, &value, sizeof(value)) != FALSE;
}

inline Result<std::optional<std::string>> header(HINTERNET request, DWORD key, const wchar_t* field = nullptr) {
    std::array<wchar_t, 8192 + 1> buffer;
    DWORD bytes = static_cast<DWORD>(sizeof(buffer)), index = 0;
    if (!WinHttpQueryHeaders(request, key, field, buffer.data(), &bytes, &index)) {
        const auto error = GetLastError();
        if (error == ERROR_WINHTTP_HEADER_NOT_FOUND) return {};
        return {failure(error), {}};
    }
    if (!bytes || bytes >= sizeof(buffer) || bytes % sizeof(wchar_t)) return {failure(ERROR_INVALID_DATA), {}};
    std::string value;
    for (std::size_t i = 0; i < bytes / sizeof(wchar_t); ++i) {
        if ((buffer[i] < 32 && !(field && buffer[i] == L'\t')) || buffer[i] > 126) return {failure(ERROR_INVALID_DATA), {}};
        value.push_back(static_cast<char>(buffer[i]));
    }
    bytes = static_cast<DWORD>(sizeof(buffer));
    if (WinHttpQueryHeaders(request, key, field, buffer.data(), &bytes, &index) ||
        GetLastError() != ERROR_WINHTTP_HEADER_NOT_FOUND) return {failure(ERROR_INVALID_DATA), {}};
    return {{}, std::move(value)};
}

inline Bytes read_body(HINTERNET request, Request& state, std::size_t limit, const Budget& budget,
                const Progress& progress) {
    auto length = header(request, WINHTTP_QUERY_CONTENT_LENGTH);
    if (!length.ok()) return {length.status, {}};
    std::string body;
    std::uint64_t size = 0;
    if (length.value) {
        const auto& text = *length.value;
        const auto end = text.data() + text.size();
        const auto parsed = std::from_chars(text.data(), end, size);
        if (parsed.ec == std::errc::result_out_of_range || size > limit) return {{Error::too_large}, {}};
        if (parsed.ec != std::errc{} || parsed.ptr != end) return {failure(ERROR_INVALID_DATA), {}};
        body.reserve(static_cast<std::size_t>(size));
    }
    for (;;) {
        if (auto s = budget.check(); !s.ok()) return {s, {}};
        const auto amount = std::min(state.buffer.size(), limit - body.size() + 1);
        if (!WinHttpReadData(request, state.buffer.data(), static_cast<DWORD>(amount), nullptr))
            return {failure(), {}};
        if (auto s = state.wait(WINHTTP_CALLBACK_STATUS_READ_COMPLETE, budget); !s.ok()) return {s, {}};
        if (!state.length) break;
        if (state.length > amount || state.length > limit - body.size()) return {{Error::too_large}, {}};
        body.append(state.buffer.data(), state.length);
        if (progress) progress(body.size());
    }
    if (length.value && size != body.size()) return {{Error::size_mismatch}, {}};
    return {{}, std::move(body)};
}

struct Exchange {
    Internet session{nullptr, WinHttpCloseHandle};
    Internet connection{nullptr, WinHttpCloseHandle};
    Internet request{nullptr, WinHttpCloseHandle};
    Request* state = nullptr; // owned by WinHTTP until HANDLE_CLOSING
    DWORD code = 0;
};

inline bool proxy_credentials(HINTERNET handle, std::string_view pair) {
    const auto split = pair.find(':');
    if (!split || split == pair.npos || split + 1 == pair.size() || pair.size() > 65535) return false;
    auto convert = [](std::string_view value) {
        std::wstring out(value.size(), L'\0');
        out.resize(MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(), int(value.size()),
                                      out.data(), int(out.size())));
        return out;
    };
    auto user = convert(pair.substr(0, split));
    auto pass = convert(pair.substr(split + 1));
    const bool ok = !user.empty() && !pass.empty() &&
        WinHttpSetCredentials(handle, WINHTTP_AUTH_TARGET_PROXY, WINHTTP_AUTH_SCHEME_BASIC,
                              user.c_str(), pass.c_str(), nullptr);
    SecureZeroMemory(user.data(), user.size() * sizeof(wchar_t));
    SecureZeroMemory(pass.data(), pass.size() * sizeof(wchar_t));
    return ok;
}

inline Status get(Exchange& hop, const WINHTTP_CURRENT_USER_IE_PROXY_CONFIG& user, const Budget& budget,
                  const wchar_t* agent, std::string_view proxy_url, bool secure, std::string_view hostname,
                  INTERNET_PORT port, std::string_view object, const wchar_t* headers, bool decompress = false,
                  std::string_view local_auth = {}) {
    if (auto s = budget.check(); !s.ok()) return s;
    Proxy proxy;
    const Budget lookup{std::min(budget.end, Clock::now() + 10s), budget.cancelled};
    if (auto s = choose_proxy(user, proxy_url, lookup, proxy, secure, agent); !s.ok()) return s;
    const bool direct = proxy.name.empty();
    hop.session.reset(WinHttpOpen(agent, direct ? WINHTTP_ACCESS_TYPE_NO_PROXY : WINHTTP_ACCESS_TYPE_NAMED_PROXY,
                                  direct ? nullptr : proxy.name.c_str(), proxy.bypass, session_flags));
    if (!hop.session) return failure();
    const auto ms = budget.remaining(15s);
    if (!WinHttpSetTimeouts(hop.session.get(), ms, ms, ms, ms)) return failure();
    const std::wstring host(hostname.begin(), hostname.end());
    const std::wstring path(object.begin(), object.end());
    hop.connection.reset(WinHttpConnect(hop.session.get(), host.c_str(), port, 0));
    if (!hop.connection) return failure();
    hop.request.reset(WinHttpOpenRequest(hop.connection.get(), L"GET", path.c_str(), nullptr, nullptr,
                                         nullptr, (secure ? WINHTTP_FLAG_SECURE : 0) | WINHTTP_FLAG_ESCAPE_DISABLE));
    if (!hop.request) return failure();
    const auto handle = hop.request.get();
    if (decompress && !option(handle, WINHTTP_OPTION_DECOMPRESSION,
                              WINHTTP_DECOMPRESSION_FLAG_GZIP | WINHTTP_DECOMPRESSION_FLAG_DEFLATE))
        return failure();
    if (!option(handle, WINHTTP_OPTION_REDIRECT_POLICY, WINHTTP_OPTION_REDIRECT_POLICY_NEVER) ||
        !option(handle, WINHTTP_OPTION_DISABLE_FEATURE, (local_auth.empty() ? WINHTTP_DISABLE_AUTHENTICATION : 0) |
                WINHTTP_DISABLE_COOKIES | WINHTTP_DISABLE_KEEP_ALIVE) ||
        !option(handle, WINHTTP_OPTION_AUTOLOGON_POLICY, WINHTTP_AUTOLOGON_SECURITY_LEVEL_HIGH) ||
        !option(handle, WINHTTP_OPTION_MAX_RESPONSE_HEADER_SIZE, 64 * 1024))
        return failure();
    if (!local_auth.empty() && (!proxy.name.starts_with(L"127.0.0.1:") || !proxy_credentials(handle, local_auth)))
        return failure(ERROR_INVALID_DATA);
    const DWORD flags = WINHTTP_CALLBACK_FLAG_HANDLES | WINHTTP_CALLBACK_FLAG_SENDREQUEST_COMPLETE |
                        WINHTTP_CALLBACK_FLAG_HEADERS_AVAILABLE | WINHTTP_CALLBACK_FLAG_READ_COMPLETE |
                        WINHTTP_CALLBACK_FLAG_REQUEST_ERROR;
    if (WinHttpSetStatusCallback(handle, on_request, flags, 0) == WINHTTP_INVALID_STATUS_CALLBACK)
        return failure();
    auto pending = std::make_unique<Request>();
    if (!pending->event) return failure();
    auto context = reinterpret_cast<DWORD_PTR>(pending.get());
    if (!WinHttpSetOption(handle, WINHTTP_OPTION_CONTEXT_VALUE, &context, sizeof(context)))
        return failure();
    hop.state = pending.release(); // owned by the HANDLE_CLOSING callback
    if (auto s = budget.check(); !s.ok()) return s;
    if (!WinHttpSendRequest(handle, headers, static_cast<DWORD>(-1), nullptr, 0, 0, context))
        return failure();
    if (auto s = hop.state->wait(WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE, budget); !s.ok()) return s;
    if (!WinHttpReceiveResponse(handle, nullptr)) return failure();
    if (auto s = hop.state->wait(WINHTTP_CALLBACK_STATUS_HEADERS_AVAILABLE, budget); !s.ok()) return s;
    DWORD bytes = sizeof(hop.code);
    if (!WinHttpQueryHeaders(handle, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                             nullptr, &hop.code, &bytes, nullptr)) return failure();
    return {};
}
} // namespace fc::core::update::http
