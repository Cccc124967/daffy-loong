// One fixed HTTPS observation per child. The desktop passes a verified
// loopback listener and optional proxy credentials over a private pipe.
// Only an explicit TUN test opens an ordinary socket without a proxy.
// Neither a URL nor an executable path is accepted from the caller.
#include "speed_address.h"
#include "diagnostic_request.h"
#include "platform_text.h"
#include <array>
#include <charconv>
#include <chrono>
#include <climits>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <memory>
#include <thread>
#include <type_traits>
#include <vector>
#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#include "windows_proxy_listener.h"
#include "windows_http.h"
#else
#include <CFNetwork/CFNetwork.h>
#include <curl/curl.h>
#include <fcntl.h>
#include "mac_listener.h"
#include <sys/stat.h>
#include <cerrno>
#endif

namespace {
using Clock = std::chrono::steady_clock;
using namespace std::chrono_literals;
constexpr std::size_t limit = 16 * 1024;

struct Job : fc::diag::ProbeRequest {
    bool system() const { return path == 1; }
    bool tun() const { return path == 2 || path == 3; }
    int family() const { return path == 3 ? AF_INET6 : AF_INET; }
    char local[INET6_ADDRSTRLEN]{}, peer[INET6_ADDRSTRLEN]{};
    std::array<char, 1025> auth{};
    ~Job() { wipe(); }
    void wipe() { fc::platform_text::wipe(auth.data(), auth.size()); }

    bool read() {
        char line[80]{};
        if (!std::cin.getline(line, sizeof(line)) || std::cin.eof()) return false;
        const auto request = ProbeRequest::parse({line, std::size_t(std::cin.gcount() - 1)});
        if (!request) return false;
        static_cast<ProbeRequest&>(*this) = *request;
        if (!std::cin.getline(auth.data(), auth.size()) || std::cin.eof()) return false;
        const std::string_view pair(auth.data(), std::size_t(std::cin.gcount() - 1));
        const auto colon = pair.find(':');
        return pair.empty() || (!tun() && colon != pair.npos && colon && colon + 1 < pair.size() &&
                pair.find_first_of("\0\r\n", 0, 3) == pair.npos && fc::platform_text::utf8(pair));
    }

    bool expected_peer(unsigned remote_port) const {
        if (tun()) return remote_port == 443;
        return remote_port == port && !std::strcmp(local, "127.0.0.1") && !std::strcmp(peer, "127.0.0.1");
    }
};

// Never forward arbitrary content from a provider, including HTTP error pages.
std::string trace_ip(std::string_view lines) {
    std::string ip;
    while (!lines.empty()) {
        const auto end = lines.find('\n');
        auto field = lines.substr(0, end);
        lines.remove_prefix(end == lines.npos ? lines.size() : end + 1);
        if (!field.starts_with("ip=")) continue;
        field.remove_prefix(3);
        if (field.ends_with('\r')) field.remove_suffix(1);
        if (!ip.empty() || field.empty() || field.size() >= INET6_ADDRSTRLEN ||
            field.find_first_not_of("0123456789abcdefABCDEF:.") != field.npos) return {};
        ip = field;
        if (!fc::subscription_host(ip)) return {};
        const int family = field.find(':') == field.npos ? AF_INET : AF_INET6;
        in6_addr bytes{};
        if (inet_pton(family, ip.c_str(), &bytes) != 1) return {};
    }
    return ip;
}

int report(const Job& job, const char* outcome, unsigned port = 0, unsigned code = 0,
           long long ms = 0, const std::string& ip = {}) {
    if (job.path)
        std::printf("DL2 %u %u %lld %s %s %s %s\n", port, code, ms, ip.empty() ? "-" : ip.c_str(),
                    outcome, port ? job.local : "-", port ? job.peer : "-");
    else
        std::printf("DL1 %u %u %lld %s %s\n", port, code, ms, ip.empty() ? "-" : ip.c_str(), outcome);
    std::fflush(stdout);
    // Leave the transport alive while the desktop samples /connections.
    // A server may close early. The desktop must not infer a missing match.
    if (port) std::this_thread::sleep_for(1500ms);
    return 0;
}

bool owns_listener(const Job&);

int finish(const Job& job, Clock::time_point start, unsigned port, unsigned code,
           std::string_view body, bool timeout = false) {
    const auto ms = std::chrono::ceil<std::chrono::milliseconds>(Clock::now() - start).count();
    if (!owns_listener(job)) return report(job, "owner");
    if (timeout || ms > job.timeout) return report(job, "timeout", port, code, ms);
    if (code != 200) return report(job, "error", port, code, ms);
    if (!port) return report(job, "owner");
    const auto ip = trace_ip(body);
    return report(job, ip.empty() ? "invalid" : "ok", port, code, ms, ip);
}

#ifdef _WIN32
namespace http = fc::core::update::http;

bool pipes() {
    return GetFileType(GetStdHandle(STD_INPUT_HANDLE)) == FILE_TYPE_PIPE &&
           GetFileType(GetStdHandle(STD_OUTPUT_HANDLE)) == FILE_TYPE_PIPE &&
           _setmode(_fileno(stdin), _O_BINARY) != -1 && _setmode(_fileno(stdout), _O_BINARY) != -1;
}

bool owns_listener(const Job& job) {
    return fc::diag::owns_proxy_listener(job.pid, job.port, job.lan);
}

// The desktop installs one static proxy for every scheme. Only its local
// bypass list is admissible for the two fixed, fully qualified HTTPS hosts.
// WinHTTP must never attempt PAC/WPAD or fail over to direct on this path.
std::wstring system_proxy(unsigned expected) {
    http::UserProxy user;
    http::Proxy proxy;
    if (!WinHttpGetIEProxyConfigForCurrentUser(&user.value) || user.value.fAutoDetect ||
        (user.value.lpszAutoConfigUrl && *user.value.lpszAutoConfigUrl) ||
        (user.value.lpszProxyBypass && *user.value.lpszProxyBypass &&
         std::wstring_view(user.value.lpszProxyBypass) != L"localhost;127.*;[::1];<local>") ||
        !user.value.lpszProxy || !http::named_proxy(user.value.lpszProxy, proxy, true) ||
        proxy.name != L"127.0.0.1:" + std::to_wstring(expected)) return {};
    return proxy.name;
}

// Pin resolution to an address of the requested family. WinHttpConnect
// keeps the original hostname for SNI, the HTTP authority and certificate
// verification. Never retry without the override on unsupported systems.
bool resolve_family(HINTERNET request, const wchar_t* host, int family) {
    WSADATA data{};
    if (WSAStartup(MAKEWORD(2, 2), &data)) return false;
    struct Cleanup { ~Cleanup() { WSACleanup(); } } cleanup;
    ADDRINFOW hints{};
    hints.ai_family = family;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    PADDRINFOW addresses = nullptr;
    if (GetAddrInfoW(host, nullptr, &hints, &addresses)) return false;
    std::unique_ptr<ADDRINFOW, decltype(&FreeAddrInfoW)> owned(addresses, FreeAddrInfoW);
    wchar_t name[INET6_ADDRSTRLEN]{};
    for (auto* a = addresses; a; a = a->ai_next) {
        if (a->ai_family != family || !a->ai_addr || a->ai_addrlen < sizeof(sockaddr)) continue;
        if (GetNameInfoW(a->ai_addr, int(a->ai_addrlen), name, INET6_ADDRSTRLEN,
                         nullptr, 0, NI_NUMERICHOST)) continue;
        return WinHttpSetOption(request, WINHTTP_OPTION_RESOLUTION_HOSTNAME, name,
                                DWORD(std::wcslen(name) * sizeof(wchar_t))) != 0;
    }
    return false;
}

bool socket_info(const SOCKADDR_STORAGE& endpoint, int family, char* ip, unsigned& port) {
    if (endpoint.ss_family != family) return false;
    if (family == AF_INET) {
        const auto& v4 = reinterpret_cast<const sockaddr_in&>(endpoint);
        port = ntohs(v4.sin_port);
        return port && InetNtopA(AF_INET, &v4.sin_addr, ip, INET6_ADDRSTRLEN);
    }
    const auto& v6 = reinterpret_cast<const sockaddr_in6&>(endpoint);
    port = ntohs(v6.sin6_port);
    return port && InetNtopA(AF_INET6, &v6.sin6_addr, ip, INET6_ADDRSTRLEN);
}

int probe(Job& job) {
    std::wstring proxy;
    if (job.system()) {
        proxy = system_proxy(job.port);
        if (proxy.empty()) return report(job, "system");
    } else if (!job.tun()) proxy = L"127.0.0.1:" + std::to_wstring(job.port);
    http::Internet session(WinHttpOpen(L"daffy-probe",
        job.tun() ? WINHTTP_ACCESS_TYPE_NO_PROXY : WINHTTP_ACCESS_TYPE_NAMED_PROXY,
        job.tun() ? WINHTTP_NO_PROXY_NAME : proxy.c_str(), WINHTTP_NO_PROXY_BYPASS, 0), WinHttpCloseHandle);
    const auto ms = static_cast<int>(job.timeout);
    if (!session || !WinHttpSetTimeouts(session.get(), ms, ms, ms, ms) ||
        !http::option(session.get(), WINHTTP_OPTION_CONNECT_RETRIES, 1)) return report(job, "error");
    const auto host = job.site ? L"chatgpt.com" : L"www.cloudflare.com";
    http::Internet connection(WinHttpConnect(session.get(), host, 443, 0), WinHttpCloseHandle);
    if (!connection) return report(job, "error");
    http::Internet request(WinHttpOpenRequest(connection.get(), L"GET", L"/cdn-cgi/trace", nullptr,
                           nullptr, nullptr, WINHTTP_FLAG_SECURE), WinHttpCloseHandle);
    const auto h = request.get();
    if (!h || !http::option(h, WINHTTP_OPTION_REDIRECT_POLICY, WINHTTP_OPTION_REDIRECT_POLICY_NEVER) ||
        !http::option(h, WINHTTP_OPTION_DISABLE_FEATURE, WINHTTP_DISABLE_COOKIES |
                      (job.auth[0] ? 0 : WINHTTP_DISABLE_AUTHENTICATION)) ||
        !http::option(h, WINHTTP_OPTION_AUTOLOGON_POLICY, WINHTTP_AUTOLOGON_SECURITY_LEVEL_HIGH) ||
        !http::option(h, WINHTTP_OPTION_MAX_RESPONSE_HEADER_SIZE, 65536) ||
        (job.auth[0] && !http::proxy_credentials(h, job.auth.data()))) return report(job, "error");
    job.wipe();
    const auto start = Clock::now();
    if (job.tun() && !resolve_family(h, host, job.family())) return report(job, "family");
    if (Clock::now() - start >= std::chrono::milliseconds(ms)) return report(job, "timeout");
    if (!owns_listener(job)) return report(job, "owner");
    if (!WinHttpSendRequest(h, L"Cache-Control: no-store\r\n", DWORD(-1), nullptr, 0, 0, 0) ||
        !WinHttpReceiveResponse(h, nullptr)) return finish(job, start, 0, 0, {}, GetLastError() == ERROR_WINHTTP_TIMEOUT);
    DWORD code = 0, size = sizeof(code);
    if (!WinHttpQueryHeaders(h, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                             nullptr, &code, &size, nullptr)) return report(job, "error");
    WINHTTP_CONNECTION_INFO info{};
    size = info.cbSize = sizeof(info);
    unsigned port = 0, peer = 0;
    if (!WinHttpQueryOption(h, WINHTTP_OPTION_CONNECTION_INFO, &info, &size) ||
        !socket_info(info.LocalAddress, job.family(), job.local, port) ||
        !socket_info(info.RemoteAddress, job.family(), job.peer, peer) || !job.expected_peer(peer))
        return report(job, job.tun() ? "family" : "owner");
    std::string body;
    if (code == 200) {
        char chunk[4096];
        for (;;) {
            if (Clock::now() - start >= std::chrono::milliseconds(ms)) return finish(job, start, port, code, {}, true);
            DWORD count = 0;
            if (!WinHttpReadData(h, chunk, sizeof(chunk), &count))
                return finish(job, start, port, code, {}, GetLastError() == ERROR_WINHTTP_TIMEOUT);
            if (!count) break;
            if (count > limit - body.size()) return finish(job, start, port, code, {});
            body.append(chunk, count);
        }
    }
    if (job.system() && system_proxy(job.port) != proxy) return report(job, "system");
    return finish(job, start, port, code, body);
}
#else
bool pipes() {
    struct stat in{}, out{};
    return !fstat(STDIN_FILENO, &in) && S_ISFIFO(in.st_mode) &&
           !fstat(STDOUT_FILENO, &out) && S_ISFIFO(out.st_mode);
}

template<class Ref>
using Cf = std::unique_ptr<std::remove_pointer_t<Ref>, decltype(&CFRelease)>;

// libcurl on macOS does not read SystemConfiguration. Ask CFNetwork for
// the first choice for this exact URL, including the service bypass list.
// A direct, PAC, or foreign first choice is never replaced by our listener.
std::string system_proxy(const char* address, unsigned expected) {
    Cf<CFDictionaryRef> settings(CFNetworkCopySystemProxySettings(), CFRelease);
    Cf<CFURLRef> url(
        CFURLCreateWithBytes(nullptr, reinterpret_cast<const UInt8*>(address), CFIndex(std::strlen(address)),
                             kCFStringEncodingASCII, nullptr), CFRelease);
    if (!settings || !url) return {};
    Cf<CFArrayRef> choices(
        CFNetworkCopyProxiesForURL(url.get(), settings.get()), CFRelease);
    if (!choices || !CFArrayGetCount(choices.get())) return {};
    auto choice = static_cast<CFDictionaryRef>(CFArrayGetValueAtIndex(choices.get(), 0));
    if (!choice || CFGetTypeID(choice) != CFDictionaryGetTypeID()) return {};
    auto type = CFDictionaryGetValue(choice, kCFProxyTypeKey);
    auto host = CFDictionaryGetValue(choice, kCFProxyHostNameKey);
    auto number = static_cast<CFNumberRef>(CFDictionaryGetValue(choice, kCFProxyPortNumberKey));
    int port = 0;
    if (!type || !(CFEqual(type, kCFProxyTypeHTTP) || CFEqual(type, kCFProxyTypeHTTPS)) ||
        !host || !CFEqual(host, CFSTR("127.0.0.1")) || !number || CFGetTypeID(number) != CFNumberGetTypeID() ||
        !CFNumberGetValue(number, kCFNumberIntType, &port) || port != int(expected)) return {};
    return "http://127.0.0.1:" + std::to_string(port);
}

bool owns_listener(const Job& job) {
    return fc::mac::loopback(job.pid, job.port, fc::mac::socket_deadline(), job.lan);
}

std::size_t receive(char* data, size_t size, size_t count, void* context) noexcept try {
    auto& body = *static_cast<std::string*>(context);
    if (!size || count > (limit - body.size()) / size) return 0;
    body.append(data, size * count);
    return size * count;
} catch (...) { return 0; }

int probe(Job& job) {
    if (curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK) return report(job, "error");
    std::string body;
    auto url = job.site ? "https://chatgpt.com/cdn-cgi/trace" : "https://www.cloudflare.com/cdn-cgi/trace";
    std::string proxy;
    if (job.system()) {
        proxy = system_proxy(url, job.port);
        if (proxy.empty()) return report(job, "system");
    } else if (!job.tun()) proxy = "http://127.0.0.1:" + std::to_string(job.port);
    std::unique_ptr<CURL, decltype(&curl_easy_cleanup)> handle(curl_easy_init(), curl_easy_cleanup);
    auto* h = handle.get();
    if (!h || curl_easy_setopt(h, CURLOPT_URL, url) != CURLE_OK ||
        curl_easy_setopt(h, CURLOPT_PROXY, proxy.c_str()) != CURLE_OK ||
        curl_easy_setopt(h, CURLOPT_NOPROXY, "") != CURLE_OK ||
        (job.tun() && curl_easy_setopt(h, CURLOPT_IPRESOLVE, job.family() == AF_INET6 ?
                long(CURL_IPRESOLVE_V6) : long(CURL_IPRESOLVE_V4)) != CURLE_OK) ||
        curl_easy_setopt(h, CURLOPT_FOLLOWLOCATION, 0L) != CURLE_OK ||
        curl_easy_setopt(h, CURLOPT_NOSIGNAL, 1L) != CURLE_OK ||
        curl_easy_setopt(h, CURLOPT_TIMEOUT_MS, long(job.timeout)) != CURLE_OK ||
        curl_easy_setopt(h, CURLOPT_USERAGENT, "daffy-probe") != CURLE_OK ||
        curl_easy_setopt(h, CURLOPT_WRITEFUNCTION, receive) != CURLE_OK ||
        curl_easy_setopt(h, CURLOPT_WRITEDATA, &body) != CURLE_OK ||
        (job.auth[0] && (curl_easy_setopt(h, CURLOPT_PROXYAUTH, long(CURLAUTH_BASIC)) != CURLE_OK ||
                         curl_easy_setopt(h, CURLOPT_PROXYUSERPWD, job.auth.data()) != CURLE_OK)))
        return report(job, "error");
    job.wipe();
    const auto start = Clock::now();
    const auto status = curl_easy_perform(h);
    long code = 0, tunnel = 0, port = 0, peer = 0;
    curl_easy_getinfo(h, CURLINFO_RESPONSE_CODE, &code);
    curl_easy_getinfo(h, CURLINFO_HTTP_CONNECTCODE, &tunnel);
    if (tunnel == 407) code = 407;
    if (curl_easy_getinfo(h, CURLINFO_LOCAL_PORT, &port) != CURLE_OK || port < 1 || port > 65535)
        port = 0;
    if (job.tun() && status == CURLE_COULDNT_RESOLVE_HOST) return report(job, "family");
    if (port) {
        auto read_ip = [&](CURLINFO key, char* out) {
            char* address = nullptr;
            in6_addr binary{};
            return curl_easy_getinfo(h, key, &address) == CURLE_OK && address &&
                inet_pton(job.family(), address, &binary) == 1 &&
                inet_ntop(job.family(), &binary, out, INET6_ADDRSTRLEN);
        };
        if (!read_ip(CURLINFO_LOCAL_IP, job.local) || !read_ip(CURLINFO_PRIMARY_IP, job.peer) ||
            curl_easy_getinfo(h, CURLINFO_PRIMARY_PORT, &peer) != CURLE_OK ||
            peer < 1 || peer > 65535 || !job.expected_peer(unsigned(peer)))
            return report(job, job.tun() ? "family" : "owner");
    }
    if (job.system() && system_proxy(url, job.port) != proxy) return report(job, "system");
    if (status != CURLE_OK) body.clear();
    return finish(job, start, unsigned(port), unsigned(code), body, status == CURLE_OPERATION_TIMEDOUT);
}
#endif
} // namespace

int main(int argc, char**) {
    Job job;
    try {
        if (argc != 1 || !pipes()) return 1;
        if (!job.read()) return report(job, "invalid");
        if (!owns_listener(job)) return report(job, "owner");
        return probe(job);
    } catch (...) {
        return report(job, "error");
    }
}
