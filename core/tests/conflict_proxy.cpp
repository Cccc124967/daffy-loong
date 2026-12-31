#include <fc/core_conflicts.h>

#include <iostream>
#include <string>
#include <string_view>
#include <vector>

using namespace fc::core::conflict;

// Report only locations. Even a failed diagnostic must not log proxy input.
#define CHECK(expr) do { if (!(expr)) { \
    std::cerr << "conflict_proxy.cpp:" << __LINE__ << " failed\n"; return 1; \
} } while (false)

namespace {
bool invalid(std::wstring_view input) {
    return parse_proxy(input, true, true) == Proxy{true, false, true, true, true, {}};
}
} // namespace

int main() {
    CHECK(parse_proxy({}, false, false) == Proxy{});
    for (const bool pac : {true, false}) {
        for (const bool autodetect : {true, false}) {
            const Proxy automatic{false, false, false, pac, autodetect, {}};
            CHECK(parse_proxy({}, pac, autodetect) == automatic);
            const Proxy single{true, false, false, pac, autodetect, {{"127.0.0.1", 7890}}};
            for (const auto* input : {
                     L"127.0.0.1:7890", L"  Http://127.0.0.1:7890\t",
                     L"[::ffff:127.0.0.1]:7890", L"[0:0:0:0:0:FFFF:7f00:1]:7890",
                     L"http=127.0.0.1:7890; https=127.0.0.1:7890; SOCKS=[::ffff:7f00:1]:7890;"
                 }) CHECK(parse_proxy(input, pac, autodetect) == single);
        }
    }

    const Proxy mixed{true, true, false, true, false,
        {{"localhost", 1}, {"::1", 65535}, {"127.12.34.56", 1080}}};
    CHECK(parse_proxy(L" HTTP = LocalHost:1; https = HTTPS://[0000:0:0:0:0:0:0:0001]:65535 ; "
                      L"socks=SOCKS5://127.12.34.56:1080;ftp=private-host.example:21",
                      true, false) == mixed);
    CHECK(parse_proxy(L"http=LOCALHOST.:1\thttps=[::1]:65535 socks=127.12.34.56:1080 ftp=[2001:db8::2]:9",
                      true, false) == mixed);

    const Proxy remote{true, true, false, false, false, {}};
    for (const auto* input : {
             L"corp-proxy:3128", L"https://Host.Example.:443", L"socks4://192.0.2.1:1080",
             L"[2001:db8::1]:3128", L"[::ffff:192.0.2.42]:1", L"localhost.example:1234",
             L"127.0.0.1.invalid:7890", L"HTTP=private-name.invalid:8080;https=other-name.invalid:443"
         }) CHECK(parse_proxy(input, false, false) == remote);

    // A single suspect component invalidates even earlier valid endpoints.
    for (const auto* input : {
             L" ", L"\r\n", L"127.0.0.1", L"localhost:", L":1", L"localhost:0",
             L"localhost:65536", L"localhost:999999999", L"localhost:-8", L"localhost:+8",
             L"localhost:0080", L"localhost:12a", L"localhost: 80", L"localhost :80",
             L"::1:123", L"[127.0.0.1]:123", L"[localhost]:123", L"[::1]123", L"[::1:123",
             L"[]:123", L"[::]:123", L"[::1%20]:123", L"[::1]:123:42", L"[ff02::1]:1",
             L"127.1:123", L"2130706433:123", L"0x7f000001:123", L"0177.0.0.1:123",
             L"127.0.00.1:123", L"[::ffff:127.00.0.1]:123", L"127.0.0.256:123", L"0.0.0.0:80",
             L"*.example:3128", L".example:1", L"bad..name:1", L"bad-:123", L"localhost。:80",
             L"https://localhost:443/", L"file://127.0.0.1:80", L"127.0.0.1:80?x",
             L"localhost:80#x", L"127%2e0%2e0%2e1:80", L"127.0.0.1:80\r\n",
             L"http=localhost:123;HTTP=localhost:123", L"ftp=proxy.example:21;ftp=localhost:80",
             L"http=localhost:123;https=", L"http=localhost:123;=remote:80", L"unknown=localhost:123",
             L"http=localhost:1;;socks=localhost:2", L";http=localhost:123", L"http==localhost:123",
             L"localhost:123;https=remote:80", L"http=remote:80;localhost:123",
             L"127.0.0.1:80 127.0.0.1:8080", L"http=proxy.invalid:1;https=127.0.0.1:2;socks=bad",
             L"user:password@localhost:80", L"http://user:password@127.0.0.1:7890",
             L"http=localhost:7890;https=https://user:password@proxy.invalid:443",
             L"127.0.0.1:7890@remote.invalid:80", L"proxy.invalid:80@127.0.0.1:7890"
         }) CHECK(invalid(input));

    using namespace std::string_view_literals;
    CHECK(invalid(L"127.0.0.1:7890\0;https=other:80"sv));
    CHECK(invalid(L"127.0.0.1\0.example:80"sv));
    CHECK(invalid(L"[::1\0::]:80"sv));
    CHECK(invalid(std::wstring(64, L'a') + L".example:80"));
    CHECK(invalid(std::wstring(4096, L' ') + L"127.0.0.1:80"));
    return 0;
}
