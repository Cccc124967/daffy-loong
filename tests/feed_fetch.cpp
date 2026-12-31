#include "feed_fetch.h"
#include <iostream>
#include <utility>

namespace {
using namespace fc::feed;
using namespace fc::feed::detail;
#define CHECK(...) do { if (!(__VA_ARGS__)) throw __LINE__; } while (false)

void urls() {
    auto parsed = target(" HTTPS://SUB.Example.org:8443/s/%3A?token=abc%23+A/=&#ignored ");
    CHECK(parsed && parsed->origin() == "https://sub.example.org:8443" && parsed->secure);
    CHECK(parsed->path == "/s/%3A?token=abc%23+A/=&");
    auto plain = target("http://sub.example.org?key=a");
    CHECK(plain && plain->path == "/?key=a" && plain->port == 80 && !plain->secure);
    const auto encoded = target("https://sub.example.org/订阅");
    CHECK(encoded && encoded->path == "/%E8%AE%A2%E9%98%85");
    CHECK(valid_url("https://sub.example.org"));
    CHECK(valid_url("https://[2600:abcd::1]:443/list"));
    for (const auto* bad : {"", "file:///a", "https:///a", "ftp://sub.example.org/",
        "http://localhost", "http://service.local", "https://intranet", "https://127.0.0.1",
        "https://0x7f000001", "http://127.1", "https://10.1.2.3", "https://[::1]",
        "https://[::ffff:127.0.0.1]", "https://[2001:db8::1]", "https://999.123.1.2",
        "https://[2600:abcd::1]x", "https://[2600:abcd::1]:", "https://2600:abcd::1/",
        "https://user:pass@sub.example.org/s", "https://sub.example.org%40a.b/",
        "https://a..b", "http://-x.y", "https://a.b:", "https://a.b:0", "https://a.b:99999",
        "https://a.b:50s", "https://a.b/s\r\nx:y", "https://a.b/s b", "https://a.b/%",
        "https://a.b/%00", "https://a.b/%0d%0a", "https://a.b/%5c", "https://a.b\\@x",
        "https://a.b//example.org"}) CHECK(!valid_url(bad));
    CHECK(!valid_url(std::string("https://a.b/") + '\0' + 'x'));
    CHECK(!valid_url("https://a.b/" + std::string(8192, 's')));
}

void redirects() {
    auto from = target("https://sub.example.org/api/v1?old=abc");
    CHECK(from);
    for (const auto* bad : {"", "#fragment", "/api/v1?old=abc", "http://sub.example.org/other",
        "https://sub.example.org:8443", "https://alternate.example.org/s", "https://127.0.0.1/",
        "//sub.example.org/sub", "file:///a", "mailto:user@sub.example.org", "/a%0D%0Aheader"})
        CHECK(!redirect(*from, bad, 0));
    const auto root = redirect(*from, "/fresh", 0);
    const auto query = redirect(*from, "?token=xyz", 1);
    const auto relative = redirect(*from, "next?token=abc", 2);
    CHECK(root && root->path == "/fresh");
    CHECK(query && query->path == "/api/v1?token=xyz");
    CHECK(relative && relative->path == "/api/next?token=abc");
    CHECK(!redirect(*from, "/last", 3));
    const auto plain = target("http://sub.example.org");
    CHECK(plain);
    const auto upgrade = redirect(*plain, "https://sub.example.org/secure", 0);
    CHECK(upgrade && upgrade->secure);
}

void usage() {
    CHECK(userinfo("") == Usage{});
    CHECK(userinfo("download=0; upload=0; total=0") == Usage{0, 0, 0, 0, true});
    CHECK(userinfo("unknown=x; EXPIRE = 1799999999; Upload=4294967296; download=99;\ttotal=1234567890123;")
          == Usage{4294967296, 99, 1234567890123, 1799999999, true});
    CHECK(userinfo("expire=1799999999") == Usage{0, 0, 0, 1799999999, false});
    CHECK(userinfo("upload=11;download=25; expire=99999999999999") == Usage{11, 25, 0, 0, true});
    for (const auto* bad : {"upload=11;download=19;total=1;TOTAL=2",
        "upload=18446744073709551615;download=1", "upload=18446744073709551616;download=0",
        "upload=1;download=2;expire=-1", "upload=1;download=3x", "upload=;download=2"})
        CHECK(userinfo(bad) == Usage{});
}

void synthetic_http() {
    constexpr auto url = "https://sub.example.org/list?key=secret";
    int calls = 0;
    auto result = download(url, {}, [&](const Target& request) -> Reply {
        ++calls;
        if (calls == 1) return {Failure::none, 302, "/new", "ignored", "upload=1;download=1"};
        CHECK(calls == 2 && request.path == "/new");
        return {Failure::none, 200, {}, "sample", "upload=100;download=2"};
    });
    CHECK(calls == 2 && result.body == "sample" && result.usage.known && result.usage.upload == 100);
    CHECK(result.error.empty());
    calls = 0;
    const auto loop = download(url, {}, [&](const Target&) -> Reply {
        return {Failure::none, 307, "/" + std::to_string(++calls), {}, {}};
    });
    CHECK(calls == 4 && loop.error == "feed.redirect");
    const auto large = download(url, {}, [](const Target&) -> Reply {
        return {Failure::none, 200, {}, std::string(max_body, 'x'), "upload=broken"};
    });
    CHECK(large.error.empty() && large.body.size() == max_body && !large.usage.known);
    const auto reject = [&](Failure failure, unsigned code, std::string body, std::string_view key) {
        auto failed = download(url, {}, [&](const Target&) -> Reply {
            return {failure, code, "https://other.example.org/secret", std::move(body), "upload=1;download=9"};
        });
        CHECK(failed.body.empty() && failed.usage == Usage{} && failed.error == key);
    };
    reject(Failure::none, 401, "private", "feed.http");
    reject(Failure::none, 302, "private", "feed.redirect");
    reject(Failure::none, 200, {}, "feed.empty");
    reject(Failure::none, 200, std::string(max_body + 1, 'a'), "feed.limit");
    reject(Failure::timeout, 0, "private", "feed.timeout");
    reject(Failure::transport, 0, "private", "feed.transport");
    std::stop_source stop;
    const auto cancelled = download(url, stop.get_token(), [&](const Target&) -> Reply {
        stop.request_stop();
        return {Failure::none, 200, {}, "private", {}};
    });
    CHECK(cancelled.body.empty() && cancelled.error == "feed.cancelled");
    CHECK(download(url, stop.get_token(), {}).error == "feed.cancelled");
    CHECK(download("file:///bad", {}, {}).error == "feed.badUrl");
}
} // namespace

int main() try {
    urls();
    redirects();
    usage();
    synthetic_http();
    std::cout << "Offline feed fetch tests passed\n";
    return 0;
} catch (int line) {
    std::cerr << "Feed fetch check failed at line " << line << '\n';
    return 1;
}
