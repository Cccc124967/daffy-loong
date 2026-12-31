#include "../src/update_url.h"

#include <iostream>
#include <string>

using namespace fc::core::update::url;

#define CHECK(expr) do { if (!(expr)) { \
    std::cerr << "update_url.cpp:" << __LINE__ << " failed: " #expr << '\n'; return 1; \
} } while (false)

int main() {
    const std::string latest = "/repos/MetaCubeX/mihomo/releases/latest";
    const std::string api = "https://api.github.com" + latest;
    const std::string base = "https://github.com/MetaCubeX/mihomo/releases/download/";
    const std::string path = "v1.20.3/mihomo-windows-amd64-v1-v1.20.3.zip";
    const std::string zip = base + path;
    const auto meta = initial(api), file = initial(zip);
    CHECK(meta && meta->kind == Kind::metadata && meta->host == "api.github.com" && meta->path == latest);
    CHECK(file && file->kind == Kind::archive && file->host == "github.com");
    CHECK(file->path == "/MetaCubeX/mihomo/releases/download/" + path);
    CHECK(initial(base + "v0.1.0/mihomo-windows-arm64-v0.1.0.zip"));
    CHECK(initial(base + "v1.19.30/mihomo-windows-amd64-compatible-v1.19.30.zip"));
    CHECK(!initial(api + "?q=1"));
    CHECK(!initial(api + "/"));
    const std::string releases = "https://api.github.com/repos/MetaCubeX/mihomo/releases/";
    const std::string pages = "/assets?per_page=100&page=";
    for (int i = 1; i <= 5; ++i) {
        const auto page_url = releases + "1234567890" + pages + std::to_string(i);
        const auto page = initial(page_url);
        CHECK(page && page->kind == Kind::metadata);
    }
    for (const std::string id : {"", "0", "-1", "01", "latest", "1.0", "1/2", "%31"})
        CHECK(!initial(releases + id + pages + "1"));
    for (const std::string page : {"", "-1", "0", "6", "10", "01", "1&other=1", "1#frag"})
        CHECK(!initial(releases + "1" + pages + page));
    CHECK(!initial(releases + "123/assets?page=1&per_page=100"));
    CHECK(!initial(zip + "#extra"));
    CHECK(!initial(zip + "?ignored"));
    CHECK(!initial(zip + std::string("\0.suffix", 8)));
    CHECK(!initial(base + "v1.20.3/mihomo-windows-amd64-v1-v1.20.4.zip"));
    CHECK(!initial(base + "v1.20.3/mihomo-windows-amd64-v3-v1.20.3.zip"));
    CHECK(!initial(base + "v1.20.3/mihomo-windows-amd64-v1-v1.20.3.zip.exe"));
    CHECK(!initial(base + "v1.20.3/mihomo-linux-amd64-v1-v1.20.3.zip"));
    CHECK(!initial(base + "v1.20.3/mihomo-windows-arm64-v1.20.3%2ezip"));
    CHECK(!initial("https://github.com/Other/mihomo/releases/download/" + path));
    for (const std::string tag : {"", "1.2.3", "v.1.1", "v1.02.3", "v1..3", "v1.2", "v1.2.3.4",
                                  "v1.2.+3", "v1.2.3-beta", "v1.2.3/../v1.2.3", "v1.2%2E3"}) {
        CHECK(!initial(base + tag + "/mihomo-windows-arm64-" + tag + ".zip"));
    }
    for (const std::string prefix : {"http://api.github.com", "//api.github.com", "https://127.0.0.1",
                                     "https://[::1]", "https://api.github.com.", "https://api.github.com:80",
                                     "https://api.github.com:0443", "https://user:pass@api.github.com",
                                     "https://api.github.com@evil.invalid", "https://api.github.com.invalid",
                                     "https://api.github.com\\@evil.invalid", "https://api%2egithub.com",
                                     "https://api.github.com\r\nX-Test:1", " https://api.github.com"}) {
        CHECK(!initial(prefix + latest));
    }

    const std::string host = "https://release-assets.githubusercontent.com";
    const std::string asset = "/github-production-release-asset/123/01234567-89ab-cdef-0123-456789abcdef";
    const std::string query = "?sp=r&sig=f%2Babc%2F%3D&jwt=sample.payload&name=a%3B%20b+name.zip";
    const std::string location = host + asset + query;
    const auto moved = follow(file->kind, 0, location);
    CHECK(moved && moved->kind == Kind::asset && moved->path == asset + query);
    CHECK(!initial(location));
    CHECK(!follow(meta->kind, 0, location));
    CHECK(!follow(file->kind, 0, api));
    CHECK(!follow(file->kind, 0, zip));
    CHECK(follow(Kind::asset, 1, "https://objects.githubusercontent.com" + asset));
    const std::string legacy = "/github-production-release-asset-2e65be/123/01234567-89ab-cdef-0123-456789abcdef";
    CHECK(follow(Kind::asset, 1, "https://objects.githubusercontent.com" + legacy));
    CHECK(!follow(Kind::asset, 1, host + legacy));
    CHECK(follow(Kind::asset, 2, host + ":443" + asset));
    CHECK(!follow(Kind::asset, 3, location));
    CHECK(!follow(Kind::asset, 0, location + std::string(max_length, 'a')));
    for (const std::string bad : {"http://release-assets.githubusercontent.com",
                                  "https://release-assets.githubusercontent.com.invalid",
                                  "https://release-assets.githubusercontent.com@evil.invalid",
                                  "https://evil.invalid@release-assets.githubusercontent.com",
                                  "https://release-assets.githubusercontent.com:8443",
                                  "https://raw.githubusercontent.com", "//release-assets.githubusercontent.com"}) {
        CHECK(!follow(file->kind, 0, bad + asset));
    }
    for (const std::string bad : {"?", "?a=%", "?a=%x0", "?a=%0d%0A", "?a=%00", "?a=%250D",
                                  "?a=%5C", "?b=1#frag", "?a=b c", "/..", "\\bad", "/%2e%2e"}) {
        CHECK(!follow(file->kind, 0, host + asset + bad));
    }
    CHECK(!follow(file->kind, 0, host + "/../" + asset));
    CHECK(!follow(file->kind, 0, host + "/github-production-release-asset/123/not-an-id"));
    CHECK(!follow(file->kind, 0, location + '\0'));
    return 0;
}
