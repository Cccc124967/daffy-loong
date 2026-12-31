#include "update_sandbox.h"
#include "update_pin.h"
#include "update_url.h"

#include <atomic>
#include <chrono>
#include <iostream>
#include <thread>

namespace {
using namespace fc::core::update;
using namespace std::chrono_literals;
using Op = Operation;
constexpr auto amd64 = Architecture::amd64;
int checks = 0;
#define CHECK(...) do { ++checks; if (!(__VA_ARGS__)) throw __LINE__; } while (false)

std::string metadata(std::string_view version, std::string_view assets) {
    return R"({"tag_name":")" + std::string(version) + R"(","id":1234,"draft":false,"prerelease":false,"assets":[)" +
        std::string(assets) + "]}";
}

struct Package {
    std::string version, image, zip, name, url, entry, body;
    explicit Package(std::string v, std::string platform = "amd64-v1", std::string custom = {})
        : version(std::move(v)) {
        const auto stem = "mihomo-windows-" + platform;
        image = custom.empty() ? test::fake_pe(platform == "arm64" ? Architecture::arm64 : amd64) +
                                 version : std::move(custom);
        zip = test::fake_zip(stem + ".exe", image);
        name = stem + "-" + version + ".zip";
        url = "https://github.com/MetaCubeX/mihomo/releases/download/" + version + "/" + name;
        entry = R"({"name":")" + name + R"(","state":"uploaded","size":)" + std::to_string(zip.size()) +
            R"(,"browser_download_url":")" + url + R"(","digest":"sha256:)" + sha256(zip).value + "\"}";
        body = metadata(version, entry);
    }
};

// The fake never opens a socket or reads a real URL. The URL checks are
// deliberately shared with the native adapter to catch integration drift.
struct Feed {
    Package package{"v1.9.9"};
    std::vector<std::string> pages;
    std::atomic<int> metadata_calls{}, archive_calls{}, page_calls{}, invalid{};
    std::atomic<bool> hold{}, waiting{};
    Error fail = Error::none;
};

struct MemorySource final : Source {
    Feed& feed;
    explicit MemorySource(Feed& f) : feed(f) {}
    Result<std::string> get(std::string_view path, std::size_t limit, std::chrono::milliseconds budget,
                            const Cancelled& cancelled, const Progress& progress) override {
        const auto target = url::initial(path);
        if (!target || budget <= 0ms || !limit) { ++feed.invalid; return {{Error::invalid_options}}; }
        if (target->kind == url::Kind::metadata) {
            if (path.ends_with("/latest")) {
                ++feed.metadata_calls;
                if (feed.fail != Error::none) return {{feed.fail, 429}};
                return {{}, feed.package.body};
            }
            ++feed.page_calls;
            if (!path.starts_with("https://api.github.com/repos/MetaCubeX/mihomo/releases/1234/assets?")) {
                ++feed.invalid;
                return {{Error::invalid_options}};
            }
            return {{}, feed.pages.at(static_cast<std::size_t>(path.back() - '1'))};
        }
        if (path != feed.package.url) { ++feed.invalid; return {{Error::invalid_options}}; }
        ++feed.archive_calls;
        progress(feed.package.zip.size() / 2);
        const auto end = std::chrono::steady_clock::now() + 4s;
        while (feed.hold && !cancelled() && std::chrono::steady_clock::now() < end) {
            feed.waiting = true;
            std::this_thread::sleep_for(1ms);
        }
        feed.waiting = false;
        if (cancelled()) return {{Error::cancelled}};
        progress(feed.package.zip.size());
        return {{}, feed.package.zip};
    }
};

template<class F> void wait_for(F ready) {
    const auto until = std::chrono::steady_clock::now() + 5s;
    while (!ready()) {
        if (std::chrono::steady_clock::now() >= until) throw __LINE__;
        std::this_thread::sleep_for(2ms);
    }
}

struct Fixture {
    test::Sandbox box;
    Feed feed;
    Options options{box.dir, amd64};
    Updater updater{options, std::make_unique<MemorySource>(feed)};

    std::wstring track() {
        const auto& p = feed.package;
        return box.binary(std::wstring(p.version.begin(), p.version.end()), p.image);
    }
    Snapshot finish(Status accepted, Error expected = Error::none) {
        CHECK(accepted.ok());
        wait_for([&] { return updater.snapshot().ready(); });
        const auto view = updater.snapshot();
        CHECK(view.result.error == expected && view.phase == Phase::idle);
        CHECK(!feed.invalid);
        return view;
    }
    Snapshot automatic(Error expected = Error::none) {
        CHECK(updater.set_auto_update(true, 2h).ok());
        wait_for([&] {
            auto s = updater.snapshot();
            return s.ready() && s.last == Op::automatic && s.next_check &&
                   *s.next_check > std::chrono::system_clock::now() + 1h;
        });
        return finish({}, expected);
    }
};

void versions_and_releases() {
    CHECK(sha256("abc").value == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    CHECK(valid_version("v1.0.10") && valid_version("v0.0.0"));
    CHECK(compare_versions("v1.10.0", "v1.9.99") > 0);
    CHECK(compare_versions("v1.10.1", "v1.10.1") == 0);
    CHECK(compare_versions("v1.10.1", "v2.0.0") < 0);
    for (auto text : {"", "1.0.0", "v1.0", "v1.0.0.0", "v01.0.0", "v1.0.0-beta", "v1.1.0+build",
                      "v1.0.0 ", "v4294967296.0.0", "v1.-2.3", "v1...0", "v1.2.3/../x"}) CHECK(!valid_version(text));
    Feed feed;
    MemorySource source(feed);
    auto resolve = [&](Architecture arch = amd64) {
        return latest_release(source, Options{L"", arch}, [] { return false; });
    };
    const auto primary = feed.package;
    const Package fallback(primary.version, "amd64-compatible");
    const Package arm(primary.version, "arm64");
    const Package v3(primary.version, "amd64");
    feed.package.body = metadata(primary.version, arm.entry + "," + fallback.entry + "," + primary.entry);
    CHECK(resolve().value.url == primary.url);
    CHECK(resolve(Architecture::arm64).value.url == arm.url);
    feed.package.body = metadata(primary.version, fallback.entry);
    CHECK(resolve().value.url == fallback.url && resolve(Architecture::arm64).status.error == Error::no_asset);
    feed.package.body = metadata(primary.version, v3.entry);
    CHECK(resolve().status.error == Error::no_asset);
    feed.package.body = metadata(primary.version, primary.entry + "," + primary.entry);
    CHECK(resolve().status.error == Error::invalid_release);
    auto change = [&](std::string_view from, std::string_view to, Error expected) {
        feed.package.body = primary.body;
        feed.package.body.replace(primary.body.find(from), from.size(), to);
        CHECK(resolve().status.error == expected);
    };
    change("\"draft\":false", "\"draft\":true", Error::invalid_release);
    change("\"prerelease\":false", "\"prerelease\":true", Error::invalid_release);
    change("\"draft\":false", "\"draft\":true,\"draft\":false", Error::invalid_release);
    change("sha256:", "sha1:", Error::missing_digest);
    change("digest", "missing", Error::missing_digest);
    change("https://github.com/", "https://bad.invalid/", Error::invalid_release);
    change("uploaded", "pending", Error::invalid_release);
    change("\"size\":" + std::to_string(primary.zip.size()), "\"size\":80000000", Error::too_large);
    for (auto bad : {"", "null", "{}", "{broken", "[]", "{\"tag_name\":\"v1.2.3\"}"}) {
        feed.package.body = bad;
        CHECK(resolve().status.error == Error::invalid_release);
    }
    std::string prefix = "{}";
    for (int i = 1; i < 100; ++i) prefix += ",{}";
    feed.package.body = metadata(primary.version, prefix);
    feed.pages = {"[" + prefix + "]", "[" + primary.entry + "]"};
    CHECK(resolve().value.name == primary.name && feed.page_calls == 2);
    feed.package.body = metadata(primary.version, primary.entry + prefix.substr(2));
    feed.pages[0] = "[" + primary.entry + prefix.substr(2) + "]";
    CHECK(resolve().status.error == Error::invalid_release); // duplicate across pages
    feed.pages[1] = "[]";
    CHECK(resolve().value.name == primary.name);
    auto& changed = feed.pages[0];
    auto& digit = changed.at(changed.find("sha256:") + 7);
    digit = digit == 'a' ? 'b' : 'a';
    CHECK(resolve().status.error == Error::invalid_release);
    CHECK(feed.archive_calls == 0 && !feed.invalid);
}

void lifecycle() {
    Fixture f;
    // Start with a missing leaf under our own CTest working directory.
    CHECK(RemoveDirectoryW(f.box.dir.c_str()));
    auto& u = f.updater;
    auto& d = f.feed;
    CHECK(!u.snapshot().automatic && !u.snapshot().revision && !d.metadata_calls);
    CHECK(u.selected().status.error == Error::not_installed);
    CHECK(!f.finish(u.request_inspect()).inventory.current);
    CHECK(!d.metadata_calls && !d.archive_calls);
    CHECK(u.set_auto_update(true, 1min).error == Error::invalid_options);
    CHECK(f.automatic(Error::not_installed).automatic && !d.metadata_calls);
    CHECK(u.set_auto_update(false).ok());
    const auto first = f.track();
    auto view = f.finish(u.request_check());
    CHECK(view.available && view.latest == "v1.9.9" && !d.archive_calls);
    CHECK(view.asset == d.package.name && view.total == d.package.zip.size());
    view = f.finish(u.request_download());
    CHECK(view.downloaded == "v1.9.9" && view.received == view.total);
    CHECK(GetFileAttributesW(f.box.dir.c_str()) == INVALID_FILE_ATTRIBUTES);
    CHECK(!view.inventory.current && Storage(f.box.dir, amd64).read().ok());
    CHECK(d.metadata_calls == 2 && d.archive_calls == 1);
    d.fail = Error::transport; // Installing the verified in-memory package stays local.
    view = f.finish(u.request_install());
    CHECK(d.metadata_calls == 2 && d.archive_calls == 1 && view.downloaded.empty());
    CHECK(view.inventory.current && !view.inventory.previous && !view.available);
    CHECK(u.selected().value.path == first && test::get(first) == d.package.image);
    CHECK(f.finish(u.request_check(), Error::transport).result.native_code == 429);
    CHECK(u.selected().value.path == first);
    d.fail = Error::none;
    f.finish(u.request_rollback(), Error::no_previous);
    CHECK(u.set_auto_update(true, 24h, false).ok());
    CHECK(u.snapshot().next_check && u.snapshot().ready());
    CHECK(u.set_auto_update(false).ok() && !u.snapshot().next_check);
    CHECK(!f.automatic().available && d.archive_calls == 1);
    d.package = Package("v1.10.0");
    const auto next = f.track();
    {
        test::File in_use(first, GENERIC_READ, OPEN_EXISTING);
        view = f.automatic();
        CHECK(view.automatic && view.inventory.current->path == next);
        CHECK(view.inventory.previous->path == first && !view.available && d.archive_calls == 2);
        CHECK(verify_file(in_use.handle, view.inventory.previous->sha256).ok());
    }
    {
        Updater other(f.options, std::make_unique<MemorySource>(d));
        CHECK(other.request_inspect().ok());
        wait_for([&] { return other.snapshot().ready(); });
        CHECK(other.selected().value.path == next && other.snapshot().inventory == view.inventory);
    }
    d.package = Package("v1.0.0");
    CHECK(f.automatic(Error::downgrade).inventory == view.inventory && d.archive_calls == 2);
    view = f.finish(u.request_rollback());
    CHECK(!view.automatic && !view.next_check && view.inventory.current->path == first);
    CHECK(view.inventory.previous->path == next && test::get(next).size() > 0);
    CHECK(u.selected().value.path == first);
}

void failures() {
    Fixture f;
    auto& d = f.feed;
    auto& u = f.updater;
    const auto first = f.track();
    auto installed = f.finish(u.request_install()).inventory;
    CHECK(installed.current && installed.current->path == first);
    const auto check = [&](Error expected) {
        const auto view = f.finish(u.request_install(), expected);
        CHECK(view.inventory == installed && view.downloaded.empty() && u.selected().value.path == first);
        CHECK(Storage(f.box.dir, amd64).read().value == installed);
    };
    d.package = Package("v2.0.0");
    d.package.zip.back() ^= 1;
    check(Error::hash_mismatch);
    d.package.zip.pop_back();
    check(Error::size_mismatch);
    d.package = Package("v2.0.0", "amd64-v1", test::fake_pe(Architecture::arm64));
    check(Error::wrong_architecture);
    d.package = Package("v2.0.0", "amd64-v1", "not an image");
    check(Error::invalid_image);
    d.package = Package("v2.0.0");
    d.hold = true;
    CHECK(u.request_install().ok());
    wait_for([&] { return d.waiting.load(); });
    auto progress = u.snapshot();
    CHECK(progress.phase == Phase::downloading && progress.received && progress.received < progress.total);
    CHECK(u.request_rollback().error == Error::busy && u.request_check().error == Error::busy);
    CHECK(u.cancel().ok());
    CHECK(f.finish({}, Error::cancelled).inventory == installed);
    CHECK(u.set_auto_update(true).ok());
    wait_for([&] { return d.waiting.load(); });
    CHECK(u.set_auto_update(false).ok());
    CHECK(f.finish({}, Error::cancelled).inventory == installed && !u.snapshot().automatic);
    d.hold = false;
    {
        Feed shutdown;
        shutdown.package = Package("v2.0.0");
        shutdown.hold = true;
        {
            Updater other(f.options, std::make_unique<MemorySource>(shutdown));
            CHECK(other.request_install().ok());
            wait_for([&] { return shutdown.waiting.load(); });
        }
        CHECK(!shutdown.waiting && Storage(f.box.dir, amd64).read().value == installed);
    }
    // A second writer commits while the first one is fetching a package.
    // The first writer must see a conflict and discard its stale selection.
    d.hold = true;
    CHECK(u.request_install().ok());
    wait_for([&] { return d.waiting.load(); });
    const auto other_image = test::fake_pe(amd64) + "other";
    const auto other_path = f.box.binary(L"v1.12.0", other_image);
    CHECK(Storage(f.box.dir, amd64).install(installed, "v1.12.0", other_image).ok());
    d.hold = false;
    const auto conflict = f.finish({}, Error::conflict);
    CHECK(conflict.downloaded.empty() && u.selected().value.path == other_path);
    test::put(first, "tampered", TRUNCATE_EXISTING);
    CHECK(!f.finish(u.request_inspect(), Error::corrupt_install).inventory.current);
    CHECK(!u.selected().ok());
}
} // namespace

int main() {
    try {
        versions_and_releases();
        lifecycle();
        failures();
        std::cout << checks << " offline updater checks passed\n";
        return 0;
    } catch (int line) {
        std::cerr << "Updater check failed on line " << line << '\n';
    } catch (...) {
        std::cerr << "Unexpected updater failure\n";
    }
    return 1;
}
