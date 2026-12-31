#include "app_update.h"
#include "app_update_url.h"
#include "setup_fixture.h"
#include "i18n.h"
#include "setup_image.h"
#include "update_detail.h"

#include <atomic>
#include <iostream>
#include <fstream>
#include <filesystem>
#include <thread>

namespace {
using namespace fc::core::update;
using namespace std::chrono_literals;
using fc::AppUpdates;
using fc::AppUpdateView;
#define CHECK(...) do { if (!(__VA_ARGS__)) throw __LINE__; } while (false)

constexpr auto repo = "Example-Org/App_test";
constexpr auto metadata = "https://api.github.com/repos/Example-Org/App_test/releases/latest";
constexpr auto asset = "https://github.com/Example-Org/App_test/releases/download/v1.10.0/daffy-loong-setup.exe";
constexpr auto current = "v1.9.9";

using test::desktop_fixture;
using test::setup_fixture;

struct Fixture {
    std::string bytes = setup_fixture();
    std::string body, address;
    std::size_t declared_size = 0;
    std::atomic<int> checks{}, downloads{}, unexpected{};
    std::atomic<bool> hold{}, waiting{}, finishing{};
    std::uint32_t metadata_error = 0, asset_error = 0;

    Fixture() { publish(); }
    void publish(std::string tag = "v1.10.0") {
        declared_size = bytes.size();
        address = url::app_download_url(repo, tag);
        const auto hash = sha256(bytes);
        CHECK(hash.ok());
        body = R"({"tag_name":")" + tag + R"(","draft":false,"prerelease":false,"assets":[)"
               R"({"name":"daffy-loong-setup.exe","state":"uploaded","size":)" +
               std::to_string(bytes.size()) + R"(,"browser_download_url":")" + address +
               R"(","digest":"sha256:)" + hash.value + R"("}]})";
    }
    void replace(std::string_view from, std::string_view to) {
        auto pos = body.find(from);
        CHECK(pos != std::string::npos);
        body.replace(pos, from.size(), to);
    }
};

// This target has no production transport. URLs are compared as strings.
struct MemorySource final : Source {
    Fixture& f;
    explicit MemorySource(Fixture& fixture) : f(fixture) {}
    Result<std::string> get(std::string_view address, std::size_t limit, std::chrono::milliseconds timeout,
                            const Cancelled& cancelled, const Progress& progress) override {
        if (address == metadata && limit == 2 * 1024 * 1024 && timeout == 15s) {
            ++f.checks;
            if (f.metadata_error) return {{Error::http, f.metadata_error}};
            return {{}, f.body};
        }
        if (address != f.address || limit != f.declared_size || timeout != 10min) {
            ++f.unexpected;
            return {{Error::invalid_options}};
        }
        ++f.downloads;
        if (f.asset_error) return {{Error::http, f.asset_error}};
        progress(f.declared_size / 2);
        f.waiting = true;
        const auto deadline = std::chrono::steady_clock::now() + 4s;
        while (f.hold && !cancelled() && std::chrono::steady_clock::now() < deadline)
            std::this_thread::sleep_for(1ms);
        f.waiting = false;
        while (f.finishing && std::chrono::steady_clock::now() < deadline)
            std::this_thread::sleep_for(1ms);
        // A late successful result must not revive a cancelled operation.
        progress(f.declared_size);
        return {{}, f.bytes};
    }
};

template<class Condition> void wait_for(Condition done) {
    const auto deadline = std::chrono::steady_clock::now() + 5s;
    while (!done() && std::chrono::steady_clock::now() < deadline) std::this_thread::sleep_for(1ms);
    CHECK(done());
}

AppUpdateView idle(AppUpdates& service) {
    wait_for([&] { return !service.view().busy; });
    return service.view();
}

void origins() {
    CHECK(url::app_initial(metadata, repo)->path == "/repos/Example-Org/App_test/releases/latest");
    CHECK(url::app_initial(asset, repo)->kind == url::Kind::archive);
    CHECK(!url::initial(metadata) && !url::initial(asset));
    CHECK(!url::app_initial(asset, "Different/Repo"));
    CHECK(!url::app_initial(std::string(asset) + "?raw=1", repo));
    CHECK(!url::app_initial("https://api.github.com/repos/MetaCubeX/mihomo/releases/latest", repo));
    CHECK(!url::app_initial("http://api.github.com/repos/Example-Org/App_test/releases/latest", repo));
    CHECK(!url::app_initial("https://github.com.evil/Example-Org/App_test/releases/download/v1.10.0/daffy-loong-setup.exe", repo));
    CHECK(!url::app_initial("https://github.com/Example-Org/App_test/releases/download/v1.10.0/daffy-loong-windows-x64.exe", repo));
    CHECK(!url::app_initial("https://github.com/Example-Org/App_test/releases/download/v1.10.0/daffy-loong-tun-service.exe", repo));
    CHECK(!url::app_initial("https://github.com/Example-Org/App_test/releases/download/v1.10.0/FuckingClash-windows-x64.exe", repo));
    CHECK(!url::follow(url::Kind::metadata, 0, asset));
    CHECK(!url::follow(url::Kind::archive, 0, "https://untrusted.example/payload"));
    for (auto invalid : {"", "owner", "/repo", "org/", "org/..", "-org/repo", "org/r?query",
                         "org/repo/trick", "org%2f/repo", "org/repo\\trick", "org/repo#fragment"}) {
        Fixture f;
        AppUpdates service(invalid, current, std::make_unique<MemorySource>(f));
        service.configure(true);
        CHECK(!service.view().configured && !service.view().automatic && !service.request(service.view().revision));
        service.stop();
        CHECK(!f.checks && !f.downloads && !f.unexpected);
    }
}

void manual() {
    Fixture f;
    // A transition release may also carry the old client's package and the
    // standalone TUN helper. Neither may be selected as the desktop image.
    f.body.insert(f.body.find('[') + 1, R"({"name":"daffy-loong-windows-x64.exe"},{"name":"daffy-loong-tun-service.exe"},)");
    AppUpdates service(repo, current, std::make_unique<MemorySource>(f));
    const auto start = service.view();
    CHECK(start.configured && !start.busy && !start.automatic && !f.checks);
    CHECK(service.request(start.revision));
    CHECK(!service.request(start.revision));
    const auto available = idle(service);
    CHECK(available.available && !available.ready && available.latest == "v1.10.0");
    CHECK(!service.package() && f.checks == 1 && f.downloads == 0);
    f.hold = true;
    CHECK(service.request(available.revision));
    wait_for([&] { return f.waiting.load(); });
    const auto downloading = service.view();
    CHECK(downloading.busy && downloading.progress == 0.5f);
    CHECK(service.request(downloading.revision));
    const auto cancelled = idle(service);
    CHECK(cancelled.cancelled && !cancelled.error && !service.package());
    f.hold = false;
    CHECK(service.request(cancelled.revision));
    const auto ready = idle(service);
    CHECK(ready.ready && !ready.error && ready.progress == 1 && !service.request(ready.revision));
    CHECK(!service.package(cancelled.revision));
    const auto staged = service.package(ready.revision);
    CHECK(staged && staged->version == "v1.10.0" && staged->bytes == f.bytes);
    CHECK(staged->sha256 == sha256(f.bytes).value && !validate_image(f.bytes, Architecture::amd64).ok());
    CHECK(f.checks == 1 && f.downloads == 2 && !f.unexpected);
    fc::apply_language(fc::Language::en);
    CHECK(service.view().summary == "Ready to install" && service.view().detail.find("v1.10.0") != std::string::npos);
    fc::apply_language(fc::Language::zh);
    CHECK(service.view().summary == "已校验，待安装" && service.package(ready.revision) == staged);
}

void automatic() {
    Fixture f;
    f.hold = true;
    AppUpdates service(repo, current, std::make_unique<MemorySource>(f));
    service.configure(true);
    wait_for([&] { return f.waiting.load(); });
    service.configure(false);
    const auto cancelled = idle(service);
    CHECK(cancelled.cancelled && !cancelled.automatic && !service.package());
    f.hold = false;
    service.configure(true);
    CHECK(idle(service).ready && service.package());
    service.configure(true);
    service.stop();
    CHECK(!f.unexpected && f.downloads == 2 && f.checks == 2);

    Fixture toggled;
    toggled.hold = true;
    toggled.finishing = true;
    AppUpdates rapid(repo, current, std::make_unique<MemorySource>(toggled));
    rapid.configure(true);
    wait_for([&] { return toggled.waiting.load(); });
    rapid.configure(false);
    wait_for([&] { return !toggled.waiting.load(); });
    rapid.configure(true);
    toggled.hold = false;
    toggled.finishing = false;
    wait_for([&] { return rapid.view().ready; });
    CHECK(toggled.checks == 2 && toggled.downloads == 2 && rapid.package());

    Fixture pending;
    pending.hold = true;
    AppUpdates shutdown(repo, current, std::make_unique<MemorySource>(pending));
    shutdown.configure(true);
    wait_for([&] { return pending.waiting.load(); });
    shutdown.stop();
    CHECK(!shutdown.package() && !shutdown.request(shutdown.view().revision));

    for (auto version : {"v1.10.0", "v2.0.0"}) {
        Fixture equal_or_older;
        AppUpdates installed(repo, version, std::make_unique<MemorySource>(equal_or_older));
        installed.configure(true);
        const auto view = idle(installed);
        CHECK(!view.available && !view.error && !view.ready && !installed.package());
        CHECK(equal_or_older.checks == 1 && !equal_or_older.downloads);
    }
}

void missing_release() {
    Fixture f;
    f.metadata_error = 404;
    AppUpdates service(repo, current, std::make_unique<MemorySource>(f));
    service.configure(true);
    const auto missing = idle(service);
    CHECK(missing.no_release && !missing.error && !missing.available && !missing.ready && !service.package());
    CHECK(missing.summary == fc::tr("appUpdate.noRelease") && missing.detail == fc::tr("appUpdate.noReleaseHint"));
    CHECK(missing.summary != fc::tr("appUpdate.current") && missing.action == fc::tr("settings.check"));
    CHECK(f.checks == 1 && !f.downloads);

    f.metadata_error = 0;
    f.asset_error = 404;
    CHECK(service.request(missing.revision));
    const auto gone = idle(service);
    CHECK(gone.error && !gone.no_release && !gone.ready && !service.package());
    CHECK(gone.detail == fc::tf("appUpdate.http", 404));
    CHECK(f.checks == 2 && f.downloads == 1);

    f.asset_error = 0;
    CHECK(service.request(gone.revision));
    const auto ready = idle(service);
    CHECK(ready.ready && !ready.no_release && !ready.error && service.package());
    CHECK(f.checks == 3 && f.downloads == 2 && !f.unexpected);
}

void reject(Fixture& f, bool transfer = false) {
    AppUpdates service(repo, current, std::make_unique<MemorySource>(f));
    service.configure(true);
    const auto failed = idle(service);
    CHECK(failed.error && !failed.ready && !failed.available && !service.package());
    CHECK(!failed.detail.empty() && failed.detail.size() < 180);
    CHECK(f.checks == 1 && f.downloads == int(transfer) && !f.unexpected);
}

void rejected() {
    for (const auto& [from, to] : {
        std::pair{"\"draft\":false", "\"draft\":true"},
        {"\"prerelease\":false", "\"prerelease\":true"},
        {"\"draft\":false", "\"draft\":false,\"draft\":false"},
        {"v1.10.0", "v1.10.0-beta"}, {"v1.10.0", "v1.010.0"},
        {"uploaded", "uploading"}, {"daffy-loong-setup.exe", "daffy-loong-windows-x64.exe"},
        {"daffy-loong-setup.exe", "daffy-loong-tun-service.exe"},
        {"/v1.10.0/", "/v1.9.8/"},
        {"https://github.com", "http://github.com"}, {"Example-Org", "Other-Org"},
        {"2112", "134217729"}, {"2112", "0"}, {"sha256:", "sha512:"}
    }) {
        Fixture f;
        f.replace(from, to);
        reject(f);
    }
    Fixture duplicate;
    const auto begin = duplicate.body.find('[') + 1;
    const auto end = duplicate.body.rfind(']');
    duplicate.body.insert(end, "," + duplicate.body.substr(begin, end - begin));
    reject(duplicate);
    Fixture corrupt;
    corrupt.bytes.back() = 'X';
    reject(corrupt, true);
    Fixture truncated;
    truncated.bytes.pop_back();
    reject(truncated, true);
    Fixture arm;
    arm.bytes = setup_fixture(Architecture::arm64);
    arm.publish();
    reject(arm, true);
    Fixture console;
    console.bytes = test::fake_pe(Architecture::amd64);
    console.publish();
    reject(console, true);
    Fixture desktop;
    desktop.bytes = desktop_fixture();
    desktop.publish();
    reject(desktop, true);
    Fixture mislabelled;
    mislabelled.publish("v1.10.1");
    reject(mislabelled, true);
    // Also reject a digest-correct but damaged version resource or loader.
    for (std::size_t offset : {1044, 1096, 1100, 1168, 2048}) {
        Fixture malformed;
        test::put32(malformed.bytes, offset, 0xffffffffu);
        malformed.publish();
        reject(malformed, true);
    }
    for (std::u16string_view text : {u"daffy-loong 1.10.0 Setup", u"daffy-loong \0", u"1.10.0"}) {
        Fixture wrong;
        const auto pos = wrong.bytes.rfind(std::string_view(reinterpret_cast<const char*>(text.data()), text.size() * 2));
        CHECK(pos != std::string::npos);
        wrong.bytes[pos] = 'x';
        wrong.publish();
        reject(wrong, true);
    }
    Fixture offline;
    offline.metadata_error = 403;
    reject(offline);
}
} // namespace

// Optional local release check. The app image is data only. No process
// creation, installation or HTTP transport is linked into this test.
int wmain(int argc, wchar_t** argv) {
    try {
        origins();
        manual();
        automatic();
        missing_release();
        rejected();
        CHECK(argc <= 3);
        if (argc >= 2) {
            Fixture local;
            const std::filesystem::path package(argv[1]);
            const auto size = std::filesystem::file_size(package);
            CHECK(size && size <= max_image);
            local.bytes.resize(static_cast<std::size_t>(size));
            std::ifstream stream(package, std::ios::binary);
            CHECK(stream.read(local.bytes.data(), static_cast<std::streamsize>(size)));
            auto tag = argc == 3 ? std::filesystem::path(argv[2]).string() : package.parent_path().filename().string();
            if (!tag.starts_with('v')) tag.insert(0, "v");
            CHECK(valid_version(tag));
            local.publish(tag);
            AppUpdates service(repo, "v0.0.0", std::make_unique<MemorySource>(local));
            service.configure(true);
            const auto view = idle(service);
            const auto staged = service.package(view.revision);
            CHECK(view.ready && !view.error && staged && staged->bytes == local.bytes);
            std::cout << "Local setup accepted " << tag << " (" << size << " bytes)\n";
        }
        std::cout << "Offline desktop update tests passed\n";
    } catch (int line) {
        std::cerr << "Desktop update check failed at line " << line << '\n';
        return 1;
    }
}
