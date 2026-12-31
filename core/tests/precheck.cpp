#include "windows_process.h"
#include "validation_pin.h"

#include <filesystem>
#include <iostream>

using namespace fc::core;
using namespace std::chrono_literals;
namespace fs = std::filesystem;

#define CHECK(x) do { if (!(x)) { std::cerr << __LINE__ << ": " << #x << '\n'; return 1; } } while (false)

int main() {
    const fs::path fixture = fs::path(fixture_path).make_preferred();
    CHECK(fixture.is_absolute() && fixture.filename() == L"mihomo-fc-validation-fixture.exe");
    Launch launch;
    launch.executable = fixture.wstring();
    launch.expected_sha256 = fixture_sha256;
    CHECK(launch.expected_sha256.size() == 64);
    auto pin = win::pin_image(launch.executable, launch.expected_sha256, 5s);
    CHECK(pin.ok());
    launch.home = (fixture.parent_path() / L"fixture home 测试").wstring();
    fs::create_directories(launch.home);
    launch.controller_port = 1234; // Required launch metadata. The fixture never opens a socket.
    launch.secret = std::string(64, 'a');
    launch.yaml = "running";
    win::Process live;
    CHECK(live.start(launch, 5s).ok());
    const auto pid = live.pid();

    auto precheck = [&](std::string input, std::chrono::milliseconds timeout = 5s) {
        launch.yaml = std::move(input);
        return win::validate_config(launch, timeout);
    };
    CHECK(precheck("配置\r\n" + std::string(200000, 'x') + "\nhello 🌙\n").ok());
    CHECK(precheck(std::string(8 * 1024 * 1024, 'A')).ok());
    auto rejected = precheck("reject");
    CHECK(rejected.error == Error::invalid_profile && rejected.native_code == 29);
    const auto before = std::chrono::steady_clock::now();
    CHECK(precheck("hang", 300ms).error == Error::timeout);
    CHECK(precheck(std::string(256 * 1024, '!'), 300ms).error == Error::timeout);
    CHECK(std::chrono::steady_clock::now() - before < 5s);
    CHECK(precheck("check").ok());
    CHECK(precheck("check", 0ms).error == Error::timeout);
    CHECK(precheck(std::string("a\0b", 3)).error == Error::invalid_profile);
    launch.expected_sha256 = std::string(64, '0');
    CHECK(precheck("check").error == Error::image_mismatch);
    launch.expected_sha256.clear();
    CHECK(precheck("check").error == Error::image_mismatch);
    CHECK(live.pid() == pid && live.poll().value.running);
    CHECK(live.stop(2s).ok());
    CHECK(fs::is_empty(launch.home));
}
