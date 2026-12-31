// The tests link the file transaction and hash verifier, never the SCM,
// elevated installer, named pipe, network controller or service entry point.
#include "tun_service_files.h"
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <stdexcept>
#include <thread>

namespace {
namespace fs = std::filesystem;
using namespace fc::tun_service;
using namespace fc::tun_service::install_detail;
#define CHECK(c) do { if (!(c)) throw std::runtime_error("line " + std::to_string(__LINE__) + ": " #c); } while (false)

void write(const fs::path& path, std::string_view bytes) {
    std::ofstream stream(path, std::ios::binary);
    CHECK(stream << bytes);
    CHECK(stream.flush());
}
std::string read(const fs::path& path) {
    std::ifstream stream(path, std::ios::binary);
    CHECK(stream);
    return {std::istreambuf_iterator<char>(stream), {}};
}

struct FakeService {
    bool busy = false;
    int fail = 0;
    int stops = 0, starts = 0, cleanups = 0, restores = 0;
    std::function<void()> before_rollback;
    bool stop_previous() { ++stops; return !busy; }
    int start_replacement() { ++starts; return fail; }
    bool stop_replacement() {
        ++cleanups;
        if (before_rollback) before_rollback();
        return true;
    }
    bool restore() { ++restores; return true; }
};

void check_install(const fs::path& root) {
    const fs::path source = root / "mihomo-source.exe", helper = root / "desktop-helper.exe";
    const fs::path folder = root / "service copy";
    CHECK(fs::create_directory(folder));
    InstallPaths paths;
    paths.root = folder.wstring();
    paths.core = (folder / "mihomo.exe").wstring();
    paths.exe = (folder / "service.exe").wstring();
    paths.home = (folder / "home").wstring();
    const auto digest = fc::core::update::sha256("contents A").value;
    CHECK(command({}, digest).empty());
    CHECK(command(paths, {}).empty());
    CHECK(command(paths, std::string(64, 'F')).empty());
    CHECK(command(paths, digest) == L"\"" + paths.exe + L"\" --service \"" + paths.core +
          L"\" \"" + paths.home + L"\" " + std::wstring(digest.begin(), digest.end()));
    write(source, "contents A");
    CHECK(pin(source.wstring(), digest).ok());
    CHECK(!pin(source.wstring(), std::string(64, '0')).ok());

    auto attempt = [&](const std::string& version, FakeService& fake, bool tamper = false) {
        write(source, "contents " + version);
        write(helper, "helper " + version);
        const auto hash = fc::core::update::sha256("contents " + version).value;
        auto hold = pin(source.wstring(), hash);
        CHECK(hold.ok());
        Replacement exe(paths.exe, L"-pending"), image(paths.core, L"-pending");
        CHECK(exe.stage(helper.wstring(), nullptr));
        CHECK(image.stage(source.wstring(), nullptr));
        if (tamper) write(image.staged, "changed after staging");
        const int result = activate(exe, image, hash, fake);
        if (result == 9) {
            const auto error = GetLastError();
            std::cerr << "restore failed, Win32 " << error << ", pending restore: helper="
                      << exe.published << " core=" << image.published << '\n';
        }
        return result;
    };
    const auto current = [&](const std::string& version) {
        CHECK(read(paths.core) == "contents " + version);
        CHECK(read(paths.exe) == "helper " + version);
        CHECK(std::distance(fs::directory_iterator(folder), fs::directory_iterator{}) == 2);
    };
    FakeService fresh{.fail = 8};
    CHECK(attempt("A", fresh) == 8 && fresh.restores == 1 && fs::is_empty(folder));
    for (const std::string version : {"A", "B", "A"}) {
        FakeService service;
        CHECK(attempt(version, service) == 0 && service.starts == 1 && !service.restores);
        current(version);
    }
    FakeService rejected;
    CHECK(attempt("B", rejected, true) == 6 && !rejected.stops && !rejected.starts);
    current("A");
    FakeService busy{.busy = true};
    CHECK(attempt("B", busy) == 5 && !busy.starts);
    current("A");
    for (int failure : {7, 8}) {
        FakeService service{.fail = failure};
        CHECK(attempt("B", service) == failure);
        CHECK(service.cleanups == 1 && service.restores == 1);
        current("A");
    }
    // Hold the new file past the simulated failed startup. Restoration
    // must survive a brief deny-delete reader, without retrying the start.
    std::jthread reader;
    FakeService transient{.fail = 8};
    transient.before_rollback = [&] {
        File file(CreateFileW(paths.core.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                              OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
        CHECK(file);
        reader = std::jthread([file = std::move(file)]() mutable {
            auto held = std::move(file);
            Sleep(30);
        });
    };
    CHECK(attempt("B", transient) == 8);
    CHECK(transient.starts == 1 && transient.cleanups == 1 && transient.restores == 1);
    current("A");
    // If the target becomes pinned between both publishes, even the helper
    // already renamed into place must be restored.
    auto lock = pin(paths.core, digest);
    CHECK(lock.ok());
    FakeService conflict;
    CHECK(attempt("B", conflict) == 6 && !conflict.starts && conflict.restores == 1);
    current("A");
}
} // namespace

int wmain(int argc, wchar_t** argv) try {
    CHECK(argc == 2);
    const fs::path base = fs::absolute(argv[1]).lexically_normal();
    CHECK(base.filename() == L"phase2-install" && base.parent_path().filename() == L"build");
    fs::create_directories(base);
    CHECK(fs::canonical(base) == base);
    const auto root = base / ("fixture-" + std::to_string(GetCurrentProcessId()) + "-" + std::to_string(GetTickCount64()));
    CHECK(fs::create_directory(root));
    check_install(root);
    CHECK(fs::canonical(root) == root);
    for (const auto& path : {"desktop-helper.exe", "mihomo-source.exe", "service copy/mihomo.exe",
                             "service copy/service.exe", "service copy"}) CHECK(fs::remove(root / path));
    CHECK(fs::remove(root));
    std::cout << "PASS isolated install, upgrade, rollback, pin mismatch and recovery\n";
    return 0;
} catch (const std::exception& e) {
    std::cerr << e.what() << '\n';
    return 1;
}
