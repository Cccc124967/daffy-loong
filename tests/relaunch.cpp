#include "app_update.h"
#include "relaunch.h"
#include "update_detail.h"
#include "setup_fixture.h"
#include "setup_run.h"
#include "update_resume.h"
#include <windows.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>

namespace fs = std::filesystem;
using namespace fc;
namespace update = fc::core::update;

struct Failure : std::runtime_error {
    int line;
    Failure(int where, const char* what) : std::runtime_error(std::to_string(where) + ": " + what), line(where) {}
};
#define CHECK(...) do { if (!(__VA_ARGS__)) throw Failure(__LINE__, #__VA_ARGS__); } while (false)

namespace {
using Handle = std::unique_ptr<void, decltype(&CloseHandle)>;
constexpr auto test_root = L"FC_RELAUNCH_TEST_ROOT";


fs::path executable() {
    std::wstring path(32768, 0);
    const DWORD n = GetModuleFileNameW(nullptr, path.data(), DWORD(path.size()));
    CHECK(n && n < path.size());
    path.resize(n);
    return path;
}

std::string bytes(const fs::path& path) {
    std::ifstream in(path, std::ios::binary);
    CHECK(in);
    return {std::istreambuf_iterator<char>(in), {}};
}

void arguments() {
    CHECK(await_predecessor("") && await_predecessor("--other"));
    for (auto text : {"--fc-wait", "--fc-wait ", "--fc-wait  1 2 3", "--fc-wait -1 2 3",
                      "--fc-wait 0 2 3", "--fc-wait 99999999999999999999999999 2 3", "--fc-wait-extra"})
        CHECK(!await_predecessor(text));
    SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};
    Handle event(CreateEventW(&sa, TRUE, FALSE, nullptr), CloseHandle);
    CHECK(event);
    const auto value = " " + std::to_string(reinterpret_cast<std::uintptr_t>(event.get()));
    CHECK(!await_predecessor("--fc-wait" + value + value));
    CHECK(!await_predecessor("--fc-wait" + value + value + value));
    CHECK(!await_predecessor("--fc-wait" + value + value + value + " extra"));
    CHECK(WaitForSingleObject(event.get(), 0) == WAIT_TIMEOUT);
}

// Only the ordinary renderer restart launches a second copy of this test.
// Update scenarios use inert fixtures and event handles in place of processes.
void setup_cases(const fs::path& root) {
    const auto base = root / L"非系统目录", updates = base / "updates";
    const auto image = update::test::setup_fixture();
    const auto digest = update::sha256(image);
    CHECK(digest.ok());
    AppPackage package{"v1.10.0", digest.value, image};
    int attempts = 0;
    enum { install, blocked, closed_late, expired, cancel, timeout, launch_failure } scenario = install;
    Handle permission(nullptr, CloseHandle);
    std::wstring last;
    auto start = [&](const fs::path& path, const std::wstring& option) -> Handle {
        ++attempts;
        CHECK(path.filename() == L"daffy-loong-setup.exe" && path.parent_path().parent_path() == updates);
        CHECK(bytes(path) == image && !DeleteFileW(path.c_str()));
        const auto id = path.parent_path().filename().wstring();
        CHECK(id.size() == 32 && id.find_first_not_of(L"0123456789ABCDEF") == id.npos);
        CHECK(option == L"/DAFFYUPDATE=" + id && id != last);
        last = id;
        Handle event(OpenEventW(EVENT_MODIFY_STATE, FALSE, (L"Local\\daffy-loong.Update." + id).c_str()), CloseHandle);
        permission.reset(OpenEventW(SYNCHRONIZE, FALSE, (L"Local\\daffy-loong.Permit." + id).c_str()));
        CHECK(permission && WaitForSingleObject(permission.get(), 0) == WAIT_TIMEOUT);
        CHECK(event && !setup::create_event(id));
        if (scenario == launch_failure) return Handle(nullptr, CloseHandle);
        if (scenario == install || scenario == blocked || scenario == closed_late || scenario == expired)
            CHECK(SetEvent(event.get()));
        return Handle(CreateEventW(nullptr, TRUE, scenario == cancel, nullptr), CloseHandle);
    };
    CHECK(setup::run(base, package, "v1.10.0", start, 1).finish(true) == Relaunch::setup_failed);
    CHECK(setup::run(base, package, "v2.0.0", start, 1).finish(true) == Relaunch::setup_failed);
    auto invalid = package;
    invalid.version = "v1.11.0";
    CHECK(setup::run(base, invalid, "v1.0.0", start, 1).finish(true) == Relaunch::setup_failed);
    invalid = package;
    invalid.sha256.assign(64, '0');
    CHECK(setup::run(base, invalid, "v1.0.0", start, 1).finish(true) == Relaunch::setup_failed);
    CHECK(!attempts && fs::is_empty(updates));
    for (const auto mode : {cancel, timeout, launch_failure, blocked, closed_late, expired, install}) {
        scenario = mode;
        const auto expected = mode == install ? Relaunch::accepted :
                              mode == blocked ? Relaunch::setup_blocked :
                              mode == cancel ? Relaunch::setup_closed : Relaunch::setup_failed;
        auto pending = setup::run(base, package, "v1.0.0", start, 10);
        CHECK(permission && WaitForSingleObject(permission.get(), 0) == WAIT_TIMEOUT);
        if (pending.permit) CHECK(pending.token == last && pending.target == package.version && pending.live());
        if (mode == closed_late) CHECK(SetEvent(pending.loader.get()));
        if (mode == expired) pending.requested -= 55000;
        const UpdateNetworkState previous{true, true, true};
        if (mode == install) {
            UpdateTransition flow;
            using Step = UpdateTransition::Step;
            CHECK(flow.next({previous}, pending.live()) == Step::prepare);
            CHECK(resume::save(base, pending.token, pending.target, previous));
            flow.before = previous;
            CHECK(flow.next({.live = {true, false, true}, .busy = true}, pending.live()) == Step::wait);
            CHECK(WaitForSingleObject(permission.get(), 0) == WAIT_TIMEOUT);
            CHECK(flow.next({}, pending.live()) == Step::permit);
        }
        CHECK(std::move(pending).finish(mode != blocked) == expected);
        CHECK(WaitForSingleObject(permission.get(), 0) == (mode == install ? WAIT_OBJECT_0 : WAIT_TIMEOUT));
        std::string args = "--fc-resume=";
        for (const wchar_t ch : last) args += static_cast<char>(ch); // validated ASCII hex
        const auto state = resume::take(base, args, package.version);
        if (mode == install) CHECK(state == previous);
        else CHECK(!state);
        CHECK(!resume::take(base, args, package.version));
        CHECK(!OpenEventW(EVENT_MODIFY_STATE, FALSE, (L"Local\\daffy-loong.Update." + last).c_str()));
        CHECK(fs::exists(updates / last / setup::filename) == (mode != launch_failure && mode != cancel));
        setup::cleanup(base);
        CHECK(fs::is_empty(updates));
    }
    CHECK(attempts == 7);
    CHECK(fs::create_directory(updates / last));
    const auto staged = updates / last / setup::filename;
    std::ofstream(staged) << "previous setup";
    std::ofstream(updates / last / "keep.txt") << "user file";
    std::ofstream(updates / setup::filename) << "outside";
    setup::cleanup(base);
    CHECK(!fs::exists(staged) && bytes(updates / last / "keep.txt") == "user file");
    CHECK(bytes(updates / setup::filename) == "outside");
}

void worker(const fs::path& image, std::string_view args) {
    std::wstring root(32768, 0);
    const DWORD n = GetEnvironmentVariableW(test_root, root.data(), DWORD(root.size()));
    CHECK(n && n < root.size());
    root.resize(n);
    CHECK(image.parent_path() == root);
    CHECK(image.parent_path() == fs::temp_directory_path() / image.parent_path().filename());
    CHECK(image.parent_path().filename().native().starts_with(L"fc relaunch "));
    CHECK(image.filename() == "restart.exe");
    const auto marker = image.wstring() + L".ok";
    if (args.starts_with("--fc-wait")) {
        CHECK(await_predecessor(args));
        auto tmp = marker + L".tmp";
        std::ofstream out(tmp);
        out << "ok";
        out.close();
        CHECK(out);
        fs::rename(tmp, marker);
        return;
    }
    CHECK(args == "--test-worker");
    CHECK(!restarting() && !preparing_relaunch() && poll_relaunch() == Relaunch::idle);
    CHECK(begin_relaunch(nullptr) && preparing_relaunch());
    CHECK(!begin_relaunch(nullptr));
    const auto until = GetTickCount64() + 18000;
    auto status = poll_relaunch();
    while (status == Relaunch::preparing && GetTickCount64() < until) {
        Sleep(10);
        status = poll_relaunch();
    }
    CHECK(!preparing_relaunch() && poll_relaunch() == Relaunch::idle);
    CHECK(status == Relaunch::accepted && restarting());
    CHECK(!begin_relaunch(nullptr));
    Sleep(50);
    CHECK(!fs::exists(marker)); // Successor must still be waiting for this worker to exit.
}

void run_case(const fs::path& source, const fs::path& root, const char* name) {
    const auto image = root / name;
    CHECK(fs::copy_file(source, image));
    auto command = L"\"" + image.wstring() + L"\" --test-worker";
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    CHECK(CreateProcessW(image.c_str(), command.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
                         nullptr, root.c_str(), &si, &pi));
    Handle process(pi.hProcess, CloseHandle), thread(pi.hThread, CloseHandle);
    CHECK(WaitForSingleObject(process.get(), 25000) == WAIT_OBJECT_0);
    DWORD code = 0;
    CHECK(GetExitCodeProcess(process.get(), &code));
    if (code) throw std::runtime_error(std::string(name) + " worker failed at line " + std::to_string(code));
    const auto marker = image.wstring() + L".ok";
    const auto deadline = GetTickCount64() + 5000;
    while (!fs::exists(marker) && GetTickCount64() < deadline) Sleep(10);
    CHECK(bytes(marker) == "ok");
    CHECK(fs::remove(marker));
    CHECK(bytes(image) == bytes(source));
    // The successor may still be returning from WinMain after writing its marker.
    const auto until = GetTickCount64() + 5000;
    std::error_code ec;
    while (!fs::remove(image, ec) && GetTickCount64() < until) Sleep(10);
    CHECK(!fs::exists(image));
    CHECK(fs::is_empty(root));
}
} // namespace

int WINAPI WinMain(HINSTANCE, HINSTANCE, LPSTR args, int) try {
    const auto source = executable();
    if (*args) {
        worker(source, args);
        return 0;
    }
    arguments();
    const auto root = fs::temp_directory_path() /
        (L"fc relaunch " + std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64()));
    CHECK(fs::create_directory(root));
    struct Cleanup {
        fs::path root;
        ~Cleanup() {
            std::error_code ec;
            fs::remove_all(root, ec);
        }
    } cleanup{root};
    CHECK(SetEnvironmentVariableW(test_root, root.c_str()));
    run_case(source, root, "restart.exe");
    setup_cases(root);
    std::cout << "Offline relaunch tests passed\n";
    return 0;
} catch (const Failure& ex) {
    std::cerr << "Offline relaunch test: " << ex.what() << '\n';
    return ex.line;
} catch (const std::exception& ex) {
    std::cerr << "Offline relaunch test: " << ex.what() << '\n';
    return 1;
}
