#include "update_resume.h"
#include <fstream>
#include <future>
#include <iostream>
#include <stdexcept>

// Only synthetic flags and a private temporary staging tree. No updater,
// desktop, network backend, configuration directory or service is involved.
namespace {
namespace fs = std::filesystem;
using namespace fc;
namespace ticket = fc::resume;
constexpr auto nonce = L"8CA7F810349A87E947AC3089139C20FF";
constexpr auto other = L"A0B1C2D3E4F5A0B1C2D3E4F5A0B1C2D3";
constexpr auto args = "--fc-resume=8CA7F810349A87E947AC3089139C20FF";
constexpr auto version = "v0.1.3";
constexpr UpdateNetworkState enabled{true, true, true};
#define CHECK(...) do { if (!(__VA_ARGS__)) throw std::runtime_error(std::to_string(__LINE__)); } while (false)

void test_transition() {
    using Step = UpdateTransition::Step;
    UpdateTransition flow;
    CHECK(flow.next({enabled}, false) == Step::abort);
    CHECK(flow.next({.live = enabled, .busy = true}, true) == Step::wait);
    CHECK(flow.next({.live = enabled, .checking = true}, true) == Step::wait);
    CHECK(flow.next({.live = enabled, .protected_session = true}, true) == Step::abort);
    CHECK(flow.next({.live = enabled, .sharing = true}, true) == Step::abort);
    CHECK(flow.next({{false, true, false}}, true) == Step::abort);
    CHECK(flow.next({}, true) == Step::prepare);
    CHECK(flow.next({enabled}, true) == Step::prepare);
    flow.before = enabled;
    CHECK(flow.next({.live = enabled, .busy = true}, true) == Step::wait);
    CHECK(flow.next({.busy = true}, true) == Step::wait);
    CHECK(flow.next({.failed = true}, true) == Step::abort);
    CHECK(flow.next({.protected_session = true}, true) == Step::abort);
    CHECK(flow.next({{true, false, false}}, true) == Step::abort);
    CHECK(flow.next({{false, false, true}}, true) == Step::abort);
    CHECK(flow.next({}, false) == Step::abort);
    CHECK(flow.next({}, true) == Step::permit);
}

void test(const fs::path& root) {
    const auto base = root / L"fixture";
    const auto dir = base / L"updates" / nonce;
    const auto path = dir / L"resume.bin";
    CHECK(!ticket::save(base, nonce, version, enabled) && !fs::exists(base));
    CHECK(fs::create_directories(dir));
    CHECK(!ticket::save(base, nonce, "0.1.3", enabled));
    CHECK(!ticket::save(base, nonce, version, {false, true, false}));
    CHECK(!ticket::save(base, nonce, version, {false, false, true}));
    CHECK(!ticket::save(base, L"..", version, enabled));
    CHECK(!ticket::save(base, L"8ca7f810349a87e947ac3089139c20ff", version, enabled));
    CHECK(fs::is_empty(dir));

    for (const auto state : {UpdateNetworkState{}, {true}, {true, true}, {true, false, true}, enabled}) {
        CHECK(ticket::save(base, nonce, version, state));
        CHECK(!ticket::save(base, nonce, version, enabled));
        CHECK(!ticket::take(base, "", version));
        CHECK(!ticket::take(base, "--fc-resume=8ca7f810349a87e947ac3089139c20ff", version));
        CHECK(!ticket::take(base, std::string(args) + " --extra", version));
        CHECK(!ticket::take(base, "--fc-resume=../../", version));
        CHECK(ticket::take(base, args, version) == state);
        CHECK(!fs::exists(path) && !ticket::take(base, args, version));
    }

    CHECK(ticket::save(base, nonce, version, enabled));
    CHECK(!ticket::take(base, args, "v0.1.2"));
    CHECK(!ticket::take(base, args, version));
    CHECK(ticket::save(base, nonce, version, enabled));
    std::ofstream(path, std::ios::binary | std::ios::trunc) << "not a ticket";
    CHECK(!ticket::take(base, args, version) && !fs::exists(path));

    const auto backup = root / L"backup";
    CHECK(ticket::save(base, nonce, version, enabled));
    CHECK(fs::copy_file(path, backup));
    auto a = std::async(std::launch::async, [&] { return ticket::take(base, args, version); });
    auto b = ticket::take(base, args, version);
    CHECK((a.get() == enabled) != (b == enabled));
    CHECK(fs::copy_file(backup, path));
    CHECK(!ticket::take(base, args, version) && !fs::exists(path));

    CHECK(ticket::save(base, nonce, version, enabled));
    const auto second = base / L"updates" / other;
    CHECK(fs::create_directory(second));
    fs::rename(path, second / L"resume.bin");
    CHECK(!ticket::take(base, "--fc-resume=A0B1C2D3E4F5A0B1C2D3E4F5A0B1C2D3", version));
    CHECK(fs::is_empty(second));
    CHECK(ticket::save(base, nonce, version, enabled));
    fs::create_hard_link(path, root / L"link");
    CHECK(!ticket::take(base, args, version));
    ticket::discard(base, nonce);
    CHECK(fs::exists(path) && fs::equivalent(path, root / L"link"));
    CHECK(fs::remove(root / L"link"));
    ticket::discard(base, nonce);
    CHECK(!fs::exists(path));

    CHECK(ticket::save(base, nonce, version, enabled));
    const auto alias = root / L"alias";
    std::error_code ec;
    fs::create_directory_symlink(base, alias, ec);
    if (!ec) {
        CHECK(!ticket::take(alias, args, version));
        ticket::cleanup(alias);
        CHECK(fs::exists(path));
        CHECK(fs::remove(alias));
    }
    std::ofstream(dir / "unrelated.txt") << "keep";
    ticket::cleanup(base);
    CHECK(!ticket::take(base, args, version));
    CHECK(fs::exists(dir / "unrelated.txt"));

    using ticket::detail::lifetime;
    using ticket::detail::valid;
    CHECK(valid(1, lifetime, 2, 2));
    CHECK(!valid(1, lifetime + 1, 2, 2));
    CHECK(!valid(2, 1, 2, 2));
    CHECK(!valid(1, 2, 2, 3));
}
} // namespace

int main() try {
    test_transition();
    const auto root = std::filesystem::temp_directory_path() / (L"daffy-resume-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64()));
    CHECK(std::filesystem::create_directory(root));
    test(root);
    std::filesystem::remove_all(root);
    std::cout << "PASS offline update resume handoff\n";
} catch (const std::exception& e) {
    std::cerr << "Update resume check failed at " << e.what() << '\n';
    return 1;
}
