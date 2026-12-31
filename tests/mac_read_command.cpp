// Offline. Only launch this test binary, never sudo or a network utility.
#include "mac_read_command.h"
#include <filesystem>
#include <future>
#include <iostream>
#include <stdexcept>
#include <string_view>

#define CHECK(...) do { if (!(__VA_ARGS__)) throw std::runtime_error( \
    "mac_read_command.cpp " + std::to_string(__LINE__) + ": " #__VA_ARGS__); } while (false)

namespace {
using namespace std::chrono_literals;
using Clock = std::chrono::steady_clock;

int helper(std::string_view mode) {
    if (mode == "empty") return 0;
    if (mode == "garbage") return ::write(1, "a\0b", 3) == 3 ? 0 : 1;
    if (mode == "large") {
        const std::string chunk(1024, 'x');
        for (int i = 0; i != 256; ++i)
            if (::write(1, chunk.data(), chunk.size()) != ssize_t(chunk.size())) return 1;
        return 0;
    }
    if (mode == "partial" || mode == "hung" || mode == "closed") {
        ::signal(SIGTERM, SIG_IGN);
        if (mode == "partial") ::write(1, "partial", 7);
        if (mode == "closed") ::close(1);
        ::sleep(5);
        return 0;
    }
    if (mode.starts_with("fd=")) {
        const auto fd = std::stoi(std::string(mode.substr(3)));
        return ::fcntl(fd, F_GETFD) < 0 && errno == EBADF ? 0 : 1;
    }
    if (::write(2, "ignored", 7) != 7 || ::write(1, "ok", 2) != 2) return 1;
    if (mode == "fail") return 7;
    if (mode == "late") { ::close(1); ::usleep(25000); return 8; }
    if (mode == "split") { ::usleep(10000); return ::write(1, "!", 1) == 1 ? 0 : 1; }
    return mode == "literal $HOME ; *" ? 0 : 2;
}

void verify(const char* exe) {
    using fc::mac::read_command;
    auto run = [&](std::string mode, std::size_t limit = 1024 * 1024) {
        return read_command(exe, {mode}, Clock::now() + 3s, limit);
    };
    CHECK(!read_command("relative", {}, Clock::now() + 1s));
    CHECK(!read_command("/dev/null", {}, Clock::now() + 1s));
    CHECK(!read_command(exe, {"empty"}, Clock::now()));
    CHECK(!run(std::string("empty\0bad", 9)));
    CHECK(run("empty", 0) == "");
    CHECK(run("literal $HOME ; *", 2) == "ok");
    CHECK(run("garbage", 3) == std::string("a\0b", 3));
    CHECK(run("split") == "ok!");
    CHECK(!run("fail"));
    CHECK(!run("late"));
    CHECK(run("large", 262144) == std::string(262144, 'x'));
    CHECK(!run("large", 262143));
    CHECK(!run("large", 1));
    const int fd = ::fcntl(STDOUT_FILENO, F_DUPFD, 64);
    CHECK(fd >= 64);
    CHECK(run("fd=" + std::to_string(fd)) == "");
    ::close(fd);
    for (auto mode : {"hung", "partial", "closed"}) {
        const auto start = Clock::now();
        auto slow = std::async(std::launch::async, [&] {
            return read_command(exe, {mode}, start + 250ms);
        });
        CHECK(run("split") == "ok!");
        CHECK(!slow.get());
        const auto elapsed = Clock::now() - start;
        CHECK(elapsed >= 200ms && elapsed < 1500ms);
    }
    // Observe without stealing a child's exit status from the async reaper.
    const auto until = Clock::now() + 2s;
    for (;;) {
        siginfo_t info{};
        if (::waitid(P_ALL, 0, &info, WEXITED | WNOHANG | WNOWAIT) < 0 && errno == ECHILD) break;
        CHECK(Clock::now() < until);
        ::usleep(10000);
    }
}
} // namespace

int main(int argc, char** argv) try {
    if (argc == 2) return helper(argv[1]);
    verify(std::filesystem::canonical(argv[0]).c_str());
    return 0;
} catch (const std::exception& e) {
    std::cerr << e.what() << '\n';
    return 1;
}
