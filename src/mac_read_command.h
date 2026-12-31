#pragma once

#include <dispatch/dispatch.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>
#include <algorithm>
#include <cerrno>
#include <chrono>
#include <climits>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace fc::mac {
namespace read_detail {
struct Channel {
    int ends[2]{-1, -1};
    ~Channel() { for (int fd : ends) if (fd >= 0) ::close(fd); }
    bool open() {
        if (::pipe(ends)) return false;
        for (int& fd : ends) {
            if (fd <= STDERR_FILENO) {
                const int copy = ::fcntl(fd, F_DUPFD_CLOEXEC, STDERR_FILENO + 1);
                if (copy < 0) return false;
                ::close(fd);
                fd = copy;
            } else if (::fcntl(fd, F_SETFD, FD_CLOEXEC)) return false;
        }
        return ::fcntl(ends[0], F_SETFL, O_NONBLOCK) == 0;
    }
};

struct Child {
    pid_t pid;
    // Only this owner reaps the process. Keep its PID reserved through the
    // last group signal, even when a descendant still holds stdout open.
    ~Child() {
        if (pid <= 1) return;
        ::kill(-pid, SIGTERM);
        // Allow sudo to relay termination. Never wait on the health-check
        // thread for a task sleeping in the kernel.
        dispatch_after_f(dispatch_time(DISPATCH_TIME_NOW, 20 * NSEC_PER_MSEC),
            dispatch_get_global_queue(QOS_CLASS_UTILITY, 0),
            reinterpret_cast<void*>(static_cast<std::intptr_t>(pid)), [](void* context) {
                const auto child = static_cast<pid_t>(reinterpret_cast<std::intptr_t>(context));
                ::kill(-child, SIGKILL);
                while (::waitpid(child, nullptr, 0) < 0 && errno == EINTR) {}
            });
    }
};
} // namespace read_detail

// For fixed read-only commands only. Require both a complete pipe and a
// successful exit by the original deadline. An empty result can be valid.
inline std::optional<std::string> read_command(const char* path, const std::vector<std::string>& args,
    std::chrono::steady_clock::time_point deadline, std::size_t limit = 1024 * 1024) {
    using namespace std::chrono;
    if (!path || *path != '/' || steady_clock::now() >= deadline) return {};
    std::vector<char*> argv{const_cast<char*>(path)};
    for (const auto& arg : args) {
        if (arg.find('\0') != arg.npos) return {};
        argv.push_back(const_cast<char*>(arg.c_str()));
    }
    argv.push_back(nullptr);
    char search[] = "PATH=/usr/bin:/bin:/usr/sbin:/sbin", locale[] = "LC_ALL=C";
    char* env[]{search, locale, nullptr};
    read_detail::Channel pipe;
    posix_spawn_file_actions_t io;
    if (!pipe.open() || posix_spawn_file_actions_init(&io)) return {};
    posix_spawnattr_t attr;
    if (posix_spawnattr_init(&attr)) {
        posix_spawn_file_actions_destroy(&io);
        return {};
    }
    pid_t pid = -1;
    const bool launched =
        !posix_spawnattr_setflags(&attr, POSIX_SPAWN_CLOEXEC_DEFAULT | POSIX_SPAWN_SETPGROUP) &&
        !posix_spawnattr_setpgroup(&attr, 0) &&
        !posix_spawn_file_actions_addopen(&io, STDIN_FILENO, "/dev/null", O_RDONLY, 0) &&
        !posix_spawn_file_actions_adddup2(&io, pipe.ends[1], STDOUT_FILENO) &&
        !posix_spawn_file_actions_addclose(&io, pipe.ends[1]) &&
        !posix_spawn_file_actions_addopen(&io, STDERR_FILENO, "/dev/null", O_WRONLY, 0) &&
        steady_clock::now() < deadline && !posix_spawn(&pid, path, &io, &attr, argv.data(), env);
    posix_spawnattr_destroy(&attr);
    posix_spawn_file_actions_destroy(&io);
    if (!launched) return {};
    read_detail::Child child{pid};
    ::close(pipe.ends[1]);
    pipe.ends[1] = -1;

    std::string output;
    pollfd input{pipe.ends[0], POLLIN, 0};
    for (;;) {
        const auto now = steady_clock::now();
        if (now >= deadline) return {};
        const auto left = ceil<milliseconds>(deadline - now).count();
        const auto ready = ::poll(&input, 1, int(std::min<milliseconds::rep>(left, INT_MAX)));
        if (ready < 0 && errno == EINTR) continue;
        if (ready <= 0 || (input.revents & (POLLERR | POLLNVAL))) return {};
        char buffer[8192];
        const auto n = ::read(input.fd, buffer, sizeof buffer);
        if (n < 0 && (errno == EINTR || errno == EAGAIN)) continue;
        if (n < 0 || std::size_t(n) > limit - output.size()) return {};
        if (n == 0) break;
        output.append(buffer, std::size_t(n));
    }
    while (steady_clock::now() < deadline) {
        int status = 0;
        const auto done = ::waitpid(pid, &status, WNOHANG);
        if (done < 0 && errno == EINTR) continue;
        if (!done) { ::usleep(1000); continue; }
        child.pid = -1;
        if (done != pid || !WIFEXITED(status) || WEXITSTATUS(status) || steady_clock::now() >= deadline) return {};
        return output;
    }
    return {};
}
} // namespace fc::mac
