#pragma once
#include "mac_sockets.h"
#include "mac_read_command.h"
#include <climits>
#include <mutex>
#include <sys/stat.h>

namespace fc::mac {
inline SocketClock::time_point socket_deadline() {
    return SocketClock::now() + std::chrono::milliseconds(500);
}

// No cached ownership. An elevated TUN process is normally invisible to
// the GUI. Serialize those reads within this process, including queue time.
inline std::optional<diag::Listeners> listeners(unsigned pid, SocketClock::time_point end) {
    if (pid < 2 || pid > INT_MAX || SocketClock::now() >= end) return {};
    if (auto own = socket_snapshot(pid_t(pid), end)) return own;
    static std::timed_mutex elevated;
    std::unique_lock lock(elevated, std::defer_lock);
    if (!lock.try_lock_until(end)) return {};
    struct stat st{};
    if (lstat(helper_path, &st) || st.st_uid || (st.st_mode & 022) || !S_ISREG(st.st_mode)) return {};
    auto data = read_command("/usr/bin/sudo",
        {"-n", "--", helper_path, "sockets", std::to_string(pid)}, end,
        32 + diag::max_listeners * sizeof(diag::Listener));
    if (!data || SocketClock::now() >= end) return {};
    return diag::decode_listeners(*data, pid);
}

inline bool loopback(unsigned pid, unsigned port, SocketClock::time_point end = socket_deadline(),
                     bool lan = false) {
    const auto rows = listeners(pid, end);
    return rows && diag::loopback_listener(*rows, port, lan);
}
} // namespace fc::mac
