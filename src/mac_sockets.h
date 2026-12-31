#pragma once

#include "diagnostic_listener.h"
#include <arpa/inet.h>
#include <cerrno>
#include <chrono>
#include <libproc.h>
#include <sys/proc_info.h>

namespace fc::mac {
inline constexpr char core_path[] = "/Library/Application Support/daffy-loong/mihomo";
inline constexpr char helper_path[] = "/Library/Application Support/daffy-loong/daffy-core-guard";
using SocketClock = std::chrono::steady_clock;

// A complete, fresh snapshot for a single process. A socket closed between
// listing and inspection no longer owns a listener. Other errors are unknown.
inline std::optional<diag::Listeners> socket_snapshot(pid_t pid, SocketClock::time_point end) {
    if (pid < 2 || SocketClock::now() >= end) return {};
    const int size = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, nullptr, 0);
    if (size <= 0 || size > 32 * 1024 * 1024) return {};
    std::vector<proc_fdinfo> files(size / sizeof(proc_fdinfo) + 32);
    const int capacity = int(files.size() * sizeof(proc_fdinfo));
    const int bytes = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, files.data(), capacity);
    if (bytes <= 0 || bytes >= capacity || bytes % sizeof(proc_fdinfo)) return {};
    files.resize(bytes / sizeof(proc_fdinfo));
    diag::Listeners rows;
    for (auto& file : files) {
        if (file.proc_fdtype != PROX_FDTYPE_SOCKET) continue;
        if (SocketClock::now() >= end) return {};
        socket_fdinfo info{};
        if (proc_pidfdinfo(pid, file.proc_fd, PROC_PIDFDSOCKETINFO, &info, sizeof info) != sizeof info) {
            if (errno == EBADF || errno == ENOENT) continue;
            return {};
        }
        const auto& s = info.psi;
        if (s.soi_family != AF_INET && s.soi_family != AF_INET6) continue;
        const bool tcp = s.soi_kind == SOCKINFO_TCP;
        if (tcp) {
            if (s.soi_proto.pri_tcp.tcpsi_state != TSI_S_LISTEN) continue;
        } else if (s.soi_kind != SOCKINFO_IN || s.soi_protocol != IPPROTO_UDP) continue;
        const auto& ip = tcp ? s.soi_proto.pri_tcp.tcpsi_ini : s.soi_proto.pri_in;
        if (!ip.insi_lport || ip.insi_fport) continue;
        if (rows.size() == diag::max_listeners) return {};
        diag::Listener row{ntohs(ip.insi_lport), std::uint8_t(s.soi_family == AF_INET ? 4 : 6),
                           tcp ? diag::Listener::tcp : diag::Listener::udp};
        if (row.family == 4) std::memcpy(row.address.data(), &ip.insi_laddr.ina_46.i46a_addr4, 4);
        else std::memcpy(row.address.data(), &ip.insi_laddr.ina_6, 16);
        rows.push_back(row);
    }
    return rows;
}
} // namespace fc::mac
