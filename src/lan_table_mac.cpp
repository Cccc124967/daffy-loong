#include "lan_table.h"
#include <arpa/inet.h>
#include <cerrno>
#include <climits>
#include <cstring>
#include <filesystem>
#include <ifaddrs.h>
#include <libproc.h>
#include <memory>
#include <sys/proc_info.h>
#include <vector>

namespace fc {
namespace {
using namespace lan_detail;

Address ipv4(const in_addr& addr) {
    Address result{};
    result[10] = result[11] = 0xff;
    std::memcpy(result.data() + 12, &addr, sizeof addr);
    return result;
}
Address ipv6(const in6_addr& addr, uint32_t& scope) {
    Address result{};
    std::memcpy(result.data(), &addr, sizeof addr);
    // The kernel may embed the interface index in a link-local address.
    if (IN6_IS_ADDR_LINKLOCAL(&addr)) {
        if (!scope) scope = (unsigned(result[2]) << 8) | result[3];
        result[2] = result[3] = 0;
    }
    return result;
}

std::set<Address> own_addresses() {
    ifaddrs* list = nullptr;
    if (getifaddrs(&list)) return {};
    std::unique_ptr<ifaddrs, decltype(&freeifaddrs)> release(list, freeifaddrs);
    std::set<Address> own;
    for (auto* entry = list; entry; entry = entry->ifa_next) {
        const auto* address = entry->ifa_addr;
        if (!address) continue;
        if (address->sa_family == AF_INET)
            own.insert(ipv4(reinterpret_cast<const sockaddr_in*>(address)->sin_addr));
        if (address->sa_family == AF_INET6) {
            uint32_t scope = 0;
            own.insert(ipv6(reinterpret_cast<const sockaddr_in6*>(address)->sin6_addr, scope));
        }
    }
    return own;
}

} // namespace

std::optional<LanSample> read_lan_clients(const LanListener& listener) noexcept try {
    // No scanning, prompts or fallback to another proxy on the same port.
    if (!listener.port || !listener.pid || listener.pid > INT_MAX) return {};
    const auto pid = static_cast<pid_t>(listener.pid);
    const int size = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, nullptr, 0);
    if (size <= 0 || size > 32 * 1024 * 1024) return {};
    std::vector<proc_fdinfo> fds(size / sizeof(proc_fdinfo) + 32);
    const int capacity = int(fds.size() * sizeof(proc_fdinfo));
    const int count = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, fds.data(), capacity);
    if (count <= 0 || count >= capacity || count % sizeof(proc_fdinfo)) return {};
    fds.resize(count / sizeof(proc_fdinfo));
    std::vector<lan_detail::TcpRow> rows;
    for (const auto& fd : fds) {
        if (fd.proc_fdtype != PROX_FDTYPE_SOCKET) continue;
        socket_fdinfo info{};
        if (proc_pidfdinfo(pid, fd.proc_fd, PROC_PIDFDSOCKETINFO, &info, sizeof info) != sizeof info) {
            if (errno == EBADF || errno == ENOENT) continue; // Closed while enumerating.
            return {};
        }
        const auto& socket = info.psi;
        if (socket.soi_kind != SOCKINFO_TCP || (socket.soi_family != AF_INET && socket.soi_family != AF_INET6)) continue;
        const auto& tcp = socket.soi_proto.pri_tcp;
        const auto& inet = tcp.tcpsi_ini;
        if (ntohs(inet.insi_lport) != listener.port ||
            (tcp.tcpsi_state != TSI_S_LISTEN && tcp.tcpsi_state != TSI_S_ESTABLISHED)) continue;
        const auto addr = [&](const auto& bytes, uint32_t& scope) {
            if (socket.soi_family == AF_INET) return ipv4(bytes.ina_46.i46a_addr4);
            return ipv6(bytes.ina_6, scope);
        };
        lan_detail::TcpRow row{listener.pid, listener.port, {}, {}};
        row.local = addr(inet.insi_laddr, row.local_scope);
        if (tcp.tcpsi_state == TSI_S_ESTABLISHED) row.peer = addr(inet.insi_faddr, row.peer_scope);
        rows.push_back(row);
    }
    if (rows.empty()) return {};
    const auto own = own_addresses();
    if (own.empty()) return {};
    return lan_detail::select_clients(listener, rows, own, [](uint32_t owner) -> std::optional<std::wstring> {
        char path[PROC_PIDPATHINFO_MAXSIZE]{};
        if (proc_pidpath(owner, path, sizeof path) <= 0) return {};
        return std::filesystem::path(path).wstring();
    });
} catch (...) { return {}; }
} // namespace fc
