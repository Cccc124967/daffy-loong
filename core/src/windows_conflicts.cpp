#include "windows_conflicts.h"

#include <winsock2.h>
#include <windows.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <winhttp.h>
#include <fc/health_timing.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstring>
#include <memory>
#include <type_traits>
#include <unordered_map>
#include <utility>

namespace fc::core::conflict {
namespace {

// The active user's settings are descriptive only. Never evaluate a PAC URL,
// request a bypass decision, or retain the original string in the observation.
struct UserProxy {
    WINHTTP_CURRENT_USER_IE_PROXY_CONFIG config{};
    ~UserProxy() {
        for (auto value : {config.lpszProxy, config.lpszProxyBypass, config.lpszAutoConfigUrl}) {
            if (!value) continue;
            SecureZeroMemory(value, std::char_traits<wchar_t>::length(value) * sizeof(wchar_t));
            GlobalFree(value);
        }
    }
};

bool read_proxy(Proxy& out) {
    health::Span span("win.proxy");
    UserProxy user;
    auto& config = user.config;
    if (!WinHttpGetIEProxyConfigForCurrentUser(&config))
        return GetLastError() == ERROR_FILE_NOT_FOUND;
    out = parse_proxy(config.lpszProxy ? config.lpszProxy : L"",
                      config.lpszAutoConfigUrl && *config.lpszAutoConfigUrl,
                      config.fAutoDetect != FALSE);
    return true;
}

// Port tables may grow between calls. Keep retries and allocation bounded,
// and never infer an unused port from an incomplete snapshot.
template<Protocol protocol, bool ipv6>
bool read_table(std::vector<Binding>& bindings) {
    constexpr bool tcp = protocol == Protocol::tcp;
    health::Span span(tcp ? (ipv6 ? "win.tcp.ipv6" : "win.tcp.ipv4")
                          : (ipv6 ? "win.udp.ipv6" : "win.udp.ipv4"));
    constexpr ULONG family = ipv6 ? AF_INET6 : AF_INET;
    using Table = std::conditional_t<tcp,
        std::conditional_t<ipv6, MIB_TCP6TABLE_OWNER_PID, MIB_TCPTABLE_OWNER_PID>,
        std::conditional_t<ipv6, MIB_UDP6TABLE_OWNER_PID, MIB_UDPTABLE_OWNER_PID>>;
    using Row = std::remove_extent_t<decltype(Table::table)>;
    constexpr auto header = offsetof(Table, table);
    DWORD bytes = 0;
    for (unsigned attempt = 0; attempt < 5; ++attempt) {
        const auto capacity = bytes;
        if (capacity > 16 * 1024 * 1024) return false;
        auto buffer = capacity ? std::make_unique<std::byte[]>(capacity) : nullptr;
        DWORD error;
        if constexpr (tcp)
            error = GetExtendedTcpTable(buffer.get(), &bytes, FALSE, family,
                                        TCP_TABLE_OWNER_PID_LISTENER, 0);
        else
            error = GetExtendedUdpTable(buffer.get(), &bytes, FALSE, family, UDP_TABLE_OWNER_PID, 0);
        if (error == ERROR_INSUFFICIENT_BUFFER) continue;
        if (error != NO_ERROR || !buffer || bytes < header || bytes > capacity) return false;
        DWORD count = 0;
        std::memcpy(&count, buffer.get() + offsetof(Table, dwNumEntries), sizeof(count));
        if (count > (bytes - header) / sizeof(Row)) return false;
        for (DWORD i = 0; i < count; ++i) {
            Row row{};
            std::memcpy(&row, buffer.get() + header + i * sizeof(Row), sizeof(Row));
            if constexpr (tcp) {
                if (row.dwState != MIB_TCP_STATE_LISTEN) return false;
            }
            const auto port = ntohs(static_cast<u_short>(row.dwLocalPort));
            if (!port) continue;
            char text[INET6_ADDRSTRLEN]{};
            DWORD scope = 0;
            if constexpr (ipv6) {
                IN6_ADDR address{};
                std::memcpy(&address, row.ucLocalAddr, sizeof(address));
                if (IN6_IS_ADDR_V4MAPPED(&address)) {
                    if (!InetNtopA(AF_INET, row.ucLocalAddr + 12, text, sizeof(text))) return false;
                } else {
                    if (!InetNtopA(AF_INET6, &address, text, sizeof(text))) return false;
                    scope = ntohl(row.dwLocalScopeId);
                }
            } else if (!InetNtopA(AF_INET, &row.dwLocalAddr, text, sizeof(text))) {
                return false;
            }
            Endpoint local{text, port};
            if (scope) local.address += "%" + std::to_string(scope);
            bindings.push_back({protocol, std::move(local), row.dwOwningPid, {}});
        }
        return true;
    }
    return false;
}

// Labels are optional hints, never process identity. Skip inaccessible owners
// and PIDs reused by a process created after sampling began.
std::string process_label(DWORD pid, const FILETIME& sampled) {
    const auto process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!process) return {};
    FILETIME created{}, exited{}, kernel{}, user{};
    const bool eligible = GetProcessTimes(process, &created, &exited, &kernel, &user) &&
                          CompareFileTime(&created, &sampled) <= 0;
    std::array<wchar_t, 32768> path;
    auto size = static_cast<DWORD>(path.size());
    const bool ok = eligible && QueryFullProcessImageNameW(process, 0, path.data(), &size);
    CloseHandle(process);
    std::array<char, 1024> label;
    int length = 0;
    if (ok && size && size < path.size()) {
        const std::wstring_view full(path.data(), size);
        const auto slash = full.find_last_of(L"/\\");
        const auto name = slash == full.npos ? std::wstring_view{} : full.substr(slash + 1);
        if (!name.empty() && name.size() <= 255 && std::ranges::none_of(name, [](wchar_t c) {
                return c < 32 || (c >= 127 && c <= 159) || c == L':' || c == L'@' ||
                       (c >= 0x2028 && c <= 0x202e) || (c >= 0x2066 && c <= 0x2069);
            })) {
            length = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, name.data(),
                static_cast<int>(name.size()), label.data(), static_cast<int>(label.size()), nullptr, nullptr);
        }
    }
    SecureZeroMemory(path.data(), sizeof(path));
    return {label.data(), static_cast<std::size_t>(length)};
}

void label_candidates(Observation& result, const Target& target, const FILETIME& sampled) {
    health::Span span("win.labels");
    std::unordered_map<DWORD, std::string> labels;
    for (auto& binding : result.bindings) {
        if (!binding.pid) continue;
        const auto port = binding.local.port;
        if (port != target.mixed_port) {
            if (binding.protocol != Protocol::tcp) continue;
            if (port != target.controller_port && std::ranges::none_of(result.proxy.local,
                    [port](const Endpoint& endpoint) { return port == endpoint.port; })) continue;
        }
        auto hint = labels.find(binding.pid);
        if (hint == labels.end()) {
            if (labels.size() == 128) continue;
            hint = labels.emplace(binding.pid, process_label(binding.pid, sampled)).first;
        }
        binding.process = hint->second;
    }
}

} // namespace

Observation inspect_windows(const Target& target) {
    Observation result;
    if (target.inspect_proxy) result.proxy_known = read_proxy(result.proxy);
    FILETIME sampled{};
    GetSystemTimeAsFileTime(&sampled);
    // Always query both families. A dual-stack listener can affect IPv4
    // independently of whether the requested profile enables IPv6.
    const bool tcp4 = read_table<Protocol::tcp, false>(result.bindings);
    const bool tcp6 = read_table<Protocol::tcp, true>(result.bindings);
    const bool udp4 = read_table<Protocol::udp, false>(result.bindings);
    const bool udp6 = read_table<Protocol::udp, true>(result.bindings);
    result.tcp_known = tcp4 && tcp6;
    result.udp_known = udp4 && udp6;
    label_candidates(result, target, sampled);
    if (!target.after_stop) result.routes = inspect_windows_routes(target);
    return result;
}

} // namespace fc::core::conflict
