#include <winsock2.h>
#include <windows.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <yyjson.h>
#include "desktop_core.h"
#include "network_settings.h"
#include "protected_yaml.h"
#include "windows_http.h"

namespace fc {
namespace {
namespace http = core::update::http;
using namespace std::chrono_literals;

bool elevated() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    TOKEN_ELEVATION elevation{};
    DWORD size = 0;
    const auto success = GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation), &size);
    CloseHandle(token);
    return success && elevation.TokenIsElevated;
}

bool flush_dns() {
    // No shell, PATH lookup, adapter reset or DNS server replacement.
    wchar_t directory[MAX_PATH]{};
    const auto count = GetSystemDirectoryW(directory, MAX_PATH);
    if (!count || count >= MAX_PATH) return false;
    const auto exe = std::wstring(directory) + L"\\ipconfig.exe";
    auto line = L"\"" + exe + L"\" /flushdns";
    STARTUPINFOW startup{sizeof(STARTUPINFOW)};
    PROCESS_INFORMATION child{};
    if (!CreateProcessW(exe.c_str(), line.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
                        nullptr, directory, &startup, &child)) return false;
    CloseHandle(child.hThread);
    DWORD code = 1;
    const bool success = WaitForSingleObject(child.hProcess, 10000) == WAIT_OBJECT_0 &&
        GetExitCodeProcess(child.hProcess, &code) && code == 0;
    CloseHandle(child.hProcess);
    return success;
}

bool release_orphan() {
    // Recovery must remain possible even when the core image or YAML was lost.
    if (!elevated()) return false;
    strict::NetworkLock guard(strict::make_windows_firewall());
    const auto result = guard.disable();
    return result.phase == strict::Phase::off && result.enforcement.ok();
}

std::uint64_t physical_uplink() {
    MIB_IPFORWARD_TABLE2* rows = nullptr;
    if (GetIpForwardTable2(AF_INET, &rows) != NO_ERROR || !rows) return 0;
    std::unique_ptr<MIB_IPFORWARD_TABLE2, decltype(&FreeMibTable)> owner(rows, &FreeMibTable);
    std::uint64_t chosen = 0, lowest = UINT64_MAX;
    bool ambiguous = false;
    for (ULONG i = 0; i < rows->NumEntries; ++i) {
        const auto& route = rows->Table[i];
        if (route.DestinationPrefix.PrefixLength || !route.ValidLifetime || route.Loopback) continue;
        MIB_IF_ROW2 adapter{};
        adapter.InterfaceLuid = route.InterfaceLuid;
        if (GetIfEntry2(&adapter) != NO_ERROR) return 0;
        if (adapter.OperStatus != IfOperStatusUp || adapter.AdminStatus != NET_IF_ADMIN_STATUS_UP ||
            !adapter.InterfaceAndOperStatusFlags.HardwareInterface ||
            adapter.InterfaceAndOperStatusFlags.FilterInterface) continue;
        MIB_IPINTERFACE_ROW ip{};
        ip.InterfaceLuid = route.InterfaceLuid;
        ip.Family = AF_INET;
        if (GetIpInterfaceEntry(&ip) != NO_ERROR) return 0;
        if (!ip.Connected || ip.DisableDefaultRoutes) continue;
        const auto cost = std::uint64_t{ip.Metric} + route.Metric;
        if (cost < lowest) {
            chosen = route.InterfaceLuid.Value;
            lowest = cost;
            ambiguous = false;
        } else if (cost == lowest && chosen != route.InterfaceLuid.Value) ambiguous = true;
    }
    return ambiguous ? 0 : chosen;
}

// Bootstrap domain-based peers through the already owned mixed listener.
// Never fall back to getaddrinfo, a system proxy or a PAC on failure.
std::string resolve_peer(std::string_view host, const mihomo::ClientYaml& doc,
                         std::uint32_t pid, const http::Budget& budget) {
    const SpeedRoute route{pid, static_cast<std::uint16_t>(doc.profile().mixed_port), 0, 0, doc.profile().allow_lan};
    if (!budget.check().ok() || !has_loopback_listener(route)) return {};
    auto proxy = L"127.0.0.1:" + std::to_wstring(route.port);
    WINHTTP_CURRENT_USER_IE_PROXY_CONFIG config{};
    config.lpszProxy = proxy.data();
    http::Exchange hop;
    const auto path = "/dns-query?type=A&name=" + std::string(host);
    const auto status = http::get(hop, config, budget, L"daffy-loong/guard", {}, true,
        "cloudflare-dns.com", 443, path, L"Accept: application/dns-json\r\n", false, doc.proxy_auth());
    if (!status.ok() || hop.code != 200) return {};
    auto body = http::read_body(hop.request.get(), *hop.state, 32768, budget, {});
    if (!body.ok() || !has_loopback_listener(route)) return {};
    std::unique_ptr<yyjson_doc, decltype(&yyjson_doc_free)> data(
        yyjson_read(body.value.data(), body.value.size(), 0), &yyjson_doc_free);
    if (!data) return {};
    auto* root = yyjson_doc_get_root(data.get());
    auto* code = yyjson_obj_get(root, "Status");
    if (!yyjson_is_uint(code) || yyjson_get_uint(code)) return {};
    auto* answers = yyjson_obj_get(root, "Answer");
    size_t i, count;
    yyjson_val* answer;
    yyjson_arr_foreach(answers, i, count, answer) {
        if (yyjson_get_uint(yyjson_obj_get(answer, "type")) != 1) continue;
        auto* ip = yyjson_obj_get(answer, "data");
        if (yyjson_is_str(ip) && yyjson_get_len(ip) <= 15)
            return std::string(yyjson_get_str(ip), yyjson_get_len(ip));
    }
    return {};
}

core::ProtectedHome compile_home(const mihomo::ClientYaml& doc, bool smart, std::uint32_t pid) {
    if (!elevated() || !pid || !doc.runtime_only() || doc.route_labels().empty()) return {};
    const auto uplink = physical_uplink();
    if (!uplink) return {};
    const core::update::Cancelled cancel{};
    const http::Budget budget{http::Clock::now() + 8s, cancel};
    auto result = mihomo::compile_protected_yaml(doc, smart ? ProtectionMode::smart : ProtectionMode::strict,
        [&](std::string_view host) { return resolve_peer(host, doc, pid, budget); });
    if (!result.ok() || !budget.check().ok() || physical_uplink() != uplink) return {};
    return {std::move(result.yaml), std::move(result.probe_target),
            std::move(result.first_hops), uplink, result.allow_direct};
}
} // namespace

NetworkMaintenance windows_network_maintenance() { return {elevated, flush_dns, release_orphan}; }

void attach_windows_protection(DesktopCoreEnvironment& env) {
    env.firewall = strict::make_windows_desktop_firewall();
    env.protect_home = compile_home;
}
} // namespace fc
