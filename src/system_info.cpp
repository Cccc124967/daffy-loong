#include "system_info.h"

#include <windows.h>
#include <winhttp.h>
#include <cstdlib>
#include <format>
#include <string_view>
#include <vector>

namespace fc {
namespace {

std::string utf8(std::wstring_view text) {
    const int count = WideCharToMultiByte(CP_UTF8, 0, text.data(), int(text.size()), nullptr, 0, nullptr, nullptr);
    std::string out(count, '\0');
    if (count) WideCharToMultiByte(CP_UTF8, 0, text.data(), int(text.size()), out.data(), count, nullptr, nullptr);
    return out;
}

void windows_version(SystemInfo& info, Language lang) {
    constexpr auto key = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion";
    auto value = [&](const wchar_t* name) {
        wchar_t data[128]{};
        DWORD size = sizeof data;
        return RegGetValueW(HKEY_LOCAL_MACHINE, key, name, RRF_RT_REG_SZ, nullptr, data, &size) == ERROR_SUCCESS
            ? utf8(data) : std::string{};
    };
    auto build = value(L"CurrentBuildNumber");
    const auto number = std::atoi(build.c_str());
    info.os_version = value(L"ProductName");
    // Windows 11 can still report a Windows 10 ProductName in this key.
    if (value(L"InstallationType") == "Client" && number >= 10240)
        info.os_version = number >= 22000 ? "Windows 11" : "Windows 10";
    if (info.os_version.empty()) info.os_version = "Windows";
    if (auto release = value(L"DisplayVersion"); !release.empty()) info.os_version += " " + release;
    DWORD revision = 0, size = sizeof revision;
    if (!build.empty() && RegGetValueW(HKEY_LOCAL_MACHINE, key, L"UBR", RRF_RT_REG_DWORD,
                                        nullptr, &revision, &size) == ERROR_SUCCESS)
        build += "." + std::to_string(revision);
    info.os_build = build.empty() ? tr(lang, "stat.unknown") : build;
}

int physical_cores() {
    DWORD size = 0;
    GetLogicalProcessorInformationEx(RelationProcessorCore, nullptr, &size);
    if (!size) return 0;
    std::vector<BYTE> storage(size);
    using Record = PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX;
    if (!GetLogicalProcessorInformationEx(RelationProcessorCore, reinterpret_cast<Record>(storage.data()), &size))
        return 0;
    int cores = 0;
    for (DWORD offset = 0; offset < size; ++cores) {
        auto entry = reinterpret_cast<Record>(storage.data() + offset);
        if (!entry->Size || entry->Size > size - offset) return 0;
        offset += entry->Size;
    }
    return cores;
}

SystemInfo read_system(Language lang) {
    SystemInfo info;
    windows_version(info, lang);
    ULONGLONG kib = 0;
    if (!GetPhysicallyInstalledSystemMemory(&kib)) {
        MEMORYSTATUSEX memory{};
        memory.dwLength = sizeof memory;
        if (GlobalMemoryStatusEx(&memory)) kib = memory.ullTotalPhys / 1024;
    }
    info.memory = kib ? std::format("{:.4g} GB", kib / 1048576.0) : tr(lang, "stat.unknown");
    const auto physical = physical_cores();
    const auto logical = GetActiveProcessorCount(ALL_PROCESSOR_GROUPS);
    info.physical_cores = physical ? tf(lang, "stat.cores", physical) : tr(lang, "stat.unknown");
    info.logical_cores = logical ? tf(lang, "stat.threads", logical) : tr(lang, "stat.unknown");
    return info;
}

// Windows accepts either one endpoint or a list such as http=host:80;https=host:443.
// Only show the host and port, never user information, paths or bypass rules.
std::string proxy_endpoint(Language lang, std::wstring_view list) {
    constexpr auto delimiters = L"; \t\r\n";
    while (!list.empty()) {
        auto token = list.substr(0, list.find_first_of(delimiters));
        list.remove_prefix(token.size() + (token.size() < list.size()));
        if (token.empty()) continue;
        if (token.size() >= 5 && !_wcsnicmp(token.data(), L"http=", 5)) token.remove_prefix(5);
        else if (token.size() >= 6 && !_wcsnicmp(token.data(), L"https=", 6)) token.remove_prefix(6);
        else if (token.find(L'=') != token.npos) continue;
        std::wstring url(token);
        if (url.find(L"://") == url.npos) url.insert(0, L"http://");
        URL_COMPONENTS parts{};
        parts.dwStructSize = sizeof parts;
        parts.dwHostNameLength = DWORD(-1);
        if (!WinHttpCrackUrl(url.c_str(), 0, 0, &parts) || !parts.dwHostNameLength || !parts.nPort) continue;
        auto host = utf8({parts.lpszHostName, parts.dwHostNameLength});
        if (host.empty() || host.find('@') != host.npos) continue;
        if (host.find(':') != host.npos && host.front() != '[') host = "[" + host + "]";
        return host + ":" + std::to_string(parts.nPort);
    }
    return tr(lang, "stat.unset");
}

std::string read_proxy(Language lang) {
    // This reads local user settings only. Do not resolve PAC URLs or run auto-discovery.
    WINHTTP_CURRENT_USER_IE_PROXY_CONFIG config{};
    if (!WinHttpGetIEProxyConfigForCurrentUser(&config)) return tr(lang, "stat.unknown");
    auto result = config.lpszProxy ? proxy_endpoint(lang, config.lpszProxy) :
                  config.lpszAutoConfigUrl ? tr(lang, "stat.pac") : config.fAutoDetect ? tr(lang, "stat.detect") : tr(lang, "stat.unset");
    GlobalFree(config.lpszProxy);
    GlobalFree(config.lpszProxyBypass);
    GlobalFree(config.lpszAutoConfigUrl);
    return result;
}

} // namespace

const SystemInfo& system_info(Language lang, int tick) {
    static thread_local SystemInfo info;
    static thread_local Language cached = Language::system;
    if (lang != cached) {
        info = read_system(lang);
        cached = lang;
    }
    static thread_local int last_tick = -1;
    if (info.proxy_address.empty() || (tick >= 0 && tick != last_tick)) {
        info.proxy_address = read_proxy(lang);
        last_tick = tick;
    }
    return info;
}

std::string app_version() { return "v" FC_APP_VERSION; }

} // namespace fc
