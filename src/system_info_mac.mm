#include "system_info.h"
#import <Foundation/Foundation.h>
#import <SystemConfiguration/SystemConfiguration.h>
#include <sys/sysctl.h>

namespace fc {
namespace {
SystemInfo read_system(Language lang) {
    SystemInfo info;
    auto* process = NSProcessInfo.processInfo;
    const auto version = process.operatingSystemVersion;
    info.os_version = std::format("macOS {}.{}.{}", version.majorVersion, version.minorVersion, version.patchVersion);
    char build[128]{};
    size_t size = sizeof build;
    info.os_build = sysctlbyname("kern.osversion", build, &size, nullptr, 0) == 0
        ? std::string(build) : tr(lang, "stat.unknown");
    const auto bytes = process.physicalMemory;
    info.memory = bytes ? std::format("{:.4g} GB", bytes / 1073741824.0) : tr(lang, "stat.unknown");
    int physical = 0;
    size = sizeof physical;
    info.physical_cores = sysctlbyname("hw.physicalcpu", &physical, &size, nullptr, 0) == 0 && physical > 0
        ? tf(lang, "stat.cores", physical) : tr(lang, "stat.unknown");
    info.logical_cores = process.processorCount ? tf(lang, "stat.threads", process.processorCount) : tr(lang, "stat.unknown");
    return info;
}

// Read the effective proxy dictionary only. Do not resolve PAC URLs, or
// display credentials, paths or exception lists.
std::string read_proxy(Language lang) {
    CFDictionaryRef raw = SCDynamicStoreCopyProxies(nullptr);
    if (!raw) return tr(lang, "stat.unknown");
    struct Release { CFDictionaryRef p; ~Release() { CFRelease(p); } } release{raw};
    NSDictionary* config = (__bridge NSDictionary*)raw;
    for (NSString* prefix in @[@"HTTP", @"HTTPS", @"SOCKS"]) {
        if (![config[[prefix stringByAppendingString:@"Enable"]] boolValue]) continue;
        NSString* name = config[[prefix stringByAppendingString:@"Proxy"]];
        int port = [config[[prefix stringByAppendingString:@"Port"]] intValue];
        if (![name isKindOfClass:NSString.class] || !name.UTF8String || port <= 0 || port > 65535) continue;
        std::string host(name.UTF8String);
        if (host.empty() || host.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.:[]-_") != host.npos)
            continue;
        if (host.find(':') != host.npos && host.front() != '[') host = "[" + host + "]";
        return host + ":" + std::to_string(port);
    }
    if ([config[@"ProxyAutoConfigEnable"] boolValue]) return tr(lang, "stat.pac");
    return tr(lang, [config[@"ProxyAutoDiscoveryEnable"] boolValue] ? "stat.detect" : "stat.unset");
}
} // namespace

const SystemInfo& system_info(Language lang, int tick) {
    static thread_local SystemInfo info;
    static thread_local Language cached = Language::system;
    static thread_local int last_tick = -1;
    if (info.os_version.empty() || lang != cached) {
        info = read_system(lang);
        cached = lang;
    }
    if (info.proxy_address.empty() || (tick >= 0 && tick != last_tick)) {
        info.proxy_address = read_proxy(lang);
        last_tick = tick;
    }
    return info;
}

std::string app_version() { return "v" FC_APP_VERSION; }
} // namespace fc
