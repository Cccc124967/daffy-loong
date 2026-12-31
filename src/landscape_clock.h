#pragma once

#include "home_model.h"
#ifdef __APPLE__
#include <CoreFoundation/CoreFoundation.h>
#include <memory>
#include <type_traits>
#elif defined(_WIN32)
#include <windows.h>
#endif
#include <ctime>
#include <iterator>
#include <map>
#include <string_view>
#include <utility>

namespace fc::scenery {

struct Zone {
    const wchar_t* key;
    int standard_minutes; // Fallback if the platform cannot resolve a zone.
    const char* iana;
};

// The order matches the embedded day/night pairs under assets/landscapes.
// When the node has no city, use the time zone of the depicted landmark.
struct Location { std::string_view code; Zone zone; };
inline constexpr Location locations[] = {
    {"AE", {L"Arabian Standard Time", 240, "Asia/Dubai"}},
    {"AR", {L"Argentina Standard Time", -180, "America/Argentina/Buenos_Aires"}},
    {"BR", {L"E. South America Standard Time", -180, "America/Sao_Paulo"}},
    {"CA", {L"Pacific Standard Time", -480, "America/Vancouver"}},
    {"CH", {L"W. Europe Standard Time", 60, "Europe/Zurich"}},
    {"CN", {L"China Standard Time", 480, "Asia/Shanghai"}},
    {"DE", {L"W. Europe Standard Time", 60, "Europe/Berlin"}},
    {"ES", {L"Romance Standard Time", 60, "Europe/Madrid"}},
    {"FR", {L"Romance Standard Time", 60, "Europe/Paris"}},
    {"GB", {L"GMT Standard Time", 0, "Europe/London"}},
    {"HK", {L"China Standard Time", 480, "Asia/Hong_Kong"}},
    {"IN", {L"India Standard Time", 330, "Asia/Kolkata"}},
    {"IT", {L"W. Europe Standard Time", 60, "Europe/Rome"}},
    {"JP", {L"Tokyo Standard Time", 540, "Asia/Tokyo"}},
    {"KR", {L"Korea Standard Time", 540, "Asia/Seoul"}},
    {"MX", {L"Central Standard Time (Mexico)", -360, "America/Mexico_City"}},
    {"MY", {L"Singapore Standard Time", 480, "Asia/Kuala_Lumpur"}},
    {"NL", {L"W. Europe Standard Time", 60, "Europe/Amsterdam"}},
    {"SE", {L"W. Europe Standard Time", 60, "Europe/Stockholm"}},
    {"SG", {L"Singapore Standard Time", 480, "Asia/Singapore"}},
    {"TH", {L"SE Asia Standard Time", 420, "Asia/Bangkok"}},
    {"TW", {L"Taipei Standard Time", 480, "Asia/Taipei"}},
    {"US", {L"Pacific Standard Time", -480, "America/Los_Angeles"}},
    {"VN", {L"SE Asia Standard Time", 420, "Asia/Ho_Chi_Minh"}},
};

inline Zone city_zone(const Endpoint& endpoint, Zone fallback) {
    const auto& code = endpoint.code;
    if (code != "US" && code != "CA" && code != "MX" && code != "BR" && code != "ES") return fallback;
    auto name = endpoint.name;
    for (char& c : name) if ('A' <= c && c <= 'Z') c += 'a' - 'A';
    auto city = [&](const char* cn, const char* en) {
        return name.find(cn) != name.npos || name.find(en) != name.npos;
    };
    if (code == "US") {
        if (city("纽约", "new york") || city("华盛顿特区", "washington dc") || city("波士顿", "boston") ||
            city("迈阿密", "miami") || city("亚特兰大", "atlanta")) return {L"Eastern Standard Time", -300, "America/New_York"};
        if (city("芝加哥", "chicago") || city("达拉斯", "dallas") || city("休斯顿", "houston"))
            return {L"Central Standard Time", -360, "America/Chicago"};
        if (city("丹佛", "denver") || city("盐湖城", "salt lake city")) return {L"Mountain Standard Time", -420, "America/Denver"};
        if (city("凤凰城", "phoenix")) return {L"US Mountain Standard Time", -420, "America/Phoenix"};
        if (city("夏威夷", "hawaii") || city("檀香山", "honolulu")) return {L"Hawaiian Standard Time", -600, "Pacific/Honolulu"};
        if (city("安克雷奇", "anchorage")) return {L"Alaskan Standard Time", -540, "America/Anchorage"};
    } else if (code == "CA") {
        if (city("多伦多", "toronto") || city("渥太华", "ottawa") || city("蒙特利尔", "montreal"))
            return {L"Eastern Standard Time", -300, "America/Toronto"};
        if (city("卡尔加里", "calgary") || city("埃德蒙顿", "edmonton")) return {L"Mountain Standard Time", -420, "America/Edmonton"};
        if (city("温尼伯", "winnipeg")) return {L"Central Standard Time", -360, "America/Winnipeg"};
        if (city("哈利法克斯", "halifax")) return {L"Atlantic Standard Time", -240, "America/Halifax"};
    } else if (code == "MX") {
        if (city("蒂华纳", "tijuana")) return {L"Pacific Standard Time (Mexico)", -480, "America/Tijuana"};
        if (city("坎昆", "cancun")) return {L"Eastern Standard Time (Mexico)", -300, "America/Cancun"};
    } else if (code == "BR" && city("马瑙斯", "manaus")) {
        return {L"SA Western Standard Time", -240, "America/Manaus"};
    } else if (code == "ES" && city("加那利", "canary")) {
        return {L"GMT Standard Time", 0, "Atlantic/Canary"};
    }
    return fallback;
}

inline int local_hour(Zone zone, std::time_t utc) {
#ifdef __APPLE__
    // A named zone retains historical daylight saving rules. Do not change
    // the process time zone or reuse today's offset for a different date.
    using TimeZone = std::unique_ptr<std::remove_pointer_t<CFTimeZoneRef>, decltype(&CFRelease)>;
    static thread_local std::map<std::string_view, TimeZone> rules;
    auto it = rules.find(zone.iana);
    if (it == rules.end()) {
        auto name = CFStringCreateWithCString(nullptr, zone.iana, kCFStringEncodingASCII);
        if (name) {
            TimeZone tz(CFTimeZoneCreateWithName(nullptr, name, false), &CFRelease);
            CFRelease(name);
            it = rules.emplace(zone.iana, std::move(tz)).first;
        }
    }
    if (it != rules.end() && it->second) {
        const auto instant = static_cast<CFAbsoluteTime>(utc) - kCFAbsoluteTimeIntervalSince1970;
        const auto seconds = int(CFTimeZoneGetSecondsFromGMT(it->second.get(), instant));
        return (int(utc % 86400) + seconds + 86400) % 86400 / 3600;
    }
#elif defined(_WIN32)
    // Cache the rules, not the offset. Windows picks the daylight saving
    // transition for the requested instant, including dates across New Year.
    static const auto rules = [] {
        std::map<std::wstring, DYNAMIC_TIME_ZONE_INFORMATION, std::less<>> result;
        DYNAMIC_TIME_ZONE_INFORMATION info{};
        for (DWORD i = 0; EnumDynamicTimeZoneInformation(i, &info) == ERROR_SUCCESS; ++i)
            result.emplace(info.TimeZoneKeyName, info);
        return result;
    }();
    const auto it = rules.find(zone.key);
    std::tm t{};
    if (it != rules.end() && gmtime_s(&t, &utc) == 0) {
        SYSTEMTIME time{WORD(t.tm_year + 1900), WORD(t.tm_mon + 1), WORD(t.tm_wday), WORD(t.tm_mday),
                        WORD(t.tm_hour), WORD(t.tm_min), WORD(t.tm_sec), 0};
        SYSTEMTIME local{};
        if (SystemTimeToTzSpecificLocalTimeEx(&it->second, &time, &local)) return local.wHour;
    }
#endif
    return (int(utc / 60 % 1440) + zone.standard_minutes + 1440) % 1440 / 60;
}

} // namespace fc::scenery

namespace fc {
inline int landscape_key(const Endpoint& endpoint, std::time_t utc = std::time(nullptr)) {
    if (utc < 0) return -1;
    for (int i = 0; i < int(std::size(scenery::locations)); ++i) {
        const auto& location = scenery::locations[i];
        if (location.code != endpoint.code) continue;
        const int hour = scenery::local_hour(scenery::city_zone(endpoint, location.zone), utc);
        return 2 * i + (hour < 6 || hour >= 18);
    }
    return -1;
}
} // namespace fc
