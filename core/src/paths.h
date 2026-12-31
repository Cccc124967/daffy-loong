#pragma once

#include <algorithm>
#include <string_view>

namespace fc::core {

// Pure syntax gate before staging. The Windows launcher separately opens and
// pins the resolved local path components immediately before CreateProcess.
inline bool valid_path(std::wstring_view path, bool directory) noexcept {
    using View = std::wstring_view;
#ifdef __APPLE__
    if (path.starts_with(L"/")) {
        if (path.size() >= 1024 || path.ends_with(L"/") || path.find(L"//") != View::npos ||
            std::ranges::any_of(path, [](wchar_t c){ return c < 32; })) return false;
        for (auto part = path.substr(1); !part.empty();) {
            const auto end = part.find(L'/');
            if (part.substr(0,end) == L"." || part.substr(0,end) == L"..") return false;
            if (end == View::npos) break;
            part.remove_prefix(end + 1);
        }
        return directory || path.ends_with(L"/mihomo");
    }
#endif
    const auto equal_ascii = [](View a, View b) {
        return std::ranges::equal(a, b, [](wchar_t x, wchar_t y) {
            return (x >= L'A' && x <= L'Z' ? x + 32 : x) == y;
        });
    };
    if (path.size() < 4 || path.size() >= 32767 || path.substr(1, 2) != L":\\" ||
        !((path[0] >= L'A' && path[0] <= L'Z') || (path[0] >= L'a' && path[0] <= L'z'))) return false;
    auto rest = path.substr(3);
    for (;;) {
        const auto end = rest.find(L'\\');
        const auto part = rest.substr(0, end);
        if (part.empty() || part.back() == L'.' || part.back() == L' ' ||
            part.find_first_of(L"\"<>:|?*/") != View::npos ||
            std::ranges::any_of(part, [](wchar_t c) { return c < 32; })) return false;
        if (end == View::npos) break;
        rest.remove_prefix(end + 1);
    }
    if (directory) return true;
    return rest.size() >= 10 && equal_ascii(rest.substr(0, 6), L"mihomo") &&
           (rest.size() == 10 || rest[6] == L'-' || rest[6] == L'_' || rest[6] == L'.') &&
           equal_ascii(rest.substr(rest.size() - 4), L".exe");
}

} // namespace fc::core
