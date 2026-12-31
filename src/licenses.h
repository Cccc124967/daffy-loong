#pragma once

#ifdef __APPLE__
#include <CoreFoundation/CoreFoundation.h>
#include <filesystem>
#include <fstream>
#include <limits.h>
#else
#include <windows.h>
#endif
#include <iterator>
#include <string>

namespace fc {

struct License {
    int resource;
    const char* component;
    const char* type;
};

inline constexpr License licenses[] = {
#define FC_LICENSE(id, component, license, path) {id, component, license},
#include "../assets/licenses.inc"
#undef FC_LICENSE
};
inline constexpr int license_count = int(std::size(licenses));

// Load only the selected notice. Preserve its original UTF-8 text for copying.
inline std::string license_text(int index) {
    if (index < 0 || index >= license_count) return {};
#ifdef __APPLE__
    static constexpr const char* paths[] = {
#define FC_LICENSE(id, component, license, path) path,
#include "../assets/licenses.inc"
#undef FC_LICENSE
    };
    const auto url = CFBundleCopyResourcesDirectoryURL(CFBundleGetMainBundle());
    if (!url) return {};
    UInt8 buffer[PATH_MAX]{};
    const bool ok = CFURLGetFileSystemRepresentation(url, true, buffer, sizeof buffer);
    CFRelease(url);
    if (!ok) return {};
    const std::filesystem::path root(reinterpret_cast<const char*>(buffer));
    std::ifstream file((root / "assets" / paths[index]).lexically_normal(), std::ios::binary);
    return {std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()};
#else
    auto resource = FindResourceW(nullptr, MAKEINTRESOURCEW(licenses[index].resource), MAKEINTRESOURCEW(10));
    if (!resource) return {};
    auto bytes = LoadResource(nullptr, resource);
    const auto* data = bytes ? static_cast<const char*>(LockResource(bytes)) : nullptr;
    return data ? std::string(data, SizeofResource(nullptr, resource)) : std::string{};
#endif
}

} // namespace fc
