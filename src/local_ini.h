#pragma once

#ifdef __APPLE__
#include "mac_storage.h"
#else
#include <windows.h>
#endif
#include <cerrno>
#include <filesystem>
#include <fstream>
#include <map>
#include <optional>
#include <string>
#include <string_view>

namespace fc::ini {
namespace fs = std::filesystem;

enum class File { preview, ui, catalog, stats, adapters, mihomo, shortcuts, logs, hooks, hotspot, profiles, ip, route_view, route_binding };

inline constexpr const char* section_name(File name) {
    switch (name) {
    case File::ui: return "ui";
    case File::catalog: return "catalog";
    case File::stats: return "stats";
    case File::adapters: return "stats-adapters";
    case File::mihomo: return "stats-mihomo";
    case File::shortcuts: return "shortcuts";
    case File::logs: return "logs";
    case File::hooks: return "hooks";
    case File::hotspot: return "hotspot";
    case File::profiles: return "profiles";
    case File::ip: return "ip";
    case File::route_view: return "route-view";
    case File::route_binding: return "route-binding";
    default: return "preview";
    }
}

// Reserve room for named groups without writing a file we cannot read back.
inline constexpr std::size_t byte_limit(File name) {
    return name == File::ui || name == File::stats || name == File::adapters ||
           name == File::mihomo || name == File::hotspot || name == File::ip ||
           name == File::route_view ? 4096 : 256 * 1024;
}

inline fs::path path(File name) {
#ifdef __APPLE__
    auto base = mac_storage::root();
    if (base.empty()) return {};
    return base / (std::string(section_name(name)) + ".ini");
#else
    std::wstring base(32768, L'\0');
    const auto n = GetEnvironmentVariableW(L"LOCALAPPDATA", base.data(), static_cast<DWORD>(base.size()));
    if (!n || n >= base.size()) return {};
    base.resize(n);
    if (!fs::path(base).is_absolute()) return {};
    return fs::path(base) / L"FuckingClash" / (std::string(section_name(name)) + ".ini");
#endif
}

inline bool write(File file_name, const std::string& text) {
    const auto path = ini::path(file_name);
    if (path.empty() || text.empty() || text.size() >= byte_limit(file_name)) return false;
#ifdef __APPLE__
    if ((file_name == File::catalog || file_name == File::hooks || file_name == File::hotspot ||
         file_name == File::ip) && !mac_storage::compatible_protection()) return false;
    return mac_storage::write(path, text, true);
#else
    std::error_code ec;
    fs::create_directories(path.parent_path(), ec);
    if (ec) return false;

    // Use a sibling temporary file so a failed edit leaves the last good file intact.
    auto tmp = path;
    tmp += L".tmp." + std::to_wstring(GetCurrentProcessId());
    std::ofstream file(tmp, std::ios::binary | std::ios::trunc);
    if (!file) return false;
    file << text;
    file.close();
    if (file && MoveFileExW(tmp.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
        return true;
    fs::remove(tmp, ec);
    return false;
#endif
}

inline std::string_view trim(std::string_view s) {
    const auto start = s.find_first_not_of(" \t\r");
    if (start == s.npos) return {};
    return s.substr(start, s.find_last_not_of(" \t\r") - start + 1);
}

// Missing files use defaults. An invalid or unreadable file must survive GUI edits.
using Fields = std::map<std::string, std::string>;
inline std::optional<Fields> read(File name) {
    const auto file_path = path(name);
    if (file_path.empty()) return std::nullopt;
#ifdef __APPLE__
    std::string data;
    const auto result = mac_storage::read(file_path, data, byte_limit(name) - 1);
    if (result == mac_storage::Read::missing) return Fields{};
    if (result != mac_storage::Read::ok) return std::nullopt;
#else
    std::ifstream file(file_path, std::ios::binary);
    if (!file) {
        if (errno == ENOENT) return Fields{};
        return std::nullopt;
    }

    std::error_code ec;
    const auto size = fs::file_size(file_path, ec);
    if (ec || size >= byte_limit(name)) return std::nullopt;
    std::string data(static_cast<std::size_t>(size), '\0');
    if (!file.read(data.data(), static_cast<std::streamsize>(size)) ||
        file.peek() != std::ifstream::traits_type::eof() || file.bad()) return std::nullopt;
#endif
    std::string_view bytes(data);
    if (bytes.starts_with("\xEF\xBB\xBF")) bytes.remove_prefix(3);

    Fields fields;
    bool section = false;
    while (!bytes.empty()) {
        const auto end = bytes.find('\n');
        const auto line = trim(bytes.substr(0, end));
        bytes.remove_prefix(end == bytes.npos ? bytes.size() : end + 1);
        if (line.empty()) continue;
        if (!section) {
            if (line != std::string("[") + section_name(name) + "]") return std::nullopt;
            section = true;
            continue;
        }
        const auto eq = line.find('=');
        if (eq == line.npos) return std::nullopt;
        auto key = trim(line.substr(0, eq)), value = trim(line.substr(eq + 1));
        if (key.empty() || value.empty() || !fields.emplace(key, value).second) return std::nullopt;
    }
    if (fields.empty()) return std::nullopt;
    return fields;
}

} // namespace fc::ini
