#include "autostart.h"

#include <windows.h>
#include <array>

namespace fc {
namespace {
using Error = AutostartError;
using autostart_detail::Entry;
constexpr wchar_t run_key[] = L"Software\\Microsoft\\Windows\\CurrentVersion\\Run";
constexpr wchar_t approval_key[] = L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run";
constexpr wchar_t entry_name[] = L"FuckingClash";
constexpr size_t max_command = 260;

struct Key {
    HKEY value = nullptr;
    ~Key() { if (value) RegCloseKey(value); }
};

bool missing(LSTATUS result) { return result == ERROR_FILE_NOT_FOUND || result == ERROR_PATH_NOT_FOUND; }
Error failure(LSTATUS result) { return result == ERROR_ACCESS_DENIED ? Error::denied : Error::failed; }

// Windows owns StartupApproved. Never remove or edit that decision, even
// when a previous installation left a disabled entry but no Run value.
Error approval() {
    std::array<DWORD, 3> data{};
    DWORD type = 0, size = sizeof data;
    const auto result = RegGetValueW(HKEY_CURRENT_USER, approval_key, entry_name,
                                     RRF_RT_ANY | RRF_NOEXPAND, &type, data.data(), &size);
    if (missing(result)) return Error::none;
    if (result == ERROR_MORE_DATA) return Error::disabled;
    if (result != ERROR_SUCCESS) return failure(result);
    if (type != REG_BINARY || size != sizeof data) return Error::disabled;
    // Only recognize known enabled states. Leave all other formats alone.
    return data[0] == 2 || data[0] == 6 ? Error::none : Error::disabled;
}

Entry inspect(HKEY key) {
    if (auto error = approval(); error != Error::none) return {{}, error};
    if (!key) return {};
    std::array<wchar_t, max_command + 1> value{};
    DWORD type = 0, bytes = sizeof value;
    const auto result = RegQueryValueExW(key, entry_name, nullptr, &type,
                                         reinterpret_cast<BYTE*>(value.data()), &bytes);
    if (missing(result)) return {};
    if (result == ERROR_MORE_DATA) return {{}, Error::conflict};
    if (result != ERROR_SUCCESS) return {{}, failure(result)};
    if (type != REG_SZ || bytes < sizeof(wchar_t) || bytes % sizeof(wchar_t) ||
        value[bytes / sizeof(wchar_t) - 1] != 0) return {{}, Error::conflict};
    // Preserve embedded NULs so a foreign command cannot match by prefix.
    return {std::wstring(value.data(), bytes / sizeof(wchar_t) - 1)};
}

AutostartState classify(const Entry& entry, const std::wstring& expected) {
    if (entry.error != Error::none) return {false, entry.error};
    if (!entry.command) return {};
    if (*entry.command != expected) return {false, Error::conflict};
    return {true};
}

struct WindowsStore final : autostart_detail::Store {
    Entry read() override {
        Key key;
        const auto result = RegOpenKeyExW(HKEY_CURRENT_USER, run_key, 0, KEY_QUERY_VALUE, &key.value);
        if (missing(result)) return inspect(nullptr);
        if (result != ERROR_SUCCESS) return {{}, failure(result)};
        return inspect(key.value);
    }

    Error change(const std::wstring& command, bool enable) override {
        Key key;
        constexpr REGSAM access = KEY_QUERY_VALUE | KEY_SET_VALUE;
        auto result = RegOpenKeyExW(HKEY_CURRENT_USER, run_key, 0, access, &key.value);
        if (missing(result)) {
            if (!enable) return Error::none;
            result = RegCreateKeyExW(HKEY_CURRENT_USER, run_key, 0, nullptr, 0, access,
                                     nullptr, &key.value, nullptr);
        }
        if (result != ERROR_SUCCESS) return failure(result);
        // Recheck ownership on the write handle immediately before changing
        // the single named value. An old path or extra argument is foreign.
        const auto fresh = classify(inspect(key.value), command);
        if (fresh.error != Error::none || fresh.enabled == enable) return fresh.error;
        result = enable ? RegSetValueExW(key.value, entry_name, 0, REG_SZ,
                                         reinterpret_cast<const BYTE*>(command.c_str()),
                                         DWORD((command.size() + 1) * sizeof(wchar_t)))
                        : RegDeleteValueW(key.value, entry_name);
        return result == ERROR_SUCCESS ? Error::none : failure(result);
    }
};

AutostartState current(std::optional<bool> request) noexcept try {
    std::array<wchar_t, max_command + 1> path{};
    const DWORD length = GetModuleFileNameW(nullptr, path.data(), DWORD(path.size()));
    if (!length || length >= path.size()) return {false, Error::invalid_path};
    WindowsStore store;
    return autostart_detail::apply(store, {path.data(), length}, request);
} catch (...) {
    return {false, Error::failed};
}
} // namespace

AutostartState autostart_detail::apply(Store& store, std::wstring_view executable, std::optional<bool> request) {
    if (executable.size() < 4 || executable.size() > max_command - 2 ||
        executable.substr(1, 2) != L":\\" || executable.find_first_of(L"\"\r\n") != executable.npos ||
        executable.find(L'\0') != executable.npos) return {false, Error::invalid_path};
    const auto command = L"\"" + std::wstring(executable) + L"\"";
    const auto before = classify(store.read(), command);
    if (!request || before.error != Error::none || before.enabled == *request) return before;
    const auto result = store.change(command, *request);
    auto after = classify(store.read(), command);
    if (after.error == Error::none && after.enabled != *request)
        after.error = result == Error::none ? Error::failed : result;
    return after;
}

AutostartState read_autostart() noexcept { return current(std::nullopt); }
AutostartState set_autostart(bool enabled) noexcept { return current(enabled); }
} // namespace fc
