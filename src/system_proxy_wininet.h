#pragma once

#include "system_proxy.h"
#include <wininet.h>

namespace fc::proxy_detail {
// Only current-user default LAN settings. A function table lets the offline
// tests exercise the WinINet structures without linking the system setter.
struct LanOptions {
    decltype(&InternetQueryOptionW) get;
    decltype(&InternetSetOptionW) set;

    std::optional<Settings> read() const { return query(INTERNET_PER_CONN_FLAGS_UI); }
    bool write(const Settings& value) const {
        // Never change the PAC URL. Only the three fields managed here
        // are written, together in one per-connection call.
        INTERNET_PER_CONN_OPTIONW fields[3]{};
        fields[0].dwOption = INTERNET_PER_CONN_FLAGS;
        fields[0].Value.dwValue = value.flags;
        fields[1].dwOption = INTERNET_PER_CONN_PROXY_SERVER;
        fields[1].Value.pszValue = const_cast<wchar_t*>(value.server.c_str());
        fields[2].dwOption = INTERNET_PER_CONN_PROXY_BYPASS;
        fields[2].Value.pszValue = const_cast<wchar_t*>(value.bypass.c_str());
        INTERNET_PER_CONN_OPTION_LISTW list{sizeof(list), nullptr, 3, 0, fields};
        const auto ok = set(nullptr, INTERNET_OPTION_PER_CONNECTION_OPTION, &list, sizeof(list));
        const auto changed = set(nullptr, INTERNET_OPTION_SETTINGS_CHANGED, nullptr, 0);
        const auto refreshed = set(nullptr, INTERNET_OPTION_REFRESH, nullptr, 0);
        return ok && changed && refreshed;
    }
private:
    std::optional<Settings> query(DWORD flags) const {
        struct Query {
            INTERNET_PER_CONN_OPTIONW fields[4]{};
            ~Query() {
                for (int i = 1; i < 4; ++i) GlobalFree(fields[i].Value.pszValue);
            }
            const wchar_t* text(int i) const {
                return fields[i].Value.pszValue ? fields[i].Value.pszValue : L"";
            }
        } data;
        auto& fields = data.fields;
        fields[0].dwOption = flags;
        fields[1].dwOption = INTERNET_PER_CONN_PROXY_SERVER;
        fields[2].dwOption = INTERNET_PER_CONN_PROXY_BYPASS;
        fields[3].dwOption = INTERNET_PER_CONN_AUTOCONFIG_URL;
        INTERNET_PER_CONN_OPTION_LISTW list{sizeof(list), nullptr, 4, 0, fields};
        DWORD bytes = sizeof(list);
        if (!get(nullptr, INTERNET_OPTION_PER_CONNECTION_OPTION, &list, &bytes)) {
            // Some older WinINet versions don't support FLAGS_UI. Inspect the
            // error before releasing any strings allocated by the failed query.
            if (flags == INTERNET_PER_CONN_FLAGS_UI && GetLastError() == ERROR_INVALID_PARAMETER)
                return query(INTERNET_PER_CONN_FLAGS);
            return {};
        }
        return Settings{fields[0].Value.dwValue, data.text(1), data.text(2), data.text(3)};
    }
};
} // namespace fc::proxy_detail
