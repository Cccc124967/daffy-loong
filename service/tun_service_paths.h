#pragma once

#include <windows.h>
#include <shlobj.h>
#include <string>
#include "../core/src/paths.h"

namespace fc::tun_service {

struct InstallPaths {
    std::wstring root, exe, core_dir, core, home;
};

// SCM and the interactive client must agree on the machine-wide location
// regardless of the environment of the process starting the installer.
inline InstallPaths install_paths() {
    PWSTR location = nullptr;
    if (FAILED(SHGetKnownFolderPath(FOLDERID_ProgramData, KF_FLAG_DONT_VERIFY, nullptr, &location)))
        return {};
    const std::wstring base(location);
    CoTaskMemFree(location);
    if (!core::valid_path(base, true)) return {};
    InstallPaths p;
    p.root = base + L"\\FuckingClash\\TunService";
    p.exe = p.root + L"\\FuckingClashTunService.exe";
    p.core_dir = p.root + L"\\core";
    p.core = p.core_dir + L"\\mihomo.exe";
    p.home = p.root + L"\\home";
    return p;
}

} // namespace fc::tun_service
