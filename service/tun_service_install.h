// Included by the elevated helper inside its private namespace.
namespace setup {
using namespace fc::tun_service::install_detail;

// Give ordinary desktop users read/execute rights to the pinned core and
// traversal rights to its ancestors only. Never inherit those rights in home.
struct Access {
    SECURITY_ATTRIBUTES sa{sizeof(SECURITY_ATTRIBUTES), nullptr, FALSE};
    explicit Access(bool desktop) {
        const auto descriptor = desktop ?
            L"O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FRFX;;;BU)" :
            L"O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            descriptor, SDDL_REVISION_1, &sa.lpSecurityDescriptor, nullptr);
    }
    ~Access() { LocalFree(sa.lpSecurityDescriptor); }
    explicit operator bool() const { return sa.lpSecurityDescriptor != nullptr; }
};

bool trusted(HANDLE handle) {
    PSID owner = nullptr;
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (GetSecurityInfo(handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, &owner, nullptr,
                        nullptr, nullptr, &sd) != ERROR_SUCCESS) return false;
    const bool ok = owner && (IsWellKnownSid(owner, WinLocalSystemSid) ||
                              IsWellKnownSid(owner, WinBuiltinAdministratorsSid));
    LocalFree(sd);
    return ok;
}

struct DirectoryLocks {
    std::vector<File> pins;
    Access read{true}, private_access{false};

    bool directory(const std::wstring& path, Access* acl) {
        if (acl && !CreateDirectoryW(path.c_str(), &acl->sa) && GetLastError() != ERROR_ALREADY_EXISTS)
            return false;
        File file(CreateFileW(path.c_str(), FILE_TRAVERSE | FILE_READ_ATTRIBUTES |
                             (acl ? READ_CONTROL | WRITE_DAC : 0), FILE_SHARE_READ | FILE_SHARE_WRITE,
                             nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
        if (!file || !regular(file.h, true)) return false;
        // Refuse untrusted pre-created directories. Updating by handle avoids
        // following links or rewriting the ACLs of unrelated descendants.
        if (acl && (!trusted(file.h) || !SetKernelObjectSecurity(file.h,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, acl->sa.lpSecurityDescriptor))) return false;
        pins.push_back(std::move(file));
        return true;
    }

    bool acquire(const InstallPaths& p) {
        if (p.root.empty() || !read || !private_access) return false;
        const auto base = p.root.substr(0, p.root.rfind(L'\\'));
        for (auto i = base.find(L'\\', 3); i != base.npos; i = base.find(L'\\', i + 1)) {
            if (!directory(base.substr(0, i), nullptr)) return false;
        }
        if (!directory(base, &read) || !directory(p.root, &read)) return false;
        File lock(CreateFileW((p.root + L"\\.maintenance").c_str(), DELETE, 0, &private_access.sa, CREATE_NEW,
                              FILE_FLAG_DELETE_ON_CLOSE, nullptr));
        if (!lock) return false;
        pins.push_back(std::move(lock));
        return directory(p.core_dir, &read) && directory(p.home, &private_access);
    }
};

// A running core holds an open handle without FILE_SHARE_DELETE. Check again
// after UAC and staging, before sending any control request to the service.
bool reserve_for_stop(const std::wstring& path, bool image, std::vector<File>& held) {
    File file(CreateFileW(path.c_str(), READ_CONTROL | FILE_READ_ATTRIBUTES | (image ? DELETE : 0),
                          FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                          nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    if (!file) return GetLastError() == ERROR_FILE_NOT_FOUND;
    if (!regular(file.h, false) || !trusted(file.h)) return false;
    held.push_back(std::move(file));
    return true;
}

struct Service {
    const InstallPaths& paths;
    const std::wstring next;
    std::wstring previous;
    SC_HANDLE scm = nullptr, service = nullptr;
    bool was_running = false, changed = false;

    Service(const InstallPaths& p, std::wstring cmd = {}) : paths(p), next(std::move(cmd)) {}
    ~Service() {
        if (service) CloseServiceHandle(service);
        if (scm) CloseServiceHandle(scm);
    }

    bool open() {
        const bool removing = next.empty();
        scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT | (removing ? 0 : SC_MANAGER_CREATE_SERVICE));
        if (!scm) return false;
        service = OpenServiceW(scm, service_name, SERVICE_QUERY_CONFIG | SERVICE_STOP | SERVICE_QUERY_STATUS |
                               (removing ? DELETE : SERVICE_CHANGE_CONFIG | SERVICE_START));
        if (!service) return GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST;
        DWORD size = 0;
        QueryServiceConfigW(service, nullptr, 0, &size);
        if (!size || size > 65536) return false;
        std::vector<BYTE> storage(size);
        auto cfg = reinterpret_cast<QUERY_SERVICE_CONFIGW*>(storage.data());
        if (!QueryServiceConfigW(service, cfg, size, &size) || !cfg->lpBinaryPathName ||
            cfg->dwServiceType != SERVICE_WIN32_OWN_PROCESS || !cfg->lpServiceStartName ||
            _wcsicmp(cfg->lpServiceStartName, L"LocalSystem") != 0) return false;
        previous = cfg->lpBinaryPathName;
        // Only upgrade this application's original unpinned service or a
        // digest-pinned one. Do not replace unrelated SCM registrations.
        const auto legacy = legacy_command(paths);
        return previous == legacy ||
            (previous.size() == legacy.size() + 65 && previous.starts_with(legacy + L" ") &&
             previous.find_first_not_of(L"0123456789abcdef", legacy.size() + 1) == previous.npos);
    }

    bool wait(DWORD desired) const {
        SERVICE_STATUS status{};
        for (int retry = 0; retry < 80; ++retry) {
            if (!QueryServiceStatus(service, &status)) return false;
            if (status.dwCurrentState == desired) return true;
            if (desired == SERVICE_RUNNING && status.dwCurrentState == SERVICE_STOPPED) return false;
            Sleep(100);
        }
        return false;
    }

    bool stop() const {
        SERVICE_STATUS_PROCESS current{};
        DWORD used = 0;
        if (!QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO, reinterpret_cast<BYTE*>(&current),
                                  sizeof(current), &used)) return false;
        if (current.dwCurrentState == SERVICE_STOPPED) return true;
        // The service reports STOPPED shortly before exiting. Wait for the
        // actual process too, or its mapped image can still block a rename.
        File process(current.dwProcessId ? OpenProcess(SYNCHRONIZE, FALSE, current.dwProcessId) : nullptr);
        if (current.dwCurrentState == SERVICE_RUNNING && !process) return false;
        SERVICE_STATUS status{};
        if (current.dwCurrentState != SERVICE_STOP_PENDING &&
            !ControlService(service, SERVICE_CONTROL_STOP, &status) &&
            GetLastError() != ERROR_SERVICE_NOT_ACTIVE) return false;
        return wait(SERVICE_STOPPED) && (!process || WaitForSingleObject(process.h, 2500) == WAIT_OBJECT_0);
    }
    bool start() const {
        return (StartServiceW(service, 0, nullptr) || GetLastError() == ERROR_SERVICE_ALREADY_RUNNING) &&
               wait(SERVICE_RUNNING);
    }
    bool configure(const std::wstring& cmd) const {
        return ChangeServiceConfigW(service, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE,
            cmd.c_str(), nullptr, nullptr, nullptr, nullptr, nullptr, nullptr) != FALSE;
    }

    bool stop_previous() {
        // Keep DELETE access until the old service exits. A concurrent
        // launch cannot acquire its deny-delete image pin in this window,
        // including on the v1 service which lacks a session-aware handler.
        std::vector<File> held;
        if (!reserve_for_stop(paths.core, true, held) || !reserve_for_stop(paths.exe, false, held)) return false;
        if (!service) return true;
        SERVICE_STATUS status{};
        if (!QueryServiceStatus(service, &status)) return false;
        if (status.dwCurrentState == SERVICE_STOPPED) return true;
        was_running = status.dwCurrentState == SERVICE_RUNNING;
        return was_running && stop();
    }
    int start_replacement() {
        if (service) {
            if (!configure(next)) return 7;
        } else {
            service = CreateServiceW(scm, service_name, service_title, SERVICE_START | SERVICE_STOP |
                SERVICE_QUERY_STATUS | DELETE, SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START,
                SERVICE_ERROR_NORMAL, next.c_str(), nullptr, nullptr, nullptr, L"LocalSystem", nullptr);
            if (!service) return 7;
        }
        changed = true;
        return start() ? 0 : 8;
    }
    bool stop_replacement() const { return !changed || stop(); }
    bool restore() const {
        if (changed && previous.empty()) return DeleteService(service) != FALSE;
        if (changed && !configure(previous)) return false;
        return !was_running || start();
    }
};
} // namespace setup

int install_service(const std::wstring& core_source, const std::string& expected_sha256) {
    using namespace fc::tun_service::install_detail;
    const auto paths = install_paths();
    const auto cmd = command(paths, expected_sha256);
    if (cmd.empty()) return 2;
    auto source = pin(core_source, expected_sha256);
    if (!source.ok()) return 2;
    setup::DirectoryLocks dirs;
    if (!dirs.acquire(paths)) return 3;
    setup::Service service(paths, cmd);
    if (!service.open()) return 4;
    GUID guid{};
    wchar_t id[40]{};
    if (FAILED(CoCreateGuid(&guid)) || !StringFromGUID2(guid, id, 40)) return 6;
    Replacement helper(paths.exe, id), image(paths.core, id);
    if (!helper.stage(module_path(), &dirs.private_access.sa) ||
        !image.stage(core_source, &dirs.read.sa)) return 6;
    return activate(helper, image, expected_sha256, service);
}

int uninstall_service() {
    const auto paths = install_paths();
    if (paths.root.empty()) return 2;
    setup::Service service(paths);
    if (!service.open()) return 3;
    if (!service.service) return 0;
    {
        setup::DirectoryLocks dirs;
        if (!dirs.acquire(paths) || !service.stop_previous() || !DeleteService(service.service)) return 4;
        DeleteFileW(paths.exe.c_str());
        DeleteFileW(paths.core.c_str());
    }
    RemoveDirectoryW(paths.core_dir.c_str());
    RemoveDirectoryW(paths.home.c_str());
    RemoveDirectoryW(paths.root.c_str());
    RemoveDirectoryW(paths.root.substr(0, paths.root.rfind(L'\\')).c_str());
    return 0;
}
