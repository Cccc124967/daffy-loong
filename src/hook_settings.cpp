#include "hook_settings.h"
#include "i18n.h"
#include "local_ini.h"
#include "protected_value.h"

#ifndef __APPLE__
#include <shlobj.h>
#include <wrl/client.h>
#endif
#include <memory>

namespace fc {
namespace {
namespace fs = std::filesystem;
#ifdef __APPLE__
using hook_detail::make_command;
using hook_detail::start_process;
#else
using Microsoft::WRL::ComPtr;
#endif
using hook_detail::Command;
constexpr auto settings_file = ini::File::hooks;
constexpr std::string_view marker = "fc-hooks-v1\n";
constexpr std::string_view route_marker = "fc-hooks-v2\nprobe-route=1\n";
constexpr const char* names[] = {"settings.hook.start", "settings.hook.proxy", "settings.hook.disconnect", "settings.hook.exit"};

#ifndef __APPLE__
// Reject network paths, device names, alternate streams and redirections to
// other volumes. Check the complete chain again immediately before launching.
bool local_file(const fs::path& file) {
    const auto& s = file.native();
    if (s.size() < 4 || s.size() >= MAX_PATH || s[1] != L':' || s[2] != L'\\' ||
        !((s[0] >= L'A' && s[0] <= L'Z') || (s[0] >= L'a' && s[0] <= L'z')) ||
        s.find_first_of(L":\"/<>|?*", 2) != s.npos || s != file.lexically_normal().native() ||
        GetDriveTypeW(file.root_path().c_str()) != DRIVE_FIXED) return false;
    for (const auto ch : s) if (ch < 32) return false;
    fs::path current = file.root_path();
    for (const auto& part : file.relative_path()) {
        current /= part;
        const auto flags = GetFileAttributesW(current.c_str());
        if (flags == INVALID_FILE_ATTRIBUTES || (flags & FILE_ATTRIBUTE_REPARSE_POINT) ||
            (current == file && (flags & FILE_ATTRIBUTE_DIRECTORY))) return false;
    }
    return true;
}

fs::path python_path() {
    // Never search the selected script's directory or the current directory
    // implicitly. Skip WindowsApps aliases and links as well as relative PATHs.
    std::wstring paths(32768, L'\0');
    const auto size = GetEnvironmentVariableW(L"PATH", paths.data(), DWORD(paths.size()));
    if (!size || size >= paths.size()) return {};
    paths.resize(size);
    std::wstring_view rest(paths);
    while (!rest.empty()) {
        const auto end = rest.find(L';');
        const auto folder = rest.substr(0, end);
        rest.remove_prefix(end == rest.npos ? rest.size() : end + 1);
        auto exe = fs::path(folder) / L"python.exe";
        if (local_file(exe)) return exe;
    }
    return {};
}

std::wstring quoted_path(const fs::path& path) {
    return L"\"" + path.native() + L"\"";
}

// Native programs and interpreters are passed by absolute application name.
// Only batch files use cmd. Disable AutoRun and delayed expansion, and refuse
// percent expansion even within quoted filenames.
std::string make_command(const std::string& path, Command& command) {
    const fs::path file(std::u8string(path.begin(), path.end()));
    if (!local_file(file)) return tr("settings.hook.local");
    const auto ext = file.extension().wstring();
    fs::path program;
    std::wstring args;
    if (!_wcsicmp(ext.c_str(), L".exe")) {
        program = file;
    } else if (!_wcsicmp(ext.c_str(), L".py")) {
        program = python_path();
        if (program.empty()) return tr("settings.hook.python");
        args = L" " + quoted_path(file);
    } else {
        wchar_t system[MAX_PATH]{};
        const auto length = GetSystemDirectoryW(system, MAX_PATH);
        if (!length || length >= MAX_PATH) return tr("settings.hook.system");
        if (!_wcsicmp(ext.c_str(), L".ps1")) {
            program = fs::path(system) / L"WindowsPowerShell\\v1.0\\powershell.exe";
            args = L" -NoProfile -NonInteractive -File " + quoted_path(file);
        } else if (!_wcsicmp(ext.c_str(), L".bat")) {
            if (path.find('%') != path.npos) return tr("settings.hook.batch");
            program = fs::path(system) / L"cmd.exe";
            args = L" /d /v:off /s /c \"" + quoted_path(file) + L"\"";
        } else return tr("settings.hook.types");
        if (!local_file(program)) return tr("settings.hook.interpreter");
    }
    // Compare file identities so a different spelling or hard link to this
    // process cannot turn a startup hook into a recursive launch.
    std::wstring self(32768, L'\0');
    const auto length = GetModuleFileNameW(nullptr, self.data(), DWORD(self.size()));
    if (!length || length >= self.size()) return tr("settings.hook.read");
    self.resize(length);
    std::error_code ec;
    if (fs::equivalent(self, program, ec)) return tr("settings.hook.self");
    if (ec) return tr("settings.hook.read");
    command = {program.native(), quoted_path(program) + args, file.parent_path().native()};
    return {};
}

bool start_process(Command command) {
    // Never pass elevated privileges from an admin session to user hooks.
    if (IsUserAnAdmin()) return false;
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION process{};
    if (!CreateProcessW(command.program.c_str(), command.command_line.data(), nullptr, nullptr, FALSE,
                        CREATE_NO_WINDOW, nullptr, command.directory.c_str(), &startup, &process)) return false;
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
    return true;
}
#endif
} // namespace

std::string validate_hook_file(const HookFile& file) try {
    if (file.path.empty()) return tr("settings.hook.chooseFirst");
    Command command;
    return make_command(file.path, command);
} catch (...) { return tr("settings.hook.read"); }

HookConfig load_hooks() noexcept {
    const HookConfig invalid{{}, false};
    try {
        auto fields = ini::read(settings_file);
        if (!fields) return invalid;
        if (fields->empty()) return {};
        if (fields->size() != 1 || !fields->contains("bindings")) return invalid;
        const auto data = protected_value::unprotect(fields->at("bindings"));
        std::string_view rest(data);
        HookConfig config;
        config.probe_route = rest.starts_with(route_marker);
        if (!config.probe_route && !rest.starts_with(marker)) return invalid;
        rest.remove_prefix(config.probe_route ? route_marker.size() : marker.size());
        for (auto& item : config.items) {
            const auto end = rest.find('\n');
            if (!end || end == rest.npos || (rest.front() != '0' && rest.front() != '1')) return invalid;
            item = {std::string(rest.substr(1, end - 1)), rest.front() == '1'};
            if (item.enabled && item.path.empty()) return invalid;
            rest.remove_prefix(end + 1);
        }
        if (config.probe_route && !config.items[int(HookEvent::disconnected)].enabled) return invalid;
        return rest.empty() ? config : invalid;
    } catch (...) { return invalid; }
}

std::string save_hooks(const HookConfig& draft) try {
    if (!draft.readable || !load_hooks().readable) return tr("settings.hook.unreadable");
    // Keep existing records compatible when the user hasn't opted into
    // background requests. The choice belongs to the same protected payload.
    const bool probe = draft.probe_route && draft.items[int(HookEvent::disconnected)].enabled;
    std::string data(probe ? route_marker : marker);
    for (std::size_t i = 0; i < draft.items.size(); ++i) {
        const auto& item = draft.items[i];
        if (item.enabled) {
            const auto error = validate_hook_file(item);
            if (!error.empty()) return tr(names[i]) + " · " + error;
        }
        if (item.path.find_first_of("\r\n\0", 0, 3) != item.path.npos) return tr("settings.hook.badName");
        data += item.enabled ? '1' : '0';
        data += item.path + '\n';
    }
    // Protect all four paths and enable bits as one user-scoped record.
    const auto encoded = protected_value::protect(data, L"FuckingClash hooks");
    if (encoded.empty() || !ini::write(settings_file, "[hooks]\nbindings=" + encoded + "\n"))
        return tr("settings.hook.write");
    return {};
} catch (...) { return tr("settings.hook.saveFailed"); }

#ifndef __APPLE__
std::string browse_hook(HookFile& draft) try {
    const auto failed = tr("settings.hook.dialog");
    if (FAILED(CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED))) return failed;
    struct Cleanup { ~Cleanup() { CoUninitialize(); } } cleanup;
    ComPtr<IFileOpenDialog> dialog;
    const auto type = trw("settings.hook.files");
    const COMDLG_FILTERSPEC filter{type.c_str(), L"*.py;*.bat;*.ps1;*.exe"};
    if (FAILED(CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&dialog))) ||
        FAILED(dialog->SetFileTypes(1, &filter)) ||
        FAILED(dialog->SetOptions(FOS_FILEMUSTEXIST | FOS_PATHMUSTEXIST | FOS_FORCEFILESYSTEM |
                                  FOS_NOCHANGEDIR | FOS_DONTADDTORECENT | FOS_NODEREFERENCELINKS))) return failed;
    dialog->SetTitle(trw("settings.hook.trusted").c_str());
    const auto result = dialog->Show(GetActiveWindow());
    if (result == HRESULT_FROM_WIN32(ERROR_CANCELLED)) return {};
    ComPtr<IShellItem> file;
    PWSTR name = nullptr;
    if (FAILED(result) || FAILED(dialog->GetResult(&file)) ||
        FAILED(file->GetDisplayName(SIGDN_FILESYSPATH, &name))) return tr("settings.hook.read");
    std::unique_ptr<wchar_t, decltype(&CoTaskMemFree)> release(name, CoTaskMemFree);
    const auto text = fs::path(name).u8string();
    HookFile selected{std::string(text.begin(), text.end()), false};
    auto error = validate_hook_file(selected);
    if (error.empty() && draft.path != selected.path) draft = std::move(selected);
    return error;
} catch (...) { return tr("settings.hook.read"); }
#endif

bool hook_detail::dispatch(const HookFile& file, bool (*start)(Command)) noexcept try {
    Command command;
    return start && !file.path.empty() && make_command(file.path, command).empty() &&
           start(std::move(command));
} catch (...) { return false; }

bool hook_detail::dispatch(HookEvent event, bool (*start)(Command)) noexcept try {
    const auto config = load_hooks();
    const auto index = static_cast<std::size_t>(event);
    if (!config.readable || index >= config.items.size() || !start) return false;
    const auto& item = config.items[index];
    return !item.enabled || dispatch(item, start);
} catch (...) { return false; }

bool run_hook_file(const HookFile& file) noexcept {
    return hook_detail::dispatch(file, start_process);
}

bool trigger_hook(HookEvent event) noexcept {
    return hook_detail::dispatch(event, start_process);
}
} // namespace fc
