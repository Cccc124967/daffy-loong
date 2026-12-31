#include "desktop_hooks.h"
#include "hook_settings.h"
#include "i18n.h"
#include "mac_storage.h"
#include "platform_text.h"
#import <AppKit/AppKit.h>
#import <Network/Network.h>
#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>
#include <libproc.h>
#include <optional>
#include <strings.h>
#include <unistd.h>

namespace fc {
namespace {
std::optional<bool> path_online;
nw_path_monitor_t monitor = nullptr;
unsigned generation = 0;

NSString* native(const std::string& value) { return [NSString stringWithUTF8String:value.c_str()]; }

namespace fs = std::filesystem;
bool local_path(const fs::path& path, bool directory) {
    if (!path.is_absolute() || path.lexically_normal() != path) return false;
    struct stat st{};
    fs::path current = path.root_path();
    for (const auto& part : path.relative_path()) {
        current /= part;
        if (::lstat(current.c_str(), &st) || S_ISLNK(st.st_mode)) return false;
    }
    struct statfs volume{};
    return (directory ? S_ISDIR(st.st_mode) : S_ISREG(st.st_mode)) &&
           !::statfs(path.c_str(), &volume) && (volume.f_flags & MNT_LOCAL);
}

std::string validate_app(const fs::path& app) {
    // Read the current plist instead of trusting NSBundle's cached metadata.
    // This never loads bundle code. Re-check links within the package, too.
    const auto plist = app / "Contents/Info.plist";
    std::string bytes;
    if (!local_path(plist, false) ||
        mac_storage::read(plist, bytes, 4 * 1024 * 1024, false) != mac_storage::Read::ok)
        return tr("settings.hook.read");
    NSData* data = [NSData dataWithBytes:bytes.data() length:bytes.size()];
    NSDictionary* info = [NSPropertyListSerialization propertyListWithData:data
        options:NSPropertyListImmutable format:nullptr error:nullptr];
    if (![info isKindOfClass:NSDictionary.class] || ![info[@"CFBundlePackageType"] isEqual:@"APPL"])
        return tr("settings.hook.types");
    NSString* identifier = info[@"CFBundleIdentifier"];
    if ([identifier isEqual:@"org.daffy-loong.desktop"] ||
        [identifier isEqual:NSBundle.mainBundle.bundleIdentifier]) return tr("settings.hook.self");
    NSString* name = info[@"CFBundleExecutable"];
    if (![name isKindOfClass:NSString.class] || !name.length || [name containsString:@"/"] ||
        [name isEqual:@"."] || [name isEqual:@".."] ||
        [name rangeOfCharacterFromSet:NSCharacterSet.controlCharacterSet].location != NSNotFound ||
        !name.fileSystemRepresentation) return tr("settings.hook.badName");
    const auto exe = app / "Contents/MacOS" / name.fileSystemRepresentation;
    if (!local_path(exe, false) || ::access(exe.c_str(), X_OK)) return tr("settings.hook.local");
    char self[PROC_PIDPATHINFO_MAXSIZE]{};
    if (proc_pidpath(getpid(), self, sizeof self) <= 0) return tr("settings.hook.read");
    std::error_code ec;
    if (fs::equivalent(self, exe, ec)) return tr("settings.hook.self");
    return ec ? tr("settings.hook.read") : std::string{};
}
} // namespace

std::string hook_detail::make_command(const std::string& path, Command& command) {
    @autoreleasepool {
        if (!platform_text::utf8(path)) return tr("settings.hook.local");
        for (unsigned char c : path) if (c < 32) return tr("settings.hook.badName");
        const fs::path file(path);
        const auto ext = file.extension();
        const bool app = !strcasecmp(ext.c_str(), ".app");
        if (!local_path(file, app)) return tr("settings.hook.local");
        if (access(path.c_str(), R_OK)) return tr("settings.hook.read");
        if (app) {
            if (auto issue = validate_app(file); !issue.empty()) return issue;
            command = {path, {}, file.parent_path().native(), true};
            return {};
        }
        const bool python = !strcasecmp(ext.c_str(), ".py");
        if (!python && strcasecmp(ext.c_str(), ".sh")) return tr("settings.hook.types");
        const char* program = python ? "/usr/bin/python3" : "/bin/sh";
        if (access(program, X_OK)) return tr(python ? "settings.hook.python" : "settings.hook.interpreter");
        command = {program, path, file.parent_path().native()};
        return {};
    }
}

std::string browse_hook(HookFile& draft) try {
    NSOpenPanel* panel = [NSOpenPanel openPanel];
    panel.title = native(tr("settings.hook.trusted"));
    panel.canChooseFiles = YES;
    panel.canChooseDirectories = NO;
    panel.treatsFilePackagesAsDirectories = NO;
    panel.allowedContentTypes = @[[UTType typeWithFilenameExtension:@"py"],
                                  [UTType typeWithFilenameExtension:@"sh"], UTTypeApplicationBundle];
    panel.allowsMultipleSelection = NO;
    panel.resolvesAliases = NO;
    if ([panel runModal] != NSModalResponseOK) return {};
    const auto name = panel.URL.fileSystemRepresentation;
    if (!name) return tr("settings.hook.read");
    HookFile selected{name, false};
    auto error = validate_hook_file(selected);
    if (error.empty() && draft.path != selected.path) draft = std::move(selected);
    return error;
} catch (...) { return tr("settings.hook.read"); }

bool hook_detail::start_process(Command command) {
    if (geteuid() == 0 || geteuid() != getuid() || getegid() != getgid()) return false;
    // Let Launch Services enforce the native application launch policy.
    // Do not bypass it by executing a binary inside Contents/MacOS directly.
    if (command.app_bundle) {
        NSURL* app = [NSURL fileURLWithPath:native(command.program) isDirectory:YES];
        return [NSWorkspace.sharedWorkspace openURL:app];
    }
    // Pass the entire local path as one argument to the fixed interpreter.
    NSTask* task = [NSTask new];
    task.executableURL = [NSURL fileURLWithPath:native(command.program)];
    task.arguments = @[native(command.script)];
    task.currentDirectoryURL = [NSURL fileURLWithPath:native(command.directory) isDirectory:YES];
    task.standardInput = NSFileHandle.fileHandleWithNullDevice;
    task.standardOutput = NSFileHandle.fileHandleWithNullDevice;
    task.standardError = NSFileHandle.fileHandleWithNullDevice;
    return [task launchAndReturnError:nullptr];
}

namespace hook_detail {
// Only cache a path observation here. The common desktop watcher combines
// it with the current session and is the sole source of hook dispatch.
std::optional<bool> path_status() noexcept { return path_online; }

void monitor_path(bool enabled) noexcept {
    const auto revision = ++generation;
    if (monitor) nw_path_monitor_cancel(monitor);
    monitor = nullptr;
    path_online.reset();
    if (!enabled) return;
    monitor = nw_path_monitor_create();
    if (!monitor) return;
    nw_path_monitor_set_queue(monitor, dispatch_get_main_queue());
    nw_path_monitor_set_update_handler(monitor, ^(nw_path_t path) {
        if (revision != generation) return;
        const auto status = nw_path_get_status(path);
        if (status == nw_path_status_satisfied) path_online = true;
        else if (status == nw_path_status_unsatisfied) path_online = false;
        else path_online.reset();
    });
    nw_path_monitor_start(monitor);
}
} // namespace hook_detail
} // namespace fc
