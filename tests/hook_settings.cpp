#include "hook_settings.h"
#include "desktop_hooks.h"
#include "i18n.h"
#include "local_ini.h"
#include "protected_value.h"
#include <iostream>
#include <stdexcept>

using namespace fc;
namespace fs = std::filesystem;

#define CHECK(...) do { if (!(__VA_ARGS__)) throw std::runtime_error( \
    "hook_settings.cpp " + std::to_string(__LINE__) + ": " #__VA_ARGS__); } while (false)

namespace {
hook_detail::Command seen;
int calls = 0;
bool intercept(hook_detail::Command request) {
    ++calls;
    seen = std::move(request);
    return true;
}

std::string utf8(const fs::path& file) {
    const auto path = file.u8string();
    return {path.begin(), path.end()};
}

void check_one_off(const fs::path& file) {
    const auto previous = ini::read(ini::File::hooks);
    const int before = calls;
    HookFile task{utf8(file), false};
    CHECK(validate_hook_file(task).empty());
    CHECK(hook_detail::dispatch(task, intercept) && calls == before + 1);
    task.enabled = true;
    CHECK(validate_hook_file(task).empty());
    CHECK(hook_detail::dispatch(task, intercept) && calls == before + 2);
    CHECK(!hook_detail::dispatch(task, nullptr));
    CHECK(!hook_detail::dispatch(task, [](hook_detail::Command) { return false; }));
    CHECK(!hook_detail::dispatch(task, [](hook_detail::Command) -> bool { throw 1; }));
    CHECK(validate_hook_file({}) == tr("settings.hook.chooseFirst"));
    CHECK(!hook_detail::dispatch(HookFile{}, intercept));
    CHECK(ini::read(ini::File::hooks) == previous);
    // Validate again after the timer has been armed and the file deleted.
    CHECK(fs::remove(file));
    CHECK(!validate_hook_file(task).empty());
    CHECK(!hook_detail::dispatch(task, intercept) && calls == before + 2);
}
}

// Standalone test process. No real interpreter, script or executable is run.
int main() try {
    ProxyHookState proxy;
    CHECK(!proxy.disconnected(true) && !proxy.disconnected(false));
    CHECK(proxy.set_enabled(true) && !proxy.set_enabled(true));
    CHECK(!proxy.disconnected(false)); // Already offline when enabled
    CHECK(!proxy.disconnected(true) && proxy.disconnected(false));
    CHECK(!proxy.disconnected(false)); // Once per loss
    CHECK(!proxy.disconnected(true) && proxy.disconnected(false));
    CHECK(!proxy.disconnected(true) && !proxy.set_enabled(false));
    CHECK(!proxy.disconnected(false)); // An intentional stop is not a loss
#ifdef __APPLE__
    auto temp = (fs::canonical(fs::temp_directory_path()) / "fc-hook.XXXXXX").string();
    CHECK(::mkdtemp(temp.data()));
    const fs::path root(temp);
#else
    const auto root = fs::temp_directory_path() /
        (L"fc-hook 测试 " + std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64()));
    CHECK(fs::create_directory(root));
#endif
    struct Cleanup {
        fs::path root;
        ~Cleanup() {
            std::error_code ec;
            fs::remove_all(root, ec);
        }
    } cleanup{root};
#ifdef __APPLE__
    CHECK(::setenv("DAFFY_LOONG_DATA_DIR", root.c_str(), 1) == 0);
    const auto script = root / "测试 & 字符.sh";
    CHECK(std::ofstream(script).good());
    check_one_off(script);
    CHECK(!seen.app_bundle && seen.program == "/bin/sh" && seen.script == script.native());
    const auto app = root / "测试 程序.app";
    const auto directory = app / "Contents/MacOS";
    const auto exe = directory / "Example";
    CHECK(fs::create_directories(directory));
    HookFile task{utf8(app), false};
    CHECK(!validate_hook_file(task).empty());
    const auto plist = [&](std::string_view name, std::string_view identifier = "org.example.fixture") {
        std::ofstream out(app / "Contents/Info.plist");
        out << "<?xml version=\"1.0\"?><plist version=\"1.0\"><dict>"
               "<key>CFBundlePackageType</key><string>APPL</string>"
               "<key>CFBundleIdentifier</key><string>" << identifier << "</string>"
               "<key>CFBundleExecutable</key><string>" << name << "</string></dict></plist>";
        out.close();
        CHECK(out.good());
    };
    plist("Example");
    CHECK(!validate_hook_file(task).empty());
    CHECK(std::ofstream(exe).good());
    fs::permissions(exe, fs::perms::owner_all);
    if (const auto error = validate_hook_file(task); !error.empty())
        throw std::runtime_error("Valid test application rejected: " + error);
    CHECK(hook_detail::dispatch(task, intercept) && calls == 3);
    CHECK(seen.app_bundle && seen.program == app.native() && seen.script.empty());
    plist("Example", "org.daffy-loong.desktop");
    CHECK(validate_hook_file(task) == tr("settings.hook.self"));
    CHECK(!hook_detail::dispatch(task, intercept));
    plist("../MacOS/Example");
    CHECK(!validate_hook_file(task).empty());
    plist("Example");
    fs::create_directory_symlink(app, root / "link.app");
    CHECK(!validate_hook_file({utf8(root / "link.app")}).empty());
    fs::rename(exe, directory / "moved");
    fs::create_symlink(directory / "moved", exe);
    CHECK(!hook_detail::dispatch(task, intercept) && calls == 3);
    CHECK(!fs::exists(ini::path(ini::File::hooks)));
#else
    CHECK(SetEnvironmentVariableW(L"LOCALAPPDATA", root.c_str()));
    CHECK(SetEnvironmentVariableW(L"PATH", root.c_str()));
    constexpr auto prefs = ini::File::hooks;
    CHECK(ini::path(prefs) == root / L"FuckingClash" / L"hooks.ini");
    auto draft = load_hooks();
    CHECK(draft == HookConfig{});
    CHECK(!fs::exists(ini::path(prefs)));
    const auto dispatch = [](HookEvent event) { return hook_detail::dispatch(event, intercept); };
    constexpr HookEvent events[]{HookEvent::startup, HookEvent::proxy_on, HookEvent::disconnected, HookEvent::shutdown};
    const fs::path files[]{root / L"before.PY", root / L"enable 代理.bat", root / L"掉线.PS1", root / L"关闭.exe"};
    for (std::size_t i = 0; i < draft.items.size(); ++i) {
        CHECK(dispatch(events[i]));
        CHECK(std::ofstream(files[i]).good());
        draft.items[i] = {utf8(files[i]), true};
    }
    CHECK(!save_hooks(draft).empty()); // Missing Python.
    CHECK(std::ofstream(root / L"python.exe").good());
    CHECK(dispatch(HookEvent::startup) && calls == 0);
    // Existing enabled scripts must never opt into background traffic on upgrade.
    const auto write_record = [&](std::string data) {
        const auto encoded = protected_value::protect(data, L"FuckingClash hooks");
        CHECK(!encoded.empty() && ini::write(prefs, "[hooks]\nbindings=" + encoded + "\n"));
    };
    std::string legacy = "fc-hooks-v1\n";
    for (const auto& file : files) legacy += "1" + utf8(file) + "\n";
    write_record(legacy);
    CHECK(load_hooks() == draft && !draft.probe_route);
    auto automatic = draft;
    automatic.probe_route = true;
    CHECK(save_hooks(automatic).empty() && load_hooks() == automatic);
    const auto saved_fields = ini::read(prefs).value();
    CHECK(saved_fields.size() == 1 && saved_fields.at("bindings").find("probe-route") == std::string::npos);
    auto changed_hook = automatic;
    changed_hook.set_item(0, {});
    CHECK(changed_hook.probe_route);
    changed_hook.set_item(2, {utf8(files[1]), true});
    CHECK(!changed_hook.probe_route);
    changed_hook = automatic;
    changed_hook.set_item(2, {utf8(files[2]), false});
    CHECK(!changed_hook.probe_route);
    automatic.items[2].enabled = false;
    CHECK(save_hooks(automatic).empty() && load_hooks() == changed_hook);
    changed_hook.set_item(2, draft.items[2]);
    CHECK(changed_hook == draft);
    CHECK(save_hooks(draft).empty());
    CHECK(load_hooks() == draft);
    CHECK(dispatch(HookEvent::startup) && calls == 1);
    CHECK(seen.program == (root / L"python.exe").native() && seen.directory == root.native());
    CHECK(seen.command_line == L"\"" + seen.program + L"\" \"" + files[0].native() + L"\"");
    CHECK(dispatch(HookEvent::proxy_on) && calls == 2);
    CHECK(seen.program.ends_with(L"\\cmd.exe"));
    CHECK(seen.command_line.ends_with(L" /d /v:off /s /c \"\"" + files[1].native() + L"\"\""));
    CHECK(dispatch(HookEvent::disconnected) && calls == 3);
    CHECK(seen.program.ends_with(L"\\powershell.exe"));
    CHECK(seen.command_line == L"\"" + seen.program + L"\" -NoProfile -NonInteractive -File \"" + files[2].native() + L"\"");
    CHECK(dispatch(HookEvent::shutdown) && calls == 4);
    CHECK(seen.program == files[3].native() && seen.command_line == L"\"" + files[3].native() + L"\"");
    draft.items[0].enabled = false;
    draft.items[1] = {};
    CHECK(save_hooks(draft).empty() && load_hooks() == draft);
    CHECK(dispatch(HookEvent::startup) && dispatch(HookEvent::proxy_on) && calls == 4);
    CHECK(!dispatch(static_cast<HookEvent>(4)));
    CHECK(!hook_detail::dispatch(HookEvent::shutdown, [](hook_detail::Command) { return false; }));

    wchar_t self[MAX_PATH]{};
    const auto length = GetModuleFileNameW(nullptr, self, MAX_PATH);
    CHECK(length && length < MAX_PATH);
    HookFile recursive{utf8(self), false};
    CHECK(validate_hook_file(recursive) == tr("settings.hook.self"));
    CHECK(!hook_detail::dispatch(recursive, intercept));
    std::error_code link_error;
    fs::create_hard_link(self, root / "alias.exe", link_error);
    if (!link_error) CHECK(validate_hook_file({utf8(root / "alias.exe")}) == tr("settings.hook.self"));
    auto unsafe = draft;
    unsafe.items[0] = {recursive.path, true};
    CHECK(!save_hooks(unsafe).empty() && load_hooks() == draft);

    CHECK(std::ofstream(root / L"bad.cmd").good());
    CHECK(std::ofstream(root / L"%USERNAME%.bat").good());
    for (const auto& path : {utf8(root / L"bad.cmd"), utf8(root / L"%USERNAME%.bat"), utf8(root),
                             std::string("\\\\example.invalid\\share\\x.exe"), std::string(".\\relative.bat"),
                             utf8(files[3]) + " --arg", utf8(files[3]) + ":stream.bat", utf8(files[3]) + "\n"}) {
        auto invalid = draft;
        invalid.items[2].path = path;
        CHECK(!validate_hook_file({path, false}).empty());
        CHECK(!hook_detail::dispatch(HookFile{path, false}, intercept));
        CHECK(!save_hooks(invalid).empty() && load_hooks() == draft);
    }
    CHECK(fs::remove(files[3]));
    CHECK(!dispatch(HookEvent::shutdown) && calls == 4);
    draft.items[3].enabled = false;
    CHECK(save_hooks(draft).empty() && dispatch(HookEvent::shutdown) && calls == 4);
    CHECK(dispatch(HookEvent::disconnected) && calls == 5);

    auto bytes = ini::read(prefs).value().at("bindings");
    write_record("fc-hooks-v2\nprobe-route=1\n0\n0\n0\n0\n");
    CHECK(!load_hooks().readable && !load_hooks().probe_route);
    write_record("fc-hooks-v2\nprobe-route=2\n0\n0\n1" + utf8(files[2]) + "\n0\n");
    CHECK(!load_hooks().readable && !load_hooks().probe_route);
    CHECK(bytes.find(utf8(root)) == bytes.npos);
    auto& changed = bytes[bytes.size() / 2];
    changed = changed == 'A' ? 'B' : 'A';
    for (const auto& contents : {"[hooks]\nbindings=" + bytes + "\n", "[hooks]\nstartup=" + utf8(files[0]) + "\n"}) {
        CHECK(ini::write(prefs, contents));
        const auto fields = ini::read(prefs);
        CHECK(!load_hooks().readable && !dispatch(HookEvent::disconnected) && calls == 5);
        CHECK(!save_hooks(draft).empty() && ini::read(prefs) == fields);
    }
    // A one-off task remains independent even if event settings are damaged.
    check_one_off(files[1]);
    CHECK(seen.program.ends_with(L"\\cmd.exe"));
    CHECK(seen.command_line.ends_with(L" /d /v:off /s /c \"\"" + files[1].native() + L"\"\""));
#endif
    std::cout << "Hook settings and intercepted launches passed.\n";
    return 0;
} catch (const std::exception& e) {
    std::cerr << e.what() << '\n';
    return 1;
}
