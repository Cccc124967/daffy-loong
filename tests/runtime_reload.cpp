#include "runtime_reload.h"
#include "local_ini.h"
#include "log_settings.h"
#include "shortcut_settings.h"
#include <iostream>
#include <stdexcept>
#ifdef __APPLE__
#include <cstdlib>
#endif

using namespace fc;
using ini::File;
using saya::Key;
using saya::Modifiers;
namespace fs = std::filesystem;

#define CHECK(...) do { if (!(__VA_ARGS__)) throw std::runtime_error( \
    std::to_string(__LINE__) + ": " #__VA_ARGS__); } while (false)

int main() try {
#ifdef __APPLE__
    auto temp = (fs::canonical(fs::temp_directory_path()) / "daffy-reload.XXXXXX").string();
    CHECK(::mkdtemp(temp.data()));
    const fs::path root(temp);
    const auto& data = root;
    CHECK(::setenv("DAFFY_LOONG_DATA_DIR", root.c_str(), 1) == 0);
#else
    const auto root = fs::temp_directory_path() /
        (L"fc-reload-" + std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64()));
    CHECK(fs::create_directory(root));
    const auto data = root / "FuckingClash";
    CHECK(SetEnvironmentVariableW(L"LOCALAPPDATA", root.c_str()));
#endif
    struct Cleanup {
        fs::path root, data;
        ~Cleanup() {
            std::error_code ec;
            for (const auto* name : {"ui.ini", "preview.ini", "shortcuts.ini", "logs.ini", "catalog.ini"})
                fs::remove(data / name, ec);
            if (root != data) fs::remove(data, ec);
            fs::remove(root, ec);
        }
    } cleanup{root, data};
    CHECK(ini::path(File::ui) == data / "ui.ini");

    int last = -1;
    bind_shortcuts([&](int action) { last = action; });
    auto book = make_desktop_logbook();
    book.add(LogLevel::info, "app", "before reload");
    const auto original = log_options();
    const auto initial = reload_runtime_settings();
    CHECK(initial && initial->home == Home{} && initial->prefs == Preferences{});
    CHECK(!initial->prefs.daffy_loong);
    CHECK(fs::is_empty(root));

    // Simulate another editor. Loading valid legacy files must not upgrade them on disk.
    const std::string ui = "[ui]\ntheme=light\ntext_size=large\nanimations=false\nrenderer=software\n"
                           "language=en-US\ntest_timeout_ms=3210\n";
    const std::string preview = "[preview]\nendpoint=hk-01\nsystem_proxy=false\ntun=false\nmode=direct\n";
    const std::string shortcuts = "[shortcuts]\nhome=none\nnodes=none\ntraffic=none\nconfig=none\n"
                                  "logs=none\nsettings=none\nproxy=none\ntun=none\nsidebar=F9\n";
    const std::string logs = "[logs]\nfolder=" + original.folder + "\nwrite=false\nlevels=0010\n";
    const std::string catalog = "[catalog]\nentries=s1\ns1.name=Offline sample\n";
    const auto nodes = endpoints().size();
    const auto good_files = [&] {
        CHECK(ini::write(File::ui, ui));
        CHECK(ini::write(File::preview, preview));
        CHECK(ini::write(File::shortcuts, shortcuts));
        CHECK(ini::write(File::logs, logs));
        CHECK(ini::write(File::catalog, catalog));
    };
    for (auto bad : {File::ui, File::shortcuts, File::logs, File::catalog, File::preview}) {
        good_files();
        CHECK(ini::write(bad, std::string("[") + ini::section_name(bad) + "]\nunknown=broken\n"));
        const auto damaged = ini::read(bad);
        CHECK(!reload_runtime_settings());
        CHECK(ini::read(bad) == damaged);
        CHECK(log_options() == original && book.rows.size() == 1);
        CHECK(!dispatch_shortcut({Key::F9}));
        CHECK(dispatch_shortcut({Key::B, Modifiers::Control}) && last == 8);
        CHECK(endpoints().size() == nodes);
    }

    good_files();
    const auto next = reload_runtime_settings();
    CHECK(next && next->prefs.lang == Language::en && !next->prefs.dark && !next->prefs.animations);
    CHECK(next->prefs.size == 2 && next->prefs.test_timeout_ms == 3210);
    CHECK(next->home.selected == -1 && next->home.subscription == 1 && !next->home.system_proxy && next->home.mode == ProxyMode::direct);
    CHECK(next->home.catalog_revision == 1 && endpoints().size() > nodes);
    CHECK(!next->prefs.daffy_loong && ini::read(File::ui)->size() == 6);
    last = -1;
    CHECK(!dispatch_shortcut({Key::B, Modifiers::Control}));
    CHECK(dispatch_shortcut({Key::F9}) && last == 8);
    CHECK(log_options() == LogOptions{original.folder, 4, false});
    book.add(LogLevel::info, "app", "filtered");
    book.add(LogLevel::error, "app", "after reload");
    CHECK(book.rows.size() == 2 && book.rows.back().message == "before reload");
    CHECK(book.rows.front().message == "after reload" && book.serial == 2);

    // The optional background works independently of page and control animations.
    const auto enabled = set_daffy_loong(next->prefs, true);
    CHECK(enabled.saved && enabled.daffy_loong && !enabled.animations && load_preferences() == enabled);
    CHECK(ini::read(File::ui)->at("daffy_loong") == "true");
    const auto resized = set_size(next->prefs, 1);
    CHECK(resized.saved && resized.daffy_loong && resized.size == 1);
    const auto reloaded = reload_runtime_settings();
    CHECK(reloaded && reloaded->prefs == resized);
    const auto disabled = set_daffy_loong(resized, false);
    CHECK(disabled.saved && !disabled.daffy_loong && !disabled.animations && load_preferences() == disabled);
    CHECK(ini::read(File::ui)->at("daffy_loong") == "false");

    // Enabling file logging on disk may change the sink, but reload itself must never append.
    CHECK(ini::write(File::logs, "[logs]\nfolder=" + original.folder + "\nwrite=true\nlevels=1111\n"));
    CHECK(reload_runtime_settings() && log_options().write);
    CHECK(!fs::exists(data / "logs"));
    std::cout << "Runtime settings reload tests passed\n";
    return 0;
} catch (const std::exception& ex) {
    std::cerr << ex.what() << '\n';
    return 1;
}
