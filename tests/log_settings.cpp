#include "log_settings.h"
#include "core_log_view.h"
#include "local_ini.h"

#include <iostream>
#include <stdexcept>

namespace {
using namespace fc;
namespace fs = std::filesystem;

#define CHECK(...) do { if (!(__VA_ARGS__)) throw std::runtime_error( \
    "log_settings.cpp " + std::to_string(__LINE__) + ": " #__VA_ARGS__); } while (false)

std::string text(const fs::path& path) {
    std::ifstream in(path, std::ios::binary);
    CHECK(in);
    return {std::istreambuf_iterator<char>(in), {}};
}

std::string utf8(const fs::path& path) {
    auto bytes = path.u8string();
    return {reinterpret_cast<const char*>(bytes.data()), bytes.size()};
}

void test_log_limit(const fs::path& folder, const LogOptions& options) {
    constexpr std::size_t limit = 10 * 1024 * 1024;
    const std::string header = "# daffy-loong desktop log v1\r\n";
    const std::string old_header = "# FuckingClash desktop log v1\r\n";
    const auto file = folder / "daffy-loong.log";
    const auto legacy = folder / "FuckingClash.log";
    auto journal = make_desktop_logbook();
    auto add = [&] { journal.add(LogLevel::warning, "应用", "新记录"); };
    add();
    const auto line_bytes = journal.rows.front().line().size() + 2;
    const std::string recent = "完整行一\r\n完整行二\r\n";
    {
        std::ofstream out(file, std::ios::binary);
        out << header << std::string(limit - header.size() - line_bytes - recent.size() - 2, 'a')
            << "\r\n" << recent;
        CHECK(out.good());
    }
    add();
    CHECK(fs::file_size(file) == limit);
    const auto first = journal.rows.front().line() + "\r\n";
    add();
    CHECK(log_settings_warning().empty());
    CHECK(text(file) == header + recent + first + journal.rows.front().line() + "\r\n");

    // An oversized row must not erase valid rows, break a UTF-8 sequence,
    // or prevent future appends.
    const auto previous = text(file);
    journal.add(LogLevel::warning, "应用", std::string(limit, 'x'));
    CHECK(!log_settings_warning().empty() && text(file) == previous);
    add();
    CHECK(log_settings_warning().empty() && text(file) == previous + journal.rows.front().line() + "\r\n");
    CHECK(clear_log_file().empty());

    // A log from an older release can already exceed the cap. Preserve a
    // complete line beginning exactly at the 5 MiB boundary and the old name.
    const std::string retained = std::string(limit / 2 - recent.size() - 2, 'b') + "\r\n" + recent;
    {
        std::ofstream out(legacy, std::ios::binary);
        out << old_header << std::string(limit / 2, 'a') << "\r\n" << retained;
        CHECK(out.good());
    }
    const auto large = fs::file_size(legacy);
    CHECK(large > limit && save_log_options(options).empty() && fs::file_size(legacy) == large);
    const auto link = folder / "linked-large.log";
    fs::create_hard_link(legacy, link);
    add();
    CHECK(!log_settings_warning().empty() && fs::file_size(link) == large);
    fs::remove(link);
    add();
    CHECK(log_settings_warning().empty() && !fs::exists(file));
    CHECK(text(legacy) == old_header + retained + journal.rows.front().line() + "\r\n");
    CHECK(clear_log_file().empty());

    // A foreign file is off limits even when it already exceeds the cap.
    std::ofstream(file, std::ios::binary) << "foreign";
    fs::resize_file(file, limit + 1);
    add();
    CHECK(!log_settings_warning().empty() && fs::file_size(file) == limit + 1);
    fs::remove(file);
}

void test_log_settings(const fs::path& root) {
    const auto ini_file = root / "FuckingClash" / "logs.ini";
    CHECK(ini::path(ini::File::logs) == ini_file);
    auto journal = make_desktop_logbook();
    const auto defaults = log_options();
    CHECK(defaults.folder == utf8(root / "FuckingClash" / "logs"));
    CHECK(!defaults.write && defaults.levels == 15);
    journal.add(LogLevel::debug, "设置", "仅内存");
    CHECK(journal.rows.size() == 1 && !fs::exists(ini_file.parent_path()));
    CHECK(clear_log_file().empty() && !fs::exists(ini_file.parent_path()));

    const auto folder = root / L"日志 directory = 一";
    const auto file = folder / "daffy-loong.log";
    const auto legacy = folder / "FuckingClash.log";
    LogOptions options{utf8(folder), 6, true};
    CHECK(save_log_options(options).empty());
    CHECK(log_filename() == "daffy-loong.log" && !fs::exists(legacy));
    CHECK(log_options() == options && load_log_options() == options);
    CHECK(journal.rows.size() == 1 && journal.serial == 1);
    auto copy = journal;
    copy.add(LogLevel::debug, "调试", "filtered out");
    copy.add(LogLevel::info, "应用", "also filtered out");
    copy.add(LogLevel::warning, "应用", "新记录\r\nx\t1");
    copy.add(LogLevel::error, "代理", "错误");
    CHECK(copy.rows.size() == 3 && copy.serial == 3 && journal.serial == 1);
    CHECK(log_settings_warning().empty());
    const auto recorded = text(file);
    CHECK(recorded.starts_with("# daffy-loong desktop log v1\r\n"));
    CHECK(recorded.ends_with(copy.rows[1].line() + "\r\n" + copy.rows[0].line() + "\r\n"));
    CHECK(recorded.find("新记录  x 1") != recorded.npos);
    CHECK(recorded.find("filtered") == recorded.npos && recorded.find("仅内存") == recorded.npos);
    // Selecting another folder affects subsequent writes, not history. Clearing
    // the active file must never traverse the previously selected folder.
    const auto next_folder = root / L"日志 directory = 二";
    auto moved = options;
    moved.folder = utf8(next_folder);
    CHECK(save_log_options(moved).empty() && load_log_options() == moved);
    auto after_move = make_desktop_logbook();
    after_move.add(LogLevel::warning, "应用", "第二个目录");
    const auto next_file = next_folder / "daffy-loong.log";
    CHECK(text(next_file) == "# daffy-loong desktop log v1\r\n" + after_move.rows.front().line() + "\r\n");
    CHECK(clear_log_file().empty() && !fs::exists(next_file) && text(file) == recorded);
    CHECK(save_log_options(options).empty() && text(file) == recorded);
    Logbook demo;
    demo.add(LogLevel::info, "测试", "未启用过滤");
    demo.add(LogLevel::warning, "测试", "未启用磁盘");
    CHECK(demo.rows.size() == 2 && text(file) == recorded);

    auto pause = options;
    pause.levels = 0;
    CHECK(save_log_options(pause).empty());
    copy.add(LogLevel::error, "应用", "不记录");
    CHECK(copy.serial == 3 && text(file) == recorded);
    CHECK(save_log_options(options).empty());
    for (const auto& path : {"relative", "\\\\server\\logs", "C:\\logs\\..", "D:\\logs:data", "D:\\path\n[logs]"}) {
        auto invalid = options;
        invalid.folder = path;
        CHECK(!save_log_options(invalid).empty());
        CHECK(log_options() == options && load_log_options() == options);
    }

    const auto other = folder / "other.log";
    std::ofstream(other) << "unrelated";
    const auto link = folder / "linked.log";
    fs::create_hard_link(file, link);
    CHECK(!clear_log_file().empty() && text(link) == recorded);
    copy.add(LogLevel::error, "应用", "写入失败时仍保留内存记录");
    CHECK(copy.serial == 4 && !log_settings_warning().empty() && text(link) == recorded);
    fs::remove(link);
    CHECK(clear_log_file().empty() && !fs::exists(file) && text(other) == "unrelated");
    CHECK(clear_log_file().empty());
    // A controller batch uses the same recording filters and verified file.
    // Empty payloads denote messages already redacted before leaving the reader.
    core::LogInbox inbox;
    using Level = core::LogMessage::Level;
    inbox.push({Level::debug, "discarded"});
    inbox.push({Level::warning, "first warning"});
    inbox.push({Level::error, {}});
    auto core_book = make_desktop_logbook();
    CHECK(append_core_logs(core_book, inbox.take()));
    CHECK(core_book.rows.size() == 2 && core_book.rows.front().source == "内核");
    CHECK(!append_core_logs(core_book, inbox.take()));
    const auto logs = text(file);
    CHECK(logs.find("discarded") == std::string::npos);
    CHECK(logs.ends_with(core_book.rows[1].line() + "\r\n" + core_book.rows[0].line() + "\r\n"));
    inbox.push({Level::error, "on shutdown"});
    flush_core_logs(inbox);
    CHECK(text(file).ends_with("on shutdown\r\n") && inbox.take().empty());
    CHECK(clear_log_file().empty() && !fs::exists(file));
    test_log_limit(folder, options);
    // The original name and signature stay paired in existing installations.
    // Recheck the confirmation if another process adds the new log in between.
    const std::string old = "# FuckingClash desktop log v1\r\nexisting entry\r\n";
    std::ofstream(legacy, std::ios::binary) << old;
    CHECK(log_filename() == "FuckingClash.log");
    copy.add(LogLevel::warning, "应用", "兼容旧日志");
    auto appended = text(legacy);
    CHECK(appended == old + copy.rows[0].line() + "\r\n" && !fs::exists(file));
    std::ofstream(file, std::ios::binary) << recorded;
    CHECK(log_filename() == "daffy-loong.log" && !clear_log_file("FuckingClash.log").empty());
    CHECK(text(file) == recorded && text(legacy) == appended);
    CHECK(clear_log_file("daffy-loong.log").empty() && !fs::exists(file) && text(legacy) == appended);
    CHECK(clear_log_file("FuckingClash.log").empty() && !fs::exists(legacy));
    std::ofstream(legacy) << "foreign";
    CHECK(!clear_log_file().empty() && !save_log_options(options).empty() && text(legacy) == "foreign");
    fs::remove(legacy);
    copy.add(LogLevel::warning, "应用", "重新记录");
    CHECK(log_settings_warning().empty() && text(file).ends_with(copy.rows[0].line() + "\r\n"));

    const auto linked_dir = root / "alias";
    if (CreateSymbolicLinkW(linked_dir.c_str(), folder.c_str(),
            SYMBOLIC_LINK_FLAG_DIRECTORY | SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE)) {
        auto alias = options;
        alias.folder = utf8(linked_dir);
        CHECK(!save_log_options(alias).empty() && log_options() == options);
        fs::remove(linked_dir);
    } else std::cout << "Directory symlink test unavailable\n";

    fs::rename(file, link);
    if (CreateSymbolicLinkW(file.c_str(), link.c_str(), SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE)) {
        CHECK(!clear_log_file().empty() && fs::is_symlink(file) && fs::exists(link));
        fs::remove(file);
    } else std::cout << "File symlink test unavailable\n";
    std::ofstream(file) << "foreign";
    CHECK(!clear_log_file().empty() && !save_log_options(options).empty());
    CHECK(text(file) == "foreign" && text(other) == "unrelated");
    options.write = false;
    CHECK(save_log_options(options).empty() && load_log_options() == options);
    copy.add(LogLevel::warning, "设置", "仅内存");
    CHECK(text(file) == "foreign");
    const std::string bad = "[logs]\nwrite=true\nlevels=oops\n";
    CHECK(ini::write(ini::File::logs, bad));
    CHECK(!load_log_options() && !save_log_options(defaults).empty());
    CHECK(text(ini_file) == bad && log_options() == options);
}
} // namespace

int main() try {
    const auto root = fs::temp_directory_path() /
        (L"fc-log-settings-" + std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64()));
    CHECK(fs::create_directory(root));
    struct Cleanup {
        fs::path root;
        ~Cleanup() { std::error_code ec; fs::remove_all(root, ec); }
    } cleanup{root};
    CHECK(SetEnvironmentVariableW(L"LOCALAPPDATA", root.c_str()));
    test_log_settings(root);
    std::cout << "Log settings tests passed\n";
    return 0;
} catch (const std::exception& e) {
    std::cerr << e.what() << '\n';
    return 1;
}
