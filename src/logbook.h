#pragma once
#include "platform_text.h"
#include "i18n.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <ctime>
#include <deque>
#include <format>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace fc {

enum class LogLevel { info, warning, error, debug };
inline constexpr std::array log_levels{"logs.level_all", "logs.level_info", "logs.level_warn", "logs.level_error", "logs.level_debug"};
inline std::string log_level_name(Language lang, int index) { return tr(lang, log_levels.at(index)); }
inline std::vector<std::string> level_labels(Language lang) {
    std::vector<std::string> result;
    for (auto key : log_levels) result.push_back(tr(lang, key));
    return result;
}
inline constexpr std::array log_codes{"INFO", "WARN", "ERROR", "DEBUG"};
inline const std::vector<std::string> log_sources{"全部来源", "应用", "代理", "配置", "订阅", "连通性", "设置", "内核"};
inline std::string source_label(Language lang, const std::string& source) {
    constexpr std::array keys{"logs.source_all", "logs.app", "logs.proxy", "logs.config", "logs.sub", "logs.test", "logs.prefs", "logs.core"};
    const auto it = std::ranges::find(log_sources, source);
    return it == log_sources.end() ? source : tr(lang, keys[it - log_sources.begin()]);
}
inline std::vector<std::string> source_labels(Language lang) {
    std::vector<std::string> result;
    for (const auto& source : log_sources) result.push_back(source_label(lang, source));
    return result;
}

struct LogRecord {
    std::uint64_t id = 0;
    LogLevel level = LogLevel::info;
    std::string date, time, source, message;
    std::string english;
    bool operator==(const LogRecord&) const = default;
    const char* code() const { return log_codes[int(level)]; }
    const std::string& text(Language lang) const {
        return lang == Language::en && !english.empty() ? english : message;
    }
    std::string line(Language lang = current_language()) const {
        return date + " " + time + " [" + code() + "] [" + source_label(lang, source) + "] " + text(lang);
    }
};

struct LogFilter {
    int level = 0;
    std::string source = log_sources.front(), query;
    bool operator==(const LogFilter&) const = default;
    bool active() const { return level || source != log_sources.front() || !query.empty(); }
};

inline std::string log_lower(std::string value) {
    for (char& c : value) if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
    return value;
}

// Newest first. IDs keep advancing across a clear so a mounted row can never
// be mistaken for a later entry, even if both were recorded in the same second.
struct Logbook {
    static constexpr int capacity = 500;
    std::uint64_t serial = 0;
    std::deque<LogRecord> rows;
    // Only the desktop opts in. Copies made for UI updates keep the same sink.
    bool (*accept)(LogLevel) = nullptr;
    // The latest count rows, newest first. Open and verify the log file
    // only once per batch, even if hundreds of controller events arrived.
    void (*record)(const std::deque<LogRecord>&, std::size_t count) = nullptr;
    bool operator==(const Logbook&) const = default;

    // Take snapshots at event time. Changing languages must never re-run an
    // operation, retain a reference to its arguments, or rewrite a log file.
    void event(LogLevel level, const std::string& source, auto render) {
        add(level, source, render(Language::zh), render(Language::en));
    }
    void note(LogLevel level, const std::string& source, std::string_view key) {
        event(level, source, [&](Language lang) { return tr(lang, key); });
    }
    void add(LogLevel level, const std::string& source, std::string message, std::string english = {}) {
        const auto before = serial;
        append(level, source, std::move(message), std::move(english), std::chrono::system_clock::now());
        if (record && serial != before) record(rows, 1);
    }
    void append(LogLevel level, const std::string& source, std::string message, std::string english,
                std::chrono::system_clock::time_point now) {
        if (accept && !accept(level)) return;
        const auto stamp = std::chrono::system_clock::to_time_t(now);
        std::tm local{};
        platform_text::local_time(stamp, local);
        for (auto* value : {&message, &english})
            for (char& c : *value) if (c == '\n' || c == '\r' || c == '\t') c = ' ';
        rows.push_front({++serial, level,
            std::format("{:04}-{:02}-{:02}", local.tm_year + 1900, local.tm_mon + 1, local.tm_mday),
            std::format("{:02}:{:02}:{:02}", local.tm_hour, local.tm_min, local.tm_sec),
            source, std::move(message), std::move(english)});
        if (rows.size() > capacity) rows.pop_back();
    }

    std::vector<LogRecord> filter(const LogFilter& f, Language lang = current_language()) const {
        const auto query = log_lower(f.query);
        std::vector<LogRecord> result;
        result.reserve(rows.size());
        for (const auto& row : rows) {
            if (f.level && f.level != int(row.level) + 1) continue;
            if (f.source != log_sources.front() && f.source != row.source) continue;
            if (!query.empty() && log_lower(row.line(lang) + " " + log_level_name(lang, int(row.level) + 1)).find(query) == std::string::npos)
                continue;
            result.push_back(row);
        }
        return result;
    }
};

inline std::string log_text(const std::vector<LogRecord>& rows, Language lang = current_language()) {
    std::string result;
    for (auto it = rows.rbegin(); it != rows.rend(); ++it) {
        if (!result.empty()) result += "\r\n";
        result += it->line(lang);
    }
    return result;
}

} // namespace fc
