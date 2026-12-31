#pragma once
#include "platform_text.h"

#include "local_ini.h"
#include <algorithm>
#include <charconv>
#include <cstdint>
#include <ctime>
#include <format>

namespace fc {

struct TrafficBytes {
    std::uint64_t down{}, up{};
    bool operator==(const TrafficBytes&) const = default;
};

struct Usage {
    TrafficBytes total;
    std::time_t since{};
    bool saved = true;
    bool operator==(const Usage&) const = default;

    std::string date() const {
        std::tm t{};
        if (!platform_text::local_time(since, t)) return "—";
        return std::format("{:04}-{:02}-{:02}", t.tm_year + 1900, t.tm_mon + 1, t.tm_mday);
    }
};

// Add only the session delta since launch or reset. Each real source uses
// its own file so a legacy preview balance can never enter either counter.
class TrafficHistory {
    ini::File file;
    Usage base;
    TrafficBytes origin;
    int checkpoint = 0;
    bool readable = true;

    bool write(const Usage& usage) const {
        return ini::write(file, std::format(
            "[{}]\nsince={}\ndownload_bytes={}\nupload_bytes={}\n",
            ini::section_name(file), usage.since, usage.total.down, usage.total.up));
    }

public:
    TrafficHistory(TrafficBytes initial, std::time_t now, ini::File target = ini::File::stats)
        : file(target), base{initial, now}, origin(initial) {
        auto fields = ini::read(file);
        if (fields && fields->empty()) {
            base.saved = write(base);
            return;
        }
        auto parse = [&](const char* name, auto& out) {
            const auto it = fields->find(name);
            if (it == fields->end()) return false;
            const auto& s = it->second;
            const auto result = std::from_chars(s.data(), s.data() + s.size(), out);
            return result.ec == std::errc{} && result.ptr == s.data() + s.size();
        };
        Usage previous;
        std::tm local{};
        if (fields && fields->size() == 3 && parse("since", previous.since) &&
            previous.since > 0 && platform_text::local_time(previous.since, local) &&
            parse("download_bytes", previous.total.down) && parse("upload_bytes", previous.total.up)) {
            base = previous;
        } else {
            // Never replace a malformed history with the defaults.
            readable = base.saved = false;
        }
    }

    Usage sample(TrafficBytes session, int seconds, bool closing = false) {
        auto current = base;
        auto add = [](std::uint64_t prior, std::uint64_t value, std::uint64_t initial) {
            const auto extra = value > initial ? value - initial : 0;
            return prior + (std::min)(extra, UINT64_MAX - prior);
        };
        current.total = {add(base.total.down, session.down, origin.down), add(base.total.up, session.up, origin.up)};
        if (readable && (seconds - checkpoint >= 60 || closing)) {
            base.saved = current.saved = write(current);
            checkpoint = seconds;
        }
        return current;
    }

    Usage reset(TrafficBytes session, int seconds, std::time_t now) {
        const Usage empty{{}, now};
        checkpoint = seconds;
        if (!readable || !write(empty)) {
            base.saved = false;
            return sample(session, seconds);
        }
        origin = session;
        base = empty;
        return base;
    }
};

} // namespace fc
