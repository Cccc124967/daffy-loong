#pragma once
#include <charconv>
#include <climits>
#include <optional>
#include <string>
#include <string_view>

namespace fc::diag {

// Header only. Credentials stay in the separately wiped second line. DL3
// explicitly opts a verified LAN route into the broader socket check.
// Reports still use DL1 (mixed) or DL2 (other paths) for the same evidence.
struct ProbeRequest {
    unsigned port{}, timeout{}, site{}, pid{}, path{};
    bool lan{};
    bool operator==(const ProbeRequest&) const = default;

    std::string header() const {
        auto line = (lan ? "DL3 " : path ? "DL2 " : "DL1 ") + std::to_string(port) + " " +
                    std::to_string(timeout) + " " + std::to_string(site) + " " + std::to_string(pid);
        if (lan || path) line += " " + std::to_string(path);
        if (lan) line += " 1";
        return line;
    }

    static std::optional<ProbeRequest> parse(std::string_view fields) {
        ProbeRequest result;
        result.lan = fields.starts_with("DL3 ");
        const bool extended = fields.starts_with("DL2 ");
        if (!result.lan && !extended && !fields.starts_with("DL1 ")) return {};
        fields.remove_prefix(4);
        if (result.lan) {
            if (!fields.ends_with(" 1")) return {};
            fields.remove_suffix(2);
        }
        const auto* last = (extended || result.lan) ? &result.path : &result.pid;
        for (auto* n : {&result.port, &result.timeout, &result.site, &result.pid, &result.path}) {
            const auto end = fields.data() + fields.size();
            auto [at, ec] = std::from_chars(fields.data(), end, *n);
            if (ec != std::errc{}) return {};
            if (n == last) {
                if (at != end) return {};
                break;
            }
            if (at == end || *at != ' ') return {};
            fields.remove_prefix(std::size_t(at - fields.data()) + 1);
        }
        if (!result.port || result.port > 65535 || !result.pid || result.pid > INT_MAX || result.site > 1 ||
            !result.timeout || result.timeout > 60000 || (extended && !result.path) || result.path > 3) return {};
        return result;
    }
};

} // namespace fc::diag
