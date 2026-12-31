#pragma once

#include <fc/core_trace.h>
#include "log_stream.h"

#include <charconv>

namespace fc::core::trace_detail {

using View = std::string_view;
inline constexpr std::size_t max_rows = 512;

inline View field(yyjson_val* obj, const char* key) {
    return readback::string(yyjson_obj_get(obj, key));
}

inline std::uint64_t number(yyjson_val* obj, const char* key) {
    auto* v = yyjson_obj_get(obj, key);
    if (yyjson_is_uint(v)) return yyjson_get_uint(v);
    const auto text = readback::string(v);
    if (text.empty() || text.size() > 20) return 0;
    std::uint64_t value = 0;
    const auto end = text.data() + text.size();
    const auto parsed = std::from_chars(text.data(), end, value);
    return parsed.ec == std::errc{} && parsed.ptr == end ? value : 0;
}

inline std::uint16_t port(yyjson_val* obj, const char* key) {
    const auto value = number(obj, key);
    return value <= 65535 ? static_cast<std::uint16_t>(value) : 0;
}

inline bool valid_id(View id) {
    // The connection ID itself is a UUID. Never accept arbitrary opaque
    // strings just because this particular field is exempt from redaction.
    if (id.size() == 36) {
        for (std::size_t i = 0; i < id.size(); ++i) {
            if (i == 8 || i == 13 || i == 18 || i == 23) {
                if (id[i] != '-') return false;
            } else if (View("0123456789abcdefABCDEF").find(id[i]) == View::npos) return false;
        }
        return true;
    }
    return !id.empty() && id.size() < 32 &&
           id.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_") == id.npos &&
           !logs::sensitive(id);
}

inline std::string literal(View s) {
    if (s.size() > 45 || s.find_first_of(".:") == s.npos ||
        s.find_first_not_of("0123456789abcdefABCDEF.:") != s.npos) return {};
    return std::string(s);
}

inline std::string target(yyjson_val* meta) {
    auto host = field(meta, "host");
    if (host.empty()) return literal(field(meta, "destinationIP"));
    if (host.find(':') != host.npos) return literal(host);
    if (host.size() > 253 ||
        host.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.") != host.npos ||
        logs::sensitive(host)) return {};
    return std::string(host);
}

inline std::string filename(View path) {
    if (path.size() > 4096 || path.find("://") != path.npos || path.find_first_of("?#@") != path.npos)
        return {};
    const auto pos = path.find_last_of("/\\");
    const auto name = pos == path.npos ? path : path.substr(pos + 1);
    if (name.size() > 192 || name.find_first_of(":=%") != name.npos || logs::sensitive(name)) return {};
    return std::string(name);
}

inline std::string label(View s) {
    if (s.empty() || s.size() > 192 || s.find_first_of("/\\#=%&") != s.npos ||
        logs::sensitive(s)) return {};
    return std::string(s);
}

inline std::string rule_value(View s) {
    // A CIDR slash is useful; URL paths and process paths are private.
    const auto slash = s.find('/');
    if (slash == s.npos) return label(s);
    const auto bits = s.substr(slash + 1);
    if (bits.empty() || bits.size() > 3 || bits.find_first_not_of("0123456789") != bits.npos ||
        literal(s.substr(0, slash)).empty()) return {};
    return std::string(s);
}

inline std::vector<std::string> chain(yyjson_val* array) {
    if (!yyjson_is_arr(array) || yyjson_arr_size(array) > 32) return {};
    std::vector<std::string> names;
    std::size_t i, n;
    yyjson_val* entry;
    yyjson_arr_foreach(array, i, n, entry) {
        auto name = label(readback::string(entry));
        if (name.empty()) return {}; // Never fabricate a shorter path.
        names.push_back(std::move(name));
    }
    return names;
}

// Parse exactly the body already obtained for the counters. There is no
// second controller request, and no raw document or extra metadata escapes.
inline std::optional<Metrics> sample(View body, TraceFrame& frame) {
    frame.valid = frame.truncated = false;
    frame.rows.clear();
    const auto doc = readback::parse(body, http::connections_limit);
    auto* root = yyjson_doc_get_root(doc.get());
    const auto metrics = readback::metrics_root(root);
    if (!metrics) return {};
    frame.rows.reserve(std::min<std::size_t>(metrics->connections, max_rows));
    std::set<View> ids;
    std::size_t i, n;
    yyjson_val* item;
    yyjson_arr_foreach(yyjson_obj_get(root, "connections"), i, n, item) {
        if (i >= max_rows) { frame.truncated = true; break; }
        auto* meta = yyjson_obj_get(item, "metadata");
        const auto id = field(item, "id");
        if (!readback::object(item) || !readback::object(meta) ||
            !valid_id(id) || !ids.insert(id).second) {
            frame.truncated = true;
            continue;
        }
        TraceRow row;
        row.id = id;
        row.host = target(meta);
        const auto process = field(meta, "process");
        row.process = filename(process.empty() ? field(meta, "processPath") : process);
        row.network = label(field(meta, "network"));
        row.inbound = label(field(meta, "type"));
        row.source_ip = literal(field(meta, "sourceIP"));
        row.source_port = port(meta, "sourcePort");
        row.destination_port = port(meta, "destinationPort");
        row.rule = label(field(item, "rule"));
        row.payload = rule_value(field(item, "rulePayload"));
        row.chains = chain(yyjson_obj_get(item, "chains"));
        row.upload = number(item, "upload");
        row.download = number(item, "download");
        frame.rows.push_back(std::move(row));
    }
    frame.valid = true;
    return metrics;
}

} // namespace fc::core::trace_detail
