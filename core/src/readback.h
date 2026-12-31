#pragma once

#include <fc/core_platform.h>
#include "http_reply.h"
#include "../../src/lan_policy.h"
#include <yyjson.h>
#include <algorithm>
#include <set>

namespace fc::core::readback {

using Document = std::unique_ptr<yyjson_doc, decltype(&yyjson_doc_free)>;

inline Document parse(std::string_view body, std::size_t limit = http::body_limit) {
    return {body.empty() || body.size() > limit ? nullptr :
        yyjson_read(body.data(), body.size(), YYJSON_READ_NOFLAG), &yyjson_doc_free};
}

inline std::string_view string(yyjson_val* val) {
    return yyjson_is_str(val) ? std::string_view(yyjson_get_str(val), yyjson_get_len(val)) :
                               std::string_view{};
}

inline bool object(yyjson_val* obj) {
    if (!yyjson_is_obj(obj) || yyjson_obj_size(obj) > 512) return false;
    std::set<std::string_view> keys;
    std::size_t index, count;
    yyjson_val *key, *value;
    yyjson_obj_foreach(obj, index, count, key, value) {
        if (!keys.insert(string(key)).second) return false;
    }
    return true;
}

inline bool flag(yyjson_val* obj, const char* key, bool expected) {
    const auto v = yyjson_obj_get(obj, key);
    return yyjson_is_bool(v) && yyjson_get_bool(v) == expected;
}

inline Status version(std::string_view body, std::string& out) {
    const auto doc = parse(body);
    const auto root = yyjson_doc_get_root(doc.get());
    if (!object(root) || !flag(root, "meta", true)) return {Error::invalid_response};
    const auto text = string(yyjson_obj_get(root, "version"));
    if (text.empty() || text.size() > 96 ||
        std::ranges::any_of(text, [](unsigned char c) { return c < 33 || c > 126; }))
        return {Error::invalid_response};
    if (!out.empty() && out != text) return {Error::controller_identity};
    out = text;
    return {};
}

// Go writes netip prefixes in canonical notation. Compare the decoded
// networks, including lengths, instead of the spelling of IPv6 addresses.
inline bool prefixes(yyjson_val* list, const std::vector<std::string>& expected) {
    if (expected.empty() && yyjson_is_null(list)) return true;
    if (!yyjson_is_arr(list) || yyjson_arr_size(list) != expected.size()) return false;
    size_t i, count;
    yyjson_val* value;
    yyjson_arr_foreach(list, i, count, value) {
        bool host_bits = false;
        auto net = mihomo::lan::parse_network(string(value), &host_bits);
        if (!net || host_bits || net != mihomo::lan::parse_network(expected[i])) return false;
    }
    return true;
}

inline Status config(std::string_view body, int port, std::string_view mode, bool lan,
                     std::string_view device, bool protection, const mihomo::Profile* shared = nullptr) {
    const auto doc = parse(body);
    const auto root = yyjson_doc_get_root(doc.get());
    if (!object(root)) return {Error::invalid_response};
    const auto tun = yyjson_obj_get(root, "tun");
    const auto mixed = yyjson_obj_get(root, "mixed-port");
    // Managed LAN uses named TCP listeners instead of the built-in mixed
    // port. The exact owning sockets are checked independently.
    if (shared && (!lan || protection || string(yyjson_obj_get(root, "bind-address")) != shared->bind_address ||
        !prefixes(yyjson_obj_get(root, "lan-allowed-ips"), mihomo::lan::runtime_allowed(*shared)) ||
        !prefixes(yyjson_obj_get(root, "lan-disallowed-ips"), shared->lan_disallowed_ips)))
        return {Error::config_mismatch};
    if (shared) port = 0;
    if (!yyjson_is_uint(mixed) || yyjson_get_uint(mixed) != static_cast<unsigned>(port) ||
        !flag(root, "allow-lan", lan) || string(yyjson_obj_get(root, "mode")) != mode ||
        !object(tun) || !flag(tun, "enable", !device.empty())) return {Error::config_mismatch};
    if (!device.empty() && (string(yyjson_obj_get(tun, "device")) != device ||
        !flag(tun, "auto-route", true) || (protection && !flag(tun, "strict-route", true))))
        return {Error::config_mismatch};
    return {};
}

inline Status delay(std::string_view body, std::optional<std::uint32_t>& out) {
    const auto doc = parse(body);
    const auto root = yyjson_doc_get_root(doc.get());
    if (!object(root)) return {Error::invalid_response};
    const auto value = yyjson_obj_get(root, "delay");
    if (!yyjson_is_uint(value) || !yyjson_get_uint(value) || yyjson_get_uint(value) > 65535)
        return {Error::probe_failed};
    out = static_cast<std::uint32_t>(yyjson_get_uint(value));
    return {};
}

// mihomo's empty tracker slice encodes as null. A missing field or malformed
// counter is a failed sample, not a reset. Counters retain no individual records.
inline std::optional<Metrics> metrics_root(yyjson_val* root) {
    if (!object(root)) return {};
    const auto up = yyjson_obj_get(root, "uploadTotal");
    const auto down = yyjson_obj_get(root, "downloadTotal");
    const auto rows = yyjson_obj_get(root, "connections");
    if (!yyjson_is_uint(up) || !yyjson_is_uint(down) ||
        yyjson_get_uint(up) > INT64_MAX || yyjson_get_uint(down) > INT64_MAX ||
        (!yyjson_is_null(rows) && !yyjson_is_arr(rows))) return {};
    std::size_t index, count;
    yyjson_val* row;
    yyjson_arr_foreach(rows, index, count, row) {
        if (!yyjson_is_obj(row)) return {};
    }
    return Metrics{yyjson_get_uint(up), yyjson_get_uint(down),
                   static_cast<std::uint32_t>(yyjson_arr_size(rows)), std::chrono::steady_clock::now()};
}

inline std::optional<Metrics> metrics(std::string_view body) {
    const auto doc = parse(body, http::connections_limit);
    return metrics_root(yyjson_doc_get_root(doc.get()));
}

} // namespace fc::core::readback
