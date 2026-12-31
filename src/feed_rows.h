#pragma once

#include "feed_parse.h"
#include <functional>
#include <map>
#include <optional>

namespace fc::mihomo::detail { struct Item; }

namespace fc::feed::detail {

// Private link options live for one visitor call only. Import and route
// resolution use the same decoder and therefore accept the same options.
struct WireGuard {
    std::string private_key, public_key, preshared_key, ip, ipv6;
    std::vector<int> reserved;
    std::vector<std::string> allowed_ips, dns;
    int mtu = 0, keepalive = 0;
    bool udp = true;
};
struct Mieru {
    std::string username, password, transport, multiplexing;
    int mtu = 0;
    bool udp = true;
};

// Private fields are for validation and route resolution only. Views expire
// before the parser advances. The index counts accepted rows, like Slot::order.
struct Share {
    std::string_view userinfo, query, vmess_json, ssr;
    bool legacy = false;
    std::optional<WireGuard> wireguard;
    std::optional<Mieru> mieru;
};
struct Row {
    const mihomo::detail::Item* yaml = nullptr;
    const std::map<int, const mihomo::detail::Item*>* anchors = nullptr;
    Share link;
};
using Visitor = std::function<void(int, const ParsedNode&, const Row&)>;
// Cached ordinals follow the writer's original rules, even on older builds
// that kept unconvertible links. New imports use parse_for_cache instead.
ParsedFeed visit(std::string_view bytes, const Visitor& visitor, bool legacy_links = false);
ParsedFeed parse_for_cache(std::string& body);
std::vector<bool> rejected_links(std::string_view bytes, bool legacy_links);

std::string base64(std::string_view encoded);
std::string unescape(std::string_view raw);
std::string_view parameter(std::string_view query, std::string_view key);

} // namespace fc::feed::detail
