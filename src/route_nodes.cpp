#include "route_nodes.h"
#include "feed_link_options.h"
#include "feed_store.h"
#include "node_credentials.h"
#include "yaml_tree.h"

#include "platform_text.h"

#include <algorithm>
#include <charconv>
#include <map>
#include <set>
#include <string_view>

namespace fc {
namespace {
using View = std::string_view;
using mihomo::detail::Item;
using feed::detail::Row;
using feed::detail::Mapping;
using feed::detail::Unavailable;
using feed::detail::quote;
using feed::detail::type_of;

struct SnapshotGuard {
    feed::Snapshot& snapshot;
    ~SnapshotGuard() {
        platform_text::wipe(snapshot.body.data(), snapshot.body.size());
        platform_text::wipe(snapshot.location.data(), snapshot.location.size());
    }
};

std::string lowercase(View text) {
    std::string type(text);
    for (auto& c : type) if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
    return type;
}

Mapping base(const Endpoint& node, const RouteHop& hop) {
    Mapping out;
    out.text("name", hop.name);
    out.option("dialer-proxy", hop.dialer);
    out.text("type", type_of(node.protocol));
    View server = node.options.server;
    if (server.starts_with('[') && server.ends_with(']')) server = server.substr(1, server.size() - 2);
    out.text("server", server);
    out.put("port", std::to_string(std::stoi(node.options.port)));
    if (node.protocol == "HTTPS") out.flag("tls", true);
    return out;
}

void manual(Mapping& out, const Endpoint& node) {
    const auto& o = node.options;
    if (!node_problem(node.protocol, o).empty() || node.subscription_node) throw Unavailable{};
    const auto type = type_of(node.protocol);
    const bool account = type == "socks5" || type == "http";
    if (type != "http") out.flag("udp", o.udp);
    if (type == "ss") out.text("cipher", o.cipher);
    if (o.tls) out.option(type == "vless" ? "servername" : "sni", o.sni);
    if (!node.has_credentials && account) return;
    const auto auth = local_credentials(node);
    if (!auth || (account && auth->username.empty())) throw Unavailable{};
    if (type == "vless" || type == "trojan") {
        const auto& t = auth->transport;
        if (o.network == "TCP") out.text("network", "tcp");
        else transport(out, o.network == "WebSocket" ? "ws" : "grpc", t.ws_host, t.ws_path, t.grpc_service);
        if (type == "vless") {
            out.flag("tls", o.tls);
            if (t.vision) out.text("flow", "xtls-rprx-vision");
            if (t.reality) {
                Mapping reality;
                reality.text("public-key", t.public_key);
                reality.option("short-id", t.short_id);
                out.put("reality-opts", reality.finish());
                out.text("client-fingerprint", t.fingerprint);
            }
        }
    }
    if (account) out.text("username", auth->username);
    if (type == "vless") out.text("uuid", auth->uuid);
    else out.text("password", auth->password);
}

// Expand only the chosen row. Imported YAML may inherit from templates
// outside 'proxies'. Explicit fields win, then the first merged mapping.
// Cap visits, nesting and expanded bytes independently of the input size.
class YamlOptions {
    using Fields = std::map<View, const Item*>;
    const Row& row;
    size_t& remaining;
    const Item& resolve(const Item& item, int depth) {
        if (depth > 64 || !remaining || item.tagged) throw Unavailable{};
        --remaining;
        const Item& result = item.reference ? *row.anchors->at(item.reference) : item;
        if (result.tagged) throw Unavailable{};
        return result;
    }
    void fields(Fields& result, const Item& item, int depth) {
        const auto& map = resolve(item, depth);
        if (map.kind != YAML_MAPPING_START_EVENT || remaining < map.children.size()) throw Unavailable{};
        remaining -= map.children.size();
        for (const auto& child : map.children)
            if (!child.merge) result.try_emplace(child.key, &child);
        if (const auto* merge = map.find("<<"); merge && merge->merge) {
            const auto& from = resolve(*merge, depth + 1);
            if (from.kind == YAML_SEQUENCE_START_EVENT) {
                for (const auto& alias : from.children) fields(result, alias, depth + 1);
            } else fields(result, from, depth + 1);
        }
    }
    std::string value(const Item& entry, int depth) {
        const auto& item = resolve(entry, depth);
        if (item.kind == YAML_SEQUENCE_START_EVENT) {
            std::string list = "[";
            for (const auto& child : item.children) {
                if (list.size() > 1) list += ", ";
                list += value(child, depth + 1);
                if (list.size() > mihomo::max_import_bytes) throw Unavailable{};
            }
            return list + "]";
        }
        if (item.kind == YAML_MAPPING_START_EVENT) {
            Mapping map;
            Fields children;
            fields(children, item, depth);
            for (auto [key, child] : children) map.put(key, value(*child, depth + 1));
            return map.finish();
        }
        const auto& text = item.scalar();
        if (item.plain && entry.key != "password" && entry.key != "username" && entry.key != "uuid" &&
            entry.key != "token" && entry.key != "short-id" && entry.key != "psk") {
            if (text == "true" || text == "false" || text == "null") return text;
            double n = 0;
            auto parsed = std::from_chars(text.data(), text.data() + text.size(), n);
            if (parsed.ec == std::errc{} && parsed.ptr == text.data() + text.size()) return text;
        }
        return quote(text);
    }
public:
    YamlOptions(const Row& input, size_t& budget) : row(input), remaining(budget) {}
    void append(Mapping& out, const Endpoint& node) {
        Fields options;
        fields(options, *row.yaml, 0);
        const auto type = type_of(node.protocol);
        const auto require = [&](View key) {
            if (resolve(*options.at(key), 1).scalar().empty()) throw Unavailable{};
        };
        if (type == "vless" || type == "vmess") require("uuid");
        if (type == "ss" || type == "ssr") require("cipher");
        if (type == "ss" || type == "ssr" || type == "trojan" || type == "hysteria2" || type == "anytls")
            require("password");
        for (auto [key, child] : options) {
            // A provider's hop must never redirect the route the user wired.
            const auto field = lowercase(key);
            if (field == "name" || field == "type" || field == "server" || field == "port" ||
                field == "dialer-proxy" || (field == "tls" && node.protocol == "HTTPS")) continue;
            out.put(key, value(*child, 1));
        }
    }
};

std::optional<std::vector<std::string>> resolve_nodes(const std::vector<RouteHop>& hops,
                                                      const std::vector<Endpoint>& nodes,
                                                      const std::vector<Subscription>& sources) try {
    std::map<View, const Endpoint*> requested;
    std::set<View> names;
    for (const auto& hop : hops) {
        if (hop.id.empty() || hop.name.empty() || hop.dialer == hop.name || !names.insert(hop.name).second)
            return {};
        requested.emplace(hop.id, nullptr);
    }
    for (const auto& node : nodes) {
        auto it = requested.find(node.id);
        if (it != requested.end() && !node.retired) it->second = &node;
    }
    std::vector<std::string> result(hops.size());
    size_t bytes = 0, visits = 524288;
    auto emit = [&](size_t i, const Endpoint& node, const Row* row) {
        auto out = base(node, hops[i]);
        if (!row) manual(out, node);
        else if (row->yaml) YamlOptions(*row, visits).append(out, node);
        else link_options(out, node.protocol, row->link);
        result[i] = out.finish();
        bytes += result[i].size();
        if (bytes > mihomo::max_import_bytes) throw Unavailable{};
    };
    std::map<int, std::multimap<int, size_t>> feeds;
    for (size_t i = 0; i < hops.size(); ++i) {
        const auto* node = requested.at(hops[i].id);
        if (!node || node->options.server.empty()) return {};
        if (node->source == local_source) emit(i, *node, nullptr);
        else if (node->subscription_node && node->feed_order >= 0) feeds[node->source].emplace(node->feed_order, i);
        else return {};
    }

    // A single protected snapshot and parse per selected source. A slot is
    // permanent, but its order may change on each update. Never use names
    // (including duplicate labels), hostnames or list positions as identity.
    for (const auto& [source, orders] : feeds) {
        const auto& profile = sources.at(source);
        if (profile.removed || !profile.real()) return {};
        auto snapshot = feed::read(profile.id, profile.snapshot);
        if (!snapshot) return {};
        SnapshotGuard guard{*snapshot};
        std::map<int, size_t> slots;
        for (size_t i = 0; i < snapshot->slots.size(); ++i) {
            const int order = snapshot->slots[i].order;
            if (order >= 0) slots.emplace(order, i);
        }
        auto parsed = feed::detail::visit(snapshot->body, [&](int order, const feed::ParsedNode& n, const Row& row) {
            auto [it, last] = orders.equal_range(order);
            for (; it != last; ++it) {
                const auto i = it->second;
                const auto slot = slots.at(order);
                const auto& node = *requested.at(hops[i].id);
                if (node.id != profile.id + "-" + std::to_string(slot) || n != snapshot->slots[slot].node ||
                    n.protocol != node.protocol || n.host != node.options.server || n.name != node.name ||
                    std::to_string(n.port) != node.options.port) throw Unavailable{};
                emit(i, node, &row);
            }
        }, snapshot->legacy_links);
        if (!parsed.error.empty() || parsed.nodes.size() != slots.size()) return {};
    }
    for (const auto& line : result) if (line.empty()) return {};
    return result;
} catch (...) {
    // No parser or file-system details may reach the status UI.
    return {};
}
} // namespace

std::optional<std::vector<std::string>> route_nodes(const std::vector<RouteHop>& hops) try {
    return resolve_nodes(hops, endpoints(), subscriptions());
} catch (...) {
    return {};
}

RouteResolver snapshot_routes() {
    return [nodes = endpoints(), sources = subscriptions()](const std::vector<RouteHop>& hops) {
        return resolve_nodes(hops, nodes, sources);
    };
}

} // namespace fc
