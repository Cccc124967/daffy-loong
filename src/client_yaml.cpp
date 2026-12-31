#include "client_yaml.h"
#include "lan_policy.h"
#include "yaml_tree.h"
#include <iomanip>
#include <sstream>

namespace fc::mihomo {
namespace {
using namespace detail;
struct Unsupported {
    std::string key = "live.invalid", field;
};

// Only structural keys can appear in messages. Never pass through values,
// provider names, proxy names, URLs or a native parser's raw stderr.
[[noreturn]] void reject(View key, View field) {
    if (field.empty() || field.size() > 48 ||
        field.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-") != View::npos)
        field = "YAML";
    throw Unsupported{std::string(key), std::string(field)};
}

std::string tun_options(const Item& map, ClientTunnel& tun) {
    if (map.kind != YAML_MAPPING_START_EVENT || map.protected_tree) reject("live.mapping", "tun");
    for (const auto& v : map.children) {
        const auto field = "tun." + v.key;
        const auto& key = v.key;
        auto boolean = [&] {
            if (!v.plain || (v.text != "true" && v.text != "false")) reject("live.flag", field);
            return v.text == "true";
        };
        // The switch owns enablement, and the host verifies the generated
        // interface identity. Never activate TUN merely by opening a file.
        if (key == "enable") { boolean(); continue; }
        if (key == "device") { v.scalar(); continue; }
        if (key == "auto-route" || key == "auto-detect-interface") {
            if (!boolean()) reject("live.route", field);
            continue;
        }
        std::string value;
        if (key == "stack") {
            if (v.text != "system" && v.text != "gvisor" && v.text != "mixed") reject("live.stack", field);
            value = v.text;
            tun.stack = true;
        } else if (key == "mtu" || key == "udp-timeout" || key == "gso-max-size") {
            int n = 0;
            try { n = v.integer(); } catch (const Invalid&) { reject("live.number", field); }
            if (!n || (key == "mtu" && (n < 576 || n > 65535))) reject("live.number", field);
            value = std::to_string(n);
        } else if (key == "strict-route" || key == "endpoint-independent-nat" || key == "gso") {
            value = boolean() ? "true" : "false";
            if (key == "strict-route") tun.strict = true;
        } else if (key == "dns-hijack" || key == "route-address" || key == "route-exclude-address" ||
                   key == "inet4-address" || key == "inet6-address" || key == "include-interface" ||
                   key == "exclude-interface") {
            if (v.kind != YAML_SEQUENCE_START_EVENT) reject("live.list", field);
            std::ostringstream items;
            for (const auto& item : v.children) {
                if (item.kind != YAML_SCALAR_EVENT || item.text.empty() ||
                    std::ranges::any_of(item.text, [](unsigned char c) { return c < 32 || c == 127; }))
                    reject("live.list", field);
                items << "    - " << std::quoted(item.text) << '\n';
            }
            if (key == "dns-hijack") tun.hijack = true;
            if (key == "route-exclude-address") {
                tun.exclusions = items.str();
                continue;
            }
            value = v.children.empty() ? "[]" : "\n" + items.str();
        } else reject("live.unsupported", field);
        tun.options += "  " + key + (value.starts_with('\n') ? ":" + value : ": " + value + "\n");
    }
    return "tun:\n  enable: false\n" + tun.options +
        (tun.exclusions.empty() ? "" : "  route-exclude-address:\n" + tun.exclusions);
}


// This is an envelope for the independent desktop host, not a schema for
// saving or interpreting mihomo. Hand the core the user's actual values,
// including plain scalar types, anchors and protocol-specific options.
std::string launch_body(View source, ClientTunnel& tun, std::size_t& base_size) {
    const auto root = Reader(source).parse();
    if (root.kind != YAML_MAPPING_START_EVENT || root.decorated || root.find("<<")) throw Unsupported{};
    std::string body, disabled_tun;
    for (const auto& part : root.children) {
        const View key = part.key;
        // The manager appends its private loopback controller and fresh token.
        if (key == "external-controller" || key == "secret" || key == "external-controller-cors")
            continue;
        if (key == "tun") {
            disabled_tun = tun_options(part, tun);
            continue;
        }
        // New top-level services can introduce listeners or change routing.
        // Their original text can always be saved without launching anything.
        static constexpr View options[]{
            "mixed-port", "mode", "allow-lan", "bind-address", "lan-allowed-ips", "lan-disallowed-ips",
            "authentication", "skip-auth-prefixes", "port", "socks-port", "redir-port", "tproxy-port",
            "tun", "listeners", "tunnels", "log-level", "ipv6", "unified-delay", "tcp-concurrent",
            "keep-alive-interval", "keep-alive-idle", "disable-keep-alive", "find-process-mode",
            "global-client-fingerprint", "global-ua", "etag-support", "profile", "geodata-mode",
            "geodata-loader", "geox-url", "geo-auto-update", "geo-update-interval", "geosite-matcher",
            "dns", "hosts", "sniffer", "ntp", "proxies", "proxy-providers", "proxy-groups",
            "rule-providers", "sub-rules", "rules"
        };
        if (std::ranges::find(options, key) == std::end(options) && !key.starts_with("x-"))
            reject("live.unsupported", key);
        if (key.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-") != View::npos ||
            part.key_end > part.begin || part.key_end >= part.end) throw Unsupported{};
        body += key;
        if (root.flow) {
            // Quoted JSON-style keys permit a colon without trailing space,
            // whereas an unquoted key in the host's block map requires it.
            body += ": ";
            body += source.substr(part.begin, part.end - part.begin);
        } else body += source.substr(part.key_end, part.end - part.key_end);
        body += '\n';
    }
    if (!root.find("allow-lan")) body += "allow-lan: false\n";
    if (!root.find("mode")) body += "mode: rule\n";
    if (!root.find("mixed-port") && (root.find("port") || root.find("socks-port")))
        body += "mixed-port: 17891\n";
    base_size = body.size();
    body += disabled_tun;
    if (body.size() + 160 > max_import_bytes) throw Unsupported{};
    return body;
}

// Resolve only values inspected by the host. Bound alias traversal even for
// deeply shared merge maps. No expansion or substitution in the actual text.
class Inspection {
    std::map<int, const Item*> anchors;
    int remaining = 524288;
    void index(const Item& value) {
        if (value.anchor_id) anchors.emplace(value.anchor_id, &value);
        for (const auto& child : value.children) index(child);
    }
    const Item& resolve(const Item& value) {
        if (--remaining < 0 || value.tagged) throw Unsupported{};
        if (!value.reference) return value;
        auto it = anchors.find(value.reference);
        if (it == anchors.end() || it->second->tagged) throw Unsupported{};
        return *it->second;
    }
public:
    explicit Inspection(const Item& root) { index(root); }
    const Item* get(const Item& node, View key, int depth = 0) {
        const auto& map = resolve(node);
        if (depth > 64 || map.kind != YAML_MAPPING_START_EVENT) throw Unsupported{};
        if (auto* v = map.find(key)) return &resolve(*v);
        const auto* merge = map.find("<<");
        if (!merge || !merge->merge) return nullptr;
        const auto& from = resolve(*merge);
        if (from.kind != YAML_SEQUENCE_START_EVENT) return get(from, key, depth + 1);
        for (const auto& entry : from.children)
            if (auto* match = get(entry, key, depth + 1)) return match;
        return nullptr;
    }
    bool disabled(const Item& parent, View key) {
        auto* v = get(parent, key);
        return !v || v->scalar() == "false";
    }
};

bool example(View text) {
    if (const auto scheme = text.find("://"); scheme != text.npos) text.remove_prefix(scheme + 3);
    text = text.substr(0, text.find_first_of(":/?#"));
    if (text.ends_with('.')) text.remove_suffix(1);
    if (text == "192.0.2.53" || text == "198.51.100.53") return true;
    if (const auto pos = text.rfind('.'); pos != text.npos) text.remove_prefix(pos + 1);
    return std::ranges::equal(text, View("invalid"), [](char a, char b) {
        return a == b || (a >= 'A' && a <= 'Z' && a - 'A' + 'a' == b);
    });
}

bool safe_path(View path) {
    if (path.starts_with("./")) path.remove_prefix(2);
    if (path.empty() || path.starts_with('/') || path.find_first_of("\\:\r\n") != path.npos)
        return false;
    while (!path.empty()) {
        const auto slash = path.find('/');
        auto part = path.substr(0, slash);
        if (part.empty() || part.ends_with('.') || part.ends_with(' ')) return false;
        if (slash == path.npos) break;
        path.remove_prefix(slash + 1);
    }
    return true;
}

void check_lan(const Item& root, Inspection& view, Profile& p, std::vector<std::string>& skip_auth) {
    if (view.disabled(root, "allow-lan")) return;
    const auto& flag = root.require("allow-lan");
    if (flag.protected_tree || !flag.plain || flag.text != "true") reject("live.flag", "allow-lan");
    p.allow_lan = true;
    // Keep aliases away from the fields rewritten in the private copy.
    // Otherwise moving an anchor could change the meaning of another key.
    for (auto key : {"mixed-port", "bind-address", "lan-allowed-ips", "lan-disallowed-ips",
                     "listeners", "authentication", "skip-auth-prefixes"})
        if (auto* value = root.find(key); value && value->protected_tree) reject("live.mapping", key);
    if (auto* bind = root.find("bind-address")) {
        if (bind->kind != YAML_SCALAR_EVENT) reject("config.error.bind_address", "bind-address");
        p.bind_address = bind->text;
    }
    auto read_list = [&](View key, auto accept) {
        const auto* value = root.find(key);
        if (!value) return;
        if (value->kind != YAML_SEQUENCE_START_EVENT) reject("live.list", key);
        for (const auto& item : value->children) {
            if (item.kind != YAML_SCALAR_EVENT) reject("live.list", key);
            accept(item.text);
        }
    };
    // A pasted configuration must provide its own explicit allowlist.
    // Never inherit the editor's suggested private ranges or mihomo defaults.
    p.lan_allowed_ips.clear();
    read_list("lan-allowed-ips", [&](const auto& s) { p.lan_allowed_ips.push_back(s); });
    read_list("lan-disallowed-ips", [&](const auto& s) { p.lan_disallowed_ips.push_back(s); });
    if (auto issue = lan::validate(p)) reject(issue.key, issue.field);
    read_list("skip-auth-prefixes", [&](const auto& s) {
        if (!lan::loopback_only(s)) reject("live.lanAuth", "skip-auth-prefixes");
        skip_auth.push_back(s);
    });
    if (auto* list = root.find("listeners"); list &&
        (list->kind != YAML_SEQUENCE_START_EVENT || !list->children.empty()))
        reject("live.lanPort", "listeners");
}

// launch_body always produces a block mapping, even for JSON-style input.
// Keep unrelated keys byte-for-byte, including private routes and aliases.
std::string strip_lan(View body, const Item& root, bool replace_mixed) {
    std::string out;
    std::size_t pos = 0;
    for (const auto& part : root.children) {
        if (part.key != "allow-lan" && part.key != "bind-address" && part.key != "lan-allowed-ips" &&
            part.key != "lan-disallowed-ips" && !(replace_mixed &&
                (part.key == "mixed-port" || part.key == "listeners"))) continue;
        if (part.key_begin < pos || part.end > body.size() || part.protected_tree) throw Unsupported{};
        out.append(body.substr(pos, part.key_begin - pos));
        pos = part.end;
    }
    out.append(body.substr(pos));
    return out;
}

std::string lan_base(View base, const Item& root, const Profile& p) {
    std::ostringstream out;
    out.imbue(std::locale::classic());
    out << strip_lan(base, root, true) << "mixed-port: 0\nallow-lan: true\nbind-address: "
        << std::quoted(p.bind_address) << '\n';
    auto list = [&](View key, const std::vector<std::string>& values) {
        out << key << (values.empty() ? ": []\n" : ":\n");
        for (const auto& value : values) out << "  - " << std::quoted(value) << '\n';
    };
    list("lan-allowed-ips", lan::runtime_allowed(p));
    list("lan-disallowed-ips", p.lan_disallowed_ips);

    // In mihomo v1.19.36 the built-in mixed UDP socket does not enforce
    // LAN source ACLs. Use only TCP mixed listeners with inherited auth.
    out << "listeners:\n";
    auto listener = [&](View name, View bind) {
        out << "  - name: " << name << "\n    type: mixed\n    listen: " << std::quoted(bind)
            << "\n    port: " << p.mixed_port << "\n    udp: false\n";
    };
    View bind = p.bind_address;
    if (bind == "*") bind = "0.0.0.0";
    if (bind.starts_with('[')) bind = bind.substr(1, bind.size() - 2);
    listener("daffy-lan", bind);
    if (bind != "127.0.0.1" && bind != "0.0.0.0" && bind.find_first_not_of("0:") != bind.npos)
        listener("daffy-local", "127.0.0.1");
    return out.str();
}

void check_listeners(const Item& root, Inspection& view, Profile& p, int controller,
                     std::vector<ClientListener>& extra, std::vector<std::string>& auth) {
    std::set<int> ports{controller};
    auto add = [&](View field, View text, bool udp) {
        unsigned n = 0;
        const auto last = text.data() + text.size();
        if (std::from_chars(text.data(), last, n).ptr != last || !n || n > 65535 || std::to_string(n) != text)
            reject("live.port", field);
        if (!ports.insert(n).second) reject("live.duplicate", field);
        if (field == "mixed-port") p.mixed_port = n;
        else extra.push_back({static_cast<std::uint16_t>(n), udp, std::string(field)});
    };
    if (!controller || !root.find("mixed-port")) reject("live.port", "mixed-port");
    add("mixed-port", root.require("mixed-port").text, true);
    for (auto key : {"port", "socks-port", "redir-port", "tproxy-port"}) {
        const auto* v = view.get(root, key);
        if (!v || v->text == "0") continue;
        if (View(key) == "redir-port" || View(key) == "tproxy-port") reject("live.unsupported", key);
        if (p.allow_lan) reject("live.lanPort", key);
        add(key, v->text, View(key) == "socks-port");
    }
    if (const auto* list = view.get(root, "listeners")) {
        std::set<std::string> names;
        if (list->kind != YAML_SEQUENCE_START_EVENT) reject("live.list", "listeners");
        for (const auto& entry : list->list()) {
            if (entry.protected_tree || entry.find("<<")) reject("live.mapping", "listeners");
            for (const auto& item : entry.children)
                if (item.key != "type" && item.key != "port" && item.key != "listen" && item.key != "name" &&
                    item.key != "udp" && item.key != "users" && item.key != "proxy" && item.key != "rule")
                    reject("live.unsupported", "listeners." + item.key);
            const auto* name = entry.find("name");
            if (!name || name->text.empty() || !names.insert(name->text).second) reject("live.name", "listeners.name");
            const auto* host = entry.find("listen");
            if (!host || host->text != "127.0.0.1") reject("live.loopback", "listeners.listen");
            const auto* type = entry.find("type");
            if (!type || (type->text != "http" && type->text != "mixed" && type->text != "socks"))
                reject("live.kind", "listeners.type");
            bool udp = false;
            try { entry.read("udp", udp); } catch (const Invalid&) { reject("live.flag", "listeners.udp"); }
            const auto* port = entry.find("port");
            if (!port) reject("live.port", "listeners.port");
            add("listeners.port", port->text, udp && type->text != "http");
        }
    }
    if (const auto* list = view.get(root, "authentication")) {
        if (list->kind != YAML_SEQUENCE_START_EVENT) reject("live.auth", "authentication");
        std::set<View> users;
        for (const auto& entry : list->children) {
            const View pair = entry.text;
            const auto colon = pair.find(':');
            if (colon == pair.npos || !colon || colon + 1 == pair.size() ||
                pair.find_first_of("\r\n") != pair.npos || !users.insert(pair.substr(0, colon)).second)
                reject("live.auth", "authentication");
            auth.emplace_back(pair);
        }
    }
    if (const auto* dns = view.get(root, "dns")) {
        if (const auto* listen = view.get(*dns, "listen"); listen && !listen->scalar().empty()) {
            View value = listen->text;
            constexpr View prefix = "127.0.0.1:";
            if (!value.starts_with(prefix)) reject("live.loopback", "dns.listen");
            if (!view.disabled(*dns, "enable")) add("dns.listen", value.substr(prefix.size()), true);
        }
    }
}

bool compatible(const Item& root, Profile& p, int controller, std::vector<ClientListener>& extra,
                std::vector<std::string>& auth, std::vector<std::string>& skip_auth) {
    Inspection view(root);
    if (root.kind != YAML_MAPPING_START_EVENT || root.find("<<") ||
        root.find("external-controller") || root.find("secret")) return false;
    check_lan(root, view, p, skip_auth);
    check_listeners(root, view, p, controller, extra, auth);
    root.read("mode", p.mode);
    for (auto& c : p.mode) if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
    if (p.mode != "direct" && p.mode != "rule" && p.mode != "global") reject("live.mode", "mode");
    root.read("ipv6", p.ipv6);
    if (auto* v = view.get(root, "tunnels"); v && !v->list().empty()) reject("live.unsupported", "tunnels");
    if (auto* v = view.get(root, "ntp"); v && !view.disabled(*v, "enable")) reject("live.unsupported", "ntp.enable");
    p.dns_enabled = false;
    if (auto* dns = view.get(root, "dns")) {
        p.dns_enabled = !view.disabled(*dns, "enable");
        for (auto key : {"nameserver", "default-nameserver", "proxy-server-nameserver", "fallback"})
            if (auto* list = view.get(*dns, key))
                for (const auto& addr : list->list()) if (example(addr.scalar())) reject("live.example", std::string("dns.") + key);
    }
    for (auto key : {"proxy-providers", "rule-providers"}) {
        if (auto* providers = view.get(root, key)) {
            if (providers->kind != YAML_MAPPING_START_EVENT || providers->find("<<")) return false;
            for (const auto& entry : providers->children) {
                if (auto* path = view.get(entry, "path"); path && !safe_path(path->scalar())) reject("live.path", std::string(key) + ".path");
                if (auto* url = view.get(entry, "url"); url && example(url->scalar())) reject("live.example", std::string(key) + ".url");
            }
        }
    }
    if (auto* groups = view.get(root, "proxy-groups"))
        for (const auto& group : groups->list()) {
            if (view.get(group, "x-daffy-home")) reject("live.node", "proxy-groups");
            if (auto* url = view.get(group, "url"); url && example(url->scalar())) reject("live.example", "proxy-groups.url");
        }
    if (auto* nodes = view.get(root, "proxies")) {
        for (const auto& node : nodes->list()) {
            if (view.get(node, "x-daffy-route") || view.get(node, "x-daffy-hop")) reject("live.node", "proxies");
            if (auto* server = view.get(node, "server"); server && example(server->scalar())) reject("live.example", "proxies.server");
            if (auto* endpoint = view.get(node, "port")) {
                const auto n = endpoint->port();
                if (n == controller || n == p.mixed_port || endpoint->text != std::to_string(n))
                    reject("live.duplicate", "proxies.port");
            }
        }
    }
    return true;
}
} // namespace

std::shared_ptr<const ClientYaml> compile_client_yaml(std::string_view source, std::uint16_t controller,
                                                      bool runtime_only, RuntimeIssue* issue, RouteLabels labels) try {
    if (issue) *issue = {};
    auto doc = std::shared_ptr<ClientYaml>(new ClientYaml);
    doc->body_ = launch_body(source, doc->tunnel_, doc->base_size_);
    const auto root = Reader(doc->body_).parse();
    if (!compatible(root, doc->profile_, controller, doc->listeners_, doc->authentication_, doc->skip_auth_)) return {};
    if (doc->profile_.allow_lan) {
        doc->managed_base_ = lan_base(doc->without_tun(), root, doc->profile_);
    } else if (root.find("bind-address") || root.find("lan-allowed-ips") || root.find("lan-disallowed-ips")) {
        // Dormant ACLs in a saved plan must not block the local proxy when
        // sharing is disabled. Do not mutate the editor or the source body.
        doc->managed_base_ = strip_lan(doc->without_tun(), root, false) + "allow-lan: false\n";
    }
    if (doc->managed_base_.size() + doc->body_.size() - doc->base_size_ + 160 > max_import_bytes)
        throw Unsupported{};
    doc->controller_ = controller;
    doc->route_labels_ = std::move(labels);
    if (!runtime_only) doc->source_ = source;
    return doc;
} catch (const Unsupported& e) {
    if (issue) *issue = {e.key, e.field};
    return {};
} catch (const detail::Invalid&) {
    return {};
}

bool ClientYaml::same_lan(const ClientYaml& other) const {
    const auto& a = profile_;
    const auto& b = other.profile_;
    return a.allow_lan && b.allow_lan && a.mixed_port == b.mixed_port &&
        a.bind_address == b.bind_address && a.lan_allowed_ips == b.lan_allowed_ips &&
        a.lan_disallowed_ips == b.lan_disallowed_ips && authentication_ == other.authentication_ &&
        skip_auth_ == other.skip_auth_;
}

std::shared_ptr<const ClientYaml> loopback_only(const ClientYaml& input) try {
    auto text = strip_lan(input.body(), Reader(input.body()).parse(), false);
    text += "allow-lan: false\n";
    auto result = compile_client_yaml(text, input.controller_port(), true, nullptr, input.route_labels());
    if (!result || result->profile().allow_lan) return {};
    return result;
} catch (const Unsupported&) {
    return {};
} catch (const detail::Invalid&) {
    return {};
}
} // namespace fc::mihomo
