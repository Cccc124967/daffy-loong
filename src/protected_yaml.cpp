#include "protected_yaml.h"
#include "yaml_tree.h"

#include <iomanip>
#include <sstream>

namespace fc::mihomo {
namespace {
using detail::Item;
using detail::View;
using strict::Transport;

// Only fixed field labels can leave this compiler on failure. Never report
// user-supplied keys, node names, addresses or native parser diagnostics.
struct Unsupported { View field; };
[[noreturn]] void reject(View field) { throw Unsupported{field}; }

bool one_of(View text, std::initializer_list<View> choices) {
    return std::ranges::find(choices, text) != choices.end();
}

View trim(View value) {
    const auto start = value.find_first_not_of(" \t");
    if (start == value.npos) return {};
    return value.substr(start, value.find_last_not_of(" \t") - start + 1);
}

void printable(View value) {
    if (std::ranges::any_of(value, [](unsigned char c) { return c < 32 || c == 127; }) ||
        value.find("\xc2\x85") != value.npos || value.find("\xe2\x80\xa8") != value.npos ||
        value.find("\xe2\x80\xa9") != value.npos) reject("YAML.scalar");
}

std::string quote(View value) {
    printable(value);
    std::ostringstream out;
    out << std::quoted(value);
    return out.str();
}

// Rebuild a small set of whitelisted option trees. In particular, never
// splice indentation, block scalar contents, comments or user keys into
// the private document. Preserve text even for numeric passwords.
std::string value_of(const Item& item) {
    if (item.kind == YAML_SCALAR_EVENT) {
        if (item.plain && !one_of(item.key, {"password", "username", "uuid", "short-id", "token"})) {
            if (item.text == "true" || item.text == "false") return item.text;
            if (!item.text.empty() && item.text.size() <= 18 &&
                (item.text.size() == 1 || item.text.front() != '0') &&
                item.text.find_first_not_of("0123456789") == item.text.npos) return item.text;
        }
        return quote(item.text);
    }
    const bool map = item.kind == YAML_MAPPING_START_EVENT;
    std::string out = map ? "{" : "[";
    for (const auto& child : item.children) {
        if (out.size() != 1) out += ", ";
        if (map) out += quote(child.key) + ": ";
        out += value_of(child);
        if (out.size() > max_import_bytes) reject("YAML.size");
    }
    return out + (map ? "}" : "]");
}

View scalar(const Item& item, View key, View fallback = {}) {
    const auto* field = item.find(key);
    return field ? View(field->scalar()) : fallback;
}

bool flag(const Item& item, View key, bool fallback = false) {
    item.read(key, fallback);
    return fallback;
}

bool is_name(View name) {
    if (name.empty() || name.size() > 512 || trim(name) != name || name == "." || name == ".." ||
        name.find_first_of(",%") != name.npos) return false;
    // mihomo trims Unicode whitespace in CSV rule targets.
    for (const View space : {"\u00a0", "\u1680", "\u2000", "\u2001", "\u2002", "\u2003",
         "\u2004", "\u2005", "\u2006", "\u2007", "\u2008", "\u2009", "\u200a", "\u202f", "\u205f", "\u3000"})
        if (name.starts_with(space) || name.ends_with(space)) return false;
    printable(name);
    return !one_of(name, {"DIRECT", "REJECT", "REJECT-DROP", "COMPATIBLE", "PASS", "PASS-RULE", "FC-DNS"});
}

bool hostname(View name) {
    if (name.size() > 253 || name.empty() || name.back() == '.' || name.find('.') == name.npos ||
        name.find_first_not_of("0123456789.") == name.npos) return false;
    while (!name.empty()) {
        const auto dot = name.find('.');
        const auto label = name.substr(0, dot);
        if (label.empty() || label.size() > 63 || label.front() == '-' || label.back() == '-' ||
            label.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-") != label.npos)
            return false;
        if (dot == name.npos) break;
        name.remove_prefix(dot + 1);
    }
    return true;
}

struct Hop {
    const Item* item{};
    View type, dialer;
    strict::ProxyEndpoint peer;
    bool supports_udp{}, quic{}, datagram{}, tls{}, send_tcp{}, send_udp{};
};

// A fixed server and port must fully describe the physical connection.
// Port hopping, separately negotiated UDP relays and uninspected plugins
// cannot be turned into a broad firewall exception.
Hop parse_hop(const Item& node) {
    Hop hop;
    hop.item = &node;
    hop.type = scalar(node, "type");
    const auto type = hop.type;
    hop.quic = type == "hysteria2" || type == "tuic";
    hop.datagram = type == "ss";
    const bool vm = type == "vless" || type == "vmess";
    if (!hop.quic && !hop.datagram && !vm && !one_of(type, {"socks5", "http", "trojan", "anytls"}))
        reject("proxies.type");
    for (const auto& field : node.children) {
        if (!one_of(field.key, {"name", "type", "server", "port", "dialer-proxy", "udp", "tcp-fast-open",
                "tfo", "mptcp", "username", "password", "uuid", "token", "cipher", "alterId",
                "tls", "servername", "sni", "client-fingerprint", "fingerprint", "skip-cert-verify",
                "network", "grpc-opts", "ws-opts", "h2-opts", "headers", "reality-opts", "flow",
                "encryption", "packet-encoding", "xudp", "alpn", "up", "down", "obfs", "obfs-password",
                "congestion-controller", "udp-relay-mode", "reduce-rtt", "heartbeat-interval",
                "idle-session-check-interval", "idle-session-timeout", "min-idle-session"}))
            reject("proxies.options");
    }
    if (const auto net = scalar(node, "network"); !net.empty() &&
        !(net == "tcp" || ((vm || type == "trojan") && one_of(net, {"ws", "grpc", "h2"}))))
        reject("proxies.network");
    if (flag(node, "mptcp")) reject("proxies.mptcp");
    if (node.find("dialer-proxy")) {
        hop.dialer = scalar(node, "dialer-proxy");
        if (!is_name(hop.dialer) || hop.dialer == "GLOBAL") reject("proxies.dialer-proxy");
    }
    if ((type == "ss" && scalar(node, "cipher").empty()) ||
        (one_of(type, {"ss", "trojan", "hysteria2", "anytls"}) && scalar(node, "password").empty()) ||
        (vm && scalar(node, "uuid").empty()) ||
        (type == "tuic" && scalar(node, "token").empty() &&
            (scalar(node, "uuid").empty() || scalar(node, "password").empty())))
        reject("proxies.authentication");
    hop.peer.ip = node.require("server").scalar();
    hop.peer.port = static_cast<std::uint16_t>(node.require("port").port());
    if (!strict::valid_peer(hop.peer) && !hostname(hop.peer.ip)) reject("proxies.server");
    hop.tls = hop.quic || type == "trojan" || type == "anytls" || flag(node, "tls");
    // SOCKS5 UDP ASSOCIATE may redirect to a new port or address.
    hop.supports_udp = type != "http" && type != "socks5" && flag(node, "udp", hop.quic);
    return hop;
}

struct SessionRule {
    std::string condition;
    View target;
    bool no_resolve{};
};

SessionRule read_rule(View line, bool strict_mode) {
    printable(line);
    auto take = [&] {
        const auto comma = line.find(',');
        if (comma == line.npos) reject("rules.syntax");
        const auto part = trim(line.substr(0, comma));
        line.remove_prefix(comma + 1);
        return part;
    };
    auto type = take();
    SessionRule rule;
    if (type != "MATCH") {
        // GEOIP/GEOSITE may trigger a bootstrap download when the database
        // is absent. A protected launch never opts into a new data source.
        if (!one_of(type, {"DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "IP-CIDR", "IP-CIDR6",
                           "DST-PORT", "SRC-PORT", "SRC-IP-CIDR", "NETWORK", "PROCESS-NAME",
                           "PROCESS-PATH"})) reject("rules.type");
        const auto value = take();
        if (value.empty() || (type == "NETWORK" && !one_of(value, {"TCP", "UDP"}))) reject("rules.value");
        rule.condition = std::string(type) + "," + std::string(value);
        if (line.find(',') != line.npos) {
            rule.target = take();
            if (trim(line) != "no-resolve" || !one_of(type, {"IP-CIDR", "IP-CIDR6"}))
                reject("rules.options");
            rule.no_resolve = true;
        } else rule.target = trim(line);
        if (rule.target == "DIRECT" && !strict_mode) {
            if (type == "NETWORK" || value.find('*') != value.npos || value == "+" || value == ".")
                reject("rules.DIRECT");
            if (one_of(type, {"IP-CIDR", "IP-CIDR6", "SRC-IP-CIDR"})) {
                const auto slash = value.find('/');
                if (slash == value.npos || slash + 1 == value.size() || value[slash+1] == '0')
                    reject("rules.DIRECT");
            }
            if (type == "DST-PORT" || type == "SRC-PORT") {
                std::uint16_t port{};
                const auto end = value.data() + value.size();
                const auto parsed = std::from_chars(value.data(), end, port);
                if (parsed.ec != std::errc{} || parsed.ptr != end || !port || port == 53 || port == 853)
                    reject("rules.DIRECT");
            }
        }
    } else rule.target = trim(line);
    if (rule.target == "DIRECT" && type == "MATCH") reject("rules.MATCH");
    if (rule.target == "DIRECT" && strict_mode) rule.target = "REJECT";
    if (rule.target != "DIRECT" && rule.target != "REJECT" && !is_name(rule.target)) reject("rules.target");
    return rule;
}

// Freeze each static selector at the same default used by a fresh, isolated
// Home session. Neither unselected members nor dormant YAML nodes receive
// a peer permit. The selected node's dialer chain remains intact.
struct Graph {
    std::map<View, const Item*> nodes, groups;
    std::map<View, View> labels, selected;
    std::map<View, Hop> used;

    explicit Graph(const Item& root, const RouteLabels& trusted) {
        for (const auto& label : trusted)
            if (!labels.emplace(label.alias, label.dialer).second) reject("route_labels");
        for (const auto& node : root.require("proxies").list()) {
            const auto name = scalar(node, "name");
            if (!is_name(name) || name == "GLOBAL" || !nodes.emplace(name, &node).second)
                reject("proxies.name");
        }
        if (const auto* list = root.find("proxy-groups")) {
            for (const auto& group : list->list()) {
                const auto name = scalar(group, "name");
                if (!is_name(name) || nodes.contains(name) || !groups.emplace(name, &group).second)
                    reject("proxy-groups.name");
            }
        }
    }

    View select(View name, int depth = 0) {
        if (nodes.contains(name)) return name;
        if (depth >= 32 || !groups.contains(name)) reject("proxy-groups.target");
        if (const auto it = selected.find(name); it != selected.end()) {
            if (it->second.empty()) reject("proxy-groups.cycle");
            return it->second;
        }
        const auto& group = *groups.at(name);
        if (scalar(group, "type") != "select") reject("proxy-groups.type");
        for (const auto& item : group.children)
            if (!one_of(item.key, {"name", "type", "proxies", "default-selected", "hidden", "icon", "empty-fallback"}))
                reject("proxy-groups.options");
        if (scalar(group, "empty-fallback", "REJECT") != "REJECT") reject("proxy-groups.fallback");
        const auto& members = group.require("proxies").list();
        if (members.empty()) reject("proxy-groups.proxies");
        const auto choice = scalar(group, "default-selected", members.front().scalar());
        bool present = false;
        for (const auto& member : members) {
            const auto& candidate = member.scalar();
            if (candidate == choice) present = true;
            if (candidate == "DIRECT" || candidate == "GLOBAL" ||
                (!nodes.contains(candidate) && !groups.contains(candidate) && candidate != "REJECT"))
                reject("proxy-groups.proxies");
        }
        if (!present || choice == "REJECT") reject("proxy-groups.default-selected");
        selected.emplace(name, View{});
        return selected.at(name) = select(choice, depth + 1);
    }

    // Collapse nested selectors, then follow the actual dialer edges from
    // exit to physical first hop. Avoid exposing secondary hops as peers.
    using Path = std::vector<Hop*>;
    Path path(View name) {
        Path result;
        std::set<View> visited;
        while (!name.empty()) {
            name = select(name);
            if (visited.size() == 32 || !visited.insert(name).second) reject("proxies.cycle");
            auto [it, added] = used.try_emplace(name);
            auto& hop = it->second;
            if (added) {
                if (used.size() > 256) reject("proxies.size");
                hop = parse_hop(*nodes.at(name));
                if (!labels.empty() && (!labels.contains(name) || labels.at(name) != hop.dialer ||
                    (!hop.dialer.empty() && !nodes.contains(hop.dialer))))
                    reject("route_labels");
                if (!hop.dialer.empty()) hop.dialer = select(hop.dialer);
            }
            result.push_back(&hop);
            name = hop.dialer;
        }
        return result;
    }
};

// A QUIC hop always needs a UDP upstream. A stream tunnel can carry
// datagrams over TCP. Plain Shadowsocks preserves the wire protocol.
bool requirements(const Graph::Path& path, bool udp, bool commit) {
    bool tcp = true;
    for (auto* hop : path) {
        if (udp && !hop->supports_udp) return false;
        if (hop->quic) { tcp = false; udp = true; }
        else if (!hop->datagram) { tcp = true; udp = false; }
        if (commit) {
            hop->send_tcp |= tcp;
            hop->send_udp |= udp;
        }
    }
    return true;
}

void pin_peers(Graph& graph, const ResolvePeer& resolve, ProtectedYaml& result) {
    std::map<std::string, std::string> pins;
    for (auto& [name, hop] : graph.used) {
        auto& peer = hop.peer;
        if (!hop.dialer.empty()) {
            // Do not resolve a downstream name on the physical uplink.
            if (hop.send_udp && !strict::valid_peer(peer)) reject("proxies.dialer-udp");
            continue;
        }
        if (peer.port == 53 || peer.port == 853) reject("proxies.port");
        if (!strict::valid_peer(peer)) {
            if (!resolve || (hop.type == "socks5" && hop.tls)) reject("proxies.resolve");
            auto [it, added] = pins.try_emplace(peer.ip);
            if (added) it->second = resolve(peer.ip);
            peer.ip = it->second;
        }
        if (!strict::valid_peer(peer) || peer.ip.find(':') != peer.ip.npos) reject("proxies.ipv4");
        const auto permit = [&](Transport transport) {
            peer.transport = transport;
            auto& peers = result.first_hops;
            if (std::ranges::find(peers, peer) == peers.end()) peers.push_back(peer);
            if (peers.size() > 256) reject("proxies.size");
        };
        if (hop.send_tcp) permit(Transport::tcp);
        if (hop.send_udp) permit(Transport::udp);
    }
}

void write_node(std::ostream& out, View name, const Hop& hop) {
    const auto& raw = *hop.item;
    const auto original = scalar(raw, "server");
    const bool pinned = original != hop.peer.ip;
    const auto sni = one_of(hop.type, {"vless", "vmess"}) ? "servername" : "sni";
    out << "  - name: " << quote(name) << "\n    type: " << hop.type
        << "\n    server: " << quote(hop.peer.ip) << "\n    port: " << hop.peer.port << '\n';
    if (!hop.dialer.empty()) out << "    dialer-proxy: " << quote(hop.dialer) << '\n';
    if (hop.type != "http") out << "    udp: " << (hop.supports_udp ? "true" : "false") << '\n';
    if (pinned && hop.tls && !raw.find(sni)) out << "    " << sni << ": " << quote(original) << '\n';
    if (pinned && scalar(raw, "network") == "ws") {
        const auto* opts = raw.find("ws-opts");
        const auto* headers = opts ? opts->find("headers") : nullptr;
        if (!headers || (!headers->find("Host") && !headers->find("host"))) {
            if (headers) reject("proxies.ws-opts.headers");
            out << "    ws-opts:\n      headers: {Host: " << quote(original) << "}\n";
            if (opts) {
                if (opts->kind != YAML_MAPPING_START_EVENT) reject("proxies.ws-opts");
                for (const auto& child : opts->children)
                    out << "      " << quote(child.key) << ": " << value_of(child) << '\n';
            }
        } else out << "    ws-opts: " << value_of(*opts) << '\n';
    }
    for (const auto& field : raw.children) {
        if (one_of(field.key, {"name", "type", "server", "port", "dialer-proxy", "udp"})) continue;
        if (field.key == "ws-opts" && pinned && scalar(raw, "network") == "ws") continue;
        out << "    " << field.key << ": " << value_of(field) << '\n';
    }
}

void write_dns(std::ostream& out, const Item& root, const ProtectedYaml& result) {
    // Numeric DoH relayed through the concrete probe target needs no
    // bootstrap lookup. It may not share an allowed TCP first-hop endpoint.
    View server;
    for (auto address : {"1.1.1.1", "1.0.0.1"}) {
        if (std::ranges::find(result.first_hops, strict::ProxyEndpoint{address, 443}) ==
            result.first_hops.end()) {
            server = address;
            break;
        }
    }
    if (server.empty()) reject("dns.nameserver");
    out << "dns:\n  enable: true\n  ipv6: false\n  use-system-hosts: false\n"
           "  use-hosts: false\n  prefer-h3: false\n  fallback: []\n";
    if (const auto* dns = root.find("dns")) {
        if (flag(*dns, "enable") && !scalar(*dns, "listen").empty())
            out << "  listen: " << quote(scalar(*dns, "listen")) << '\n';
        if (scalar(*dns, "enhanced-mode") == "fake-ip") {
            out << "  enhanced-mode: fake-ip\n";
            if (const auto* filter = dns->find("fake-ip-filter"))
                for (const auto& entry : filter->list())
                    if (entry.scalar().find_first_of(":,") != View::npos) reject("dns.fake-ip-filter");
            for (const auto key : {"fake-ip-range", "fake-ip-filter"})
                if (auto* field = dns->find(key)) out << "  " << key << ": " << value_of(*field) << '\n';
        }
    }
    for (auto name : {"nameserver", "default-nameserver", "proxy-server-nameserver", "direct-nameserver"})
        out << "  " << name << ":\n    - \"https://" << server << "/dns-query#FC-DNS\"\n";
}

} // namespace

ProtectedYaml compile_protected_yaml(const ClientYaml& doc, ProtectionMode mode, const ResolvePeer& resolve) try {
    if (mode != ProtectionMode::smart && mode != ProtectionMode::strict) reject("protection.mode");
    const auto& p = doc.profile();
    if (p.mode != "rule" && p.mode != "global") reject("mode");
    const auto root = detail::Reader(doc.without_tun()).parse();
    if (root.protected_tree) reject("YAML.alias");
    for (const auto key : {"proxy-providers", "rule-providers", "sub-rules", "listeners"})
        if (const auto* part = root.find(key); part && !part->children.empty()) reject(key);

    ProtectedYaml result;
    Graph graph(root, doc.route_labels());
    std::vector<SessionRule> rules;
    std::map<View, Graph::Path> paths;
    const auto target = [&](View name) {
        const auto selected = graph.select(name);
        if (!paths.contains(selected)) paths.emplace(selected, graph.path(selected));
        return selected;
    };
    if (p.mode == "global") {
        result.probe_target = target("GLOBAL");
    } else {
        const auto& source = root.require("rules").list();
        if (source.empty()) reject("rules.MATCH");
        for (const auto& line : source) {
            auto rule = read_rule(line.scalar(), mode == ProtectionMode::strict);
            const bool last = &line == &source.back();
            if (rule.condition.empty() != last) reject("rules.MATCH");
            if (rule.target == "DIRECT") result.allow_direct = true;
            else if (rule.target != "REJECT") {
                rule.target = target(rule.target);
                if (last || result.probe_target.empty()) result.probe_target = rule.target;
            }
            rules.push_back(std::move(rule));
        }
    }
    if (result.probe_target.empty() || paths.empty()) reject("rules.proxy");
    const bool udp = std::ranges::all_of(paths, [](const auto& path) {
        return requirements(path.second, true, false);
    });
    for (const auto& [name, path] : paths)
        if (!requirements(path, udp, true)) reject("proxies.dialer-udp");
    pin_peers(graph, resolve, result);

    std::ostringstream out;
    out.imbue(std::locale::classic());
    out << "mixed-port: " << p.mixed_port << "\nallow-lan: false\nmode: " << p.mode
        << "\nipv6: " << (p.ipv6 ? "true" : "false") << "\ngeo-auto-update: false\n"
           "profile: {store-selected: false, store-fake-ip: false}\n";
    for (const auto key : {"log-level", "unified-delay", "tcp-concurrent", "find-process-mode",
                           "port", "socks-port", "authentication", "skip-auth-prefixes", "global-client-fingerprint"})
        if (const auto* field = root.find(key)) out << key << ": " << value_of(*field) << '\n';
    write_dns(out, root, result);
    out << "proxies:\n";
    for (const auto& [name, hop] : graph.used) write_node(out, name, hop);
    out << "proxy-groups:\n"
           "  - {name: FC-DNS, type: select, empty-fallback: REJECT, disable-udp: true, proxies: ["
        << quote(result.probe_target) << "]}\n"
           "  - {name: GLOBAL, type: select, empty-fallback: REJECT, proxies: ["
        << (p.mode == "global" ? quote(result.probe_target) : "REJECT") << "]}\n"
           "rules:\n";
    if (!udp) out << "  - \"NETWORK,UDP,REJECT\"\n";
    for (const auto& rule : rules) {
        const auto emit = [&](std::string condition) {
            condition += ',';
            condition += rule.target;
            if (rule.no_resolve) condition += ",no-resolve";
            out << "  - " << quote(condition) << '\n';
        };
        if (!rule.condition.empty()) emit(rule.condition);
        else if (rule.target != "REJECT") {
            emit("NETWORK,TCP");
            if (udp) emit("NETWORK,UDP");
        }
        if (out.tellp() > static_cast<std::streamoff>(max_import_bytes)) reject("YAML.size");
    }
    // Exhausting rules would otherwise invoke mihomo's intrinsic DIRECT.
    out << "  - \"MATCH,REJECT\"\n";
    if (!out || out.tellp() > static_cast<std::streamoff>(max_import_bytes)) reject("YAML.size");
    result.yaml = std::move(out).str();
    return result;
} catch (const Unsupported& unsupported) {
    ProtectedYaml failure;
    failure.error = unsupported.field;
    return failure;
} catch (...) {
    ProtectedYaml failure;
    failure.error = "YAML";
    return failure;
}

} // namespace fc::mihomo
