#pragma once

#include <fc/strict_profile.h>

#include <algorithm>
#include <iomanip>
#include <ostream>
#include <string_view>

namespace fc::strict::runtime {

enum class Mode { normal, strict };

// References live only during conversion. In particular, the public profile
// never owns a RuntimeNode, a credential, or a reference into the input table.
struct Hop {
    mihomo::Node* node = nullptr;
    const RuntimeNode* options = nullptr;
    std::string network;
    bool tls = false;
    bool accepts_udp = false;
};

struct Path {
    std::string name;
    std::vector<Hop> hops;
};

inline std::string canonical(std::string value) {
    for (auto& c : value)
        if ('A' <= c && c <= 'Z') c = static_cast<char>(c + ('a' - 'A'));
    if (value == "shadowsocks") return "ss";
    if (value == "websocket") return "ws";
    return value;
}

inline bool recognized(std::string_view p) {
    return p == "vless" || p == "trojan" || p == "ss" || p == "hysteria2" ||
           p == "socks5" || p == "http" || p == "https";
}

// std::quoted escapes double quotes and backslashes but does not validate
// UTF-8 or escape YAML line breaks. Reject these instead of changing a secret.
inline bool valid_text(std::string_view text, bool allow_newline = false) {
    while (!text.empty()) {
        const auto first = static_cast<unsigned char>(text.front());
        text.remove_prefix(1);
        if (first < 0x80) {
            if ((first < 32 && !(allow_newline && first == '\n')) || first == 127) return false;
            continue;
        }
        if (first < 0xc2 || first > 0xf4) return false;
        const unsigned count = first < 0xe0 ? 1 : first < 0xf0 ? 2 : 3;
        if (text.size() < count) return false;
        const auto next = static_cast<unsigned char>(text[0]);
        if ((first == 0xc2 && next < 0xa0) || (first == 0xe0 && next < 0xa0) ||
            (first == 0xed && next >= 0xa0) || (first == 0xf0 && next < 0x90) ||
            (first == 0xf4 && next > 0x8f) ||
            (first == 0xe2 && next == 0x80 && (text[1] == '\xa8' || text[1] == '\xa9')) ||
            (first == 0xef && next == 0xbf && (text[1] == '\xbe' || text[1] == '\xbf'))) return false;
        for (unsigned i = 0; i < count; ++i)
            if ((static_cast<unsigned char>(text[i]) & 0xc0) != 0x80) return false;
        text.remove_prefix(count);
    }
    return true;
}

inline bool uuid(std::string_view value) {
    if (value.size() != 36) return false;
    for (std::size_t i = 0; i < value.size(); ++i) {
        const bool dash = i == 8 || i == 13 || i == 18 || i == 23;
        const char c = value[i];
        if (dash ? c != '-' : !((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F') ||
                                (c >= 'a' && c <= 'f'))) return false;
    }
    return true;
}

inline constexpr std::string_view label_chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-";

inline bool hostname(std::string_view name) {
    if (name.empty() || name.size() > 253 || name.back() == '.') return false;
    while (!name.empty()) {
        const auto dot = name.find('.');
        const auto label = name.substr(0, dot);
        if (label.empty() || label.size() > 63 || label.front() == '-' || label.back() == '-' ||
            label.find_first_not_of(label_chars) != label.npos) return false;
        if (dot == name.npos) break;
        name.remove_prefix(dot + 1);
    }
    return true;
}

inline bool stream_options(const Hop& hop) {
    const auto& cfg = *hop.options;
    if (hop.network == "ws") {
        if (!cfg.grpc_service.empty() || (!cfg.ws_host.empty() && !hostname(cfg.ws_host))) return false;
        const auto& path = cfg.ws_path;
        return path.empty() || (path.starts_with('/') && !path.starts_with("//") &&
            std::ranges::all_of(path, [](unsigned char c) {
                return c > 32 && c < 127 && c != '#' && c != '\\' && c != '"';
            }));
    }
    if (!cfg.ws_host.empty() || !cfg.ws_path.empty()) return false;
    if (hop.network == "grpc") {
        const auto& service = cfg.grpc_service;
        return hop.tls && !service.empty() && service.size() <= 255 &&
               service.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.") == service.npos;
    }
    return cfg.grpc_service.empty() && hop.network == (hop.node->protocol == "hysteria2" ? "quic" : "tcp");
}

inline bool bind_hop(Hop& hop, mihomo::Node& node, const RuntimeNodes* table, Mode mode) {
    static const RuntimeNode demo{};
    hop.node = &node;
    hop.options = &demo;
    if (!valid_text(node.server)) return false;
    if (!table) {
        if (mode == Mode::strict) node.udp = false;
        return node.protocol == "socks5";
    }
    const auto it = table->find(node.id);
    if (node.id.empty() || node.id == "@direct" || node.id == "@reject" ||
        !valid_text(node.id) || it == table->end()) return false;
    hop.options = &it->second;
    const auto& cfg = *hop.options;
    if (cfg.server != node.server || cfg.port != node.port) return false;
    const auto protocol = canonical(cfg.protocol);
    const auto declared = canonical(node.protocol);
    if (!recognized(protocol) || (declared != "socks5" && declared != protocol)) return false;
    node.protocol = protocol;
    const bool account = protocol == "socks5" || protocol == "http" || protocol == "https";
    const bool stream = protocol == "vless" || protocol == "trojan";
    const bool tls_required = protocol == "https" || protocol == "trojan" || protocol == "hysteria2";
    hop.tls = cfg.tls.value_or(tls_required || protocol == "vless");
    if (protocol != "vless" && protocol != "socks5" && hop.tls != tls_required) return false;
    if (!cfg.sni.empty() && (!hop.tls || protocol == "socks5" || !hostname(cfg.sni))) return false;
    hop.network = canonical(cfg.network);
    if (hop.network.empty()) hop.network = protocol == "hysteria2" ? "quic" : "tcp";
    if ((!stream && (hop.network == "grpc" || hop.network == "ws")) || !stream_options(hop)) return false;

    if (!valid_text(cfg.username) || !valid_text(cfg.password)) return false;
    if (account) {
        // SOCKS5 can negotiate a different UDP relay. It cannot be part of
        // the strict first-hop authorization, even when its TCP port is pinned.
        if (cfg.udp && (mode == Mode::strict || protocol != "socks5")) return false;
        if (cfg.username.empty() != cfg.password.empty()) return false;
        if (protocol == "socks5") {
            if (cfg.username.size() > 255 || cfg.password.size() > 255) return false;
        } else if (cfg.username.find(':') != cfg.username.npos) return false;
    } else if (!cfg.username.empty() || (protocol == "vless" ? !cfg.password.empty() : cfg.password.empty())) {
        return false;
    }
    if (protocol == "vless" ? !uuid(cfg.uuid) : !cfg.uuid.empty()) return false;
    if (protocol == "ss") {
        if (cfg.cipher != "aes-128-gcm" && cfg.cipher != "aes-256-gcm" &&
            cfg.cipher != "chacha20-ietf-poly1305") return false;
    } else if (!cfg.cipher.empty()) return false;
    hop.accepts_udp = cfg.udp && node.udp;
    return true;
}

struct Traffic {
    bool tcp = false;
    bool udp = false;
};

// Only the first hop on this specific path is dialled on the physical NIC.
// Preserve the hostname on any other occurrence of the same node behind a relay.
inline bool pin_entry(Path& path) {
    if (path.hops.empty()) return false;
    auto& entry = path.hops.front();
    const auto& cfg = *entry.options;
    if (cfg.pinned_ip.empty()) return true;
    if (!hostname(cfg.server) || cfg.server.find_first_not_of("0123456789.") == cfg.server.npos ||
        !valid_peer({cfg.pinned_ip, cfg.port}) || (entry.tls && entry.node->protocol == "socks5"))
        return false;
    entry.node->server = cfg.pinned_ip;
    return true;
}

// Work backwards. A datagram at the exit may become a TCP stream upstream.
// Conversely, a Hysteria2 hop needs UDP even when carrying only web traffic.
// An empty result means this path cannot carry the requested traffic.
inline Traffic requirements(Path& path, bool application_udp, Mode mode = Mode::strict) {
    Traffic need{true, application_udp};
    for (auto it = path.hops.rbegin(); it != path.hops.rend(); ++it) {
        if (need.udp && !it->accepts_udp) return {};
        auto& node = *it->node;
        node.udp = need.udp;
        if (node.protocol == "hysteria2") need = {false, true};
        else if (node.protocol == "socks5") need.tcp = true;
        else if (node.protocol != "ss") need = {true, false};
        // Plain Shadowsocks preserves TCP/UDP and uses a fixed server port.
        // A UDP target must not bootstrap its hostname through this same path.
        if (mode == Mode::strict && need.udp &&
            !valid_peer({node.server, static_cast<std::uint16_t>(node.port), Transport::udp}))
            return {};
    }
    return need;
}

inline void write_proxy(std::ostream& out, const Hop& hop, const std::string& name, const std::string& dialer) {
    const auto& n = *hop.node;
    const auto& cfg = *hop.options;
    const auto& p = n.protocol;
    out << "  - name: " << std::quoted(name) << "\n    type: " << (p == "https" ? "http" : p)
        << "\n    server: " << std::quoted(n.server) << "\n    port: " << n.port << '\n';
    if (p != "hysteria2" && p != "http" && p != "https") out << "    udp: " << n.udp << '\n';
    if (!dialer.empty()) out << "    dialer-proxy: " << std::quoted(dialer) << '\n';
    if (!cfg.username.empty()) out << "    username: " << std::quoted(cfg.username) << '\n';
    if (!cfg.password.empty()) out << "    password: " << std::quoted(cfg.password) << '\n';
    if (p == "vless") out << "    uuid: " << std::quoted(cfg.uuid) << '\n';
    if (p == "ss") out << "    cipher: " << std::quoted(cfg.cipher) << '\n';
    if (p == "vless" || p == "http" || p == "https" || (p == "socks5" && hop.tls))
        out << "    tls: " << hop.tls << '\n';
    if (hop.tls) out << "    skip-cert-verify: false\n";
    const bool pinned = !cfg.pinned_ip.empty() && n.server != cfg.server;
    const auto& sni = pinned && cfg.sni.empty() ? cfg.server : cfg.sni;
    if (hop.tls && !sni.empty())
        out << (p == "vless" ? "    servername: " : "    sni: ") << std::quoted(sni) << '\n';
    if (p == "vless" || p == "trojan") out << "    network: " << hop.network << '\n';
    if (hop.network == "ws") {
        out << "    ws-opts:\n      path: " << std::quoted(cfg.ws_path.empty() ? "/" : cfg.ws_path) << '\n';
        const auto& host = pinned && cfg.ws_host.empty() ? cfg.server : cfg.ws_host;
        if (!host.empty()) out << "      headers:\n        Host: " << std::quoted(host) << '\n';
    }
    if (hop.network == "grpc")
        out << "    grpc-opts:\n      grpc-service-name: " << std::quoted(cfg.grpc_service) << '\n';
}

} // namespace fc::strict::runtime
