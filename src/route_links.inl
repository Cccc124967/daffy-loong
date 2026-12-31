// Shared by import validation and route resolution. The caller adds the
// server and port from the matching projection only when building a route.
std::string type_of(View protocol) {
    if (protocol == "Shadowsocks") return "ss";
    if (protocol == "ShadowsocksR") return "ssr";
    if (protocol == "HTTPS") return "http";
    return lower(protocol);
}

std::string decoded(View raw) {
    auto text = unescape(raw);
    if (!raw.empty() && text.empty()) throw Unavailable{};
    return text;
}

void transport(Mapping& out, View network, View host, View path, View service) {
    if (network.empty() || network == "tcp" || network == "raw") return;
    Mapping opts;
    if (network == "ws" || network == "websocket") {
        out.text("network", "ws");
        opts.option("path", path);
        if (!host.empty()) opts.put("headers", "{\"Host\": " + quote(host) + "}");
        out.put("ws-opts", opts.finish());
    } else if (network == "grpc") {
        out.text("network", "grpc");
        opts.option("grpc-service-name", service.empty() ? path : service);
        out.put("grpc-opts", opts.finish());
    } else if (network == "h2") {
        out.text("network", "h2");
        if (!host.empty()) opts.put("host", "[" + quote(host) + "]");
        opts.option("path", path);
        out.put("h2-opts", opts.finish());
    } else throw UnsupportedTransport{};
}

void alpn(Mapping& out, View protocols) {
    if (protocols.empty()) return;
    std::string values = "[";
    while (!protocols.empty()) {
        const auto name = protocols.substr(0, protocols.find(','));
        if (name.empty()) throw Unavailable{};
        if (values.size() > 1) values += ", ";
        values += quote(name);
        protocols.remove_prefix(std::min(name.size() + 1, protocols.size()));
    }
    out.put("alpn", values + "]");
}

void vmess_json(Mapping& out, View json) {
    std::unique_ptr<yyjson_doc, decltype(&yyjson_doc_free)> doc(
        yyjson_read(json.data(), json.size(), YYJSON_READ_NOFLAG), yyjson_doc_free);
    auto* obj = yyjson_doc_get_root(doc.get());
    if (!yyjson_is_obj(obj)) throw Unavailable{};
    auto field = [&](const char* key) -> std::string {
        auto* v = yyjson_obj_get(obj, key);
        if (yyjson_is_uint(v)) return std::to_string(yyjson_get_uint(v));
        if (yyjson_is_str(v)) return {yyjson_get_str(v), yyjson_get_len(v)};
        return {};
    };
    if (field("id").empty()) throw Unavailable{};
    out.text("uuid", field("id"));
    out.text("cipher", field("scy").empty() ? "auto" : field("scy"));
    const auto aid = field("aid");
    if (aid.size() > 9 || aid.find_first_not_of("0123456789") != aid.npos) throw Unavailable{};
    out.put("alterId", aid.empty() ? "0" : std::to_string(std::stoi(aid)));
    out.flag("tls", field("tls") == "tls" || field("tls") == "true");
    out.option("servername", field("sni").empty() ? field("host") : field("sni"));
    out.option("client-fingerprint", field("fp"));
    out.flag("udp", true);
    alpn(out, field("alpn"));
    transport(out, field("net"), field("host"), field("path"), field("serviceName"));
}

void ssr_link(Mapping& out, View body) {
    const auto bytes = base64(body);
    View main = bytes;
    const auto sep = main.find("/?");
    const auto query = sep == main.npos ? View{} : main.substr(sep + 2);
    main = main.substr(0, sep);
    for (View key : {"password", "obfs", "cipher", "protocol"}) {
        auto pos = main.rfind(':');
        if (pos == main.npos) throw Unavailable{};
        auto value = main.substr(pos + 1);
        auto text = key == "password" ? base64(value) : std::string(value);
        if (text.empty()) throw Unavailable{};
        out.text(key, text);
        main = main.substr(0, pos);
    }
    out.option("obfs-param", base64(decoded(parameter(query, "obfsparam"))));
    out.option("protocol-param", base64(decoded(parameter(query, "protoparam"))));
    out.flag("udp", true);
}

void plugin(Mapping& out, View plugin) {
    if (plugin.empty()) return;
    auto name = plugin.substr(0, plugin.find(';'));
    if (name == "obfs-local" || name == "simple-obfs") name = "obfs";
    out.text("plugin", name);
    Mapping opts;
    std::set<View> seen;
    while (plugin.find(';') != plugin.npos) {
        plugin.remove_prefix(plugin.find(';') + 1);
        auto field = plugin.substr(0, plugin.find(';'));
        if (field.empty()) continue;
        auto pos = field.find('=');
        auto key = field.substr(0, pos);
        if (name == "obfs" && key == "obfs") key = "mode";
        if (name == "obfs" && key == "obfs-host") key = "host";
        if (key.empty() || !seen.insert(key).second) throw Unavailable{};
        if (pos == field.npos) opts.flag(key, true);
        else opts.text(key, field.substr(pos + 1));
    }
    out.put("plugin-opts", opts.finish());
}

void wireguard_options(Mapping& out, const feed::detail::WireGuard& wg) {
    out.text("private-key", wg.private_key);
    out.text("public-key", wg.public_key);
    out.option("pre-shared-key", wg.preshared_key);
    out.option("ip", wg.ip);
    out.option("ipv6", wg.ipv6);
    out.flag("udp", wg.udp);
    if (wg.mtu) out.put("mtu", std::to_string(wg.mtu));
    if (wg.keepalive) out.put("persistent-keepalive", std::to_string(wg.keepalive));
    if (!wg.reserved.empty()) {
        std::string bytes = "[";
        for (auto byte : wg.reserved) {
            if (bytes.size() > 1) bytes += ", ";
            bytes += std::to_string(byte);
        }
        out.put("reserved", bytes + "]");
    }
    const auto strings = [&](View key, const std::vector<std::string>& values) {
        if (values.empty()) return;
        std::string list = "[";
        for (const auto& value : values) {
            if (list.size() > 1) list += ", ";
            list += quote(value);
        }
        out.put(key, list + "]");
    };
    strings("allowed-ips", wg.allowed_ips);
    strings("dns", wg.dns);
    if (!wg.dns.empty()) out.flag("remote-dns-resolve", true);
}

void link_options(Mapping& out, View protocol, const Share& link) {
    const auto type = type_of(protocol);
    if (!link.ssr.empty()) return ssr_link(out, link.ssr);
    if (!link.vmess_json.empty()) return vmess_json(out, link.vmess_json);
    auto param = [&](View key, View other = {}) {
        auto raw = parameter(link.query, key);
        if (raw.empty() && !other.empty()) raw = parameter(link.query, other);
        return decoded(raw);
    };
    const auto raw = link.userinfo;
    if (raw.empty() && type != "socks5") throw Unavailable{};
    if (type == "wireguard") {
        if (!link.wireguard) throw Unavailable{};
        return wireguard_options(out, *link.wireguard);
    }
    if (type == "mieru") {
        if (!link.mieru) throw Unavailable{};
        const auto& m = *link.mieru;
        out.text("username", m.username);
        out.text("password", m.password);
        out.text("transport", m.transport);
        out.option("multiplexing", m.multiplexing);
        if (m.mtu) out.put("mtu", std::to_string(m.mtu));
        out.flag("udp", m.udp);
        return;
    }
    if (type != "http" && type != "ssh") out.flag("udp", param("udp") != "0" && param("udp") != "false");
    if (type == "ss") {
        auto auth = link.legacy ? std::string(raw) : decoded(raw);
        if (auth.find(':') == auth.npos) auth = base64(auth);
        const auto split = auth.find(':');
        if (!split || split == auth.npos || split + 1 == auth.size()) throw Unavailable{};
        out.text("cipher", auth.substr(0, split));
        out.text("password", auth.substr(split + 1));
        plugin(out, param("plugin"));
        return;
    }
    if (type == "vless" || type == "vmess") {
        out.text("uuid", decoded(raw));
        if (type == "vless") {
            out.option("flow", param("flow"));
            out.option("encryption", param("encryption"));
        } else {
            out.text("cipher", param("encryption").empty() ? "auto" : param("encryption"));
            out.put("alterId", "0");
        }
        const auto security = param("security", "tls");
        if (security == "reality") {
            Mapping reality;
            auto key = param("pbk", "publicKey");
            if (key.empty()) throw Unavailable{};
            reality.text("public-key", key);
            reality.option("short-id", param("sid", "shortId"));
            out.put("reality-opts", reality.finish());
        } else if (!security.empty() && security != "none" && security != "tls" &&
                   security != "true" && security != "false" && security != "1" && security != "0")
            throw Unavailable{};
        out.flag("tls", security == "tls" || security == "reality" || security == "true" || security == "1");
    } else if (type == "socks5" || type == "http" || type == "ssh" || type == "tuic") {
        if (!raw.empty()) {
            const auto split = raw.find(':');
            if (type == "tuic" && split == raw.npos) out.text("token", decoded(raw));
            else {
                if (!split || split == raw.npos) throw Unavailable{};
                out.text(type == "tuic" ? "uuid" : "username", decoded(raw.substr(0, split)));
                out.text("password", decoded(raw.substr(split + 1)));
            }
        }
        if (type == "tuic") {
            out.option("congestion-controller", param("congestion_control", "congestion-controller"));
            out.option("udp-relay-mode", param("udp_relay_mode", "udp-relay-mode"));
        }
    } else if (type == "trojan" || type == "hysteria2" || type == "anytls") {
        out.text("password", decoded(raw));
        if (type == "hysteria2") {
            out.option("obfs", param("obfs"));
            out.option("obfs-password", param("obfs-password"));
            out.option("ports", param("mport"));
            out.option("up", param("up"));
            out.option("down", param("down"));
        }
    } else if (type == "snell") out.text("psk", decoded(raw));
    else if (type == "hysteria") out.text("auth-str", decoded(raw));
    else throw Unavailable{};

    const bool v2ray = type == "vless" || type == "vmess";
    out.option(v2ray ? "servername" : "sni", param("sni", "peer"));
    out.option("client-fingerprint", param("fp"));
    auto insecure = param("allowInsecure", "insecure");
    if (insecure == "1" || insecure == "true") out.flag("skip-cert-verify", true);
    alpn(out, param("alpn"));
    if (v2ray || type == "trojan") {
        auto network = param("type", "network");
        if (network.empty()) network = param("transport");
        transport(out, network, param("host"), param("path"), param("serviceName", "service-name"));
    }
}
