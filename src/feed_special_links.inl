// Included by feed_parse.cpp. Single-peer WireGuard and single-port Mieru
// links map to one endpoint. Never silently drop a second port or peer.
struct LinkFields {
    std::map<std::string, std::string> values;

    bool read(View query) {
        while (!query.empty()) {
            auto field = query.substr(0, query.find('&'));
            query.remove_prefix(std::min(field.size() + 1, query.size()));
            const auto sep = field.find('=');
            if (!sep || sep == field.npos) return false;
            auto key = lower(unescape(field.substr(0, sep)));
            std::erase_if(key, [](char c) { return c == '-' || c == '_'; });
            auto value = unescape(field.substr(sep + 1));
            if (key.empty() || !clean(value) || values.size() >= 32) return false;
            if (key == "pubkey" || key == "peerpublickey") key = "publickey";
            if (key == "psk") key = "presharedkey";
            if (key == "persistentkeepalive") key = "keepalive";
            if (key == "network" || key == "protocol" || key == "type") key = "transport";
            if (!values.emplace(key, value).second) {
                if (key != "address" && key != "allowedips" && key != "dns") return false;
                values[key] += "," + value;
            }
        }
        return true;
    }
    std::string take(const char* key) {
        auto item = values.extract(key);
        return item.empty() ? std::string{} : std::move(item.mapped());
    }
    bool common(bool& udp, int& mtu) {
        auto flag = lower(take("udp"));
        if (flag == "0" || flag == "false") udp = false;
        else if (!flag.empty() && flag != "1" && flag != "true") return false;
        auto size = take("mtu");
        if (!size.empty()) {
            mtu = port_number(size);
            if (mtu < 576) return false;
        }
        return true;
    }
};

bool key32(std::string& key) {
    if ((key.size() != 43 && key.size() != 44) || base64(key).size() != 32 ||
        key.find_first_of(" \t\n\r") != key.npos) return false;
    std::replace(key.begin(), key.end(), '-', '+');
    std::replace(key.begin(), key.end(), '_', '/');
    if (key.size() == 43) key += '=';
    return true;
}

bool ip_field(View value, std::string& address, bool& v6) {
    const auto slash = value.find('/');
    address = value.substr(0, slash);
    v6 = address.find(':') != address.npos;
    in6_addr ip{};
    if (inet_pton(v6 ? AF_INET6 : AF_INET, address.c_str(), &ip) != 1) return false;
    if (slash == value.npos) return true;
    const auto mask = value.substr(slash + 1);
    return mask == "0" || (port_number(mask) > 0 && port_number(mask) <= (v6 ? 128 : 32));
}

View comma_field(View& list) {
    auto next = list.substr(0, list.find(','));
    list.remove_prefix(std::min(next.size() + 1, list.size()));
    return trim(next);
}

bool wireguard(detail::Share& link, LinkFields& fields) {
    detail::WireGuard wg;
    wg.private_key = unescape(link.userinfo);
    wg.public_key = fields.take("publickey");
    wg.preshared_key = fields.take("presharedkey");
    if (!key32(wg.private_key) || !key32(wg.public_key) ||
        (!wg.preshared_key.empty() && !key32(wg.preshared_key)) || !fields.common(wg.udp, wg.mtu)) return false;
    auto transport = lower(fields.take("transport"));
    if (!transport.empty() && transport != "udp") return false;
    for (auto key : {"address", "ip", "ipv6", "allowedips", "dns"}) {
        const auto text = fields.take(key);
        View list = text;
        if (list.ends_with(',')) return false;
        while (!list.empty()) {
            auto value = comma_field(list);
            std::string address;
            bool v6;
            if (!ip_field(value, address, v6)) return false;
            if (View(key) == "dns") {
                if (value != address || wg.dns.size() >= 16) return false;
                wg.dns.emplace_back(value);
            } else if (View(key) == "allowedips") {
                if (value == address || wg.allowed_ips.size() >= 256) return false;
                wg.allowed_ips.emplace_back(value);
            } else {
                auto& dest = v6 ? wg.ipv6 : wg.ip;
                if (!dest.empty() || (View(key) == "ipv6" && !v6)) return false;
                dest = std::move(address);
            }
        }
    }
    if (wg.ip.empty() && wg.ipv6.empty()) return false;
    const auto reserved = fields.take("reserved");
    if (!reserved.empty()) {
        if (reserved.find(',') == reserved.npos) {
            auto bytes = base64(reserved);
            if (bytes.size() != 3) return false;
            for (unsigned char byte : bytes) wg.reserved.push_back(byte);
        } else {
            View list = reserved;
            if (list.ends_with(',')) return false;
            while (!list.empty()) {
                const auto value = comma_field(list);
                const auto byte = port_number(value);
                if ((!byte && value != "0") || byte > 255 || wg.reserved.size() >= 3) return false;
                wg.reserved.push_back(byte);
            }
            if (wg.reserved.size() != 3) return false;
        }
    }
    const auto keep = fields.take("keepalive");
    wg.keepalive = port_number(keep);
    if ((!keep.empty() && keep != "0" && !wg.keepalive) || !fields.values.empty()) return false;
    link.wireguard = std::move(wg);
    return true;
}

Candidate special_link(View type, View name, View authority, detail::Share& link) {
    LinkFields fields;
    if (!fields.read(link.query)) return {};
    const auto colon = authority.find(':', authority.starts_with('[') ? authority.find(']') : 0);
    auto server = unescape(authority.substr(0, colon));
    int port = 0;
    if (colon != authority.npos) {
        port = port_number(authority.substr(colon + 1));
        if (!port) return {};
    }
    if (type == "wg" || type == "wireguard") {
        if (!wireguard(link, fields)) return {};
        return node(name, "wireguard", server, port, "udp");
    }
    detail::Mieru m;
    const auto split = link.userinfo.find(':');
    if (split == View::npos) return {};
    m.username = unescape(link.userinfo.substr(0, split));
    m.password = unescape(link.userinfo.substr(split + 1));
    if (!clean(m.username) || !clean(m.password) || !fields.common(m.udp, m.mtu)) return {};
    m.transport = lower(fields.take("transport"));
    auto binding = lower(fields.take("port"));
    if (!binding.empty()) {
        if (port) return {};
        auto dash = binding.find('-');
        if (dash != binding.npos) {
            if (!m.transport.empty() && m.transport != binding.substr(0, dash)) return {};
            m.transport = binding.substr(0, dash);
            binding.erase(0, dash + 1);
        }
        port = port_number(binding);
    }
    if (m.transport.empty() || m.transport == "tcp") m.transport = "TCP";
    else if (m.transport == "udp") m.transport = "UDP";
    else return {};
    m.multiplexing = lower(fields.take("multiplexing"));
    if (!m.multiplexing.empty()) {
        if (!m.multiplexing.starts_with("multiplexing_")) m.multiplexing = "multiplexing_" + m.multiplexing;
        if (m.multiplexing != "multiplexing_off" && m.multiplexing != "multiplexing_low" &&
            m.multiplexing != "multiplexing_middle" && m.multiplexing != "multiplexing_high") return {};
        for (auto& c : m.multiplexing) if (c >= 'a' && c <= 'z') c -= 'a' - 'A';
    }
    auto profile = fields.take("profile");
    if (!fields.values.empty()) return {};
    auto item = node(name.empty() ? View(profile) : name, "mieru", server, port, m.transport);
    link.mieru = std::move(m);
    return item;
}
