// Included by home_model.cpp. Real subscription rows contain only a display
// name and an opaque reference to a user-protected snapshot.
std::string timestamp_id(char prefix) {
#ifdef __APPLE__
    return std::format("{}{:08x}{:08x}", prefix, ::arc4random(), ::arc4random());
#else
    FILETIME time{};
    GetSystemTimePreciseAsFileTime(&time);
    return std::format("{}{:x}{:08x}", prefix, time.dwHighDateTime, time.dwLowDateTime);
#endif
}

bool valid_display_name(const std::string& name) {
    return !name.empty() && ini::trim(name) == name && valid_utf8(name) &&
           name.find_first_of("\t\r\n") == name.npos && name.find("://") == name.npos &&
           std::ranges::count_if(name, [](unsigned char ch) { return (ch & 0xc0) != 0x80; }) <= 24;
}

bool valid_port(std::string_view text) {
    if (text.empty() || text.size() > 5) return false;
    unsigned value = 0;
    const auto end = text.data() + text.size();
    const auto parsed = std::from_chars(text.data(), end, value);
    return parsed.ec == std::errc{} && parsed.ptr == end && value > 0 && value <= 65535;
}

// Syntax checks only. In particular, never resolve the name or visit the URL.
bool valid_host(std::string_view host) {
    if (host.empty() || host.size() > 253) return false;
    if (host.starts_with('[') && host.ends_with(']')) {
        host = host.substr(1, host.size() - 2);
        if (host.find(':') == host.npos) return false;
    }
    if (host.find(':') != host.npos) {
        const auto gap = host.find("::");
        if (host.rfind("::") != gap) return false;
        if ((host.starts_with(':') && gap != 0) || (host.ends_with(':') && !host.ends_with("::"))) return false;
        int groups = 0;
        while (!host.empty()) {
            const auto part = host.substr(0, host.find(':'));
            if (part.size() > 4 || part.find_first_not_of("0123456789abcdefABCDEF") != part.npos) return false;
            if (!part.empty()) ++groups;
            host.remove_prefix(std::min(part.size() + 1, host.size()));
        }
        return gap == host.npos ? groups == 8 : groups < 8;
    }
    const bool ipv4 = host.find('.') != host.npos && host.find_first_not_of("0123456789.") == host.npos;
    if (ipv4 && (std::ranges::count(host, '.') != 3 || host.ends_with('.'))) return false;
    while (!host.empty()) {
        const auto label = host.substr(0, host.find('.'));
        if (label.empty() || label.size() > 63 || label.front() == '-' || label.back() == '-') return false;
        if (ipv4) {
            unsigned octet = 0;
            if (label.size() > 3 || std::from_chars(label.data(), label.data() + label.size(), octet).ec != std::errc{} ||
                octet > 255) return false;
        }
        for (const unsigned char c : label)
            if (c < 128 && !(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') &&
                !(c >= '0' && c <= '9') && c != '-') return false;
        host.remove_prefix(std::min(label.size() + 1, host.size()));
    }
    return true;
}

bool http_proxy(std::string_view protocol) {
    return protocol == "HTTP" || protocol == "HTTPS";
}

bool uses_tls(std::string_view protocol, const NodeOptions& o) {
    return protocol == "VLESS" ? o.tls : protocol == "Trojan" || protocol == "Hysteria2" || protocol == "HTTPS";
}

bool uses_udp(std::string_view protocol, const NodeOptions& o) {
    return protocol == "Hysteria2" || (!http_proxy(protocol) && o.udp);
}

// Keep legacy rows (name, code and protocol only) readable. New rows must
// include the complete set of options for their protocol.
bool read_options(const ini::Fields& fields, Endpoint& node, size_t& consumed) {
    const auto& protocol = node.protocol;
    if (!fields.contains(node.id + ".server"))
        return protocol != "SOCKS5" && !http_proxy(protocol);
    const auto get = [&](const char* suffix) {
        const auto it = fields.find(node.id + suffix);
        if (it == fields.end()) return std::string{};
        ++consumed;
        return it->second;
    };
    auto& o = node.options;
    o.server = get(".server");
    o.port = get(".port");
    if (protocol == "VLESS" || protocol == "Trojan") o.network = get(".network");
    if (protocol == "Hysteria2") {
        o.network = "UDP";
        o.tcp = false;
    }
    if (protocol == "Shadowsocks") o.cipher = get(".cipher");
    const auto flag = [&](const char* suffix, bool& value) {
        const auto text = get(suffix);
        value = text == "true";
        return value || text == "false";
    };
    if (!flag(".tls", o.tls) || !flag(".udp", o.udp)) return false;
    if (protocol == "SOCKS5" && !flag(".tcp", o.tcp)) return false;
    if (o.tls) o.sni = get(".sni");
    return o.tls == uses_tls(protocol, o) && o.udp == uses_udp(protocol, o) && node_problem(protocol, o).empty();
}

void write_options(ini::Fields& fields, const std::string& id, const std::string& protocol, const NodeOptions& o) {
    fields[id + ".server"] = o.server;
    fields[id + ".port"] = o.port;
    if (protocol == "VLESS" || protocol == "Trojan") fields[id + ".network"] = o.network;
    if (protocol == "Shadowsocks") fields[id + ".cipher"] = o.cipher;
    if (protocol == "SOCKS5") fields[id + ".tcp"] = o.tcp ? "true" : "false";
    const bool tls = uses_tls(protocol, o);
    fields[id + ".tls"] = tls ? "true" : "false";
    fields[id + ".udp"] = uses_udp(protocol, o) ? "true" : "false";
    if (tls && !o.sni.empty()) fields[id + ".sni"] = o.sni;
}

struct Catalog : detail::CatalogSeed {
    Catalog() : CatalogSeed(detail::initial_catalog()) {}
    ini::Fields records;
    int revision = 0, delay_revision = 0;
    // Reset on catalog replacement, including credential-only changes.
    std::map<std::vector<int>, SpeedResult> measured_routes;

    // Keep old route references resolvable without exposing fake nodes.
    // Never assign one of these IDs to a real server, even on first import.
    void add_legacy_slots(const std::string& id) {
        static constexpr const char* codes[]{"CH", "SE", "ES", "IT", "BR", "AE",
                                             "VN", "PH", "ID", "TR", "FI", "ZA"};
        const int source = int(sources.size());
        const int first = ((source - 1) % 2) * 6;
        for (int i = first; i < first + 6; ++i) {
            auto key = id + "-" + codes[i];
            auto name = endpoint_label(Language::zh, key, std::format(" {:02}", (source + 1) / 2));
            nodes.push_back({key, name, codes[i], {}, 0, source, {}, false, true});
        }
    }

    void add_feed(Subscription source, const feed::Snapshot& data) {
        const int index = int(sources.size());
        // Recheck only a private document read from disk. A normal publish
        // has already validated its rows and cleared the private body.
        std::vector<bool> rejected;
        if (!data.body.empty() && feed::detail::check_cached_links)
            rejected = feed::detail::check_cached_links(data.body, data.legacy_links);
        source.from_file = data.from_file;
        source.refreshed = data.refreshed;
        source.usage_known = data.usage.known;
        source.bytes_used = double(data.usage.upload) + double(data.usage.download);
        source.bytes_total = double(data.usage.total);
        if (data.usage.expire && data.usage.expire <= 32503680000ull) {
            const auto stamp = std::time_t(data.usage.expire);
            std::tm local{};
            if (platform_text::local_time(stamp, local))
                source.expires = std::format("{:04}-{:02}-{:02}", local.tm_year+1900, local.tm_mon+1, local.tm_mday);
        }
        for (size_t i = 0; i < data.slots.size(); ++i) {
            const auto& slot = data.slots[i];
            const auto& item = slot.node;
            NodeOptions options;
            options.server = item.host;
            options.port = std::to_string(item.port);
            options.tcp = item.tcp;
            const bool blocked = size_t(slot.order) < rejected.size() && rejected[slot.order];
            if (blocked) ++source.unsupported_links;
            nodes.push_back({source.id + "-" + std::to_string(i), item.name, item.code,
                             item.protocol, 0, index, std::move(options), true, blocked || slot.order < 0, slot.order});
        }
        sources.push_back(std::move(source));
    }

    // Editors use integer indices while persisted routes use stable IDs.
    // Reorder the freshly loaded slots to keep every live index stable.
    bool align(const Catalog& old, std::string_view changed) {
        if (nodes.size() < old.nodes.size() || sources.size() < old.sources.size()) return false;
        for (size_t i = 0; i < old.sources.size(); ++i)
            if (old.sources[i].id != sources[i].id ||
                (sources[i].id != changed && (sources[i].name != old.sources[i].name ||
                 sources[i].refresh_hours != old.sources[i].refresh_hours ||
                 sources[i].removed != old.sources[i].removed))) return false;
        std::map<std::string, size_t> indices;
        for (size_t i = 0; i < nodes.size(); ++i)
            if (!indices.emplace(nodes[i].id, i).second) return false;
        for (size_t i = 0; i < old.nodes.size(); ++i) {
            const auto& prior = old.nodes[i];
            auto it = indices.find(prior.id);
            if (it == indices.end()) return false;
            if (it->second != i) {
                indices[nodes[i].id] = it->second;
                std::swap(nodes[i], nodes[it->second]);
                it->second = i;
            }
            auto& node = nodes[i];
            if (node.source != prior.source) return false;
            if (node.id == changed) continue;
            if (node.source > 0 && sources.at(node.source).id == changed && sources.at(node.source).removed) continue;
            if (node.source < 0 || sources.at(node.source).snapshot == old.sources.at(node.source).snapshot) {
                node.delay = prior.delay;
                if (node != prior) return false;
            }
        }
        revision = std::max(revision, old.revision + 1);
        delay_revision = old.delay_revision;
        return true;
    }

    bool parse(const ini::Fields& fields, const Catalog* old = nullptr,
               const feed::Snapshot* staged = nullptr, std::string_view changed = {}) {
        if (fields.empty()) return true;
        const auto order = fields.find("entries");
        if (order == fields.end()) return false;
        std::set<std::string> ids, source_names, node_names;
        for (const auto& source : sources) source_names.insert(source.name);
        for (const auto& node : nodes) if (!node.retired) node_names.insert(node.name);
        size_t consumed = 1;
        for (const auto& id : split(order->second)) {
            ++revision;
            if (id.size() < 2 || id.find_first_not_of("0123456789abcdef", 1) != id.npos ||
                !ids.insert(id).second) return false;
            // Keep opaque slots so a route, relay pool or open editor cannot
            // silently start using the next node after an entry is deleted.
            // No server, credentials, name, URL or snapshot is retained here.
            if (const auto removed = fields.find(id + ".removed"); removed != fields.end()) {
                ++consumed;
                if (id.front() == 'n') {
                    if (removed->second != "1") return false;
                    nodes.push_back({id, {}, "ZZ", {}, 0, local_source, {}, false, true});
                } else {
                    if (id.front() != 'f' && id.front() != 's') return false;
                    const auto& raw = removed->second;
                    const auto end = raw.data() + raw.size();
                    unsigned count{};
                    const auto parsed = std::from_chars(raw.data(), end, count);
                    if (parsed.ec != std::errc{} || parsed.ptr != end || count > 8192 ||
                        nodes.size() + count > 262144) return false;
                    const int source = int(sources.size());
                    if (id.front() == 's') add_legacy_slots(id);
                    for (unsigned i = 0; i < count; ++i)
                        nodes.push_back({id + "-" + std::to_string(i), {}, "ZZ", {}, 0, source, {}, true, true});
                    sources.push_back({.id = id, .removed = true});
                }
                continue;
            }
            const auto label = fields.find(id + ".name");
            std::string name;
            if (label == fields.end() || !decode(label->second, name) || !valid_display_name(name)) return false;
            ++consumed;
            if (id.front() == 's' || id.front() == 'f') {
                if (!source_names.insert(name).second) return false;
                const auto ref = fields.find(id + ".snapshot");
                const auto index = sources.size();
                if (id.front() == 's') add_legacy_slots(id);
                if (ref == fields.end()) {
                    if (id.front() != 's') return false;
                    sources.push_back({name, {}, id});
                    continue;
                }
                ++consumed;
                Subscription source{name, {}, id, ref->second};
                if (const auto interval = fields.find(id + ".hours"); interval != fields.end()) {
                    const auto& raw = interval->second;
                    const auto end = raw.data() + raw.size();
                    const auto parsed = std::from_chars(raw.data(), end, source.refresh_hours);
                    if (parsed.ec != std::errc{} || parsed.ptr != end ||
                        !Subscription::valid_interval(source.refresh_hours)) return false;
                    ++consumed;
                }
                if (staged && id == changed) add_feed(std::move(source), *staged);
                else if (old && index < old->sources.size() && old->sources[index].id == id &&
                         old->sources[index].snapshot == ref->second) {
                    sources.push_back(old->sources[index]);
                    sources.back().name = name;
                    sources.back().refresh_hours = source.refresh_hours;
                    for (const auto& node : old->nodes)
                        if (node.source == int(index) && node.subscription_node) nodes.push_back(node);
                } else {
                    auto data = feed::read(id, ref->second);
                    if (!data) return false;
                    add_feed(std::move(source), *data);
                }
            } else if (id.front() == 'n') {
                const auto code = fields.find(id + ".code"), protocol = fields.find(id + ".protocol");
                if (code == fields.end() || protocol == fields.end() || code->second.size() != 2 ||
                    code->second.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZ") != std::string::npos ||
                    (protocol->second != "VLESS" && protocol->second != "Trojan" &&
                     protocol->second != "Hysteria2" && protocol->second != "Shadowsocks" &&
                     protocol->second != "SOCKS5" && !http_proxy(protocol->second)) ||
                    !node_names.insert(name).second) return false;
                nodes.push_back({id, name, code->second, protocol->second, 0, local_source});
                if (!read_options(fields, nodes.back(), consumed)) return false;
                if (const auto auth = fields.find(id + ".auth"); auth != fields.end()) {
                    if (auth->second != detail::credential_format || nodes.back().options.server.empty()) return false;
                    nodes.back().has_credentials = true;
                    ++consumed;
                    if (const auto ver = fields.find(id + ".version"); ver != fields.end()) {
                        const auto& version = ver->second;
                        if (version.empty() || version.size() > 48 ||
                            version.find_first_not_of("0123456789abcdef") != version.npos) return false;
                        nodes.back().credential_version = version;
                        ++consumed;
                    }
                }
                consumed += 2;
            } else return false;
        }
        if (consumed != fields.size()) return false;
        records = fields;
        return !old || align(*old, changed);
    }
};

Catalog& catalog() {
    static Catalog value;
    return value;
}

class PreviewKernel final : public Kernel {
public:
    const std::vector<Endpoint>& endpoints() const override { return catalog().nodes; }
};

std::string catalog_error;

// Preview validation resolves IDs through the live catalog. Keep the previous
// one until the matching preview has also passed validation.
struct CatalogSync {
    std::optional<Catalog> previous;
    bool apply();
    void commit() { previous.reset(); }
    ~CatalogSync() { if (previous) catalog() = std::move(*previous); }
};

bool CatalogSync::apply() {
    const auto fields = ini::read(ini::File::catalog);
    auto& current = catalog();
    if (!fields) return false;
    if (*fields == current.records) return true;

    // An open editor can hold endpoint indices. Never renumber them underneath it.
    Catalog fresh;
    if (!fresh.parse(*fields, &current) || fresh.nodes.size() < current.nodes.size() ||
        fresh.sources.size() < current.sources.size()) return false;
    previous.emplace(std::move(current));
    current = std::move(fresh);
    return true;
}

bool write_catalog(const ini::Fields& fields) {
    std::string text = "[catalog]\n";
    for (const auto& [key, value] : fields) text += key + "=" + value + "\n";
    return ini::write(ini::File::catalog, text);
}

void erase_record(ini::Fields& fields, const std::string& id) {
    const auto prefix = id + ".";
    auto it = fields.lower_bound(prefix);
    while (it != fields.end() && it->first.starts_with(prefix)) it = fields.erase(it);
}

Home store_local(const Home& state, const std::string& raw_name, std::string code,
                 const std::string& protocol, const NodeOptions* options = nullptr,
                 std::string_view username = {}, std::string_view credential = {},
                 const NodeDraft* edit = nullptr, const NodeTransport& transport = {}) {
    catalog_error.clear();
    auto latest = refresh_home(state);
    const auto fail = [&](const std::string& message) { catalog_error = message; return latest; };
    if (!latest.saved) return fail(tr("home.catalog.read"));
    const int before = int(endpoints().size());
    const int slot = edit ? index_of(endpoints(), edit->target) : before;
    if (edit && (edit->revision != latest.catalog_revision || slot < 0 ||
                 endpoints()[slot].retired || endpoints()[slot].source != local_source ||
                 !catalog().records.contains(edit->target + ".name"))) return fail(tr("home.node.stale"));
    const std::string name(ini::trim(raw_name));
    if (!valid_display_name(name)) return fail(tr("home.catalog.invalidName"));
    if (std::ranges::find(subscriptions(), name, &Subscription::name) != subscriptions().end() ||
        std::ranges::any_of(endpoints(), [&](const Endpoint& item) {
            return !item.retired && item.name == name && (!edit || item.id != edit->target);
        }) ||
        std::ranges::find(latest.custom, name, &Group::name) != latest.custom.end())
        return fail(tr("home.catalog.usedName"));

    auto fields = catalog().records;
    auto id = edit ? edit->target : timestamp_id('n');
    if (edit) erase_record(fields, id);
    else {
        while (fields.contains(id + ".name") || fields.contains(id + ".removed")) id += '0';
        auto& order = fields["entries"];
        if (!order.empty()) order += ',';
        order += id;
    }
    fields[id + ".name"] = encode(name);
    for (char& ch : code) if (ch >= 'a' && ch <= 'z') ch -= 'a' - 'A';
    fields[id + ".code"] = code == "UK" ? "GB" : code;
    fields[id + ".protocol"] = protocol;
    if (options) {
        catalog_error = node_problem(protocol, *options);
        if (!catalog_error.empty()) return latest;
        write_options(fields, id, protocol, *options);
        if (!credential.empty() || (edit && edit->keep_auth)) {
            fields[id + ".auth"] = detail::credential_format;
            if (edit) fields[id + ".version"] = timestamp_id('b');
        }
    }
    Catalog next;
    if (!next.parse(fields, &catalog(), nullptr, id)) return fail(tr("home.catalog.invalid"));
    for (size_t i = before; i < next.nodes.size(); ++i)
        for (const auto& group : latest.custom)
            if (next.nodes[i].id == group.id || next.nodes[i].name == group.name)
                return fail(tr("home.catalog.duplicate"));

    // Stage a distinct encrypted version before swapping the catalog. A
    // failed edit must never orphan the last working credential file.
    detail::PendingCredentials pending;
    const auto& target = next.nodes.at(slot);
    if (edit && edit->keep_auth) {
        const auto& prior = endpoints()[slot];
        if (!prior.has_credentials || prior.protocol != protocol || prior.options.server != target.options.server ||
            prior.options.port != target.options.port || prior.options.cipher != target.options.cipher)
            return fail(tr("home.node.reenter"));
        const auto old = local_credentials(prior);
        if (!old || !pending.stage(target, old->username, edit->uuid() ? old->uuid : old->password, transport))
            return fail(tr("home.node.authFailed"));
    } else if (!credential.empty() && !pending.stage(target, username, credential, transport))
        return fail(tr(edit ? "home.node.authFailed" : "home.catalog.credentials"));
    if (!write_catalog(fields)) return fail(tr("home.catalog.write"));
    pending.commit();
    if (edit) detail::discard_credentials(endpoints()[slot]);
    catalog() = std::move(next);
    // In-memory favorite slots put custom groups after all native nodes.
    // Their persisted IDs do not change when the node list grows.
    for (int& pick : latest.favorites) if (pick >= before) pick += int(endpoints().size()) - before;
    latest.catalog_revision = catalog().revision;
    return refresh_home(latest);
}
