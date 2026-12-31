#include "home_model.h"
#include "speed.h"
#include "catalog_seed.h"

#include "local_ini.h"
#include "platform_text.h"
#include "feed_store.h"
#include "node_draft.h"
#include "node_credentials.h"
#include "shadowsocks.h"
#include <algorithm>
#include <charconv>
#include <format>
#include <optional>
#include <ranges>
#include <set>
#include <string_view>

namespace fc {
namespace {

constexpr struct {
    ProxyMode mode;
    const char* name;
} preview_modes[] = {
    {ProxyMode::rule, "rule"},
    {ProxyMode::global, "global"},
    {ProxyMode::direct, "direct"},
};

template<class Items>
int index_of(const Items& items, std::string_view id) {
    const auto it = std::ranges::find(items, id, [](const auto& item) { return std::string_view(item.id); });
    return it == items.end() ? -1 : int(it - items.begin());
}

bool valid_indices(const std::vector<int>& indices, size_t count) {
    for (auto it = indices.begin(); it != indices.end(); ++it) {
        if (*it < 0 || size_t(*it) >= count || std::find(indices.begin(), it, *it) != it) return false;
    }
    return true;
}

bool valid_picks(const Home& home, const std::vector<int>& picks) {
    return picks.size() <= favorite_limit && valid_indices(picks, endpoints().size() + home.custom.size());
}

void assign_slots(Home& home, const FavoriteSlots& slots) {
    home.favorites.clear();
    for (int i = 0; i < favorite_limit; ++i) {
        home.occupied[i] = slots[i] != -1;
        if (home.occupied[i]) home.favorites.push_back(slots[i]);
    }
}

std::vector<std::string> split(std::string_view ids) {
    std::vector<std::string> result;
    for (;;) {
        const auto comma = ids.find(',');
        result.emplace_back(ids.substr(0, comma));
        if (comma == ids.npos) return result;
        ids.remove_prefix(comma + 1);
    }
}

std::vector<int> parse_ids(std::string_view ids, const auto& items) {
    std::vector<int> result;
    for (const auto& id : split(ids)) result.push_back(index_of(items, id));
    return result;
}

std::string join_ids(const std::vector<int>& indices, const auto& items) {
    std::string ids;
    for (int index : indices) {
        if (!ids.empty()) ids += ',';
        ids += items[index].id;
    }
    return ids;
}

bool valid_layout(const CanvasLayout& layout, const std::vector<int>& path) {
    if (layout.size() > path.size()) return false;
    for (auto it = layout.begin(); it != layout.end(); ++it) {
        if (!(it->x >= 0 && it->x <= 1 && it->y >= 0 && it->y <= 1) ||
            std::ranges::find(path, it->id) == path.end() ||
            std::ranges::find(layout.begin(), it, it->id, &CanvasPosition::id) != it) return false;
    }
    return true;
}

// Layout is optional. If its coordinates are invalid the route can still be
// opened and laid out automatically, just as for groups saved before the canvas.
CanvasLayout parse_layout(std::string_view text, const std::vector<int>& path) {
    if (text.empty()) return {};
    CanvasLayout layout;
    for (const auto& item : split(text)) {
        const auto colon = item.find(':');
        if (colon == item.npos) return {};
        CanvasPosition p{index_of(endpoints(), std::string_view(item).substr(0, colon)), 0, 0};
        const auto end = item.data() + item.size();
        const auto x = std::from_chars(item.data() + colon + 1, end, p.x);
        if (x.ec != std::errc{} || x.ptr == end || *x.ptr != ':') return {};
        const auto y = std::from_chars(x.ptr + 1, end, p.y);
        if (y.ec != std::errc{} || y.ptr != end) return {};
        layout.push_back(p);
    }
    if (!valid_layout(layout, path)) return {};
    return layout;
}

std::string layout_text(const CanvasLayout& layout) {
    std::string text;
    for (const auto& p : layout) {
        if (!text.empty()) text += ',';
        text += std::format("{}:{}:{}", endpoints()[p.id].id, p.x, p.y);
    }
    return text;
}

bool valid_utf8(const std::string& text) {
    return text.empty() || (text.find('\0') == text.npos && text.size() < ini::byte_limit(ini::File::preview)
        && platform_text::utf8(text));
}

// Keep UTF-8 readable. Escape line breaks, literal backslashes and edge whitespace
// because the ordinary INI reader trims leading and trailing spaces.
std::string encode(std::string_view text) {
    std::string out;
    for (size_t i = 0; i < text.size(); ++i) {
        switch (text[i]) {
        case '\\': out += "\\\\"; break;
        case '\r': out += "\\r"; break;
        case '\n': out += "\\n"; break;
        case '\t': out += "\\t"; break;
        case ' ': out += (i == 0 || i + 1 == text.size()) ? "\\s" : " "; break;
        default: out += text[i]; break;
        }
    }
    return out;
}

bool decode(std::string_view text, std::string& out) {
    for (size_t i = 0; i < text.size(); ++i) {
        if (text[i] != '\\') { out += text[i]; continue; }
        if (++i == text.size()) return false;
        switch (text[i]) {
        case '\\': out += '\\'; break;
        case 'r': out += '\r'; break;
        case 'n': out += '\n'; break;
        case 't': out += '\t'; break;
        case 's': out += ' '; break;
        default: return false;
        }
    }
    return true;
}

#include "node_catalog.inl"

bool remote_source(int source) {
    return source >= 0 && source != local_source && size_t(source) < subscriptions().size() &&
           !subscriptions()[source].removed;
}

bool valid_update(std::time_t value) {
    std::tm local{};
    return value > 0 && platform_text::local_time(value, local);
}

bool valid_pools(const Group& group) {
    if (group.pools.empty()) return true;
    const std::set<int> path(group.path.begin(), group.path.end());
    std::set<int> members;
    for (const auto& pool : group.pools) {
        const int selected = pool.selected();
        if (selected < 0 || !path.contains(selected)) return false;
        if (!valid_indices(pool.unplugged, endpoints().size())) return false;
        for (int id : pool.unplugged)
            if (std::ranges::find(pool.members, id) == pool.members.end()) return false;
        // A candidate belongs to exactly one step, even when it isn't active.
        for (int id : pool.members)
            if (!members.insert(id).second || (id != selected && path.contains(id))) return false;
    }
    return true;
}

bool read_pool(Group& group, std::string_view text, std::string_view unplugged) {
    const auto fields = split(text);
    if (fields.size() < 3 || (fields[0] != "fastest" && fields[0] != "latency") ||
        (fields[1] != "collapsed" && fields[1] != "expanded")) return false;
    RelayPool pool;
    pool.fastest = fields[0] == "fastest";
    pool.collapsed = fields[1] == "collapsed";
    for (size_t i = 2; i < fields.size(); ++i)
        pool.members.push_back(index_of(endpoints(), fields[i]));
    if (!unplugged.empty()) pool.unplugged = parse_ids(unplugged, endpoints());

    // A strategy change in the INI can choose a different representative.
    // Follow the step's identity for both the active path and its canvas point.
    const int selected = pool.selected();
    if (selected < 0) return false;
    auto step = std::ranges::find_if(group.path, [&](int id) {
        return std::ranges::find(pool.members, id) != pool.members.end();
    });
    if (step == group.path.end()) return false;
    for (auto& p : group.positions) if (p.id == *step) p.id = selected;
    *step = selected;
    group.pools.push_back(std::move(pool));
    return true;
}

bool valid_group(const Group& group) {
    return !group.path.empty() && valid_indices(group.path, endpoints().size())
        && valid_layout(group.positions, group.path) && valid_pools(group)
        && valid_utf8(group.name) && !ini::trim(group.name).empty()
        && group.name.find_first_of("\r\n\t") == group.name.npos && valid_utf8(group.note);
}

bool valid_home(const Home& state) {
    const bool empty = state.selected == -1 && state.active_group.empty() && state.relays.empty();
    if ((!empty && !valid_chain(state.relays, state.selected)) || !valid_picks(state, state.favorites) ||
        state.occupied.count() != state.favorites.size() ||
        (state.subscription != local_source && !remote_source(state.subscription))) return false;
    for (const auto& [id, value] : state.updated)
        if (!remote_source(index_of(subscriptions(), id)) || !valid_update(value)) return false;
    std::set<std::string_view> ids{"none"}, names;
    for (const auto& item : endpoints()) {
        ids.insert(item.id);
        if (!item.retired && !item.subscription_node) names.insert(item.name);
    }
    bool found = state.active_group.empty() && state.relays.empty();
    for (const auto& group : state.custom) {
        if (group.id.empty() || group.id.find_first_not_of(
            "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_-") != group.id.npos ||
            !ids.insert(group.id).second || !valid_group(group) ||
            !names.insert(ini::trim(group.name)).second) return false;
        if (state.active_group == group.id)
            found = state.selected == group.path.back() &&
                    std::equal(state.relays.begin(), state.relays.end(), group.path.begin(), group.path.end() - 1);
    }
    return found;
}

void activate(Home& state, const Group& group) {
    state.active_group = group.id;
    state.selected = group.path.back();
    state.relays.assign(group.path.begin(), group.path.end() - 1);
}

void activate_node(Home& state, int index) {
    state.active_group.clear();
    state.selected = index;
    state.relays.clear();
    if (remote_source(endpoints()[index].source)) state.subscription = endpoints()[index].source;
}

// Unrelated groups may have been added while a picker was open. Reject only
// indices that disappeared or now refer to another saved group.
bool same_slots(const Home& a, const Home& b, const std::vector<int>& picks) {
    if (a.catalog_revision != b.catalog_revision || !valid_picks(a, picks) || !valid_picks(b, picks)) return false;
    for (int index : picks) {
        if (size_t(index) < endpoints().size()) continue;
        const auto slot = size_t(index) - endpoints().size();
        if (a.custom[slot].id != b.custom[slot].id) return false;
    }
    return true;
}

std::string new_id(const Home& state) {
    auto id = timestamp_id('g');
    while (index_of(state.custom, id) >= 0) id += 'x';
    return id;
}

void capture_chain(Home& state, bool legacy) {
    int n = 1;
    std::string name;
    do {
        name = tf(legacy ? Language::zh : current_language(), "home.chain.defaultName", n++);
    } while (std::ranges::find(state.custom, name, &Group::name) != state.custom.end());
    auto path = state.relays;
    path.push_back(state.selected);
    state.active_group = legacy ? "g-legacy" : new_id(state);
    state.custom.push_back({state.active_group, name, {}, std::move(path)});
}

// Apply edits to the latest valid file. Stale or invalid edits return the
// latest state; I/O failure preserves the last good state and raises saved=false.
template<class Edit>
Home update(const Home& current, Edit edit) {
    auto latest = refresh_home(current);
    if (!latest.saved) return latest;
    auto next = latest;
    edit(next);
    if (latest == next) return latest;
    const auto text = config_text(next);
    if (text.empty()) return latest;
    // Reselecting the previous route can change only the live target.
    if (next.yaml_target != latest.yaml_target && config_text(latest) == text) return next;
    if (ini::write(ini::File::preview, text)) return next;
    latest.saved = false;
    return latest;
}
} // namespace

const Kernel& kernel() {
    static const PreviewKernel preview;
    return preview;
}

const std::vector<Endpoint>& endpoints() { return kernel().endpoints(); }

const std::vector<Subscription>& subscriptions() { return catalog().sources; }

bool record_delays(Home& home, const std::map<std::string,int>& values) {
    auto& live = catalog();
    if (home.catalog_revision != live.revision) return false;
    bool changed = false;
    for (auto& node : live.nodes) {
        if (node.retired || (!node.subscription_node && node.source != local_source)) continue;
        const auto it = values.find(node.id);
        if (it == values.end() || it->second < 0 || it->second > 60000 || it->second == node.delay) continue;
        node.delay = it->second;
        changed = true;
    }
    if (changed) {
        home.delay_revision = ++live.delay_revision;
        // Recompute any latency-selected pool representatives by stable ID.
        home = refresh_home(home);
    }
    return changed;
}

std::string feed::prepare(Change& change, std::string_view raw, int source) {
    if (source >= 0) {
        if (!remote_source(source) || !subscriptions()[source].real()) return "feed.stale";
        const auto& item = subscriptions()[source];
        change = {item.id, item.name, item.snapshot, timestamp_id('b'), item.name, item.refresh_hours, item.refresh_hours};
        if (!raw.empty()) {
            change.name = std::string(ini::trim(raw));
            if (!valid_display_name(change.name)) return "home.catalog.invalidName";
            if (std::ranges::any_of(subscriptions(), [&](const auto& s) {
                return !s.removed && s.id != item.id && s.name == change.name;
            })) return "home.catalog.usedName";
        }
    } else {
        std::string name(ini::trim(raw));
        if (!valid_display_name(name)) return "home.catalog.invalidName";
        const auto match = std::ranges::find(subscriptions(), name, &Subscription::name);
        if (match != subscriptions().end() && !match->needs_link()) return "home.catalog.usedName";
        auto id = match == subscriptions().end() ? timestamp_id('f') : match->id;
        change = {std::move(id), std::move(name), {}, timestamp_id('b')};
    }
    return {};
}

// Commit the opaque reference last. A crash before this write leaves the
// previous snapshot reachable. A stale job never wins over a newer refresh.
std::string feed::publish(const Change& job, const Snapshot& snapshot, Home& home) {
    auto latest = refresh_home(home);
    if (!latest.saved) return "home.catalog.read";
    auto& live = catalog();
    auto fields = live.records;
    const bool importing = job.previous.empty();
    auto ref = job.id + ".snapshot";
    if (importing && job.id.starts_with('s')) {
        const int index = index_of(live.sources, job.id);
        if (index < 0 || !live.sources[index].needs_link() || live.sources[index].name != job.name ||
            fields.contains(ref)) return "feed.stale";
    } else if (importing) {
        if (fields.contains(job.id + ".name") || fields.contains(job.id + ".removed") ||
            std::ranges::find(live.sources, job.name, &Subscription::name) != live.sources.end())
            return "home.catalog.usedName";
        auto& order = fields["entries"];
        if (!order.empty()) order += ',';
        order += job.id;
        fields[job.id + ".name"] = encode(job.name);
    } else {
        const int index = index_of(live.sources, job.id);
        if (index < 0 || !fields.contains(ref) || fields.at(ref) != job.previous ||
            live.sources[index].name != job.previous_name ||
            live.sources[index].refresh_hours != job.previous_hours) return "feed.stale";
        fields[job.id + ".name"] = encode(job.name);
    }
    if (job.hours) fields[job.id + ".hours"] = std::to_string(job.hours);
    else fields.erase(job.id + ".hours");
    fields[ref] = job.version;
    Catalog candidate;
    if (!candidate.parse(fields, &live, &snapshot, job.id)) return "feed.invalid";
    if (!importing && job.same_content) {
        const int source = index_of(live.sources, job.id);
        candidate.sources.at(source).same_content_as = live.sources.at(source).route_version();
    }
    const int before = int(live.nodes.size());
    if (!write_catalog(fields)) return "home.catalog.write";
    live = std::move(candidate);
    // The preview only remembers browsing state and stable route IDs. A
    // failure to persist the selected tab cannot invalidate a saved feed.
    for (int& pick : latest.favorites) if (pick >= before) pick += int(live.nodes.size()) - before;
    latest.catalog_revision = live.revision;
    if (importing) {
        home = update(latest, [&](Home& next) {
            next.subscription = index_of(live.sources, job.id);
            // A first local node can be the implicit selection with no
            // preview.ini yet. Importing a feed must not displace it.
            if (latest.selected >= 0 && latest.active_group.empty() && next.active_group.empty() &&
                !live.nodes[latest.selected].retired) next.selected = latest.selected;
        });
    } else home = refresh_home(latest);
    return {};
}

Home add_local(const Home& state, const std::string& name, const std::string& code, const std::string& protocol) {
    return store_local(state, name, code, protocol);
}

Home add_local(const Home& state, const std::string& name, const std::string& code,
               const std::string& protocol, const NodeOptions& options) {
    return store_local(state, name, code, protocol, &options);
}

NodeDraft NodeDraft::edit(const Endpoint& item, int revision) {
    NodeDraft d;
    d.name = d.original_name = item.name;
    d.code = item.code;
    d.protocol = item.protocol;
    d.options = item.options;
    d.target = item.id;
    d.revision = revision;
    d.keep_auth = d.has_auth = item.has_credentials;
    if (d.has_auth && (d.uuid() || d.protocol == "Trojan")) {
        if (const auto saved = local_credentials(item)) d.transport = saved->transport;
    }
    return d;
}

std::string NodeDraft::transport_problem() const {
    if (transport == NodeTransport{}) return {};
    if (!uuid() && protocol != "Trojan") return tr("home.node.needNetwork");
    const auto clean = [](const std::string& text) {
        return valid_utf8(text) && std::ranges::none_of(text, [](unsigned char c) { return c <= 32 || c == 127; });
    };
    const auto& t = transport;
    if (!t.ws_path.empty() && (options.network != "WebSocket" || t.ws_path.size() > 4096 ||
        !t.ws_path.starts_with('/') || !clean(t.ws_path) || t.ws_path.find('#') != t.ws_path.npos))
        return tr("home.node.badPath");
    if (!t.ws_host.empty()) {
        std::string_view host = t.ws_host;
        const auto port = host.find(':', host.starts_with('[') ? host.find(']') : 0);
        if (options.network != "WebSocket" || !clean(t.ws_host) || !valid_host(host.substr(0, port)) ||
            (port != host.npos && !valid_port(host.substr(port + 1)))) return tr("home.node.badWsHost");
    }
    if (!t.grpc_service.empty() &&
        (options.network != "gRPC" || t.grpc_service.size() > 1024 || !clean(t.grpc_service)))
        return tr("home.node.badService");
    if (t.vision && (!uuid() || !tls() || options.network != "TCP")) return tr("home.node.badVision");
    if (t.reality) {
        if (!uuid() || !tls() || options.sni.empty()) return tr("home.node.realitySni");
        if (t.public_key.size() != 43 || t.public_key.find_first_not_of(
            "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_") != std::string::npos)
            return tr("home.node.badPublicKey");
        if (t.short_id.size() > 16 || t.short_id.size() % 2 ||
            t.short_id.find_first_not_of("0123456789abcdefABCDEF") != std::string::npos)
            return tr("home.node.badShortId");
        if (std::ranges::find(fingerprints(), t.fingerprint) == fingerprints().end())
            return tr("home.node.fingerprint");
    }
    return {};
}

static Home submit_local(const Home& state, const NodeDraft& draft, bool editing) {
    if (editing != draft.editing()) {
        catalog_error = tr("home.node.stale");
        return state;
    }
    catalog_error = draft.problem(true);
    if (!catalog_error.empty()) return state;
    if ((!draft.account_auth() && !draft.username.empty()) ||
        !valid_utf8(draft.username) || !valid_utf8(draft.credential)) {
        catalog_error = tr("home.catalog.credentials");
        return state;
    }
    return store_local(state, draft.name, draft.code, draft.protocol, &draft.options,
                       draft.username, draft.credential, editing ? &draft : nullptr, draft.transport);
}

Home add_local(const Home& state, const NodeDraft& draft) {
    return submit_local(state, draft, false);
}

Home edit_local(const Home& state, const NodeDraft& draft) {
    return submit_local(state, draft, true);
}

// Metadata-only edits never open the protected URL or initiate a request.
// A replacement source goes through Service::replace and publishes atomically.
static Home change_entry(const Home& state, const NodeDraft& draft, bool remove) {
    catalog_error.clear();
    auto latest = refresh_home(state);
    const auto fail = [&](const char* key) { catalog_error = tr(key); return latest; };
    if (!latest.saved) return fail("home.catalog.read");
    const auto& id = draft.target;
    auto& live = catalog();
    if (draft.revision != latest.catalog_revision || !live.records.contains(id + ".name"))
        return fail("home.node.stale");
    const int source = index_of(live.sources, id);
    const int slot = index_of(live.nodes, id);
    if (!remote_source(source) && (!remove || slot < 0 || live.nodes[slot].retired ||
                                   live.nodes[slot].source != local_source)) return fail("home.node.stale");
    auto fields = live.records;
    if (remove) {
        erase_record(fields, id);
        const auto slots = slot >= 0 ? 1 : std::ranges::count_if(live.nodes, [source](const auto& n) {
            return n.source == source && n.subscription_node;
        });
        fields[id + ".removed"] = std::to_string(slots);
    } else {
        const std::string name(ini::trim(draft.name));
        if (!valid_display_name(name)) return fail("home.catalog.invalidName");
        if (std::ranges::any_of(live.sources, [&](const auto& s) {
            return !s.removed && s.id != id && s.name == name;
        })) return fail("home.catalog.usedName");
        if (!draft.link.empty() || !Subscription::valid_interval(draft.refresh_hours) ||
            (draft.refresh_hours && !live.sources[source].real())) return fail("feed.stale");
        fields[id + ".name"] = encode(name);
        if (draft.refresh_hours) fields[id + ".hours"] = std::to_string(draft.refresh_hours);
        else fields.erase(id + ".hours");
        if (fields == live.records) return latest;
    }
    Catalog candidate;
    if (!candidate.parse(fields, &live, nullptr, id)) return fail("home.catalog.invalid");
    if (!write_catalog(fields)) return fail("home.catalog.write");
    if (remove) {
        if (slot >= 0) detail::discard_credentials(live.nodes[slot]);
        else if (live.sources[source].real()) feed::discard(id, live.sources[source].snapshot);
    }
    live = std::move(candidate);
    latest.catalog_revision = live.revision;
    return refresh_home(latest);
}

Home edit_subscription(const Home& state, const NodeDraft& draft) {
    return change_entry(state, draft, false);
}

Home remove_entry(const Home& state, const NodeDraft& draft) {
    return change_entry(state, draft, true);
}

std::string removal_impact(Language lang, const Home& state, const NodeDraft& draft) {
    const int source = index_of(subscriptions(), draft.target);
    const auto affected = [&](int index) {
        if (size_t(index) >= endpoints().size()) return false;
        const auto& node = endpoints()[index];
        return source > 0 ? node.source == source : node.id == draft.target;
    };
    const auto routes = std::ranges::count_if(state.custom, [&](const Group& group) {
        return std::ranges::any_of(group.path, affected) ||
               std::ranges::any_of(group.pools, [&](const RelayPool& pool) {
                   return std::ranges::any_of(pool.members, affected);
               });
    });
    const auto count = source > 0 ? std::ranges::count_if(endpoints(), [&](const Endpoint& node) {
        return node.source == source && !node.retired;
    }) : 1;
    return tf(lang, "home.node.impact", count, std::ranges::count_if(state.favorites, affected), routes);
}

std::string link_problem(const std::string& link) {
    auto url = ini::trim(link);
    if (url.empty()) return tr("home.node.needUrl");
    if (!valid_utf8(link) || std::ranges::any_of(url, [](unsigned char c) { return c <= 32 || c == 127 || c == '\\'; }))
        return tr("home.node.invalidUrl");
    const auto sep = url.find("://");
    if (sep != 4 && sep != 5) return tr("home.node.urlProtocol");
    std::string scheme(url.substr(0, sep));
    for (char& c : scheme) if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
    if (scheme != "http" && scheme != "https") return tr("home.node.urlProtocol");
    url.remove_prefix(sep + 3);
    const auto authority = url.substr(0, url.find_first_of("/?#"));
    const auto colon = authority.find(':', authority.starts_with('[') ? authority.find(']') : 0);
    if (!valid_host(authority.substr(0, colon))) return tr("home.node.urlHost");
    if (colon != authority.npos && !valid_port(authority.substr(colon + 1))) return tr("home.node.urlPort");
    return {};
}

std::string node_problem(const std::string& protocol, const NodeOptions& o) {
    if (!valid_utf8(o.server) || !valid_host(o.server)) return tr("home.node.needHost");
    if (!valid_port(o.port)) return tr("home.node.invalidPort");
    if (protocol == "VLESS" || protocol == "Trojan") {
        if (o.network != "TCP" && o.network != "WebSocket" && o.network != "gRPC") return tr("home.node.needNetwork");
    } else if (protocol == "Shadowsocks") {
        const auto& ciphers = shadowsocks_ciphers();
        if (std::ranges::find(ciphers, o.cipher) == ciphers.end())
            return tr("home.node.needCipher");
    } else if (protocol == "SOCKS5") {
        if (!o.tcp && !o.udp) return tr("home.node.needTransport");
    } else if (protocol != "Hysteria2" && !http_proxy(protocol)) return tr("home.node.needProtocol");
    if (uses_tls(protocol, o) && !o.sni.empty() && (!valid_utf8(o.sni) || !valid_host(o.sni)))
        return tr("home.node.invalidSni");
    return {};
}

std::string catalog_problem() { return catalog_error; }

float Subscription::fraction() const {
    return usage_known && bytes_total > 0 ? float(std::min(1.0, bytes_used / bytes_total)) : 0.f;
}

static std::string traffic_amount(double bytes) {
    return bytes < 1073741824.0 ? std::format("{:.1f} MB", bytes/1048576.0) :
                                  std::format("{:.2f} GB", bytes/1073741824.0);
}
std::string Subscription::usage_text() const {
    return usage_known ? traffic_amount(bytes_used) : "—";
}
std::string Subscription::total_text() const {
    return bytes_total > 0 ? traffic_amount(bytes_total) : "—";
}

std::string Subscription::percent() const {
    if (!usage_known || !bytes_total) return {};
    return std::format("{:.1f}%", 100.f * fraction());
}

std::string Home::last_update(int source) const {
    if (!remote_source(source)) return {};
    const auto& feed = subscriptions()[source];
    auto stamp = feed.refreshed;
    std::tm local{};
    if (stamp <= 0 || !platform_text::local_time(stamp, local)) return {};
    return std::format("{:04}-{:02}-{:02} {:02}:{:02}:{:02}", local.tm_year + 1900,
                       local.tm_mon + 1, local.tm_mday, local.tm_hour, local.tm_min, local.tm_sec);
}

std::vector<Group> groups(const Home& state) {
    std::vector<Group> catalog;
    catalog.reserve(endpoints().size() + state.custom.size());
    for (const auto& node : endpoints())
        catalog.push_back({node.id, node.name, {}, {int(catalog.size())}});
    catalog.insert(catalog.end(), state.custom.begin(), state.custom.end());
    return catalog;
}

Group current_group(const Home& state) {
    if (!state.yaml_target.empty()) return {};
    const int active = index_of(state.custom, state.active_group);
    if (active >= 0) return state.custom[active];
    if (state.selected < 0) return {};
    const auto& node = endpoints().at(state.selected);
    return {node.id, node.name, {}, {state.selected}};
}

SpeedResult route_result(const std::vector<int>& path) {
    const auto& measured = catalog().measured_routes;
    auto it = measured.find(path);
    return it == measured.end() ? SpeedResult{} : it->second;
}

int group_delay(const Group& group) {
    const auto result = route_result(group.path);
    return result.success() ? result.ms : 0;
}

bool record_route_delays(Home& home, const std::map<std::vector<int>, SpeedResult>& values) {
    auto& live = catalog();
    if (home.catalog_revision != live.revision || values.empty()) return false;
    for (const auto& [path, value] : values) {
        if (path.empty() || value.waiting() || (value.success() && value.ms <= 0)) return false;
        for (int node : path) if (size_t(node) >= live.nodes.size()) return false;
    }
    // Keep TCP timings (and thus relay pool selection) completely separate.
    std::erase_if(live.measured_routes, [&](const auto& item) {
        return item.first.size() > 1 && std::ranges::none_of(home.custom,
            [&](const auto& group) { return group.path == item.first; });
    });
    for (const auto& [path, value] : values) live.measured_routes[path] = value;
    home.delay_revision = ++live.delay_revision;
    return true;
}

bool valid_chain(const std::vector<int>& relays, int exit) {
    return exit >= 0 && size_t(exit) < endpoints().size() && valid_indices(relays, endpoints().size()) &&
           std::find(relays.begin(), relays.end(), exit) == relays.end();
}

std::string config_text(Home state) {
    if (!valid_home(state)) return {};
    for (auto [mode, name] : preview_modes) {
        if (state.mode != mode) continue;
        // A named group's path is stored only once, even when it is active.
        auto text = std::string("[preview]\n");
        if (state.selected < 0) text += "endpoint=none\n";
        else if (state.active_group.empty()) text += "endpoint=" + endpoints()[state.selected].id + "\n";
        else text += "active_group=" + state.active_group + "\n";
        text += std::format("system_proxy=false\ntun={}\nmode={}\n", state.tun, name);
        if (state.subscription != local_source) text += std::format("subscription={}\n", subscriptions()[state.subscription].id);
        for (const auto& [id, value] : state.updated)
            text += std::format("updated.{}={}\n", id, value);
        if (!state.custom.empty()) {
            text += "groups=";
            for (const auto& group : state.custom) text += group.id + ",";
            text.back() = '\n';
            for (const auto& group : state.custom) {
                const auto key = "group." + group.id;
                text += key + ".name=" + encode(group.name) + "\n";
                if (!group.note.empty()) text += key + ".note=" + encode(group.note) + "\n";
                text += key + ".path=" + join_ids(group.path, endpoints()) + "\n";
                for (size_t i = 0; i < group.pools.size(); ++i) {
                    const auto& pool = group.pools[i];
                    const auto pool_key = key + ".pool." + std::to_string(i + 1);
                    text += std::format("{}={},{},{}\n", pool_key,
                                        pool.fastest ? "fastest" : "latency",
                                        pool.collapsed ? "collapsed" : "expanded",
                                        join_ids(pool.members, endpoints()));
                    if (!pool.unplugged.empty())
                        text += pool_key + ".unplugged=" + join_ids(pool.unplugged, endpoints()) + "\n";
                }
                if (!group.positions.empty()) text += key + ".positions=" + layout_text(group.positions) + "\n";
            }
        }
        if (!state.favorites.empty()) {
            const auto list = groups(state);
            const auto slots = state.favorite_slots();
            text += "favorites=";
            // Old contiguous lists retain their exact format. Only interior
            // gaps need a placeholder, using the reserved ID "none".
            for (int pick : slots) {
                text += pick == -1 ? "none" : list[pick].id;
                if (pick == state.favorites.back()) break;
                text += ',';
            }
            text += '\n';
        }
        return text;
    }
    return {};
}

// Prefer the selected feed when migrating a standalone demo selection.
// A custom route retains its original IDs, including unavailable hops.
static void select_available(Home& state) {
    if (state.subscription == local_source && subscriptions().size() > 1) {
        const auto remote = subscriptions() | std::views::drop(1);
        const auto first = std::ranges::find_if(remote, [](const auto& feed) {
            return !feed.removed && feed.real();
        });
        const auto next = first != remote.end() ? first :
            std::ranges::find_if_not(remote, &Subscription::removed);
        if (next != subscriptions().end()) state.subscription = int(next - subscriptions().begin());
    }
    if (!state.active_group.empty() || !state.relays.empty()) return;
    if (state.selected >= 0) {
        const auto& node = endpoints()[state.selected];
        // A cached link rejected on this build retains its original ordinal.
        // Do not silently replace a saved, unsupported single-node selection.
        if (node.subscription_node && node.retired && node.feed_order >= 0 && remote_source(node.source)) {
            state.selected = -1;
            return;
        }
    }
    if (state.selected >= 0 && (!endpoints()[state.selected].retired ||
        remote_source(endpoints()[state.selected].source))) return;
    state.selected = -1;
    for (int i = 0; i < int(endpoints().size()); ++i) {
        const auto& node = endpoints()[i];
        if (node.retired) continue;
        if (state.selected < 0) state.selected = i;
        if (node.source == state.subscription) {
            state.selected = i;
            break;
        }
    }
}

Home load_home() {
    const Home invalid{.saved = false};
    CatalogSync sync;
    if (!sync.apply()) return invalid;
    Home state;
    state.catalog_revision = catalog().revision;
    state.delay_revision = catalog().delay_revision;
    auto fields = ini::read(ini::File::preview);
    if (!fields) return invalid;
    if (fields->empty()) {
        select_available(state);
        sync.commit();
        return state;
    }

    // Only consume recognized entries. Leftovers (including orphaned group
    // details) make the file read-only until corrected outside the preview.
    auto take = [&](const std::string& key, std::string fallback = {}) {
        auto field = fields->extract(key);
        return field.empty() ? std::move(fallback) : std::move(field.mapped());
    };
    const auto endpoint = take("endpoint");
    state.selected = index_of(endpoints(), endpoint);
    if (!endpoint.empty() && endpoint != "none" && state.selected < 0) return invalid;
    take("system_proxy"); // Old preview settings must never authorize a system change.
    const auto tun = take("tun");
    if (tun != "true" && tun != "false") return invalid;
    state.tun = tun == "true";
    const auto mode = take("mode", "rule");
    const auto match = std::ranges::find(preview_modes, mode, [](auto item) { return item.name; });
    if (match == std::end(preview_modes)) return invalid;
    state.mode = match->mode;
    const auto source_id = take("subscription");
    if (!source_id.empty() && source_id != "aurora" && source_id != "pacific") {
        state.subscription = index_of(subscriptions(), source_id);
        if (state.subscription > 0 && subscriptions()[state.subscription].removed) state.subscription = local_source;
        else if (!remote_source(state.subscription)) return invalid;
    }
    // Removed sample timestamps are valid in older files, but never rewritten.
    for (const auto key : {"updated.aurora", "updated.pacific"}) {
        const auto raw = take(key);
        if (raw.empty()) continue;
        std::time_t value{};
        const auto parsed = std::from_chars(raw.data(), raw.data() + raw.size(), value);
        if (parsed.ec != std::errc{} || parsed.ptr != raw.data() + raw.size() || !valid_update(value)) return invalid;
    }
    for (const auto& source : subscriptions()) {
        auto raw = take("updated." + source.id);
        if (raw.empty()) continue;
        std::time_t value{};
        const auto end = raw.data() + raw.size();
        const auto parsed = std::from_chars(raw.data(), end, value);
        if (parsed.ec != std::errc{} || parsed.ptr != end) return invalid;
        if (!source.removed) state.updated.emplace(source.id, value);
    }
    const auto relays = take("relays");
    if (!relays.empty()) state.relays = parse_ids(relays, endpoints());
    state.active_group = take("active_group");
    const auto ids = take("groups");
    if (!ids.empty()) {
        for (const auto& id : split(ids)) {
            const auto key = "group." + id;
            Group group;
            group.id = id;
            if (!decode(take(key + ".name"), group.name) || !decode(take(key + ".note"), group.note))
                return invalid;
            group.path = parse_ids(take(key + ".path"), endpoints());
            group.positions = parse_layout(take(key + ".positions"), group.path);
            for (size_t i = 1; i <= group.path.size(); ++i) {
                const auto pool_key = key + ".pool." + std::to_string(i);
                auto pool = take(pool_key);
                if (pool.empty()) break;
                if (!read_pool(group, pool, take(pool_key + ".unplugged"))) return invalid;
            }
            state.custom.push_back(std::move(group));
        }
    } else if (!state.relays.empty() && state.active_group.empty()) {
        capture_chain(state, true);
    }
    if (endpoint.empty()) {
        const auto selected = index_of(state.custom, state.active_group);
        if (selected < 0 || !relays.empty() || !valid_group(state.custom[selected])) return invalid;
        activate(state, state.custom[selected]);
    }
    const auto picks = take("favorites");
    auto slots = empty_favorites;
    if (!picks.empty()) {
        const auto pin_ids = split(picks);
        if (pin_ids.size() > slots.size()) return invalid;
        const auto list = groups(state);
        for (size_t i = 0; i < pin_ids.size(); ++i) {
            if (pin_ids[i] == "none") continue;
            slots[i] = index_of(list, pin_ids[i]);
            if (slots[i] < 0) return invalid;
        }
        assign_slots(state, slots);
    }
    if (!fields->empty() || !valid_home(state)) return invalid;
    select_available(state);
    for (int& index : slots)
        if (size_t(index) < endpoints().size() && endpoints()[index].retired) index = -1;
    assign_slots(state, slots);
    sync.commit();
    return state;
}

Home refresh_home(Home state) {
    auto file = load_home();
    if (file.saved) {
        file.system_proxy = state.system_proxy;
        file.yaml_target = std::move(state.yaml_target);
        return file;
    }
    state.proxy_request = false;
    state.saved = false;
    return state;
}

Home select_subscription(Home state, int source) {
    return update(state, [&](Home& next) {
        if (remote_source(source)) next.subscription = source;
    });
}

Home select_endpoint(Home state, const std::string& id) {
    return update(state, [&](Home& next) {
        const int index = index_of(endpoints(), id);
        if (index < 0 || endpoints()[index].retired) return;
        activate_node(next, index);
        next.yaml_target.clear();
    });
}

Home select_group(Home state, const std::string& id) {
    if (index_of(endpoints(), id) >= 0) return select_endpoint(state, id);
    return update(state, [&](Home& next) {
        const int index = index_of(next.custom, id);
        if (index < 0) return;
        activate(next, next.custom[index]);
        next.yaml_target.clear();
    });
}

Home save_group(Home state, Group draft, bool pin) {
    return update(state, [&](Home& next) {
        if (!valid_group(draft)) return;
        if (pin && (state.favorite_slots() != next.favorite_slots() || !same_slots(state, next, state.favorites))) return;
        if (draft.id.empty()) {
            draft.id = new_id(next);
            next.custom.push_back(draft);
        } else {
            const int before = index_of(state.custom, draft.id), now = index_of(next.custom, draft.id);
            if (before < 0 || now < 0 || state.custom[before] != next.custom[now]) return;
            next.custom[now] = draft;
        }
        activate(next, draft);
        next.yaml_target.clear();
        const int slot = int(endpoints().size()) + index_of(next.custom, draft.id);
        if (pin && std::ranges::find(next.favorites, slot) == next.favorites.end()) {
            auto slots = next.favorite_slots();
            slots.back() = slot;
            assign_slots(next, slots);
        }
    });
}

Home remove_group(Home state, const std::string& id) {
    return update(state, [&](Home& next) {
        const int before = index_of(state.custom, id), now = index_of(next.custom, id);
        if (before < 0 || now < 0 || state.custom[before] != next.custom[now]) return;
        const int slot = int(endpoints().size()) + now;
        next.custom.erase(next.custom.begin() + now);
        auto slots = next.favorite_slots();
        for (int& pick : slots) {
            if (pick == slot) pick = -1;
            else if (pick > slot) --pick;
        }
        assign_slots(next, slots);
        if (next.active_group == id) activate_node(next, next.selected);
    });
}

Home set_chain(Home state, const std::vector<int>& relays, int exit) {
    return update(state, [&](Home& next) {
        if (state.selected != next.selected || state.relays != next.relays ||
            state.active_group != next.active_group || !valid_chain(relays, exit)) return;
        if (!next.active_group.empty()) {
            auto& group = next.custom.at(index_of(next.custom, next.active_group));
            const auto before = index_of(state.custom, state.active_group);
            if (before < 0 || state.custom[before].pools != group.pools) return;
            group.path = relays;
            group.path.push_back(exit);
            // Reordering a resolved hop keeps its candidates. Removing or
            // replacing the hop removes only its own pool.
            std::map<int, RelayPool> pools;
            for (auto& pool : group.pools)
                pools.emplace(pool.selected(), std::move(pool));
            group.pools.clear();
            for (int id : group.path)
                if (auto it = pools.find(id); it != pools.end())
                    group.pools.push_back(std::move(it->second));
            std::erase_if(group.positions, [&](const auto& p) {
                return std::ranges::find(group.path, p.id) == group.path.end();
            });
        }
        next.relays = relays;
        next.selected = exit;
        next.yaml_target.clear();
        if (next.active_group.empty() && !relays.empty()) capture_chain(next, false);
    });
}

Home set_favorites(Home state, const std::vector<int>& picks) {
    if (!valid_picks(state, picks)) return refresh_home(std::move(state));
    auto slots = empty_favorites;
    std::ranges::copy(picks, slots.begin());
    return set_favorite_slots(std::move(state), slots);
}

Home set_favorite_slots(Home state, FavoriteSlots slots) {
    return update(state, [&](Home& next) {
        if (state.favorite_slots() != next.favorite_slots() || !same_slots(state, next, state.favorites)) return;
        auto draft = next;
        assign_slots(draft, slots);
        if (!same_slots(state, next, draft.favorites)) return;
        for (int index : draft.favorites)
            if (size_t(index) < endpoints().size() && endpoints()[index].retired) return;
        next = std::move(draft);
    });
}

Home toggle_system(Home state) {
    state.system_proxy = !state.system_proxy;
    state.proxy_request = true;
    return state;
}

Home toggle_tun(Home state) {
    return update(state, [&](Home& next) { next.tun = !state.tun; });
}

Home set_mode(Home state, ProxyMode mode) {
    return update(state, [mode](Home& next) { next.mode = mode; });
}

} // namespace fc
