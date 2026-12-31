#pragma once

#include "speed_address.h"
#include "home_model.h"
#include "speed.h"
#include "proxy_measure.h"
#include <charconv>
#include <algorithm>
#include <cmath>

namespace fc {

// The local tab is first. Only user-added sources follow it.
inline int source_order(int id) {
    int rank = id;
    for (int i = 1; i < id && i < int(subscriptions().size()); ++i)
        if (subscriptions()[i].removed) --rank;
    return rank;
}

inline std::vector<int> source_tabs(bool local = true) {
    std::vector<int> ids;
    if (local) ids.push_back(local_source);
    for (int id = 0; id < int(subscriptions().size()); ++id)
        if (id != local_source && !subscriptions()[id].removed) ids.push_back(id);
    return ids;
}

inline int node_count(int source) {
    return int(std::ranges::count_if(endpoints(), [source](const auto& node) {
        return node.source == source && !node.retired;
    }));
}

inline std::string local_details(const Endpoint& node) {
    const auto& o = node.options;
    if ((!node.subscription_node && node.source != local_source) || o.server.empty()) return {};
    const auto address = o.server.find(':') != std::string::npos && !o.server.starts_with('[')
        ? "[" + o.server + "]" : o.server;
    if (node.subscription_node) return address + ":" + o.port;
    auto text = address + ":" + o.port + "\n" + (o.tcp ? o.network : "UDP");
    if (node.protocol == "Shadowsocks") text += " · " + o.cipher;
    if (o.tls) text += " · TLS";
    if (o.udp && o.tcp) text += " · UDP";
    if (!o.sni.empty()) text += "\nSNI  " + o.sni;
    return text;
}

struct NodeItem {
    Endpoint endpoint;
    int row;
    SpeedResult https{};
    bool operator==(const NodeItem&) const = default;
};

// Validate only the projected public transport fields. Subscription
// protocols can be newer than the manual editor's protocol list.
inline bool can_measure_node(const Endpoint& node) {
    return node.options.tcp && node.protocol != "Hysteria2" && node.protocol != "TUIC" &&
        measurement::eligible(node);
}

struct NodeSweep {
    int source = -1, tick = 0, revision = 0;
    bool dismissed = false;
    std::map<std::string, SpeedSample> samples;
    bool proxy = false;
    static NodeSweep mode(bool proxy) {
        NodeSweep sweep;
        sweep.proxy = proxy;
        return sweep;
    }
    bool operator==(const NodeSweep&) const = default;
    bool running() const {
        return std::ranges::any_of(samples, [](const auto& p) { return p.second.result.waiting(); });
    }
    bool stale(int current_revision) const { return source >= 0 && revision != current_revision; }
    bool show_status() const { return !samples.empty() && !dismissed; }
    bool success() const {
        return !samples.empty() && std::ranges::all_of(samples, [](const auto& p) { return p.second.result.success(); });
    }
    SpeedResult result(const Endpoint& item, int current_revision, SpeedResult cached = {}) const {
        if (item.retired) return {SpeedStatus::unsupported};
        if (item.source == source && revision == current_revision) {
            const auto it = samples.find(item.id);
            if (it != samples.end()) return it->second.result;
        }
        if (proxy) return measurement::eligible(item) ? cached : SpeedResult{SpeedStatus::unsupported};
        if (!can_measure_node(item)) return {SpeedStatus::unsupported};
        return item.delay > 0 ? SpeedResult{SpeedStatus::ok, item.delay} : SpeedResult{};
    }
    SpeedResult result(const Endpoint& item) const { return result(item, revision); }
    void poll() {
        ++tick;
        if (!running()) {
            dismissed = true;
            if (proxy) samples.clear(); // From now on use the shared, revision-scoped route cache.
            return;
        }
        for (auto& [id, sample] : samples) sample.poll();
    }
    std::string status(Language lang) const {
        const auto count = std::ranges::count_if(samples, [](const auto& p) { return !p.second.result.waiting(); });
        if (proxy) return running() ? tf(lang, "speed.proxyProgress", count, samples.size())
                                    : tr(lang, summary());
        return running() ? tf(lang, "speed.progress", count, samples.size())
                         : tr(lang, success() ? "speed.done" : "speed.incomplete");
    }
    const char* summary() const {
        if (!proxy) return success() ? "speed.done" : "speed.incomplete";
        if (std::ranges::all_of(samples, [](const auto& p){ return p.second.result.status == SpeedStatus::offline; }))
            return "speed.coreMissing";
        return success() ? "speed.proxyDone" : "speed.proxyIncomplete";
    }
};

// Publish one batch only when it belongs to the still-visible catalog.
// The home page and node list then share the last completed measurements.
inline bool record_sweep(Home& home, const NodeSweep& sweep) {
    if (sweep.stale(home.catalog_revision) || sweep.running() || sweep.samples.empty()) return false;
    if (sweep.proxy) {
        std::map<std::vector<int>, SpeedResult> results;
        for (int i = 0; i < int(endpoints().size()); ++i) {
            const auto& node = endpoints()[i];
            if (node.source != sweep.source || node.retired) continue;
            if (const auto it = sweep.samples.find(node.id); it != sweep.samples.end())
                results[{i}] = it->second.result;
        }
        return record_route_delays(home, results);
    }
    std::map<std::string, int> values;
    for (const auto& [id, sample] : sweep.samples)
        values.emplace(id, sample.result.success() ? sample.result.ms : 0);
    return record_delays(home, values);
}

// Take a new snapshot on a catalog revision. JMN cannot observe mutations to
// the native vectors from a binding that has no reactive inputs.
struct NodeDirectory {
    int revision = 0, delay_revision = 0;
    std::vector<int> all, remote;
    std::vector<std::vector<NodeItem>> entries;
    std::vector<Subscription> profiles = subscriptions();
    const Subscription& profile(int id) const { return profiles.at(id); }
    bool operator==(const NodeDirectory&) const = default;
    explicit NodeDirectory(int value = 0, int delays = 0, const std::vector<Endpoint>& nodes = endpoints())
        : revision(value), delay_revision(delays), all(source_tabs()), remote(source_tabs(false)), entries(subscriptions().size()) {
        const bool live = &nodes == &endpoints();
        for (int i = 0; i < int(nodes.size()); ++i) {
            const auto& node = nodes[i];
            if (node.retired) continue;
            auto& bucket = entries.at(node.source);
            bucket.push_back({node, int(bucket.size()), live ? route_result({i}) : SpeedResult{}});
        }
        // Stable catalog slots preserve saved links. The server may reorder
        // existing nodes or insert a new one at the front on a later refresh.
        for (auto& bucket : entries) {
            if (bucket.empty() || !bucket.front().endpoint.subscription_node) continue;
            std::ranges::stable_sort(bucket, {}, [](const auto& item) { return item.endpoint.feed_order; });
            for (int row = 0; row < int(bucket.size()); ++row) bucket[row].row = row;
        }
    }
    int count(int id) const { return id >= 0 && id < int(entries.size()) ? int(entries[id].size()) : 0; }
    NodeSweep start_sweep(int id, int timeout_ms, const SpeedSubmit& submit = submit_speed) const {
        NodeSweep sweep;
        if (!count(id)) return sweep;
        sweep.source = id;
        sweep.revision = revision;
        // A subscription often exposes several profiles through one listener.
        // Share its TCP ticket while keeping per-profile display and ordering.
        std::map<std::pair<std::string, std::uint16_t>, SpeedSample> targets;
        for (const auto& item : entries[id]) {
            if (!can_measure_node(item.endpoint)) continue;
            const auto& o = item.endpoint.options;
            auto host = o.server;
            if (host.starts_with('[')) host = host.substr(1, host.size() - 2);
            for (auto& c : host) if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
            std::uint16_t port = 0;
            std::from_chars(o.port.data(), o.port.data() + o.port.size(), port);
            const auto kind = item.endpoint.subscription_node
                ? SpeedTarget::Kind::subscription_tcp : SpeedTarget::Kind::node_tcp;
            auto [it, inserted] = targets.try_emplace(std::pair{host, port});
            if (inserted) it->second = measure({kind, host, port, timeout_ms, {}}, submit);
            sweep.samples.emplace(item.endpoint.id, it->second);
        }
        return sweep;
    }
    NodeSweep proxy_sweep(int id, int timeout_ms, measurement::Samples (*submit)(
        const measurement::Paths&, int) = measurement::submit) const {
        auto sweep = NodeSweep::mode(true);
        if (!count(id)) return sweep;
        sweep.source = id;
        sweep.revision = revision;
        measurement::Paths targets;
        for (const auto& item : entries[id]) {
            if (measurement::eligible(item.endpoint))
                targets.emplace(item.endpoint.id, std::vector{item.endpoint.id});
        }
        if (!targets.empty()) sweep.samples = submit(targets, timeout_ms);
        return sweep;
    }
    std::vector<NodeItem> rows(int id, bool sorted, bool crossing = false,
                               const std::string& selected = {}, const NodeSweep& sweep = {},
                               float offset = 0, float viewport = 0, float pitch = 0) const {
        const int n = count(id);
        if (!n) return {};
        // Keep both the default and latency-sorted visible windows mounted
        // so switching order reuses the same row views and spring positions.
        // Bounds cover the initial frame before ScrollMetrics is populated.
        const bool partial = n > 80 && pitch > 0;
        int first = 0, last = n;
        if (partial) {
            const float height = std::max(viewport, 10 * pitch);
            offset = std::clamp(offset, 0.f, std::max(0.f, n * pitch - height));
            first = std::max(0, int(offset / pitch) - 4);
            last = std::min(n, int(std::ceil((offset + height) / pitch)) + 4);
        }
        const auto& bucket = entries[id];
        std::vector<NodeItem> result;
        if (!sorted && !partial) result = bucket;
        else {
            // Rank small integer pairs, not copies of all endpoint strings.
            // The original row breaks ties and preserves the server order.
            const bool finished = id == sweep.source && !sweep.stale(revision) && !sweep.running();
            std::vector<std::pair<int, int>> order;
            order.reserve(n);
            for (int row = 0; row < n; ++row) {
                const auto& node = bucket[row].endpoint;
                int delay = sweep.proxy ? bucket[row].https.ms : node.delay;
                if (finished) {
                    const auto it = sweep.samples.find(node.id);
                    if (it != sweep.samples.end())
                        delay = it->second.result.success() ? it->second.result.ms : 0;
                }
                order.emplace_back(delay > 0 ? delay : 60001, row);
            }
            std::ranges::sort(order);
            const auto visible = [first, last](int row) { return first <= row && row < last; };
            result.reserve(std::min(n, 2 * (last - first)));
            for (int rank = 0; rank < n; ++rank) {
                const int row = order[rank].second;
                if (visible(row) || visible(rank))
                    result.push_back({bucket[row].endpoint, sorted ? rank : row, bucket[row].https});
            }
            if (!sorted && !crossing) std::ranges::sort(result, {}, &NodeItem::row);
        }
        // During a crossing, keep the same stacking order in both directions
        // and the selected row on top. Tab order follows visual order at rest.
        if (crossing) {
            std::sort(result.begin(), result.end(), [&](const auto& a, const auto& b) {
                const bool front_a = a.endpoint.id == selected, front_b = b.endpoint.id == selected;
                return front_a != front_b ? front_b : a.endpoint.id < b.endpoint.id;
            });
        }
        return result;
    }
};

struct SourceRail {
    float local, tab, viewport;
    int count;
    bool arrows;
    bool operator==(const SourceRail&) const = default;

    explicit SourceRail(float width = 0, int source_count = 0, bool pinned = true) {
        count = source_count;
        local = pinned ? (width < 420 ? 100.f : 124.f) : 0.f;
        const float remaining = std::max(0.f, width - local - (pinned ? 9.f : 0.f));
        arrows = count * 113.f > remaining;
        viewport = std::max(1.f, remaining - (arrows ? 52 : 0));
        const int visible = arrows ? std::max(1, int(viewport / 116)) : std::max(1, count);
        tab = std::min(178.f, std::floor(viewport / visible));
    }
    float extent() const { return std::max(0.f, tab * count - viewport); }
    float step(float offset, bool right) const {
        const float slot = right ? std::floor(offset / tab) + 1 : std::ceil(offset / tab) - 1;
        return std::clamp(tab * slot, 0.f, extent());
    }
    float reveal(float offset, int id) const {
        if (id == local_source) return std::min(offset, extent());
        const auto x = (source_order(id)-1) * tab;
        return std::clamp(std::clamp(offset, x + tab - viewport, x), 0.f, extent());
    }
};

struct NodeMetrics {
    float height, gap, inner, tools, info, pane, list;
    bool operator==(const NodeMetrics&) const = default;
    NodeMetrics(float width = 864, float window_height = 760, bool tight = false) {
        height = tight ? 108.f : 122.f;
        gap = tight ? 11.f : 15.f;
        inner = width < 720 ? 12.f : 18.f;
        tools = std::clamp(std::round(width * .31f), 214.f, 305.f);
        info = width - gap - tools;
        pane = window_height - (tight ? 67 : 88) - height - gap;
        list = pane - (tight ? 22 : 30) - 53; // card padding, toolbar and divider
    }
};

} // namespace fc
