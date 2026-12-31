#pragma once

#include "i18n.h"
#include <array>
#include <bitset>
#include <ctime>
#include <map>
#include <string>
#include <vector>

namespace fc {

// Only non-secret display settings belong in the UI catalog. Subscription
// links and raw node credentials stay in a separate protected snapshot.
struct NodeOptions {
    std::string server, port = "443", network = "TCP", sni, cipher = "aes-128-gcm";
    bool tls = true, udp = true, tcp = true;
    bool operator==(const NodeOptions&) const = default;
};

struct Endpoint {
    std::string id;
    std::string name;
    std::string code;
    std::string protocol;
    int delay;
    int source = 0;
    NodeOptions options{};
    bool subscription_node = false, retired = false;
    int feed_order = 0;
    bool has_credentials = false; // Manual node requires its protected file, even if unavailable.
    std::string credential_version; // Empty for the original node-<id>.bin format.
    bool operator==(const Endpoint&) const = default;
};

struct Subscription {
    std::string name;
    std::string expires;
    std::string id;
    std::string snapshot;
    std::time_t refreshed = 0;
    double bytes_used = 0, bytes_total = 0;
    bool usage_known = false, from_file = false;
    int refresh_hours = 0;
    bool removed = false;
    int unsupported_links = 0; // Local-only count from checking a previously cached subscription.
    // Updating quota or refresh time rotates the encrypted cache file even
    // if its private routing payload is identical. Never open this old ID.
    std::string same_content_as;
    const std::string& route_version() const { return same_content_as.empty() ? snapshot : same_content_as; }
    static bool valid_interval(int h) { return h == 0 || h == 1 || h == 6 || h == 12 || h == 24; }
    bool real() const { return !snapshot.empty(); }
    // Older desktop builds wrote just s<hex>.name, never a URL.
    bool needs_link() const { return !removed && id.starts_with('s') && !real(); }
    float fraction() const;
    std::string usage_text() const;
    std::string total_text() const;
    std::string percent() const;
    bool operator==(const Subscription&) const = default;
};

enum class ProxyMode { rule, global, direct };
inline constexpr int favorite_limit = 4;
using FavoriteSlots = std::array<int, favorite_limit>;
inline constexpr FavoriteSlots empty_favorites{-1, -1, -1, -1};
inline constexpr int local_source = 0; // Manual entries have no subscription quota.

struct CanvasPosition {
    int id; // Endpoint index. The preview file stores the stable endpoint ID.
    float x, y; // Node center as a fraction of the canvas width and height.
    bool operator==(const CanvasPosition&) const = default;
};
using CanvasLayout = std::vector<CanvasPosition>;

struct RelayPool {
    std::vector<int> members;
    bool fastest = true; // Legacy "fastest" policy now uses member order. False uses measured delay.
    bool collapsed = false;
    std::vector<int> unplugged;
    bool linked(int id) const;
    int selected() const; // The concrete endpoint in Group::path, or -1 if no member can be used.
    bool operator==(const RelayPool&) const = default;
};

struct Group {
    std::string id, name, note;
    std::vector<int> path; // Endpoint indices in traversal order, including the exit.
    CanvasLayout positions;
    std::vector<RelayPool> pools;
    bool operator==(const Group&) const = default;
};

// UI labels are derived from catalog IDs. The stored names remain intact so
// switching languages never rewrites profiles or changes duplicate checks.
inline std::string_view sample_location_key(std::string_view id) {
    static constexpr struct { std::string_view id, key; } sites[]{
        {"jp-tokyo-01", "home.place.tokyo"},
        {"hk-01", "home.place.hongKong"},
        {"sg-01", "home.place.singapore"},
        {"us-la-01", "home.place.losAngeles"},
        {"kr-seoul-01", "home.place.seoul"},
        {"tw-taipei-01", "home.place.taipei"},
        {"de-fra-01", "home.place.frankfurt"},
        {"gb-lon-01", "home.place.london"},
        {"au-syd-01", "home.place.sydney"},
        {"fr-par-01", "home.place.paris"},
        {"ca-van-01", "home.place.vancouver"},
        {"nl-ams-01", "home.place.amsterdam"},
        {"jp-osaka-01", "home.place.osaka"},
        {"my-kul-01", "home.place.kualaLumpur"},
        {"th-bkk-01", "home.place.bangkok"},
        {"nz-akl-01", "home.place.auckland"},
        {"in-bom-01", "home.place.mumbai"},
        {"CH", "home.place.zurich"},
        {"SE", "home.place.stockholm"},
        {"ES", "home.place.madrid"},
        {"IT", "home.place.milan"},
        {"BR", "home.place.saoPaulo"},
        {"AE", "home.place.dubai"},
        {"VN", "home.place.hanoi"},
        {"PH", "home.place.manila"},
        {"ID", "home.place.jakarta"},
        {"TR", "home.place.istanbul"},
        {"FI", "home.place.helsinki"},
        {"ZA", "home.place.capeTown"},
    };
    // Retired legacy IDs use ISO codes. Real slots always have numeric suffixes.
    if (id.size() > 4 && id.front() == 's' && id[id.size() - 3] == '-' &&
        id.back() >= 'A' && id.back() <= 'Z' &&
        id.substr(1, id.size() - 4).find_first_not_of("0123456789abcdef") == id.npos)
        id.remove_prefix(id.size() - 2);
    else if (id.size() <= 2) return {};
    for (const auto& entry : sites) if (entry.id == id) return entry.key;
    return {};
}

inline std::string endpoint_label(Language lang, std::string_view id, std::string_view name, bool compact = false) {
    const auto key = sample_location_key(id);
    if (key.empty()) return std::string(name);
    auto location = tr(lang, key);
    if (compact && lang == Language::en) {
        constexpr std::string_view divider = " · ";
        if (const auto pos = location.find(divider); pos != std::string::npos)
            location.erase(0, pos + divider.size());
    }
    const auto suffix = name.rfind(' ');
    if (suffix != name.npos) location.append(name.substr(suffix));
    return location;
}

inline std::string endpoint_label(Language lang, const Endpoint& node, bool compact = false) {
    if (node.retired) return tr(lang, "feed.removed") + (node.name.empty() ? "" : " · " + node.name);
    return node.source == local_source ? node.name : endpoint_label(lang, node.id, node.name, compact);
}

inline std::string endpoint_location(Language lang, const Endpoint& node) {
    const auto key = sample_location_key(node.id);
    return node.source == local_source || key.empty() ? node.code : tr(lang, key);
}

inline std::string subscription_label(Language lang, const Subscription& source) {
    if (source.id == "local") return tr(lang, "home.node.local");
    return source.name;
}

const std::vector<Endpoint>& endpoints();

inline bool RelayPool::linked(int id) const {
    return std::ranges::find(members, id) != members.end() &&
           std::ranges::find(unplugged, id) == unplugged.end();
}

inline int RelayPool::selected() const {
    const auto& nodes = endpoints();
    int best = -1, first = -1, retired = -1;
    for (int id : members) {
        if (id < 0 || size_t(id) >= nodes.size()) return -1;
        if (std::ranges::find(unplugged, id) != unplugged.end()) continue;
        if (nodes[id].retired) {
            // Retain an all-retired step for repair in the editor.
            if (retired == -1) retired = id;
            continue;
        }
        if (first == -1) first = id;
        if (!fastest && nodes[id].delay > 0 && (best == -1 || nodes[id].delay < nodes[best].delay)) best = id;
    }
    return best != -1 ? best : first != -1 ? first : retired;
}

inline std::string group_label(Language lang, const Group& group, bool compact = false) {
    if (group.path.empty()) return tr(lang, "home.route.unselected");
    if (group.path.size() == 1 && size_t(group.path.front()) < endpoints().size()) {
        const auto& node = endpoints()[group.path.front()];
        if (node.id == group.id) return endpoint_label(lang, node, compact);
    }
    return endpoint_label(lang, group.id, group.name, compact);
}

// System proxy ownership and explicit requests exist only for the live session.
struct Home {
    int selected = -1; // No available exit yet.
    bool system_proxy = false;
    bool proxy_request = false;
    bool tun = false;
    ProxyMode mode = ProxyMode::rule;
    bool saved = true; // False if reading or writing the preview file failed.
    std::vector<int> relays; // From this device to the exit in selected, excluding the exit.
    // Keep the existing compact list of group indices for catalog rebasing.
    // Occupied positions distinguish a lone pin in slot 4 from one in slot 1.
    std::vector<int> favorites;
    std::bitset<favorite_limit> occupied;
    FavoriteSlots favorite_slots() const {
        auto slots = empty_favorites;
        size_t pick = 0;
        for (int i = 0; i < favorite_limit; ++i)
            if (occupied[i]) slots[i] = favorites.at(pick++);
        return slots;
    }
    std::vector<Group> custom;
    std::string active_group; // Empty when using a native single-node group.
    int subscription = local_source; // Catalog being browsed, independent of the selected group.
    int catalog_revision = 0; // In-memory change signal for the catalog snapshot.
    int delay_revision = 0; // TCP and end-to-end measurement changes, never saved.
    std::map<std::string, std::time_t> updated; // Subscription ID -> last legacy update, Unix seconds.
    // A non-empty YAML target takes precedence over the last Home selection.
    // It belongs to the active configuration, never to preview.ini.
    std::string yaml_target;
    std::string last_update(int source) const;
    bool operator==(const Home&) const = default;
};

inline bool selected_route_changed(const Home& before, const Home& after) {
    if (!before.yaml_target.empty() || !after.yaml_target.empty()) return before.yaml_target != after.yaml_target;
    return before.active_group != after.active_group || before.selected != after.selected || before.relays != after.relays;
}

// Read-only interface for the homepage. A real core can later provide a new
// catalog here. Changes to the preview never issue a command to a kernel.
class Kernel {
public:
    virtual ~Kernel() = default;
    virtual const std::vector<Endpoint>& endpoints() const = 0;
};

const Kernel& kernel();
const std::vector<Subscription>& subscriptions();
bool record_delays(Home& home, const std::map<std::string,int>& values);
struct SpeedResult;
SpeedResult route_result(const std::vector<int>& path);
bool record_route_delays(Home& home, const std::map<std::vector<int>, SpeedResult>& values);
inline std::string latency_text(int ms) { return ms > 0 ? std::to_string(ms) + " ms" : "—"; }
Home add_local(const Home& state, const std::string& name, const std::string& code, const std::string& protocol);
Home add_local(const Home& state, const std::string& name, const std::string& code,
               const std::string& protocol, const NodeOptions& options);
std::string link_problem(const std::string& link);
std::string node_problem(const std::string& protocol, const NodeOptions& options);
std::string catalog_problem();
std::vector<Group> groups(const Home& state);
Group current_group(const Home& state);
int group_delay(const Group& group);
Home load_home();
Home refresh_home(Home state);
Home select_subscription(Home state, int source);
Home select_group(Home state, const std::string& id);
Home save_group(Home state, Group draft, bool pin);
Home remove_group(Home state, const std::string& id);
Home select_endpoint(Home state, const std::string& id);
bool valid_chain(const std::vector<int>& relays, int exit);
// Pass the snapshot from when editing began. A conflict returns the newer chain unchanged.
Home set_chain(Home state, const std::vector<int>& relays, int exit);
Home set_favorites(Home state, const std::vector<int>& picks);
Home set_favorite_slots(Home state, FavoriteSlots slots);
Home toggle_system(Home state);
Home toggle_tun(Home state);
Home set_mode(Home state, ProxyMode mode);
std::string config_text(Home state);

} // namespace fc
