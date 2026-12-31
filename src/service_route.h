#pragma once

#include "home_model.h"
#include "speed.h"
#include <set>

namespace fc {

// Earlier rules may still use Home or fixed lines when the final MATCH
// points at a YAML policy. Only the committed document supplies these IDs.
struct ServiceBindings {
    bool follows_home = false;
    std::set<std::string> fixed;
};

// The same catalog slot can be rebound or updated while the warm core is
// still serving its previous configuration. Keep only non-secret routing
// inputs, never the launch YAML, protected records or a translated label.
struct ServiceSelection {
    struct Hop {
        std::string id, protocol, version;
        NodeOptions options;
        bool operator==(const Hop&) const = default;
    };
    ProxyMode mode = ProxyMode::rule;
    std::string yaml_target, group;
    std::vector<Hop> path;
    std::map<std::string, std::vector<Hop>> fixed;
    bool operator==(const ServiceSelection&) const = default;
};

inline ServiceSelection service_selection(const Home& home, const std::vector<Endpoint>& nodes,
                                          const std::vector<Subscription>& sources,
                                          const ServiceBindings& bindings = {}) {
    ServiceSelection key;
    key.mode = home.mode;
    key.yaml_target = home.yaml_target;
    if (home.mode == ProxyMode::direct) return key;
    auto hop = [&](int index) -> ServiceSelection::Hop {
        if (size_t(index) >= nodes.size() || nodes[index].retired) return {};
        const auto& node = nodes[index];
        const auto& version = node.subscription_node && size_t(node.source) < sources.size()
            ? sources[node.source].route_version() : node.credential_version;
        return {node.id, node.protocol, version, node.options};
    };
    if (key.yaml_target.empty() || bindings.follows_home) {
        key.group = home.active_group;
        for (int relay : home.relays) key.path.push_back(hop(relay));
        key.path.push_back(hop(home.selected));
    }
    if (!bindings.fixed.empty()) {
        for (const auto& line : home.custom) {
            if (!bindings.fixed.contains(line.id)) continue;
            auto& path = key.fixed[line.id];
            for (int index : line.path) path.push_back(hop(index));
        }
    }
    return key;
}

struct ServiceRoute {
    ServiceSelection selection;
    std::optional<SpeedRoute> listener;
    bool operator==(const ServiceRoute&) const = default;
};

} // namespace fc
