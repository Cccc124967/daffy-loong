#pragma once
#include "client_yaml.h"
#include "config_routes.h"
#include "route_nodes.h"
#include <functional>

namespace fc {

using ResolveHops = std::function<std::optional<std::vector<std::string>>(const std::vector<RouteHop>&)>;
struct HomeDocument {
    std::shared_ptr<const mihomo::ClientYaml> document;
    std::string error;
    std::string field;
};

// The desktop's private session never writes its resolved outbounds to the
// editor or to a temporary file. The resolver can be replaced by offline fixtures.
HomeDocument home_document(const Home& home, const ConfigDemo& plans, const std::vector<Endpoint>& catalog,
                           int port, const ResolveHops& resolve);

// Apply the selected profile without substituting a generic global/direct
// session. The caller owns the managed port and synchronizes the Home mode.
// Only an explicit route selection overrides the document's final policy.
HomeDocument profile_document(const Home& home, const ConfigDemo& plans, const std::vector<Endpoint>& catalog,
                              int port, const ResolveHops& resolve, bool override_route);

} // namespace fc
