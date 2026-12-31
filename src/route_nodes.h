#pragma once

#include <functional>
#include <optional>
#include <string>
#include <vector>

namespace fc {

struct RouteHop {
    std::string id, name, dialer; // Endpoint ID, runtime alias, upstream alias or empty.
};

// Resolve against the current catalog on its owning thread. Results are
// flow mappings, one per request, for the private core payload ONLY. They
// contain credentials. Never put them in a document, diagnostic or UI model.
std::optional<std::vector<std::string>> route_nodes(const std::vector<RouteHop>& hops);

// Capture catalog metadata on the UI thread. Protected records are still
// read only for selected hops, on the thread that invokes the resolver.
using RouteResolver = std::function<std::optional<std::vector<std::string>>(const std::vector<RouteHop>&)>;
RouteResolver snapshot_routes();

} // namespace fc
