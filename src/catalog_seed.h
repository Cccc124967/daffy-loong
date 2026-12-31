#pragma once
#include "home_model.h"

namespace fc::detail {
// Catalog construction is separate so the graph tests can link their own
// active fixtures without exposing them in the desktop or the application data.
struct CatalogSeed {
    std::vector<Subscription> sources{{"本地节点", {}, "local"}};
    std::vector<Endpoint> nodes;
};
CatalogSeed initial_catalog();
} // namespace fc::detail
