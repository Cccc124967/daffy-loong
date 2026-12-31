#pragma once
#include "feed_fetch.h"
#include "feed_parse.h"
#include "home_model.h"
#include <ctime>
#include <memory>

namespace fc::feed {
// Source URLs, local paths and the private document used to bind the nodes
// are protected together. Neither goes into UI snapshots or INI files.
struct Slot {
    ParsedNode node;
    int order = -1; // Removed entries keep their identity for saved routes.
};
struct Snapshot {
    std::string location, body;
    bool from_file = false;
    Usage usage;
    std::time_t refreshed = 0;
    std::vector<Slot> slots;
    bool legacy_links = false;
};

// Installed before the first catalog read in the desktop process. Lightweight
// consumers of the catalog do not need a link-time dependency on the parsers.
namespace detail {
inline std::vector<bool> (*check_cached_links)(std::string_view, bool) = nullptr;
}

bool merge(Snapshot& snapshot, const std::vector<ParsedNode>& nodes);
std::optional<Snapshot> read(const std::string& source, const std::string& version);
bool stage(const std::string& source, const std::string& version, const Snapshot&);
void discard(const std::string& source, const std::string& version) noexcept;
// The catalog index is committed only on the UI thread after staging.
struct Change {
    std::string id, name, previous, version;
    std::string previous_name;
    int previous_hours = 0, hours = 0;
    bool same_content = false; // Worker observation, never persisted.
};
std::string prepare(Change&, std::string_view name, int source);
std::string publish(const Change&, const Snapshot&, Home& home);
} // namespace fc::feed
