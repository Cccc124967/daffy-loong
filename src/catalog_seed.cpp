#include "catalog_seed.h"

namespace fc::detail {
CatalogSeed initial_catalog() {
    CatalogSeed seed;
    // Retain old IDs for saved custom routes and offline IP scenes only.
    // No subscription, credentials, transport or latency exists for these IDs.
    static constexpr struct { const char* id; const char* code; } legacy[] = {
        {"jp-tokyo-01", "JP"},
        {"hk-01", "HK"},
        {"sg-01", "SG"},
        {"us-la-01", "US"},
        {"kr-seoul-01", "KR"},
        {"tw-taipei-01", "TW"},
        {"de-fra-01", "DE"},
        {"gb-lon-01", "GB"},
        {"au-syd-01", "AU"},
        {"fr-par-01", "FR"},
        {"ca-van-01", "CA"},
        {"nl-ams-01", "NL"},
        {"jp-osaka-01", "JP"},
        {"my-kul-01", "MY"},
        {"th-bkk-01", "TH"},
        {"nz-akl-01", "NZ"},
        {"in-bom-01", "IN"},
    };
    for (const auto& slot : legacy) {
        const auto name = endpoint_label(Language::zh, slot.id, " 01");
        seed.nodes.push_back({slot.id, name, slot.code, {}, 0, -1, {}, false, true});
    }
    return seed;
}
} // namespace fc::detail
