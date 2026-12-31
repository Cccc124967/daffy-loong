#pragma once

#include <string>
#include <string_view>
#include <vector>

namespace fc::feed {

// A display and latency-test projection only. The caller keeps the complete
// document separately. Do not copy credentials, query strings or raw URLs.
struct ParsedNode {
    std::string name, code, protocol, host;
    int port = 0;
    bool tcp = false;
    bool operator==(const ParsedNode&) const = default;
};

struct ParsedFeed {
    std::vector<ParsedNode> nodes;
    int skipped = 0;
    std::string error;
};

ParsedFeed parse(std::string_view bytes);

} // namespace fc::feed
