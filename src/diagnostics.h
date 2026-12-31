#pragma once
#include <string>
#include <string_view>
#include <vector>

namespace fc::diag {
// Nonzero values are the transport IDs in the DL2 child protocol.
enum class Path { mixed, system, tun4, tun6 };
struct Row {
    std::string id, host, process, network, inbound, rule, chain;
    int source_port = 0, destination_port = 0;
    std::string outbound, configured;
    bool matches(std::string_view search) const;
    bool operator==(const Row&) const = default;
};
struct View {
    bool ready = false, busy = false, valid = false, truncated = false;
    bool has_result = false, associated = false, stale = false;
    int site = 0, http = 0, ms = 0, source_port = 0;
    Path path = Path::mixed;
    std::string address, masked_address, issue;
    Row match;
    std::vector<Row> rows;
    std::vector<Row> filtered(std::string_view search) const;
    bool operator==(const View&) const = default;
};

View poll(int tab);
void start(int site, int timeout_ms = 5000, Path path = Path::mixed);
void cancel();
void shutdown();
} // namespace fc::diag
