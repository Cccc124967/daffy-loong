#pragma once
#include <string>

namespace fc::mac {
struct Snapshot {
    bool online = false, busy = false;
    std::string version, sent, received, connections, message;
    bool operator==(const Snapshot&) const = default;
};

enum class Command { status, start, stop, reload, test };
void request(Command command);
Snapshot snapshot();
bool check_session();
int emit_route(const char* upstream, const char* exit);
} // namespace fc::mac
