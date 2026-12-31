#include "feed_store.h"
#include "local_ini.h"
#include "protected_file.h"
#include <algorithm>
#include <cstring>
#include <set>
#include <tuple>

namespace fc::feed {
namespace {
namespace fs = std::filesystem;
constexpr std::size_t max_slots = 8192, max_storage = 20 * 1024 * 1024;
constexpr std::string_view legacy_signature = "FCFEED01", signature = "FCFEED02";

fs::path path(const std::string& id, const std::string& version) {
    auto valid = [](std::string_view token) {
        return !token.empty() && token.size() <= 48 && token.find_first_not_of("0123456789abcdef") == token.npos;
    };
    auto dir = ini::path(ini::File::catalog).parent_path();
    if (dir.empty() || id.size() < 2 || id.size() > 48 || (id.front() != 'f' && id.front() != 's') ||
        !valid(std::string_view(id).substr(1)) || !valid(version)) return {};
    return dir / ("feed-" + id + "-" + version + ".bin");
}

using protected_file::put;
} // namespace

bool merge(Snapshot& s, const std::vector<ParsedNode>& nodes) {
    if (nodes.empty() || nodes.size() > 2048) return false;
    s.legacy_links = false;
    // Match exact addresses first. Only a unique remaining name/protocol
    // may follow a server change. Do not bind duplicate names by position.
    using Name = std::pair<std::string,std::string>;
    using Host = std::tuple<Name,std::string,int>;
    std::map<Host, std::vector<int>> by_address;
    std::map<Name, std::vector<int>> old;
    std::map<Name, int> missing;
    std::vector<int> ids(nodes.size(), -1);
    std::vector<bool> taken(s.slots.size());
    // Pop live slots first. An older retired twin must not reclaim the
    // credential binding of a surviving duplicate on the next refresh.
    for (bool active : {false, true}) {
        for (int i = int(s.slots.size()) - 1; i >= 0; --i) {
            if ((s.slots[i].order >= 0) != active) continue;
            const auto& n = s.slots[i].node;
            by_address[{{n.name,n.protocol},n.host,n.port}].push_back(i);
        }
    }
    for (int j = 0; j < int(nodes.size()); ++j) {
        const auto& n = nodes[j];
        auto& found = by_address[{{n.name,n.protocol},n.host,n.port}];
        if (found.empty()) ++missing[{n.name,n.protocol}];
        else {
            ids[j] = found.back();
            taken[ids[j]] = true;
            found.pop_back();
        }
    }
    for (int i = 0; i < int(s.slots.size()); ++i) {
        auto& item = s.slots[i];
        if (!taken[i] && item.order >= 0) old[{item.node.name,item.node.protocol}].push_back(i);
        item.order = -1;
    }
    for (int j = 0; j < int(nodes.size()); ++j) {
        const auto& n = nodes[j];
        const Name key{n.name,n.protocol};
        int id = ids[j];
        if (id < 0 && missing[key] == 1 && old[key].size() == 1) id = old[key].front();
        if (id >= 0) s.slots[id] = {n,j};
        else s.slots.push_back({n,j});
    }
    return s.slots.size() <= max_slots;
}

bool stage(const std::string& id, const std::string& version, const Snapshot& s) try {
    const auto dest = path(id, version);
    if (dest.empty() || s.slots.empty() || s.slots.size() > max_slots) return false;
    std::string data(s.legacy_links ? legacy_signature : signature);
    put(data, id); put(data, version);
    put(data, s.from_file); put(data, s.location); put(data, s.body);
    put(data, s.refreshed);
    put(data, s.usage.known); put(data, s.usage.upload); put(data, s.usage.download);
    put(data, s.usage.total); put(data, s.usage.expire);
    put(data, s.slots.size());
    for (const auto& slot : s.slots) {
        const auto& n = slot.node;
        put(data, slot.order + 1); put(data, n.name); put(data, n.code);
        put(data, n.protocol); put(data, n.host); put(data, n.port); put(data, n.tcp);
    }
    return protected_file::write_new(dest, data, max_storage);
} catch (...) { return false; }

std::optional<Snapshot> read(const std::string& id, const std::string& version) try {
    const auto src = path(id, version);
    protected_file::Blob plain;
    if (!protected_file::read(src, plain, max_storage)) return {};
    protected_file::Input in{plain.view()};
    const bool legacy = in.data.starts_with(legacy_signature);
    if (!legacy && !in.data.starts_with(signature)) return {};
    in.data.remove_prefix(signature.size());
    if (in.text(48) != id || in.text(48) != version) return {};
    Snapshot s;
    s.legacy_links = legacy;
    s.from_file = in.number(1) != 0;
    s.location = in.text(131072);
    s.body = in.text(detail::max_body);
    s.refreshed = static_cast<std::time_t>(in.number(INT64_MAX));
    s.usage.known = in.number(1) != 0;
    s.usage.upload = in.number(); s.usage.download = in.number();
    s.usage.total = in.number(); s.usage.expire = in.number();
    s.slots.resize(in.number(max_slots));
    std::set<int> active;
    for (auto& slot : s.slots) {
        slot.order = int(in.number(2048)) - 1;
        if (slot.order >= 0 && !active.insert(slot.order).second) return {};
        auto& n = slot.node;
        n.name = in.text(1024); n.code = in.text(2); n.protocol = in.text(64);
        n.host = in.text(1024); n.port = int(in.number(65535)); n.tcp = in.number(1) != 0;
        if (n.name.empty() || n.code.size() != 2 || n.host.empty() || !n.port || n.protocol.empty()) return {};
    }
    if (active.empty() || *active.rbegin() + 1 != int(active.size()) || !in.data.empty() ||
        s.location.empty() || s.body.empty() || !s.refreshed) return {};
    return s;
} catch (...) { return {}; }

void discard(const std::string& id, const std::string& version) noexcept try {
    const auto dest = path(id, version);
    if (!dest.empty()) platform_text::remove_file(dest);
} catch (...) {}
} // namespace fc::feed
