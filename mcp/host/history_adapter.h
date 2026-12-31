#pragma once
#include "board_adapter.h"
#include "history_store.h"
#include "local_ini.h"
#include "plan.h"

#include <chrono>
#include <map>
#include <set>

namespace fc::mcp::desktop {
namespace history_detail {
using namespace fc::mcp::history;

// No path comes from a request. No I/O takes place on the pipe thread.
inline std::filesystem::path path() {
    const auto preview = ini::path(ini::File::preview);
    if (!preview.is_absolute()) return {};
    return preview.parent_path() / L"wire-history.v1";
}

inline std::string group_key(const Group& group) { return digest("group:" + group.id); }
inline std::string endpoint_key(const fc::Endpoint& endpoint) { return digest("endpoint:" + endpoint.id); }

// Freeze the graph, including losing and unplugged candidates. A position
// belongs to a slot, not to the node that happens to win the slot today.
inline Record freeze(const Group& group) {
    Record out;
    out.group = group_key(group);
    const auto graph = WireGraph::from_group(group);
    const auto order = graph.path();
    for (int id : order) {
        auto& step = out.steps.emplace_back();
        if (WireGraph::is_pool(id)) {
            const auto& pool = graph.pools.at(id);
            step.kind = pool.fastest ? 'f' : 'l';
            step.collapsed = pool.collapsed;
            for (int member : pool.members)
                step.members.push_back((pool.linked(member) ? "" : "-") + endpoint_key(endpoints().at(member)));
        } else {
            step.kind = 'n';
            step.members.push_back(endpoint_key(endpoints().at(id)));
        }
    }
    for (auto p : graph.positions) {
        auto it = std::ranges::find(order, p.id);
        out.positions.push_back({static_cast<unsigned>(it - order.begin()), p.x, p.y});
    }
    return out;
}

inline void trim(Archive& archive) {
    std::map<std::string, std::size_t> counts;
    std::erase_if(archive.records, [&](const Record& r) { return ++counts[r.group] > history::limit; });
}

// The journal is written before preview.ini. A crash between the two file
// replacements is resolved from the verified Home; never advertise a version
// that was staged but not applied. Do not modify either file during reads.
inline std::optional<Archive> read(const Home& home) {
    auto archive = load(path());
    if (!archive || archive->pending_after.empty()) return archive;
    if (!home.saved || archive->records.empty() || fc::refresh_home(home) != home) return {};
    if (digest(fc::config_text(home)) == archive->pending_after) {
        trim(*archive);
    } else {
        const auto& pending = archive->records.front();
        const auto it = std::ranges::find(home.custom, pending.group, group_key);
        if (it == home.custom.end()) return {};
        const auto current = freeze(*it);
        if (current.steps != pending.steps || current.positions != pending.positions) return {};
        archive->records.erase(archive->records.begin());
    }
    archive->pending_after.clear();
    return archive;
}

using Aliases = std::map<std::string, unsigned>;
inline Aliases aliases() {
    Aliases out;
    unsigned alias = 0;
    for (const auto& node : endpoints()) {
        ++alias;
        if (node.retired) continue;
        if (auto [it, unique] = out.emplace(endpoint_key(node), alias); !unique) it->second = 0;
    }
    return out;
}

inline std::optional<RoutePlan> thaw(const Record& record, const Aliases& nodes, const topology::Snapshot& data) {
    std::vector<PlanStep> steps;
    for (const auto& saved : record.steps) {
        auto& step = steps.emplace_back();
        step.fastest = saved.kind == 'f';
        step.collapsed = saved.collapsed;
        for (const auto& member : saved.members) {
            const bool off = member.starts_with('-');
            const auto it = nodes.find(off ? member.substr(1) : member);
            if (it == nodes.end() || !it->second) return {};
            if (saved.kind == 'n') step.endpoint = it->second;
            else step.members.push_back(it->second);
            if (off) step.unplugged.push_back(it->second);
        }
    }
    auto plan = resolve_plan(data, 0, steps);
    if (!plan) return {};
    return std::move(static_cast<RoutePlan&>(*plan));
}

// Serializes MCP writers across desktop sessions. No permanent lock file.
struct Writer {
    HANDLE handle{INVALID_HANDLE_VALUE};
    Writer() {
        auto file = path();
        if (file.empty()) return;
        file += L".lock";
        handle = CreateFileW(file.c_str(), DELETE, 0, nullptr, CREATE_NEW,
                             FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE, nullptr);
    }
    Writer(const Writer&) = delete;
    Writer& operator=(const Writer&) = delete;
    ~Writer() { if (handle != INVALID_HANDLE_VALUE) CloseHandle(handle); }
};

inline PlanState save(const Home& before, const Home& next, unsigned index, const std::string& body,
                      const std::optional<Record>& restore) {
    Writer lock;
    if (lock.handle == INVALID_HANDLE_VALUE) return PlanState::rejected;
    if (fc::refresh_home(before) != before) return PlanState::stale;
    auto archive = read(before);
    if (!archive) return PlanState::rejected;
    if (restore && std::ranges::find(archive->records, *restore) == archive->records.end())
        return PlanState::stale;
    auto backup = freeze(before.custom.at(index));
    backup.id = random_id();
    backup.saved_at_ms = static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count());
    backup.rollback = restore.has_value();
    Archive staged = *archive;
    staged.records.insert(staged.records.begin(), std::move(backup));
    staged.pending_after = digest(body);
    const auto file = path();
    if (!store(file, staged) || load(file) != staged) return PlanState::rejected;

    if (fc::refresh_home(before) != before) {
        store(file, *archive);
        return PlanState::stale;
    }
    if (!ini::write(ini::File::preview, body)) {
        store(file, *archive);
        return PlanState::rejected;
    }
    if (fc::refresh_home(next) != next) return PlanState::unknown_result;
    staged.pending_after.clear();
    trim(staged);
    // If finalization fails, the staged version still contains the backup.
    // Both a normal read and a restart can verify and recover it.
    (void)store(file, staged);
    return read(next) == staged ? PlanState::applied : PlanState::unknown_result;
}
} // namespace history_detail

// nullopt means unreadable; an empty History means no changes have been saved.
// Only publish aliases. Keep the full record and historical layout local.
inline std::optional<History> capture_history(const Home& current, const topology::Snapshot& boards) {
    try {
        if (!current.saved || current.custom.size() != boards.custom.size()) return {};
        const auto archive = history_detail::read(current);
        if (!archive) return {};
        History result;
        if (archive->records.empty()) return result;
        const auto nodes = history_detail::aliases();
        std::map<std::string, unsigned> groups;
        unsigned board = 0;
        for (const auto& group : current.custom) groups.emplace(history_detail::group_key(group), ++board);
        for (const auto& record : archive->records) {
            auto it = groups.find(record.group);
            if (it == groups.end()) continue;
            result.push_back({it->second, record.id, record.saved_at_ms, record.rollback,
                              record.steps.back().kind == 'n', history_detail::thaw(record, nodes, boards)});
        }
        return result;
    } catch (...) { return {}; }
}

} // namespace fc::mcp::desktop
