#pragma once

#include "config_demo.h"
#include "home_model.h"

namespace fc {

// A single-member chain (e.g. MATCH -> url-test -> Home) already uses
// the selected exit. Preserve the whole chain, including probe semantics.
inline bool match_follows_home(const mihomo::Profile& p) {
    if (p.rules.empty() || p.rules.back().type != "MATCH") return false;
    std::string_view target = p.rules.back().target;
    for (size_t i = 0; i < p.groups.size(); ++i) {
        const auto group = std::ranges::find(p.groups, target, &mihomo::Group::id);
        if (group == p.groups.end()) return false;
        if (group->follow_home) return true;
        if (group->members.size() != 1) return false;
        target = group->members.front();
    }
    return false;
}

inline std::string route_alias(std::string name) {
    // Home permits punctuation and whitespace that can't be used in mihomo names.
    for (auto& ch : name)
        if (static_cast<unsigned char>(ch) < 32 || ch == 127) ch = ' ';
    for (const auto sep : {"\xc2\x85", "\xe2\x80\xa8", "\xe2\x80\xa9", ","}) {
        for (size_t i = 0; (i = name.find(sep, i)) != name.npos; ++i)
            name.replace(i, std::string_view(sep).size(), *sep == ',' ? "，" : " ");
    }
    const auto first = name.find_first_not_of(' ');
    if (first == name.npos) return "首页线路";
    return name.substr(first, name.find_last_not_of(' ') - first + 1);
}

inline void sync_routes(mihomo::Profile& p, const Home& home, const std::vector<Endpoint>& nodes) {
    p.routes.clear();
    p.home_target.clear();
    const auto available = [&](int id) {
        return id >= 0 && size_t(id) < nodes.size() && !nodes[id].retired;
    };
    auto add = [&](const std::string& id, const std::string& name, const std::vector<int>& path) {
        mihomo::Route route{id, mihomo::unique_route_name(p, route_alias(name)), {}};
        for (int index : path) {
            const auto& e = nodes.at(index);
            route.hops.push_back({e.id, route_alias(e.name), "home", {}, 0});
        }
        p.routes.push_back(std::move(route));
    };
    // The saved path already contains the effective member of each relay pool.
    for (const auto& line : home.custom) {
        // Keep obsolete IDs in the saved graph, never turn them back into
        // example servers in the generated configuration.
        if (line.path.empty() || !std::ranges::all_of(line.path, available)) continue;
        add("route:" + line.id, line.name, line.path);
        if (home.active_group == line.id) p.home_target = "route:" + line.id;
    }
    if (home.active_group.empty() && available(home.selected)) {
        const auto& node = nodes.at(home.selected);
        p.home_target = "endpoint:" + node.id;
        add(p.home_target, node.name, {home.selected});
    }

    // The editor protects pinned routes. An external preview.ini replacement
    // can still remove one. Never rebind by display name or fall back to DIRECT.
    for (auto& group : p.groups) {
        const auto removed = std::erase_if(group.members, [&](const std::string& id) {
            return id.starts_with("route:") &&
                std::ranges::find(p.routes, id, &mihomo::Route::id) == p.routes.end();
        });
        // A missing Home selection cannot be used as a default-selected ID.
        // Keep explicit members and reject only if a group lost its last option.
        if (group.members.empty() && !group.follow_home && removed != 0)
            group.members.push_back("@reject");
    }
}

inline std::string route_owner(const ConfigDemo& demo, const std::string& id, Language lang = current_language()) {
    if (id.empty()) return {};
    const auto key = "route:" + id;
    for (size_t i = 0; i < demo.profiles.size(); ++i)
        for (const auto& g : demo.profiles[i].groups)
            if (std::ranges::find(g.members, key) != g.members.end())
                return demo.display_name(lang, i) + " / " + sample_label(lang, g.id, g.name);
    return {};
}

// All Home changes, including tray commands and external reloads, reach the
// same session. Switching plans must not discard fixed choices or form edits.
struct DesktopPreview {
    Home home;
    ConfigDemo config;
    bool operator==(const DesktopPreview&) const = default;

    // JMN initializes view inputs before binding the application's live session.
    DesktopPreview() : DesktopPreview(Home{}, {}) {}
    DesktopPreview(Home initial, const std::vector<Endpoint>& nodes) : home(std::move(initial)) {
        config.selected = whitelist_profile;
        refresh_routes(nodes);
    }

    void update_home(Home next, const std::vector<Endpoint>& nodes) {
        const bool changed = next.selected != home.selected || next.active_group != home.active_group ||
                             next.custom != home.custom || next.catalog_revision != home.catalog_revision;
        home = std::move(next);
        if (changed) refresh_routes(nodes);
    }

    // Loading or reloading a file is not a form edit. Show today's Home
    // selection but retain the original document and its matching baseline.
    void show_saved_routes(const std::vector<Endpoint>& nodes) {
        refresh_routes(nodes, true);
    }

private:
    void refresh_routes(const std::vector<Endpoint>& nodes, bool display_only = false) {
        for (int i = 0; i < int(config.profiles.size()); ++i) {
            const auto it = config.documents.find(i);
            if (it != config.documents.end()) {
                const auto& locked = it->second.coverage.text_only;
                if (locked[2] || locked[3] || locked[4] || it->second.invalid ||
                    (display_only && it->second.edited)) continue;
            } else if (display_only) continue;
            auto p = config.profiles[i];
            sync_routes(p, home, nodes);
            // A saved pin that can no longer be resolved must remain visible
            // to the runtime check. Dropping it could expose a DIRECT member.
            if (it != config.documents.end() && p.groups != config.profiles[i].groups) continue;
            if (display_only) config.profiles[i] = std::move(p);
            else config.set_profile(i, std::move(p));
        }
        config.select(config.selected);
    }
};

} // namespace fc
