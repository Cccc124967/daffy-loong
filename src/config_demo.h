#pragma once

#include "config_samples.h"
#include "home_model.h"
#include "i18n.h"
#include "yaml_import.h"
#include <algorithm>
#include <array>
#include <charconv>
#include <cmath>
#include <format>
#include <map>
#include <utility>

namespace fc {

inline constexpr int config_tab_count = 5;

inline std::string target_label(Language lang, const mihomo::Profile& p, const std::string& id) {
    if (id.empty()) return tr(lang, "config.nodes.missing");
    if (id == "@direct") return tr(lang, "config.rule.direct");
    if (id == "@reject") return tr(lang, "config.rule.reject");
    const auto name = mihomo::target_name(p, id);
    if (id.starts_with("route:")) return name;
    if (id.starts_with("endpoint:")) return endpoint_label(lang, std::string_view(id).substr(9), name);
    return sample_label(lang, id, name);
}

// Only show bindings actually used in this profile. An empty entry signals
// that a group follows Home but no exit has been selected yet.
inline std::vector<std::string> linked_routes(const mihomo::Profile& p) {
    std::vector<std::string> result;
    const auto add = [&](const std::string& id) {
        if (std::ranges::find(result, id) == result.end()) result.push_back(id);
    };
    for (const auto& group : p.groups) {
        if (group.follow_home) add(p.home_target);
        for (const auto& id : group.members)
            if (id.starts_with("route:")) add(id);
    }
    return result;
}

inline int config_node_count(const mihomo::Profile& p) {
    return int(p.nodes.size() + std::ranges::count_if(linked_routes(p), [](const auto& id) { return !id.empty(); }));
}

// The stock select returns a string. Keep its displayed values unique even
// when a user's group name happens to match a translated sample label.
struct ConfigChoices {
    std::vector<std::string> ids, labels;
    bool operator==(const ConfigChoices&) const = default;

    void add(const std::string& id, std::string label) {
        while (std::ranges::find(labels, label) != labels.end()) label += " [" + id + "]";
        ids.push_back(id);
        labels.push_back(std::move(label));
    }
    std::string id_for(const std::string& label) const {
        const auto it = std::ranges::find(labels, label);
        return it == labels.end() ? std::string{} : ids[it - labels.begin()];
    }
    std::string label_for(const std::string& id) const {
        const auto it = std::ranges::find(ids, id);
        return it == ids.end() ? id : labels[it - ids.begin()];
    }
};

inline ConfigChoices rule_choices(Language lang, const mihomo::Profile& p) {
    ConfigChoices choices;
    const auto add = [&](const std::string& id) { choices.add(id, target_label(lang, p, id)); };
    add("@direct");
    add("@reject");
    for (const auto& group : p.groups) add(group.id);
    for (const auto& node : p.nodes) add(node.id);
    return choices;
}

inline ConfigChoices group_strategies(Language lang) {
    ConfigChoices choices;
    choices.add("select", tr(lang, "config.group.manual"));
    choices.add("url-test", tr(lang, "config.group.test"));
    choices.add("fallback", tr(lang, "config.group.fallback"));
    return choices;
}

inline ConfigChoices config_log_levels(Language lang) {
    ConfigChoices choices;
    choices.add("debug", tr(lang, "config.level.debug"));
    choices.add("info", tr(lang, "config.level.info"));
    choices.add("warning", tr(lang, "config.level.warning"));
    choices.add("error", tr(lang, "config.level.error"));
    choices.add("silent", tr(lang, "config.level.silent"));
    return choices;
}

inline std::string route_path(const mihomo::Profile& profile, const std::string& id, bool compact = false,
                              Language lang = current_language()) {
    const auto route = std::ranges::find(profile.routes, id, &mihomo::Route::id);
    if (route == profile.routes.end()) return target_label(lang, profile, id);
    std::string path;
    for (const auto& hop : route->hops) {
        if (!path.empty()) path += " → ";
        const auto localized = lang == Language::zh ? hop.name : endpoint_label(lang, hop.id, hop.name);
        std::string_view label = localized;
        if (compact) {
            if (const auto separator = label.find(" · "); separator != label.npos)
                label.remove_prefix(separator + std::string_view(" · ").size());
            if (label.ends_with(" 01")) label.remove_suffix(3);
        }
        path += label.empty() ? hop.name : label;
    }
    return path;
}

inline std::string config_lines(const std::vector<std::string>& entries) {
    std::string out;
    for (const auto& entry : entries) {
        if (!out.empty()) out += '\n';
        out += entry;
    }
    return out;
}

inline std::vector<std::string> config_entries(std::string_view text) {
    std::vector<std::string> entries;
    while (!text.empty()) {
        const auto end = text.find('\n');
        const auto line = text.substr(0, end);
        const auto start = line.find_first_not_of(" \t\r");
        if (start != line.npos)
            entries.emplace_back(line.substr(start, line.find_last_not_of(" \t\r") - start + 1));
        if (end == text.npos) break;
        text.remove_prefix(end + 1);
    }
    return entries;
}

inline int parse_mixed_port(const std::string& input) {
    int value = 0;
    const auto end = input.data() + input.size();
    const auto [ptr, ec] = std::from_chars(input.data(), end, value);
    return ec == std::errc{} && ptr == end && value > 0 && value <= 65535 ? value : 0;
}

// The general tab has a small excerpt. The full editor and copy action use
// the original text rather than reconstructing these display rows.
struct YamlLine {
    int number;
    std::string prefix, value;
    bool operator==(const YamlLine&) const = default;
    bool literal() const { return value == "true" || value == "false" || (!value.empty() && value[0] >= '0' && value[0] <= '9'); }
};

inline std::vector<YamlLine> yaml_excerpt(std::string_view yaml, int count) {
    std::vector<YamlLine> lines;
    while (!yaml.empty() && int(lines.size()) < count) {
        const auto eol = yaml.find('\n');
        const auto line = yaml.substr(0, eol);
        const auto key = line.find(':');
        const auto split = key == line.npos || line.substr(0, key).find('"') != line.npos ?
                           line.find_first_not_of(" -") : key + 1;
        const auto start = split == line.npos ? line.size() : line.find_first_not_of(' ', split);
        lines.push_back({int(lines.size()) + 1, std::string(line.substr(0, start)),
                         start == line.npos ? "" : std::string(line.substr(start))});
        if (eol == yaml.npos) break;
        yaml.remove_prefix(eol + 1);
    }
    return lines;
}

struct SavedYaml {
    std::string text;
    mihomo::Profile baseline;
    mihomo::FormCoverage coverage;
    bool invalid = false, patch_error = false;
    std::optional<std::string> edited;
    bool repairable = false; // Complete UTF-8 bytes were read, but parsing failed.
    bool operator==(const SavedYaml&) const = default;
};

// Profile and draft maps share the row indices used by the menu. Move the
// values with their rows so deleting A can never give B the draft of C.
template<class T>
void erase_profile_row(std::map<int, T>& entries, int row) {
    entries.erase(row);
    for (auto it = entries.upper_bound(row); it != entries.end();) {
        auto entry = entries.extract(it++);
        --entry.key();
        entries.insert(std::move(entry));
    }
}

struct ConfigDemo {
    std::vector<std::string> names{"日常配置", "工作配置", "游戏配置", "白名单分流"};
    std::vector<mihomo::Profile> profiles{sample_profile(0), sample_profile(1), sample_profile(2), sample_profile(whitelist_profile)};
    // A built-in keeps its file and translation key even if earlier rows go
    // away. Custom names use the existing hex-encoded file naming scheme.
    std::vector<int> sample_ids{0, 1, 2, 3};
    std::map<int, std::string> form_original;
    int selected = 0;
    std::string yaml;
    std::map<int, SavedYaml> documents;
    bool operator==(const ConfigDemo&) const = default;

    ConfigDemo() { select(0); }
    std::string display_name(Language lang, size_t index) const {
        static constexpr std::array keys{"config.sample.daily", "config.sample.work",
                                         "config.sample.gaming", "config.sample.whitelist"};
        const int id = sample_ids.at(index);
        if (id < 0 || names[index] != tr(Language::zh, keys.at(id))) return names.at(index);
        const auto base = tr(lang, keys[id]);
        auto label = base;
        // Preserve a custom name even when it matches the translated built-in.
        for (int n = 2; label != names[index] && std::ranges::find(names, label) != names.end(); ++n)
            label = base + " (" + std::to_string(n) + ")";
        return label;
    }
    std::vector<std::string> display_names(Language lang) const {
        std::vector<std::string> result;
        for (size_t i = 0; i < names.size(); ++i) result.push_back(display_name(lang, i));
        return result;
    }
    const mihomo::Profile& profile() const { return profiles.at(selected); }
    const SavedYaml* document() const {
        auto it = documents.find(selected);
        return it == documents.end() ? nullptr : &it->second;
    }
    bool stored() const { return document() && !document()->invalid; }
    bool modified() const {
        return stored() ? yaml != document()->text : !invalid_file() && form_original.contains(selected);
    }
    bool has_unsaved_edits() const {
        return !form_original.empty() || std::ranges::any_of(documents, [](const auto& pair) {
            const auto& doc = pair.second;
            return doc.edited && *doc.edited != doc.text;
        });
    }
    bool invalid_file() const { return document() && document()->invalid; }
    bool can_repair() const { return invalid_file() && document()->repairable; }
    bool extended() const { return stored() && document()->coverage.extended; }
    bool text_only(int tab) const { return stored() && document()->coverage.text_only.at(tab); }
    bool patch_failed() const { return stored() && document()->patch_error; }
    std::string section_text(int tab) const { return mihomo::yaml_section(yaml, tab); }
    void select(int index) {
        selected = index;
        if (invalid_file()) yaml = document()->text;
        else if (!stored()) yaml = mihomo::yaml(profile());
        else yaml = document()->edited ? *document()->edited : document()->text;
    }
    void set_profile(int index, mihomo::Profile p) {
        if (auto found = documents.find(index); found != documents.end()) {
            auto& doc = found->second;
            if (doc.invalid) return;
            if (p == doc.baseline) doc.edited.reset();
            else {
                auto merged = mihomo::patch_yaml(doc.text, doc.baseline, p, doc.coverage);
                if (!merged) {
                    doc.patch_error = true;
                    return; // Keep the last working text and its matching form.
                }
                doc.edited = std::move(merged);
            }
            doc.patch_error = false;
        }
        profiles[index] = std::move(p);
    }
    void update(mihomo::Profile p) {
        if (invalid_file()) return;
        // Only explicit form edits start a draft. The initial attachment of
        // Home routes to the built-in profiles must not mark every row dirty.
        if (!document()) form_original.try_emplace(selected, yaml);
        set_profile(selected, std::move(p));
        select(selected);
        if (auto it = form_original.find(selected); it != form_original.end() && (stored() || it->second == yaml))
            form_original.erase(it);
    }
    static bool valid_name(const std::string& name) {
        if (name.empty() || name.size() > 64 || name.front() == ' ' || name.back() == ' ' ||
            std::ranges::any_of(name, [](unsigned char ch) { return ch < 32 || ch == 127; })) return false;
#ifdef _WIN32
        return MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, name.data(), int(name.size()), nullptr, 0) != 0;
#else
        return true;
#endif
    }
    std::string check_name(const std::string& name, int except = -1) const {
        if (!valid_name(name)) return fc::tr("config.profile.invalid");
        for (int i = 0; i < int(names.size()); ++i)
            if (i != except && names[i] == name) return fc::tr("config.profile.duplicate");
        return {};
    }
    std::string create(const std::string& name) {
        if (auto issue = check_name(name); !issue.empty()) return issue;
        mihomo::Profile p;
        if (profile().mixed_port_set) p.mixed_port = profile().mixed_port;
        p.nodes = profile().nodes;
        std::erase_if(p.nodes, legacy_sample_node);
        p.routes = profile().routes;
        p.home_target = profile().home_target;
        if (std::ranges::none_of(p.routes, [&](const auto& r) { return r.id == p.home_target; }) &&
            std::ranges::none_of(p.nodes, [&](const auto& n) { return n.id == p.home_target; }))
            p.home_target.clear();
        p.dns_enabled = false;
        p.rules.push_back({"MATCH", "", "@direct"});
        names.push_back(name);
        sample_ids.push_back(-1);
        profiles.push_back(std::move(p));
        select(int(names.size()) - 1);
        form_original[selected] = {};
        return {};
    }
    void erase_row(int row) {
        if (row < 0 || row >= int(names.size()) || names.size() == 1) return;
        names.erase(names.begin() + row);
        sample_ids.erase(sample_ids.begin() + row);
        profiles.erase(profiles.begin() + row);
        erase_profile_row(documents, row);
        erase_profile_row(form_original, row);
        select(std::min(selected - int(row < selected), int(names.size()) - 1));
    }
};

struct RuleLine {
    int index;
    std::string type, value, target, name;
    bool operator==(const RuleLine&) const = default;
    bool fixed() const { return type == "MATCH"; }
    std::string number() const { return std::format("{:02}", index + 1); }
};

inline std::vector<RuleLine> filter_rules(const mihomo::Profile& p, const std::string& query,
                                          Language lang = current_language()) {
    const auto lower = [](std::string s) {
        for (char& c : s) if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
        return s;
    };
    const auto key = lower(query);
    std::vector<RuleLine> rows;
    for (int i = 0; i < int(p.rules.size()); ++i) {
        const auto& r = p.rules[i];
        auto name = target_label(lang, p, r.target);
        const auto value = r.type == "MATCH" ? tr(lang, "config.rule.other") : r.value;
        if (key.empty() || lower(r.type + " " + value + " " + name).find(key) != std::string::npos)
            rows.push_back({i, r.type, value, r.target, std::move(name)});
    }
    return rows;
}

inline mihomo::Profile move_rule(mihomo::Profile p, int from, int to) {
    const int limit = int(p.rules.size()) - 1; // Keep MATCH last.
    if (from >= 0 && to >= 0 && from < limit && to < limit && from != to) {
        auto item = std::move(p.rules[from]);
        p.rules.erase(p.rules.begin() + from);
        p.rules.insert(p.rules.begin() + to, std::move(item));
    }
    return p;
}

struct ConfigLayout {
    float gap, heading, pad, content, row, left, right, line, setting;
    int lines;
    bool compact;
    bool operator==(const ConfigLayout&) const = default;
    ConfigLayout(float wide = 864, float height = 760) {
        const bool tight = height < 690;
        compact = wide < 748;
        gap = tight ? 11.f : 15.f;
        heading = tight ? 102.f : 124.f;
        pad = compact ? 12.f : 18.f;
        content = wide - 2 * pad;
        left = std::round((wide - gap) * (compact ? .53f : .51f));
        right = wide - gap - left;
        const float body = height - (tight ? 67.f + 22.f : 88.f + 30.f) - heading - gap;
        setting = (body - 32.f - (tight ? 6.f : 10.f) - 6.f) / 7.f;
        const float available = body - (tight ? 9.f : 12.f) - 36.f - 34.f - 30.f;
        row = available / std::max(6.f, std::round(available / 47.f));
        // Title, gutter and vertical inset of the YAML preview.
        const float code = body - 32.f - (tight ? 8.f : 12.f) - 20.f;
        lines = std::max(1, int(code / (tight ? 21.f : 24.f)));
        line = code / lines;
    }
};
} // namespace fc
