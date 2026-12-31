#pragma once

#include "config_routes.h"
#include <filesystem>
#include <memory>
#include <optional>

namespace fc {

// Called by the desktop only. Standalone ConfigDemo instances perform no I/O.
void load_yaml_documents(ConfigDemo& plans);
DesktopPreview load_desktop_session(Home home, const std::vector<Endpoint>& endpoints);
std::filesystem::path profile_watch_directory();
bool profile_changed(const ConfigDemo& plans);

// UI commands mutate a copy, then publish it only after persistence succeeds.
// These are local operations and never contact a running core.
bool remember_profile(const ConfigDemo& plans);
std::string profile_file_label(const ConfigDemo& plans);
std::string create_profile(ConfigDemo& plans, const std::string& name, Language lang);
std::string rename_profile(ConfigDemo& plans, const std::string& name, Language lang);
std::string delete_profile(ConfigDemo& plans, Language lang);

// Prepare the exact bytes in a sibling temporary file before touching a
// running core. Replace the saved file only after the handover is verified.
struct YamlWrite {
    int index = 0;
    SavedYaml document;
    std::string base;
    std::filesystem::path pending, destination;
    bool external = false;

    YamlWrite() = default;
    YamlWrite(const YamlWrite&) = delete;
    ~YamlWrite();
    std::string prepare(const ConfigDemo& plans, const std::string& text, Language lang,
                        bool overwrite_external = false);
    std::string prepare_external(const ConfigDemo& plans, Language lang);
    std::string commit(const ConfigDemo& plans, Language lang);
    void accept(ConfigDemo& plans) const;

private:
    // Missing is distinct from an existing empty file.
    std::optional<std::string> disk_snapshot;
};

struct YamlDraft {
    std::string original, text;
    bool editing = false;
    std::string issue;
    bool operator==(const YamlDraft&) const = default;

    bool stale(const ConfigDemo& plans) const { return editing && original != plans.yaml; }
    bool dirty(const ConfigDemo& plans) const {
        return editing && (text != original || plans.modified());
    }
    static YamlDraft begin(const ConfigDemo& plans) {
        if (plans.invalid_file() && !plans.can_repair()) return {};
        return {plans.yaml, plans.yaml, true, {}};
    }
};

// A draft is local to its plan and lives above the page transition. Editing
// never dispatches a config change, LAN notification or log entry.
struct YamlDrafts {
    std::map<int, YamlDraft> entries;
    std::shared_ptr<YamlWrite> pending;
    bool busy() const { return pending != nullptr; }
    bool has_changes() const {
        return busy() || std::ranges::any_of(entries, [](const auto& pair) {
            return pair.second.text != pair.second.original;
        });
    }
    bool operator==(const YamlDrafts&) const = default;
    bool text_changed(int index) const {
        const auto it = entries.find(index);
        return it != entries.end() && it->second.original != it->second.text;
    }
    YamlDraft get(const ConfigDemo& plans) const {
        const auto it = entries.find(plans.selected);
        if (it == entries.end()) return {};
        if (it->second.original != plans.yaml && it->second.original == it->second.text)
            return YamlDraft::begin(plans);
        return it->second;
    }
    void set(int index, YamlDraft draft) {
        if (draft.editing) entries[index] = std::move(draft);
        else entries.erase(index);
    }
};

inline int yaml_line_count(std::string_view text) {
    return int(std::count(text.begin(), text.end(), '\n')) + int(text.empty() || !text.ends_with('\n'));
}
} // namespace fc
