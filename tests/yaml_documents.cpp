#include "yaml_apply.h"
#include "local_ini.h"
#include <chrono>
#include <iostream>
#include <stdexcept>
namespace fs = std::filesystem;
using namespace fc;
#define CHECK(x) do { if (!(x)) throw std::runtime_error(#x); } while (false)

struct FakeCore {
    bool running = false, saved = false;
    int calls = 0;
    CoreApply result = CoreApply::ready;
    DesktopCoreView view(Language) const { DesktopCoreView v; v.running = running; return v; }
    std::optional<std::string> current_yaml() const { return mihomo::yaml(sample_profile(2)); }
    CoreApply begin_apply_yaml(std::shared_ptr<const mihomo::ClientYaml>) {
        throw std::runtime_error("unexpected extended profile");
    }
    CoreApply begin_apply(const mihomo::Profile& plan) {
        CHECK(plan.mixed_port == 9010);
        ++calls;
        return CoreApply::pending;
    }
    CoreApply poll_apply() { return result; }
    CoreApply finish_apply(bool ok) { saved = ok; return ok ? CoreApply::committed : CoreApply::restored; }
};

void check_external_profile(const fs::path& dir) {
    constexpr auto lang = Language::en;
    ConfigDemo plans;
    CHECK(!profile_changed(plans) && !fs::exists(dir));
    CHECK(profile_watch_directory() == dir && fs::is_directory(dir));
    CHECK(profile_watch_directory() == dir && !profile_changed(plans));
    const auto path = dir / "daily.yaml";
    const auto put = [&](const std::string& bytes) {
        std::ofstream out(path, std::ios::binary | std::ios::trunc);
        CHECK(out << bytes);
    };
    const auto read = [&] {
        std::ifstream in(path, std::ios::binary);
        return std::string(std::istreambuf_iterator<char>(in), {});
    };

    auto source = plans.profile();
    source.mixed_port = 9166;
    const auto first = "# A\r\n" + mihomo::yaml(source) + "x-retain: [a, b]\r\n";
    auto second = first;
    second[2] = 'B';
    put(first);
    CHECK(profile_changed(plans));
    const auto stamp = fs::last_write_time(path) - std::chrono::hours(1);
    fs::last_write_time(path, stamp);
    YamlWrite incoming;
    CHECK(incoming.prepare_external(plans, lang).empty());
    CHECK(incoming.external && incoming.pending.empty() && incoming.destination == path);
    CHECK(incoming.base == plans.yaml && incoming.document.text == first && incoming.document.coverage.extended);
    CHECK(incoming.document.baseline.mixed_port == 9166 && !plans.stored());
    auto other = plans;
    other.select(1);
    CHECK(incoming.commit(other, lang) == tr(lang, "yaml.stale"));
    other.select(0);
    other.update(source);
    CHECK(incoming.commit(other, lang) == tr(lang, "yaml.stale"));
    CHECK(incoming.commit(plans, lang).empty());
    CHECK(fs::last_write_time(path) == stamp && read() == first);
    incoming.accept(plans);
    CHECK(plans.yaml == first && plans.profile().mixed_port == 9166 && !profile_changed(plans));
    source.mixed_port = 9177;
    plans.update(source);
    CHECK(plans.modified() && !profile_changed(plans));

    // Edits of equal length and timestamp still count, including a second
    // edit between preparing the core handover and publishing its result.
    put(second);
    fs::last_write_time(path, stamp);
    CHECK(profile_changed(plans));
    {
        YamlWrite reload, normal, gui;
        CHECK(reload.prepare_external(plans, lang).empty());
        CHECK(normal.prepare(plans, plans.yaml, lang) == tr(lang, "yaml.disk_changed"));
        CHECK(gui.prepare(plans, plans.yaml, lang, true).empty());
        put(first);
        fs::last_write_time(path, stamp);
        CHECK(reload.commit(plans, lang) == tr(lang, "yaml.disk_changed"));
        CHECK(gui.commit(plans, lang) == tr(lang, "yaml.disk_changed"));
        CHECK(read() == first && plans.modified() && !profile_changed(plans));
    }
    put("broken: [");
    YamlWrite invalid;
    CHECK(!invalid.prepare_external(plans, lang).empty() && read() == "broken: [");
    put(std::string("bad\0data", 8));
    CHECK(!invalid.prepare(plans, plans.yaml, lang, true).empty());
    put(second);
    const auto link = dir / "linked.yaml";
    fs::create_hard_link(path, link);
    CHECK(!invalid.prepare_external(plans, lang).empty());
    CHECK(!invalid.prepare(plans, plans.yaml, lang, true).empty());
    CHECK(fs::remove(link));
    YamlWrite save;
    CHECK(save.prepare(plans, plans.yaml, lang, true).empty() && !save.external);
    CHECK(save.commit(plans, lang).empty() && read() == plans.yaml);
    save.accept(plans);
    CHECK(!profile_changed(plans) && !plans.modified() && plans.profile().mixed_port == 9177);
    CHECK(fs::remove(path) && profile_changed(plans));
    CHECK(!invalid.prepare_external(plans, lang).empty() && fs::is_empty(dir));
    {
        YamlWrite create;
        CHECK(create.prepare(plans, plans.yaml, lang, true).empty());
        put("");
        CHECK(create.commit(plans, lang) == tr(lang, "yaml.disk_changed"));
        CHECK(read().empty() && fs::remove(path));
    }
    CHECK(fs::is_empty(dir));

    // The running-core path must roll back a stale handover, leave the
    // editor's latest revision untouched, then accept that revision on retry.
    FakeCore core;
    core.running = true;
    YamlDrafts drafts;
    source.mixed_port = 9010;
    const auto incoming_text = mihomo::yaml(source);
    put(incoming_text);
    const auto previous = plans;
    drafts.entries[0] = YamlDraft::begin(plans);
    drafts.entries[0].text += "# unsaved";
    CHECK(!yaml_reload(drafts, plans, lang, core, {}) && !core.calls && !drafts.busy());
    CHECK(drafts.text_changed(0) && plans == previous);
    drafts.entries.clear();
    CHECK(!yaml_reload(drafts, plans, lang, core, {}) && drafts.busy() && core.calls == 1);
    const auto latest = incoming_text + "# new version\n";
    put(latest);
    CHECK(!yaml_poll(drafts, plans, lang, core) && !core.saved && !drafts.busy());
    CHECK(plans == previous && read() == latest && profile_changed(plans));
    CHECK(!yaml_reload(drafts, plans, lang, core, {}) && drafts.busy() && core.calls == 2);
    CHECK(yaml_poll(drafts, plans, lang, core) && core.saved && !drafts.busy());
    CHECK(plans.yaml == latest && !profile_changed(plans) && plans.profile().mixed_port == 9010);
    core.running = false;
    put(first);
    CHECK(yaml_reload(drafts, plans, lang, core, {}) && core.calls == 2);
    CHECK(plans.yaml == first && !profile_changed(plans) && plans.profile().mixed_port == 9166);
    CHECK(fs::remove(path) && fs::is_empty(dir));
}

void check_damaged_profile(const fs::path& dir) {
    constexpr auto lang = Language::zh;
    const auto path = dir / "work.yaml";
    const auto put = [&](const std::string& bytes) {
        std::ofstream out(path, std::ios::binary | std::ios::trunc);
        CHECK(out << bytes);
    };
    const auto read = [&] {
        std::ifstream in(path, std::ios::binary);
        return std::string(std::istreambuf_iterator<char>(in), {});
    };
    ConfigDemo choice;
    choice.select(1);
    CHECK(remember_profile(choice));
    const std::string invalid = "mixed-port: [\r\n# damaged\r\n";
    put(invalid);
    ConfigDemo damaged;
    load_yaml_documents(damaged);
    CHECK(damaged.selected == 1 && damaged.invalid_file() && damaged.can_repair());
    CHECK(damaged.yaml == invalid && profile_file_label(damaged) == "profiles\\work.yaml");
    CHECK(damaged.profile().nodes.empty() && damaged.profile().rules.empty());
    const auto before = damaged;
    damaged.update(sample_profile(0));
    damaged.set_profile(1, sample_profile(2));
    CHECK(damaged == before && !damaged.modified() && !damaged.has_unsaved_edits());
    YamlDrafts local;
    local.entries[1] = YamlDraft::begin(damaged);
    CHECK(!local.get(damaged).dirty(damaged) && !local.has_changes());
    CHECK(!yaml_save_form(local, damaged, lang) && !yaml_save_local(local, damaged, lang));
    CHECK(read() == invalid);
    const auto repaired = mihomo::yaml(sample_profile(1)) + "# recovered\n";
    local.entries[1].text = repaired;
    CHECK(local.has_changes() && local.get(damaged).dirty(damaged));
    FakeCore running;
    running.running = true;
    CHECK(!yaml_apply(local, damaged, lang, true, running) && !running.calls && read() == invalid);
    put("mode: direct\n");
    CHECK(!yaml_save_local(local, damaged, lang) && read() == "mode: direct\n");
    CHECK(local.get(damaged).text == repaired);
    put(invalid);
    CHECK(yaml_save_local(local, damaged, lang) && !local.has_changes() && read() == repaired);
    CHECK(damaged.stored() && !damaged.invalid_file() && !damaged.can_repair());

    const std::string binary("\xFF\0\xFF", 3);
    put(binary);
    ConfigDemo unreadable;
    load_yaml_documents(unreadable);
    CHECK(unreadable.invalid_file() && !unreadable.can_repair() && unreadable.yaml.empty());
    CHECK(!YamlDraft::begin(unreadable).editing);
    YamlWrite blocked;
    CHECK(!blocked.prepare(unreadable, repaired, lang).empty() && read() == binary);
    CHECK(fs::remove(path));
    CHECK(fs::remove(ini::path(ini::File::profiles)));
}

void check_profile_management(const fs::path& dir) {
    constexpr auto lang = Language::zh;
    ConfigDemo plans;
    YamlDrafts drafts;
    const auto baseline = plans.profile();
    auto edited = baseline;
    edited.mixed_port = 9123;
    plans.update(edited);
    CHECK(plans.modified() && plans.has_unsaved_edits());
    plans.update(baseline);
    CHECK(!plans.modified() && !plans.has_unsaved_edits());
    plans.update(edited);
    CHECK(yaml_save_form(drafts, plans, lang));
    CHECK(plans.stored() && !plans.modified() && fs::exists(dir / "daily.yaml"));
    const auto first = plans.yaml;
    CHECK(rename_profile(plans, "早班", lang).empty());
    CHECK(create_profile(plans, "自定义 / A", lang).empty());
    CHECK(plans.stored() && !plans.has_unsaved_edits());
    // A competing file must not be overwritten even if it appeared after
    // the menu loaded. The old selection and document remain authoritative.
    const auto conflict = dir / "plan-42.yaml";
    std::ofstream(conflict, std::ios::binary) << "mode: direct\n";
    CHECK(!rename_profile(plans, "B", lang).empty());
    CHECK(plans.names[plans.selected] == "自定义 / A");
    CHECK(fs::remove(conflict));
    auto& draft = drafts.entries[plans.selected] = YamlDraft::begin(plans);
    draft.text = "# exact bytes\r\n" + draft.text + "x-retain: [a, b]\n";
    CHECK(yaml_save_local(drafts, plans, lang));
    const auto original = plans.yaml;
    CHECK(rename_profile(plans, "夜班 / B", lang).empty());
    CHECK(!rename_profile(plans, "早班", lang).empty());
    CHECK(!rename_profile(plans, "x\ninvalid", lang).empty());
    ConfigDemo loaded;
    load_yaml_documents(loaded);
    CHECK(loaded.names.size() == 5 && loaded.names[0] == "早班" && loaded.names[loaded.selected] == "夜班 / B");
    CHECK(loaded.yaml == original && loaded.extended());
    // The last visited profile overrides the file timestamp, even if the
    // user selected an unchanged template that has no YAML on disk yet.
    loaded.select(2);
    CHECK(remember_profile(loaded));
    ConfigDemo restored;
    load_yaml_documents(restored);
    CHECK(restored.selected == 2 && !restored.stored() && !restored.has_unsaved_edits());
    restored.select(0);
    CHECK(restored.yaml == first);
    const auto before = restored;
    const auto path = dir / "daily.yaml";
    std::ofstream(path, std::ios::binary) << "# external change\n";
    CHECK(!delete_profile(restored, lang).empty() && restored == before && fs::exists(path));
    CHECK(!rename_profile(restored, "other", lang).empty() && restored == before);
    std::ofstream(path, std::ios::binary) << first;
    restored.select(4);
    auto& live = drafts.entries[4] = YamlDraft::begin(restored);
    live.text += "# keep me";
    edited = restored.profile();
    edited.mixed_port = 9124;
    restored.update(edited);
    CHECK(!yaml_save_form(drafts, restored, lang) && live.text.ends_with("# keep me"));
    restored.select(0);
    CHECK(delete_profile(restored, lang).empty() && !fs::exists(path));
    erase_profile_row(drafts.entries, 0);
    CHECK(restored.selected == 0 && restored.display_name(Language::en, 0) == "Work");
    restored.select(3);
    CHECK(restored.modified() && drafts.get(restored).text.ends_with("# keep me"));
    ConfigDemo fresh;
    load_yaml_documents(fresh);
    CHECK(fresh.names.size() == 4 && fresh.selected == 0 && fresh.sample_ids.front() == 1);
    fresh.select(3);
    CHECK(fresh.yaml == original);
    CHECK(delete_profile(fresh, lang).empty() && fresh.names.size() == 3);
    while (fresh.names.size() > 1) CHECK(delete_profile(fresh, lang).empty());
    CHECK(!delete_profile(fresh, lang).empty());
    ConfigDemo last;
    load_yaml_documents(last);
    CHECK(last.names == fresh.names && last.selected == 0);
    CHECK(fs::is_empty(dir));
    CHECK(rename_profile(last, "游戏配置", lang).empty());
    CHECK(create_profile(last, "最后的配置", lang).empty());
    last.select(0);
    CHECK(delete_profile(last, lang).empty());
    ConfigDemo only;
    load_yaml_documents(only);
    CHECK(only.names.size() == 1 && only.names.front() == "最后的配置" && only.stored());
    CHECK(create_profile(only, "A", lang).empty());
    only.select(0);
    CHECK(delete_profile(only, lang).empty());
    CHECK(fs::remove(dir / "plan-41.yaml"));
    CHECK(fs::remove(ini::path(ini::File::profiles)));
}

int main() try {
    auto temp = fs::temp_directory_path() /
        std::format("fc-documents-{}-{}", GetCurrentProcessId(), GetTickCount64());
    CHECK(fs::create_directory(temp));
    CHECK(SetEnvironmentVariableW(L"LOCALAPPDATA", temp.c_str()));
    auto dir = temp / "FuckingClash" / "profiles";
    constexpr auto lang = Language::zh;
    FakeCore core;
    TitleFeedback feedback;
    std::vector<TitleNotice> results;
    feedback.listen([&](TitleNotice notice) { results.push_back(std::move(notice)); });
    ConfigDemo plans;
    auto initial = plans;
    YamlDrafts drafts;
    auto& first = drafts.entries[0] = YamlDraft::begin(plans);
    CHECK(!first.dirty(plans));
    first.text = "mixed-port: [\n";
    CHECK(!yaml_apply(drafts, plans, lang, false, core, feedback));
    CHECK(results.size() == 1 && results.back().key == "notice.yaml_failed");
    CHECK(!first.issue.empty() && plans == initial && !fs::exists(dir));
    check_external_profile(dir);
    first.text = "# 保留原文\n" + plans.yaml;
    first.text.replace(first.text.find("7890"), 4, "9009");
    CHECK(first.dirty(plans));
    const auto original = first.text;
    plans.select(1);
    CHECK(!drafts.get(plans).editing);
    plans.select(0);
    CHECK(drafts.get(plans).text == original);
    CHECK(yaml_apply(drafts, plans, lang, false, core, feedback));
    CHECK(results.size() == 2 && results.back().key == "notice.yaml_saved");
    CHECK(!core.calls && !drafts.busy() && !drafts.get(plans).editing);
    CHECK(plans.profile().mixed_port == 9009 && plans.yaml == original && plans.stored());
    ConfigDemo loaded;
    load_yaml_documents(loaded);
    CHECK(loaded.yaml == original && loaded.profile().mixed_port == 9009);
    auto changed = loaded.profile();
    changed.mixed_port = 7000;
    loaded.update(changed);
    CHECK(loaded.modified());
    loaded.select(2);
    loaded.select(0);
    CHECK(loaded.modified() && loaded.yaml.starts_with("# 保留原文\nmixed-port: 7000"));
    CHECK(loaded.create("自定义 / A").empty());
    drafts.entries[loaded.selected] = YamlDraft::begin(loaded);
    drafts.entries[loaded.selected].text += "# end";
    CHECK(yaml_apply(drafts, loaded, lang, false, core));
    ConfigDemo reopened;
    load_yaml_documents(reopened);
    CHECK(reopened.names.back() == "自定义 / A" && reopened.profiles.size() == 5);
    reopened.select(4);
    CHECK(reopened.yaml == loaded.yaml);
    core.running = true;
    auto& active = drafts.entries[0] = YamlDraft::begin(plans);
    yaml_from_core(drafts, plans, lang, core);
    CHECK(active.text == mihomo::yaml(sample_profile(2)));
    active.text = original;
    active.text.replace(active.text.find("9009"), 4, "9010");
    CHECK(!yaml_apply(drafts, plans, lang, false, core) && !core.calls);
    CHECK(!yaml_apply(drafts, plans, lang, true, core) && drafts.busy() && core.calls == 1);
    CHECK(plans.yaml == original);
    core.result = CoreApply::precheck_failed;
    CHECK(!yaml_poll(drafts, plans, lang, core, feedback) && !drafts.busy());
    CHECK(results.size() == 3 && results.back().key == "notice.precheck_failed");
    CHECK(!core.saved && active.dirty(plans) && plans.yaml == original);
    CHECK(active.issue == tr(lang, "yaml.precheck_failed"));
    CHECK(yaml_feedback(CoreApply::precheck_timeout, Language::en).find("timed out") != std::string::npos);
    CHECK(yaml_feedback(CoreApply::precheck_timeout, Language::zh).find("超时") != std::string::npos);
    CHECK(!yaml_apply(drafts, plans, lang, true, core) && drafts.busy());
    core.result = CoreApply::conflict;
    CHECK(!yaml_poll(drafts, plans, lang, core) && !drafts.busy());
    CHECK(plans.yaml == original && active.dirty(plans) && !active.issue.empty());
    CHECK(!yaml_apply(drafts, plans, lang, true, core) && drafts.busy());
    core.result = CoreApply::pending;
    CHECK(!yaml_poll(drafts, plans, lang, core, feedback) && drafts.busy());
    CHECK(results.size() == 3);
    core.result = CoreApply::ready;
    CHECK(yaml_poll(drafts, plans, lang, core, feedback) && !drafts.busy() && core.saved);
    CHECK(results.size() == 4 && results.back().key == "notice.yaml_applied");
    CHECK(plans.profile().mixed_port == 9010 && plans.yaml.starts_with("# 保留原文"));
    const auto good = plans.yaml;
    auto& last = drafts.entries[0] = YamlDraft::begin(plans);
    last.text += "# retry\n";
    CHECK(!yaml_apply(drafts, plans, lang, true, core) && drafts.busy());
    std::ofstream(dir / "daily.yaml", std::ios::binary) << "broken: [";
    CHECK(!yaml_poll(drafts, plans, lang, core, feedback) && !core.saved && !drafts.busy());
    CHECK(results.size() == 5 && results.back().key == "notice.applied_back");
    CHECK(results.back().level == NoticeLevel::warning);
    CHECK(plans.yaml == good && !last.issue.empty() && last.dirty(plans));
    CHECK(!yaml_apply(drafts, plans, lang, true, core) && !drafts.busy());
    ConfigDemo broken;
    load_yaml_documents(broken);
    broken.select(0);
    CHECK(broken.invalid_file() && YamlDraft::begin(broken).text == "broken: [");
    for (const auto& entry : fs::directory_iterator(dir)) {
        CHECK(entry.path().extension() == ".yaml");
        fs::remove(entry.path());
    }
    check_damaged_profile(dir);
    check_profile_management(dir);
    fs::remove(dir);
    fs::remove(temp / "FuckingClash");
    fs::remove(temp);
    std::cout << "PASS offline YAML draft, form sync, activation, reload and rollback\n";
} catch (const std::exception& e) {
    std::cerr << "FAIL " << e.what() << '\n';
    return 1;
}
