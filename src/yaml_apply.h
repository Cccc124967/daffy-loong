#pragma once
#include "yaml_documents.h"
#include "desktop_core.h"
#include "title_feedback.h"

namespace fc {

inline std::string yaml_feedback(CoreApply result, Language lang) {
    switch (result) {
    case CoreApply::unavailable: return tr(lang, "yaml.unavailable");
    case CoreApply::busy: return tr(lang, "yaml.busy");
    case CoreApply::invalid: return tr(lang, "yaml.invalid");
    case CoreApply::placeholder: return tr(lang, "yaml.placeholder");
    case CoreApply::conflict: return tr(lang, "yaml.conflict");
    case CoreApply::precheck_failed: return tr(lang, "yaml.precheck_failed");
    case CoreApply::precheck_timeout: return tr(lang, "yaml.precheck_timeout");
    case CoreApply::cancelled: return tr(lang, "yaml.cancelled");
    case CoreApply::restored: return tr(lang, "yaml.restored");
    case CoreApply::restore_failed: return tr(lang, "yaml.restore_failed");
    default: return tr(lang, "yaml.failed");
    }
}

// Only a short result belongs in the title bar. Keep detailed diagnostics
// with their editable draft, including the exact parser position.
inline void report_apply(const TitleFeedback& feedback, CoreApply result) {
    switch (result) {
    case CoreApply::pending: return;
    case CoreApply::committed: return feedback.success("notice.yaml_applied");
    case CoreApply::busy: return feedback.warning("notice.busy");
    case CoreApply::conflict: return feedback.warning("notice.apply_conflict");
    case CoreApply::restored: return feedback.warning("notice.applied_back");
    case CoreApply::cancelled: return feedback.warning("notice.apply_cancelled");
    case CoreApply::precheck_failed: return feedback.error("notice.precheck_failed");
    case CoreApply::precheck_timeout: return feedback.error("notice.precheck_timeout");
    case CoreApply::restore_failed: return feedback.error("notice.restore_failed");
    default: return feedback.error("notice.apply_failed");
    }
}

inline void yaml_from_core(YamlDrafts& drafts, const ConfigDemo& plans, Language lang, auto& core,
                           const TitleFeedback& feedback = {}) {
    if (drafts.busy() || plans.invalid_file()) return;
    auto draft = drafts.get(plans);
    if (!draft.editing || draft.text != draft.original) return;
    const auto current = core.current_yaml();
    if (current) {
        draft.text = *current;
        draft.issue.clear();
        feedback.success("notice.yaml_loaded");
    } else {
        draft.issue = tr(lang, "yaml.unavailable");
        feedback.error("notice.load_failed");
    }
    drafts.set(plans.selected, std::move(draft));
}

inline std::shared_ptr<YamlWrite> yaml_prepare(YamlDrafts& drafts, const ConfigDemo& plans, Language lang,
                                               bool apply_saved = false, bool overwrite_external = false) {
    if (drafts.busy()) return {};
    auto& draft = drafts.entries[plans.selected];
    // The editor follows form changes while its own text is untouched.
    // Commit the same revision the user sees after returning to this tab.
    if (draft.stale(plans) && draft.text == draft.original) draft = YamlDraft::begin(plans);
    if (!draft.editing || (!draft.dirty(plans) && plans.document() && !(apply_saved && plans.stored()))) return {};
    if (draft.stale(plans)) { draft.issue = tr(lang, "yaml.stale"); return {}; }
    auto prepared = std::make_shared<YamlWrite>();
    if (apply_saved && plans.stored() && !draft.dirty(plans)) {
        // Rebind the displayed revision to updated nodes without rewriting
        // it. Check the file again on commit in case the editor saved meanwhile.
        draft.issue = prepared->prepare_external(plans, lang);
        if (draft.issue.empty() && prepared->document.text != draft.text)
            draft.issue = tr(lang, "yaml.disk_changed");
    } else {
        draft.issue = prepared->prepare(plans, draft.text, lang, overwrite_external);
    }
    return draft.issue.empty() ? prepared : nullptr;
}

// Local save deliberately makes no call to any running client or provider.
inline bool yaml_save_local(YamlDrafts& drafts, ConfigDemo& plans, Language lang,
                            const TitleFeedback& feedback = {}, bool overwrite_external = false) {
    auto prepared = yaml_prepare(drafts, plans, lang, false, overwrite_external);
    if (!prepared) {
        feedback.error("notice.yaml_failed");
        return false;
    }
    auto& draft = drafts.entries[plans.selected];
    draft.issue = prepared->commit(plans, lang);
    if (!draft.issue.empty()) {
        feedback.error("notice.yaml_failed");
        return false;
    }
    prepared->accept(plans);
    feedback.success("notice.yaml_saved");
    drafts.entries.erase(plans.selected);
    return true;
}

// The form has its own explicit local save action. A concurrent text draft
// always wins the right to be reviewed in the editor before anything is saved.
inline bool yaml_save_form(YamlDrafts& drafts, ConfigDemo& plans, Language lang,
                           const TitleFeedback& feedback = {}) {
    if (drafts.busy() || (plans.stored() && !plans.modified()) || plans.patch_failed() || plans.invalid_file()) return false;
    if (drafts.text_changed(plans.selected)) {
        feedback.warning("config.profile.review_draft");
        return false;
    }
    drafts.set(plans.selected, YamlDraft::begin(plans));
    return yaml_save_local(drafts, plans, lang, feedback);
}

inline bool yaml_submit(YamlDrafts& drafts, std::shared_ptr<YamlWrite> prepared, const ConfigDemo& plans,
                        Language lang, auto& core, const TitleFeedback& feedback) {
    auto& draft = drafts.entries[plans.selected];
    CoreApply result;
    auto diagnose = [&](const mihomo::RuntimeIssue& issue) {
        if (issue.key == "live.node") {
            draft.issue = tr(lang, issue.key);
            feedback.error(issue.key);
            return true;
        }
        if (issue.field.empty()) return false;
        draft.issue = tf(lang, issue.key, issue.field);
        feedback.error(issue.key, issue.field);
        return true;
    };
    if constexpr (requires { core.begin_profile(plans, *prepared); }) {
        result = core.begin_profile(plans, *prepared);
        if constexpr (requires { core.profile_issue(); })
            if (result == CoreApply::invalid && diagnose(core.profile_issue())) return false;
    } else if (prepared->document.coverage.extended) {
        mihomo::RuntimeIssue issue;
        auto compiled = mihomo::compile_client_yaml(prepared->document.text, DesktopCore::controller_port, false, &issue);
        if (!compiled) {
            if (diagnose(issue)) return false;
            draft.issue = tr(lang, "yaml.local_only_error");
            feedback.warning("notice.local_only");
            return false;
        }
        result = core.begin_apply_yaml(std::move(compiled));
    } else result = core.begin_apply(prepared->document.baseline);
    if (result == CoreApply::pending) drafts.pending = std::move(prepared);
    else {
        draft.issue = yaml_feedback(result, lang);
        report_apply(feedback, result);
    }
    return false;
}

// External files are read-only inputs to the same two-phase handover. If
// the editor replaces the file during preflight, commit rejects that revision.
inline bool yaml_reload(YamlDrafts& drafts, ConfigDemo& plans, Language lang, auto& core,
                        const TitleFeedback& feedback) {
    const auto state = core.view(lang);
    if (drafts.busy() || state.busy || (!state.running && state.can_stop)) {
        feedback.warning("notice.busy");
        return false;
    }
    if (plans.modified() || plans.patch_failed() || drafts.text_changed(plans.selected)) {
        feedback.warning("sync.draft");
        return false;
    }
    auto prepared = std::make_shared<YamlWrite>();
    auto issue = prepared->prepare_external(plans, lang);
    if (!issue.empty()) {
        drafts.entries[plans.selected].issue = std::move(issue);
        feedback.error("sync.invalid");
        return false;
    }
    if (state.running) return yaml_submit(drafts, std::move(prepared), plans, lang, core, feedback);
    if (!prepared->commit(plans, lang).empty()) {
        feedback.warning("sync.changed_again");
        return false;
    }
    prepared->accept(plans);
    drafts.entries.erase(plans.selected);
    feedback.success("sync.loaded");
    return true;
}

inline bool yaml_apply(YamlDrafts& drafts, ConfigDemo& plans, Language lang, bool running, auto& core,
                       const TitleFeedback& feedback = {}, bool overwrite_external = false) {
    if (drafts.busy()) return false;
    if (plans.invalid_file()) {
        feedback.warning("yaml.read_error");
        return false;
    }
    const auto state = core.view(lang);
    if (state.busy || state.running != running || (!running && state.can_stop)) {
        drafts.entries[plans.selected].issue = tr(lang, "yaml.busy");
        feedback.warning("notice.busy");
        return false;
    }
    if (!running) return yaml_save_local(drafts, plans, lang, feedback, overwrite_external);
    auto prepared = yaml_prepare(drafts, plans, lang, true, overwrite_external);
    if (!prepared) {
        feedback.error("notice.apply_failed");
        return false;
    }
    return yaml_submit(drafts, std::move(prepared), plans, lang, core, feedback);
}

inline bool yaml_poll(YamlDrafts& drafts, ConfigDemo& plans, Language lang, auto& core,
                      const TitleFeedback& feedback = {}) {
    if (!drafts.pending) return false;
    auto result = core.poll_apply();
    const int index = drafts.pending->index;
    if (result == CoreApply::ready) {
        auto& draft = drafts.entries[index];
        draft.issue = drafts.pending->commit(plans, lang);
        result = core.finish_apply(draft.issue.empty());
    }
    if (result == CoreApply::pending) return false;
    auto job = std::move(drafts.pending);
    if constexpr (requires { core.apply_port_conflict(); }) {
        if (result == CoreApply::conflict) {
            const auto field = core.apply_port_conflict();
            if (!field.empty()) {
                drafts.entries[index].issue = tf(lang, "live.occupied", field);
                feedback.error("live.occupied", field);
                return false;
            }
        }
    }
    if (job->external && result == CoreApply::committed) feedback.success("sync.applied");
    else report_apply(feedback, result);
    if (result == CoreApply::committed) {
        job->accept(plans);
        drafts.entries.erase(index);
        return true;
    }
    auto& message = drafts.entries[index].issue;
    if (!message.empty()) message += " ";
    message += yaml_feedback(result, lang);
    return false;
}

} // namespace fc
