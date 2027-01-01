#include "profile_sync.h"
#include "profile_watch.h"
#include "local_ini.h"
#include "yaml_tree.h"

namespace fc {
namespace {
void initialize_profile(DesktopPreview& session, const std::vector<Endpoint>& nodes) {
    const auto& home = session.home;
    if (!home.saved || home.selected >= 0 || home.mode != ProxyMode::rule ||
        home.system_proxy || home.proxy_request || home.tun || !session.config.documents.empty() ||
        !std::ranges::all_of(nodes, &Endpoint::retired)) return;

    // An empty profiles directory can mean a deliberate deletion. Never
    // repair an existing installation or treat an access error as absence.
    namespace fs = std::filesystem;
    const auto absent = [](const fs::path& path) {
        std::error_code ec;
        return !path.empty() && fs::symlink_status(path, ec).type() == fs::file_type::not_found &&
               (!ec || ec == std::errc::no_such_file_or_directory);
    };
    for (auto file : {ini::File::profiles, ini::File::preview, ini::File::catalog, ini::File::route_binding})
        if (!absent(ini::path(file))) return;
    if (!absent(ini::path(ini::File::profiles).parent_path() / "profiles")) return;

    auto next = session.config;
    const auto lang = current_language();
    if (!next.create(lang == Language::zh ? "默认配置" : "Default").empty()) return;
    YamlWrite write;
    if (!write.prepare(next, starter_yaml, lang).empty() || !write.commit(next, lang).empty()) return;
    write.accept(next);
    // The loader selects the only saved file without needing a second write.
    session.config = std::move(next);
}

ProxyMode mode_of(const ConfigDemo& plans) {
    const auto& mode = plans.profile().mode;
    return mode == "global" ? ProxyMode::global : mode == "direct" ? ProxyMode::direct : ProxyMode::rule;
}

std::string target_of(const ConfigDemo& plans) {
    const auto& p = plans.profile();
    if (p.mode == "direct") return "DIRECT";
    if (p.mode == "global") {
        const bool linked = std::ranges::any_of(p.groups, &mihomo::Group::follow_home) ||
            std::ranges::any_of(p.nodes, legacy_sample_node);
        return linked ? std::string{} : "GLOBAL";
    }
    // A follow-home group used by an earlier rule does not make the final
    // MATCH follow Home. In particular an explicit MATCH,DIRECT must survive.
    if (!plans.text_only(4) && match_follows_home(p)) return {};
    // The editable projection can be opaque (providers, complex rule types).
    // Show only the target of a plain terminal MATCH, never an entire rule.
    try {
        const auto root = mihomo::detail::Reader(plans.yaml).parse();
        const auto& rules = root.require("rules").list();
        if (!rules.empty()) {
            const std::string_view last = rules.back().scalar();
            const auto split = last.find(',');
            if (split != last.npos && ini::trim(last.substr(0, split)) == "MATCH") {
                const auto target = ini::trim(last.substr(split + 1));
                if (!target.empty() && target.size() <= 128 && target.find_first_of(",\r\n") == target.npos)
                    return std::string(target);
            }
        }
    } catch (const mihomo::detail::Invalid&) {}
    return "YAML";
}

// The file cannot contain the protected credentials of an injected route.
// Remember the binding only for this revision. An external save while the
// app is closed invalidates it even if preview.ini was written more recently.
std::string revision(const ConfigDemo& plans) {
    std::error_code ec;
    const auto leaf = std::filesystem::path(profile_file_label(plans)).filename();
    const auto folder = profile_watch_directory();
    if (folder.empty()) return {};
    const auto time = std::filesystem::last_write_time(folder / leaf, ec);
    if (ec) return {};
    return leaf.string() + "/" + std::to_string(static_cast<std::int64_t>(time.time_since_epoch().count()));
}

bool remember_binding(const ConfigDemo& plans, bool bound) {
    const auto stamp = bound ? revision(plans) : "none";
    return !stamp.empty() && ini::write(ini::File::route_binding, "[route-binding]\nrevision=" + stamp + "\n");
}

bool has_binding(const ConfigDemo& plans) {
    const auto binding = ini::read(ini::File::route_binding);
    return binding && binding->contains("revision") && binding->at("revision") == revision(plans);
}

// A custom YAML may have no selectable Home group. Its private route binding
// must survive unrelated form edits, but not a replacement routing policy.
bool keep_binding(const ConfigDemo& plans, const YamlDrafts& drafts) {
    if (!plans.stored() || !has_binding(plans)) return false;
    const auto& saved = *plans.document();
    const auto draft = drafts.get(plans);
    if (!draft.editing) return false;
    const auto routing_tab = saved.baseline.mode == "global" ? 3 : 4;
    return mihomo::yaml_section(saved.text, routing_tab) == mihomo::yaml_section(draft.text, routing_tab);
}

struct EditorCore {
    const mihomo::RuntimeIssue& profile_issue() const { return home_proxy().profile_issue(); }
    bool bound = false;
    bool apply_lan = false;
    DesktopCoreView view(Language lang) const { return desktop_core().view(lang); }
    CoreApply begin_profile(const ConfigDemo& plans, const YamlWrite& prepared) const {
        auto candidate = plans;
        prepared.accept(candidate);
        auto home = load_home();
        if (!home.saved) return CoreApply::unavailable;
        home.mode = mode_of(candidate);
        if (!bound) home.yaml_target = target_of(candidate);
        else home.yaml_target.clear();
        return home_proxy().begin_profile(home, candidate, endpoints(), true, apply_lan);
    }
};
} // namespace

DesktopPreview initial_session(Home home, const std::vector<Endpoint>& nodes) {
    auto session = load_desktop_session(std::move(home), nodes);
    initialize_profile(session, nodes);
    auto& plans = session.config;
    // Unmodified templates share the managed listener. Imported port values
    // always come from the document and must actually be accepted by the core.
    for (int i = 0; i < int(plans.profiles.size()); ++i)
        if (!plans.documents.contains(i)) plans.profiles[i].mixed_port = 17891;
    if (plans.stored()) {
        if (!has_binding(plans)) session.home.yaml_target = target_of(plans);
        const auto mode = mode_of(plans);
        if (mode != session.home.mode) session.home = set_mode(session.home, mode);
    } else if (!plans.invalid_file()) {
        auto p = plans.profile();
        p.mode = session.home.mode == ProxyMode::global ? "global" :
                 session.home.mode == ProxyMode::direct ? "direct" : "rule";
        plans.set_profile(plans.selected, std::move(p));
        plans.select(plans.selected);
    }
    return session;
}

struct ProfileSync::State {
    ProfileWatch watch;
    std::filesystem::path directory;
    std::chrono::steady_clock::time_point verify{};
    std::function<void(int)> notify;
    std::string file, requested;
    bool changed = false, publish = false, rescan = true, bound = false;
    int phase = 0;

    struct HomeEdit {
        YamlWrite write;
        Home previous;
    };
    std::unique_ptr<HomeEdit> home;
};

ProfileSync::ProfileSync() : state(std::make_shared<State>()) {}

void ProfileSync::listen(std::function<void(int)> notify) const {
    state->notify = std::move(notify);
    state->notify(state->phase);
}

void ProfileSync::request() const {
    if (state->phase != 2) state->requested = state->file;
}

bool ProfileSync::scan(const ConfigDemo& plans, bool busy) const {
    const auto file = profile_file_label(plans);
    const bool requested = !state->requested.empty() && std::exchange(state->requested, {}) == file;
    const auto now = std::chrono::steady_clock::now();
    if (now >= state->verify) {
        state->directory = profile_watch_directory();
        state->verify = now + std::chrono::seconds(state->directory.empty() ? 2 : 15);
    }
    if (state->watch.check(state->directory) || file != state->file || state->rescan || requested) {
        state->file = file;
        state->changed = profile_changed(plans);
        state->rescan = false;
    }
    const int phase = !state->changed ? 0 : busy || state->home ? 2 : 1;
    if (phase != std::exchange(state->phase, phase) && state->notify) state->notify(phase);
    return requested && phase == 1;
}

bool ProfileSync::edit(YamlDrafts& drafts, ConfigDemo& plans, Language lang, bool running,
                       bool form, const TitleFeedback& feedback) const {
    if (!home_proxy().allow_change(feedback)) return false;
    if (state->home || drafts.busy()) { feedback.warning("notice.busy"); return false; }
    if (form) {
        if ((!running && plans.stored() && !plans.modified()) || plans.patch_failed() || plans.invalid_file()) return false;
        if (drafts.text_changed(plans.selected)) { feedback.warning("config.profile.review_draft"); return false; }
        drafts.set(plans.selected, YamlDraft::begin(plans));
    }
    state->bound = keep_binding(plans, drafts);
    EditorCore core{state->bound, running};
    const bool accepted = yaml_apply(drafts, plans, lang, running, core, feedback, true);
    state->rescan = true;
    state->publish = accepted;
    return accepted;
}

bool ProfileSync::reload(YamlDrafts& drafts, ConfigDemo& plans, Language lang, const TitleFeedback& feedback) const {
    if (!home_proxy().allow_change(feedback)) return false;
    if (drafts.busy()) { feedback.warning("notice.busy"); return false; }
    state->bound = false;
    EditorCore core;
    const bool accepted = yaml_reload(drafts, plans, lang, core, feedback);
    state->rescan = true;
    state->publish = accepted;
    return accepted;
}

bool ProfileSync::poll(YamlDrafts& drafts, ConfigDemo& plans, Language lang, const TitleFeedback& feedback) const {
    const bool committed = yaml_poll(drafts, plans, lang, desktop_core(), feedback);
    if (!drafts.busy()) {
        home_proxy().finish_profile(committed ? &plans : nullptr);
        if (committed && plans.profile().allow_lan && !desktop_core().lan_listener())
            feedback.warning("notice.lan_apply");
        state->rescan = true;
        state->publish = committed;
    }
    return committed;
}

void ProfileSync::publish(DesktopPreview& session, const TitleFeedback& feedback) const {
    if (!std::exchange(state->publish, false)) return;
    session.show_saved_routes(endpoints());
    const auto& plans = session.config;
    auto& home = session.home;
    const auto mode = mode_of(plans);
    if (mode != home.mode) {
        home = set_mode(home, mode);
        if (!home.saved) { home.mode = mode; feedback.io_error("preview.ini"); }
    }
    home.yaml_target = state->bound ? std::string{} : target_of(plans);
    if (!remember_binding(plans, state->bound)) feedback.io_error("route-binding.ini");
}

namespace {
void restore_choice(Home& home, const Home& previous, const TitleFeedback& feedback) {
    if (home.mode != previous.mode) home = set_mode(home, previous.mode);
    if (home.selected != previous.selected || home.active_group != previous.active_group || home.relays != previous.relays) {
        if (!previous.active_group.empty()) home = select_group(home, previous.active_group);
        else if (size_t(previous.selected) < endpoints().size()) home = select_endpoint(home, endpoints()[previous.selected].id);
    }
    home.yaml_target = previous.yaml_target;
    if (!home.saved) feedback.io_error("preview.ini");
}
}

bool ProfileSync::change_home(const DesktopPreview& before, DesktopPreview& next, const TitleFeedback& feedback) const {
    auto& plans = next.config;
    const auto& old = before.home;
    auto& home = next.home;
    const bool mode = old.mode != home.mode;
    const bool route = selected_route_changed(old, home);
    // A protected core may report stopped briefly while replacing the child.
    // Do not turn an in-flight request into an offline YAML save.
    if ((route || mode || home.tun != old.tun || home.proxy_request || home.custom != old.custom) &&
        !home_proxy().allow_change(feedback)) {
        next = before;
        return true;
    }
    if (!home.saved || home.proxy_request || (!route && !mode) || home.tun != old.tun)
        return home_proxy().change(old, next, endpoints(), feedback);
    const auto mode_text = home.mode == ProxyMode::global ? "global" : home.mode == ProxyMode::direct ? "direct" : "rule";
    if (!plans.document()) {
        if (mode && !plans.modified()) {
            auto p = plans.profile();
            p.mode = mode_text;
            plans.set_profile(plans.selected, std::move(p));
            plans.select(plans.selected);
        }
        return home_proxy().change(old, next, endpoints(), feedback);
    }
    const auto reject = [&](const char* message) {
        feedback.warning(message);
        restore_choice(home, old, feedback);
        next.config = before.config;
        return true;
    };
    if (state->home || home_proxy().activity().pending) return reject("notice.busy");
    if (before.config.modified() || before.config.patch_failed()) return reject("sync.draft");
    if (plans.invalid_file()) return reject("sync.invalid");
    auto job = std::make_unique<State::HomeEdit>();
    job->previous = old;
    const auto lang = current_language();
    // Merge the requested mode into the latest bytes rather than replacing
    // changes made in an editor with an old in-memory copy.
    auto candidate = plans;
    if (profile_changed(plans)) {
        YamlWrite disk;
        if (!disk.prepare_external(plans, lang).empty()) return reject("sync.invalid");
        disk.accept(candidate);
        if (!mode && home.mode != mode_of(candidate)) home = set_mode(home, mode_of(candidate));
        if (!route) home.yaml_target = target_of(candidate);
    }
    if (mode || (route && home.mode == ProxyMode::rule && !candidate.text_only(4))) {
        auto p = candidate.profile();
        if (mode) p.mode = mode_text;
        // A user selecting a route after a YAML override is changing the
        // final policy. Persist that choice through the existing Home group
        // when unambiguous, without ever copying a subscription credential.
        if (route && home.mode == ProxyMode::rule && !candidate.text_only(4) &&
            !p.rules.empty() && p.rules.back().type == "MATCH" &&
            std::ranges::count(p.groups, true, &mihomo::Group::follow_home) == 1) {
            sync_routes(p, home, endpoints());
            if (!match_follows_home(p))
                p.rules.back().target = std::ranges::find(p.groups, true, &mihomo::Group::follow_home)->id;
        }
        candidate.update(std::move(p));
    }
    if (candidate.patch_failed() || (mode && candidate.text_only(0))) return reject("yaml.patch_failed");
    if (mode && !home.yaml_target.empty()) home.yaml_target = target_of(candidate);
    if (candidate.modified()) {
        if (!job->write.prepare(plans, candidate.yaml, lang, true).empty()) return reject("notice.yaml_failed");
    } else if (!job->write.prepare_external(plans, lang).empty() || job->write.document.text != candidate.yaml)
        return reject("sync.changed_again");
    job->write.accept(candidate);
    const auto core = desktop_core().view(lang);
    if (core.busy || (!core.running && core.can_stop)) return reject("notice.busy");
    if (core.running) {
        auto result = home_proxy().begin_profile(home, candidate, endpoints(), true);
        if (result != CoreApply::pending) {
            report_apply(feedback, result);
            restore_choice(home, old, feedback);
            next.config = before.config;
            return true;
        }
        state->home = std::move(job);
    } else {
        if (!job->write.commit(plans, lang).empty()) return reject("sync.changed_again");
        plans = std::move(candidate);
        feedback.success("notice.yaml_saved");
        if (!remember_binding(plans, home.yaml_target.empty())) feedback.io_error("route-binding.ini");
    }
    state->rescan = true;
    return true;
}

bool ProfileSync::home_pending() const { return state->home != nullptr; }

bool ProfileSync::poll_home(DesktopPreview& session, const TitleFeedback& feedback) const {
    if (!state->home) return false;
    auto result = desktop_core().poll_apply();
    if (result == CoreApply::ready)
        result = desktop_core().finish_apply(state->home->write.commit(session.config, current_language()).empty());
    if (result == CoreApply::pending) return false;
    const auto job = std::move(state->home);
    state->rescan = true;
    if (result == CoreApply::committed) {
        job->write.accept(session.config);
        home_proxy().finish_profile(&session.config);
        if (session.config.profile().allow_lan && !desktop_core().lan_listener())
            feedback.warning("notice.lan_apply");
        else feedback.success("live.applied");
        if (!remember_binding(session.config, session.home.yaml_target.empty())) feedback.io_error("route-binding.ini");
    } else {
        home_proxy().finish_profile(nullptr);
        report_apply(feedback, result);
        restore_choice(session.home, job->previous, feedback);
    }
    return true;
}
} // namespace fc
