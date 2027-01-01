#include "profile_sync.h"
#include "local_ini.h"

#include <chrono>
#include <cstdlib>
#include <iostream>
#include <stdexcept>
#include <thread>

#define CHECK(x) do { if (!(x)) throw std::runtime_error(std::to_string(__LINE__) + " " #x); } while (false)

// Exercise the exact window channel and both directions of synchronization.
// No native launcher, network controller or system proxy backend is linked.
namespace fc {
struct NoSystem final : proxy_detail::Platform {
    std::optional<proxy_detail::Settings> read() override { std::abort(); }
    bool write(const proxy_detail::Settings&) override { std::abort(); }
    bool load(std::optional<proxy_detail::Record>&) override { std::abort(); }
    bool save(const proxy_detail::Record&) override { std::abort(); }
    bool clear() override { std::abort(); }
    bool watch(const SpeedRoute&) override { std::abort(); }
    bool watching() override { std::abort(); }
    bool owns(const SpeedRoute&, bool) override { std::abort(); }
#ifdef __APPLE__
    bool restore_managed(const proxy_detail::Record&, bool&) override { std::abort(); }
#endif
};
bool running = false;
bool lan_consent = false;
bool protected_now = false;
CoreApply outcome = CoreApply::ready;
std::string submitted, submitted_target;
DesktopCore& desktop_core() { static DesktopCore core({}); return core; }
void DesktopCore::shutdown() noexcept {}
DesktopCoreView DesktopCore::view(Language) const { return {.running = running}; }
std::optional<LanListener> DesktopCore::lan_listener() const { return {}; }
CoreApply DesktopCore::poll_apply() { return outcome; }
CoreApply DesktopCore::finish_apply(bool ok) { return ok ? CoreApply::committed : CoreApply::restored; }
HomeProxy& home_proxy() {
    static NoSystem platform;
    static SystemProxy system(platform);
    static HomeProxy owner(desktop_core(), system, {});
    return owner;
}
CoreApply HomeProxy::begin_profile(const Home& home, const ConfigDemo& candidate, const std::vector<Endpoint>&, bool,
                                   bool apply_lan) {
    lan_consent = apply_lan;
    submitted = candidate.yaml;
    submitted_target = home.yaml_target;
    profile_applying_ = true;
    return CoreApply::pending;
}
void HomeProxy::finish_profile(const ConfigDemo*) { profile_applying_ = false; }
bool HomeProxy::protected_session() const { return protected_now; }
bool HomeProxy::change(const Home&, DesktopPreview&, const std::vector<Endpoint>&, const TitleFeedback&) {
    std::abort();
}
const std::vector<Endpoint>& endpoints() {
    static const std::vector<Endpoint> nodes{{"offline-1", "Offline exit"}, {"offline-2", "Other exit"}};
    return nodes;
}
Home load_home() { return {.selected = 0}; }
Home set_mode(Home home, ProxyMode mode) { home.mode = mode; return home; }
Home select_group(Home, const std::string&) { std::abort(); }
Home select_endpoint(Home, const std::string&) { std::abort(); }
}

using namespace fc;
namespace fs = std::filesystem;

void check_first_launch() {
    const auto base = ini::path(ini::File::profiles).parent_path();
    const auto folder = base / "profiles";
    const std::vector<Endpoint> retired{{.id = "legacy", .retired = true}};
    CHECK(!initial_session({}, endpoints()).config.stored() && !fs::exists(folder));
    CHECK(!initial_session({.saved = false}, {}).config.stored() && !fs::exists(folder));
    CHECK(ini::write(ini::File::profiles, "[profiles]\nwhitelist=removed\n"));
    CHECK(!initial_session({}, {}).config.stored() && !fs::exists(folder));
    CHECK(fs::remove(ini::path(ini::File::profiles)));

    auto first = initial_session({}, retired);
    const auto& plans = first.config;
    CHECK(plans.stored() && plans.documents.size() == 1 && !plans.modified() && !profile_changed(plans));
    CHECK(plans.yaml == starter_yaml && !plans.profile().allow_lan && plans.profile().mixed_port == 17891);
    CHECK(plans.profile().nodes.empty() && plans.profile().groups.empty());
    CHECK(first.home.mode == ProxyMode::rule && first.home.yaml_target == "DIRECT");
    CHECK(!first.home.system_proxy && !first.home.tun && first.home.selected == -1);
    CHECK(std::distance(fs::directory_iterator(folder), fs::directory_iterator{}) == 1);
    const auto file = base / profile_file_label(plans);
    CHECK(initial_session({}, {}).config.yaml == starter_yaml);

    auto selected = first;
    selected.update_home(load_home(), endpoints());
    ProfileSync sync;
    TitleFeedback feedback;
    CHECK(sync.change_home(first, selected, feedback) && !sync.home_pending());
    CHECK(initial_session(load_home(), endpoints()).home.yaml_target.empty());
    CHECK(selected.config.yaml == starter_yaml);
    CHECK(fs::remove(ini::path(ini::File::route_binding)));
    const std::string edit = "mixed-port: 17991\nmode: rule\nrules: ['MATCH,REJECT']\n";
    std::ofstream(file, std::ios::binary) << edit;
    CHECK(initial_session({}, {}).config.yaml == edit);
    std::ofstream(file, std::ios::binary) << "rules: [";
    CHECK(!initial_session({}, {}).config.stored() && fs::file_size(file) == 8);
    CHECK(fs::remove(file));
    CHECK(!initial_session({}, {}).config.stored() && fs::is_empty(folder));
}

void check_sync() {
    const auto dir = profile_watch_directory();
    CHECK(!dir.empty());
    auto session = initial_session({}, endpoints());
    auto& plans = session.config;
    const auto file = dir.parent_path() / profile_file_label(plans);
    int phase = -1;
    ProfileSync sync;
    sync.listen([&](int p) { phase = p; });
    const auto wait_for = [&](int expected) {
        const auto start = std::chrono::steady_clock::now();
        while (phase != expected && std::chrono::steady_clock::now() - start < std::chrono::seconds(4)) {
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
            CHECK(!sync.scan(plans, false));
        }
        CHECK(phase == expected);
    };
    TitleFeedback feedback;
    std::string result;
    feedback.listen([&](TitleNotice message) { result = message.key; });
    CHECK(!sync.scan(plans, false) && phase == 0);
    YamlDrafts drafts;
    const auto lang = Language::en;
    CHECK(!plans.document() && !plans.modified());
    CHECK(sync.edit(drafts, plans, lang, false, true, feedback));
    sync.publish(session, feedback);
    CHECK(plans.stored() && !plans.modified() && !profile_changed(plans));
    CHECK(!sync.edit(drafts, plans, lang, false, true, feedback));
    const std::string source = "mixed-port: 17891\nmode: rule\nrules: ['MATCH,REJECT']\nx-code: 17 # untouched\n";
    std::ofstream(file, std::ios::binary) << source;
    wait_for(1);
    CHECK(!sync.scan(plans, true) && phase == 2);
    CHECK(!sync.scan(plans, false) && phase == 1);
    sync.request();
    CHECK(sync.scan(plans, false));
    protected_now = true;
    const auto held = plans.yaml;
    CHECK(!sync.reload(drafts, plans, lang, feedback) && result == "settings.guard.needStop");
    CHECK(plans.yaml == held && !drafts.busy() && profile_changed(plans));
    CHECK(!sync.edit(drafts, plans, lang, false, true, feedback) && !drafts.busy());
    auto blocked = session;
    blocked.home.mode = ProxyMode::global;
    CHECK(sync.change_home(session, blocked, feedback) && blocked.home == session.home);
    blocked.home.yaml_target = "DIRECT";
    CHECK(sync.change_home(session, blocked, feedback) && blocked.home == session.home);
    blocked.home.tun = !session.home.tun;
    CHECK(sync.change_home(session, blocked, feedback) && blocked.home == session.home);
    blocked.home.proxy_request = true;
    CHECK(sync.change_home(session, blocked, feedback) && blocked.home == session.home);
    CHECK(!sync.home_pending() && submitted.empty() && result == "settings.guard.needStop");
    protected_now = false;
    CHECK(sync.reload(drafts, plans, lang, feedback));
    sync.publish(session, feedback);
    CHECK(result == "sync.loaded" && plans.yaml == source && session.home.yaml_target == "REJECT");
    wait_for(0);
    CHECK(!profile_changed(plans));
    auto next = session;
    next.home.mode = ProxyMode::global;
    CHECK(sync.change_home(session, next, feedback));
    session = next;
    CHECK(plans.profile().mode == "global" && session.home.yaml_target == "GLOBAL");
    CHECK(plans.yaml.find("# untouched") != std::string::npos && !profile_changed(plans));
    CHECK(!sync.scan(plans, false) && phase == 0);
    const auto previous = plans.yaml;
    running = true;
    std::ofstream(file, std::ios::binary) << source;
    wait_for(1);
    CHECK(!sync.reload(drafts, plans, lang, feedback) && drafts.busy());
    CHECK(submitted == source && !lan_consent);
    CHECK(sync.poll(drafts, plans, lang, feedback));
    sync.publish(session, feedback);
    CHECK(result == "sync.applied" && session.home.mode == ProxyMode::rule && plans.yaml == source);
    wait_for(0);
    // Re-applying a saved plan is an explicit action even without edits.
    CHECK(!sync.edit(drafts, plans, lang, true, true, feedback) && drafts.busy());
    CHECK(lan_consent && submitted == source && drafts.pending->external && drafts.pending->pending.empty());
    CHECK(sync.poll(drafts, plans, lang, feedback));
    sync.publish(session, feedback);
    // Re-applying the displayed plan must not overwrite a newer file.
    std::ofstream(file, std::ios::binary) << source << "# updated outside\n";
    CHECK(!sync.edit(drafts, plans, lang, true, true, feedback) && !drafts.busy());
    CHECK(profile_changed(plans) && drafts.get(plans).issue == tr(lang, "yaml.disk_changed"));
    std::ofstream(file, std::ios::binary) << source;
    auto p = plans.profile();
    p.mode = "direct";
    plans.update(p);
    CHECK(!sync.edit(drafts, plans, lang, true, true, feedback) && drafts.busy());
    CHECK(lan_consent);
    outcome = CoreApply::precheck_failed;
    CHECK(!sync.poll(drafts, plans, lang, feedback));
    CHECK(result == "notice.precheck_failed" && plans.modified() && !profile_changed(plans));
    outcome = CoreApply::ready;
    CHECK(!sync.edit(drafts, plans, lang, true, true, feedback) && drafts.busy());
    CHECK(sync.poll(drafts, plans, lang, feedback));
    sync.publish(session, feedback);
    CHECK(!plans.modified() && session.home.mode == ProxyMode::direct && !profile_changed(plans));
    next = session;
    next.home.mode = ProxyMode::rule;
    CHECK(sync.change_home(session, next, feedback) && sync.home_pending());
    std::ofstream(file, std::ios::binary) << previous;
    CHECK(sync.poll_home(next, feedback) && !sync.home_pending());
    CHECK(next.home.mode == ProxyMode::direct && result == "notice.applied_back");
    wait_for(1);
    CHECK(initial_session({}, endpoints()).home.mode == ProxyMode::global);
}

void check_nested_home_route() {
    running = true;
    outcome = CoreApply::ready;
    DesktopPreview session(load_home(), endpoints());
    auto& plans = session.config;
    plans.select(0);
    ProfileSync sync;
    YamlDrafts drafts;
    TitleFeedback feedback;
    const auto lang = Language::en;
    CHECK(!sync.edit(drafts, plans, lang, true, true, feedback) && drafts.busy());
    CHECK(sync.poll(drafts, plans, lang, feedback));
    sync.publish(session, feedback);
    CHECK(session.home.yaml_target.empty() && match_follows_home(plans.profile()));
    auto next = session;
    auto other = next.home;
    other.selected = 1;
    next.update_home(other, endpoints());
    CHECK(sync.change_home(session, next, feedback) && sync.home_pending());
    CHECK(sync.poll_home(next, feedback));
    CHECK(submitted_target.empty() && submitted == next.config.yaml && !lan_consent);
    CHECK(submitted.find("MATCH,自动选择") != submitted.npos && submitted.find("type: url-test") != submitted.npos);
    CHECK(submitted.find("offline-2") != submitted.npos && submitted.find("offline-1") == submitted.npos);
    auto relaunched = initial_session(other, endpoints());
    relaunched.config.select(0);
    CHECK(relaunched.config.yaml == submitted && match_follows_home(relaunched.config.profile()));
}

void check_reselected_route(bool linked) {
    running = true;
    outcome = CoreApply::ready;
    DesktopPreview session(load_home(), endpoints());
    auto& plans = session.config;
    const auto file = profile_watch_directory().parent_path() / profile_file_label(plans);
    const std::string follow = "MATCH,默认代理";
    std::string source = "mixed-port: 17891\nmode: rule\nlog-level: info\nrules: ['MATCH,REJECT']\n";
    if (linked) {
        source = plans.yaml;
        CHECK(source.find(follow) != source.npos);
        source.replace(source.find(follow), follow.size(), "MATCH,REJECT");
    }
    ProfileSync sync;
    YamlDrafts drafts;
    TitleFeedback feedback;
    const auto lang = Language::en;
    const auto reload = [&] {
        std::ofstream(file, std::ios::binary) << source;
        sync.scan(plans, false);
        sync.request();
        CHECK(sync.scan(plans, false));
        CHECK(!sync.reload(drafts, plans, lang, feedback) && drafts.busy());
        CHECK(submitted == source && submitted_target == "REJECT");
        CHECK(sync.poll(drafts, plans, lang, feedback));
        sync.publish(session, feedback);
        CHECK(session.home.yaml_target == "REJECT" && plans.yaml == source);
    };
    reload();
    CHECK(std::ranges::count(plans.profile().groups, true, &mihomo::Group::follow_home) == int(linked));

    // Re-select the very same endpoint. Only the YAML override changes.
    auto next = session;
    next.home.yaml_target.clear();
    CHECK(sync.change_home(session, next, feedback) && sync.home_pending());
    CHECK(sync.poll_home(next, feedback));
    session = std::move(next);
    const auto check_bound = [&] {
        CHECK(submitted_target.empty() && session.home.yaml_target.empty());
        CHECK(submitted.find(linked ? follow : "MATCH,REJECT") != submitted.npos);
        CHECK(submitted == plans.yaml && !profile_changed(plans));
        // For an unlinked profile, only a persisted binding can survive restart.
        CHECK(initial_session(load_home(), endpoints()).home.yaml_target.empty());
    };
    check_bound();
    auto p = plans.profile();
    p.log_level = "error";
    plans.update(p);
    CHECK(!sync.edit(drafts, plans, lang, true, true, feedback) && drafts.busy());
    CHECK(sync.poll(drafts, plans, lang, feedback));
    sync.publish(session, feedback);
    CHECK(plans.profile().log_level == "error");
    check_bound();
    source += "# external edit\n";
    reload();
}

int main() try {
    const auto temp = fs::temp_directory_path() /
        ("daffy-profile-sync-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    CHECK(fs::create_directory(temp));
#ifdef __APPLE__
    CHECK(!setenv("DAFFY_LOONG_DATA_DIR", temp.c_str(), 1));
#else
    CHECK(SetEnvironmentVariableW(L"LOCALAPPDATA", temp.c_str()));
#endif
    check_first_launch();
    check_sync();
    check_reselected_route(true);
    check_reselected_route(false);
    check_nested_home_route();
    fs::remove_all(temp);
    std::cout << "PASS offline configuration and title notifications\n";
} catch (const std::exception& error) {
    std::cerr << error.what() << '\n';
    return 1;
}
