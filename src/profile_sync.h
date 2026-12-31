#pragma once
#include "home_proxy.h"
#include "yaml_apply.h"

namespace fc {

DesktopPreview initial_session(Home home, const std::vector<Endpoint>& nodes);

// One channel per window. The watcher only signals a change. The editor
// owns all draft state and performs the handover on the UI thread.
class ProfileSync {
    struct State;
    std::shared_ptr<State> state;
public:
    ProfileSync();
    bool operator==(const ProfileSync&) const = default;
    void listen(std::function<void(int)> notify) const;
    void request() const;
    bool scan(const ConfigDemo& plans, bool busy) const;
    bool edit(YamlDrafts& drafts, ConfigDemo& plans, Language lang, bool running,
              bool form, const TitleFeedback& feedback) const;
    bool reload(YamlDrafts& drafts, ConfigDemo& plans, Language lang, const TitleFeedback& feedback) const;
    bool poll(YamlDrafts& drafts, ConfigDemo& plans, Language lang, const TitleFeedback& feedback) const;
    void publish(DesktopPreview& session, const TitleFeedback& feedback) const;
    bool change_home(const DesktopPreview& before, DesktopPreview& next, const TitleFeedback& feedback) const;
    bool home_pending() const;
    bool poll_home(DesktopPreview& session, const TitleFeedback& feedback) const;
};
} // namespace fc
