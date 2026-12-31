#pragma once
#include "i18n.h"
#include "home_model.h"
#include <functional>

namespace saya::jmn { class WindowSession; }

namespace fc {
struct Preferences;
class TitleFeedback;
namespace mihomo { struct Profile; }

// Called by a second launch before it has created any UI.
bool request_main_window() noexcept;
// Owned by the main window and used only on its UI thread.
void install_tray(saya::jmn::WindowSession& session) noexcept;
#ifdef __APPLE__
void uninstall_tray() noexcept;
inline void setup_modal(bool) noexcept {}
#else
void setup_modal(bool active) noexcept;
#endif
// Notifications follow the verified runtime listener, even while a different
// configuration is being edited. These functions never start a listener.
void configure_lan_notices(const mihomo::Profile& profile, const Preferences& prefs) noexcept;
std::string lan_notice_status(Language lang = current_language());
bool test_lan_notice(bool joined) noexcept;
// The menu borrows the same live state as the dashboard, including its last
// valid values when preview.ini is incomplete.
void bind_tray_home(std::function<Home()> read, std::function<void(Home)> publish,
                    std::function<void()> poll, const TitleFeedback& feedback);
// Native Back and reselecting the current sidebar page share the card's
// close animation. Each binding only acts on its own active route.
void bind_home_back(std::function<void()> back);
void bind_traffic_back(std::function<void()> back);
void collapse_active_detail();
// Return true when the JMN close request should be cancelled.
bool minimize_to_tray() noexcept;
bool desktop_visible() noexcept;

} // namespace fc
