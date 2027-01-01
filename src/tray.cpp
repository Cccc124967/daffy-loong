#include "tray.h"
#include "daffy_background.h"
#include "desktop_core.h"
#include "desktop_relaunch.h"
#include "home_proxy.h"
#include "hook_timer_desktop.h"
#include "lan_notices.h"
#include "mihomo_profile.h"
#include "preferences.h"
#include <include/ui_application.h>
#include "shortcut_settings.h"
#include <include/ui_input.h>
#include <kit/saya_window/saya_window.h>
#include <windows.h>
#include <commctrl.h>
#include <shellapi.h>
#include <windowsx.h>
#include <algorithm>
#include <memory>
#include <type_traits>

namespace fc {
namespace {
constexpr UINT tray_message = WM_APP + 0x46C;
constexpr UINT show_message = WM_APP + 0x46D;
constexpr UINT lan_message = WM_APP + 0x46E;
constexpr UINT_PTR background_poll = 0x46435052;
constexpr UINT_PTR setup_cleanup = 0x46435550;
constexpr wchar_t main_window_tag[] = L"FuckingClash.MainWindow.v1";
constexpr UINT icon_id = 1;
constexpr UINT show_command = 1;
constexpr UINT exit_command = 2;
constexpr UINT system_command = 3;
constexpr UINT tun_command = 4;
constexpr UINT first_group_command = 100;

auto popup_menu() {
    return std::unique_ptr<std::remove_pointer_t<HMENU>, decltype(&DestroyMenu)>(
        CreatePopupMenu(), &DestroyMenu);
}

std::wstring menu_name(const std::string& name) {
    // Win32 menu strings reserve '&' for mnemonics and tabs for a second column.
    std::wstring label(name.size(), L'\0');
    const int count = MultiByteToWideChar(CP_UTF8, 0, name.data(), static_cast<int>(name.size()),
                                          label.data(), static_cast<int>(label.size()));
    label.resize(count);
    for (size_t i = 0; i < label.size(); ++i) {
        if (label[i] == L'&') label.insert(i++, 1, L'&');
        else if (label[i] < L' ') label[i] = L' ';
    }
    return label;
}

bool can_toggle(const ProxyActivity& activity, bool saved, bool checked) {
    return !activity.pending && (checked || (saved && activity.prepare == PreparePhase::ready));
}

void append_preview(HMENU popup, const Home& state, const std::vector<Group>& choices) {
    const bool locked = home_proxy().protected_session();
    const UINT flags = MF_STRING | (state.saved && !locked ? MF_ENABLED : MF_GRAYED);
    const auto activity = home_proxy().activity();
    const auto toggle_flags = [&](bool checked) -> UINT {
        return MF_STRING | (checked ? MF_CHECKED : 0) |
               (!locked && can_toggle(activity, state.saved, checked) ? MF_ENABLED : MF_GRAYED);
    };
    AppendMenuW(popup, MF_STRING | MF_GRAYED, 0,
                trw(locked ? "settings.guard.needStop" : state.saved ? "tray.preview" : "tray.broken").c_str());
    AppendMenuW(popup, toggle_flags(state.system_proxy), system_command, trw("tray.system").c_str());
    AppendMenuW(popup, toggle_flags(state.tun), tun_command, trw("tray.tun").c_str());

    auto list = popup_menu();
    if (!list || choices.empty()) {
        AppendMenuW(popup, MF_STRING | MF_GRAYED, 0, trw("tray.route").c_str());
        return;
    }
    const auto active = current_group(state).id;
    std::wstring caption = trw("tray.route");
    for (size_t i = 0; i < choices.size(); ++i) {
        if (i != 0 && i == state.custom.size()) AppendMenuW(list.get(), MF_SEPARATOR, 0, nullptr);
        const auto& group = choices[i];
        const auto name = menu_name(group_label(current_language(), group));
        const auto item = name + L"\t" + menu_name(latency_text(group_delay(group)));
        const UINT command = first_group_command + static_cast<UINT>(i);
        if (!AppendMenuW(list.get(), flags, command, item.c_str())) return;
        if (group.id == active) {
            caption += L"\t" + name;
            CheckMenuRadioItem(list.get(), command, command, command, MF_BYCOMMAND);
        }
    }
    if (AppendMenuW(popup, flags | MF_POPUP, reinterpret_cast<UINT_PTR>(list.get()), caption.c_str()))
        list.release(); // The parent now destroys the submenu.
}

// One main window, one shell icon. The subclass is removed with the HWND.
struct Tray final : ShortcutHost {
    saya::Window* window{};
    NOTIFYICONDATAW icon{};
    UINT taskbar_created{};
    bool installed{};
    bool version4{};
    bool exiting{};
    bool minimized{};
    bool menu_open{};
    bool in_setup{}, was_topmost{};
    bool background_pending{};
    bool notify_join{}, notify_leave{};
    std::unique_ptr<LanMonitor> lan;
    std::unique_ptr<DaffyBackground> background;
    TitleFeedback timer_feedback;
    std::function<Home()> read_home;
    std::function<void(Home)> publish_tray_home;
    std::function<void()> poll;
    std::function<void()> home_back;
    std::function<void()> traffic_back;
    saya::jmn::WindowSession* session{};
    saya::WindowEventSubscription shortcuts;

    bool acquire(int token, unsigned modifiers, unsigned key) noexcept override {
        return icon.hWnd && RegisterHotKey(icon.hWnd, token, modifiers, key);
    }
    void release(int token) noexcept override {
        if (icon.hWnd) UnregisterHotKey(icon.hWnd, token);
    }

    void hotkey(int action) noexcept try {
        if (!session || exiting || menu_open || !IsWindowEnabled(icon.hWnd)) return;
        const auto& input = session->input();
        if (input.has_pointer_contact()) return;
        if (has_input_popover()) {
            // Windows consumes WM_KEYDOWN for a registered chord. Let the
            // foreground recorder hear it without firing the old action.
            if (GetForegroundWindow() == icon.hWnd) {
                dispatch_global_shortcut(action, true);
                session->request_frame();
            }
            return;
        }
        if (!minimized && window->visible() && input.is_window_focused() &&
            session->nodes().has<saya::jmn::KeyboardInputCap>(input.focused_node())) return;
        // Navigation and sidebar actions need a visible window. Leave the
        // two background switches alone so they don't interrupt other apps.
        if (action <= 5 || action == 8) {
            if (minimized) ShowWindow(icon.hWnd, SW_RESTORE);
            show();
        }
        dispatch_global_shortcut(action, false);
        session->request_frame();
    } catch (...) {
        // Never unwind through the Win32 window procedure.
    }

    void key_pressed(const saya::WindowKeyPressedEvent& event) const noexcept try {
        if (!session || exiting || minimized || !window->visible()) return;
        const auto& input = session->input();
        const auto& nodes = session->nodes();
        // Let editors, open menus and dialogs (including the recorder) own the keyboard.
        if (!input.is_window_focused() || input.has_pointer_contact() ||
            nodes.has<saya::jmn::KeyboardInputCap>(input.focused_node())) return;
        if (has_input_popover()) return;
        if (dispatch_shortcut(event)) session->request_frame();
    } catch (...) {
        // Keep exceptions out of the native event loop.
    }

    // A closed JMN branch can retain its PopoverCap. Only live panels own
    // Escape, so dismissing a tip never also collapses the card beneath it.
    bool has_input_popover() const {
        const auto& nodes = session->nodes();
        for (auto id : saya::jmn::popover_roots(nodes, session->root())) {
            const auto* layer = nodes.get<saya::jmn::PopoverCap>(id);
            if (layer && layer->kind != saya::jmn::PopoverKind::Display) return true;
        }
        return false;
    }

    void back() const {
        if (!session || (!home_back && !traffic_back)) return;
        collapse_active_detail();
        session->request_frame(); // Native callbacks run outside JMN's input dispatch.
    }

    Home tray_home() const {
        if (!read_home || !publish_tray_home) return Home{.saved = false};
        const auto current = read_home();
        if (home_proxy().protected_session()) return current;
        const auto fresh = refresh_home(current);
        if (fresh != current) publish_tray_home(fresh);
        return fresh;
    }

    bool ensure_icon() noexcept {
        if (!icon.hWnd) return false;
        if (installed && Shell_NotifyIconW(NIM_MODIFY, &icon)) return true;
        installed = Shell_NotifyIconW(NIM_ADD, &icon) != FALSE;
        if (!installed) return false;
        icon.uVersion = NOTIFYICON_VERSION_4;
        version4 = Shell_NotifyIconW(NIM_SETVERSION, &icon) != FALSE;
        return true;
    }

    void dismiss_notice() noexcept {
        if (!background_pending) return;
        background_pending = false;
        auto notice = icon;
        notice.uFlags = NIF_INFO; // Empty szInfo withdraws the current notification.
        Shell_NotifyIconW(NIM_MODIFY, &notice);
    }

    bool notify(const wchar_t* title, const wchar_t* body, bool background = false) noexcept {
        if (!installed || exiting) return false;
        dismiss_notice();
        // Keep the permanent icon free of balloon data. Explorer may request
        // it again at any time, including after the user has restored the app.
        auto notice = icon;
        notice.uFlags = NIF_INFO | (background ? NIF_REALTIME : 0);
        notice.dwInfoFlags = NIIF_USER | NIIF_NOSOUND | NIIF_RESPECT_QUIET_TIME;
        notice.hBalloonIcon = icon.hIcon;
        wcsncpy_s(notice.szInfoTitle, title, _TRUNCATE);
        wcsncpy_s(notice.szInfo, body, _TRUNCATE);
        const bool sent = Shell_NotifyIconW(NIM_MODIFY, &notice) != FALSE;
        background_pending = sent && background;
        return sent;
    }

    void notify_background(bool hidden) noexcept {
        notify(trw("tray.background").c_str(),
               hidden ? trw("tray.hidden").c_str()
                      : trw("tray.minimized").c_str(), true);
    }

    void show() noexcept {
        dismiss_notice();
        if (!window->visible()) window->show_window();
        window->set_keyboard_focus();
    }

    void menu(POINT pos) noexcept try {
        if (preparing_relaunch() || restarting()) return;
        auto owner = popup_menu();
        if (!owner) return;
        const auto popup = owner.get();
        const auto state = tray_home();
        // Show custom groups first. Keep this exact ID order across TrackPopupMenuEx's nested loop.
        auto choices = groups(state);
        std::rotate(choices.begin(), choices.begin() + endpoints().size(), choices.end());
        // Keep saved custom routes addressable. Hide only removed single
        // nodes, leaving the underlying catalog indices untouched.
        choices.erase(std::remove_if(choices.begin() + state.custom.size(), choices.end(), [](const Group& group) {
            return endpoints().at(group.path.front()).retired;
        }), choices.end());
        AppendMenuW(popup, MF_STRING, show_command, trw("tray.show").c_str());
        SetMenuDefaultItem(popup, show_command, FALSE);
        AppendMenuW(popup, MF_SEPARATOR, 0, nullptr);
        append_preview(popup, state, choices);
        AppendMenuW(popup, MF_SEPARATOR, 0, nullptr);
        AppendMenuW(popup, MF_STRING, exit_command, trw("tray.quit").c_str());
        const auto hwnd = icon.hWnd;
        SetForegroundWindow(hwnd);
        menu_open = true;
        const UINT command = TrackPopupMenuEx(popup, TPM_RETURNCMD | TPM_RIGHTBUTTON | TPM_NONOTIFY,
                                              pos.x, pos.y, hwnd, nullptr);
        menu_open = false;
        if (!window) return;
        PostMessageW(hwnd, WM_NULL, 0, 0);
        if (command == show_command) {
            show();
        } else if (command == exit_command) {
            // This explicit exit bypasses close-to-tray even when the window is hidden.
            exiting = PostMessageW(hwnd, WM_CLOSE, 0, 0) != FALSE;
        } else {
            if (command == system_command || command == tun_command) {
                // TrackPopupMenuEx runs a nested event loop. Don't invert a
                // switch that changed while the user was reading the menu.
                const auto fresh = tray_home();
                const bool is_system = command == system_command;
                const bool checked = is_system ? fresh.system_proxy : fresh.tun;
                if (home_proxy().allow_change(timer_feedback) &&
                    checked == (is_system ? state.system_proxy : state.tun) &&
                    can_toggle(home_proxy().activity(), fresh.saved, checked)) {
                    auto next = is_system ? toggle_system(fresh) : toggle_tun(fresh);
                    if (!is_system && checked) next.tun = false; // allow shutdown even if preview.ini failed
                    publish_tray_home(std::move(next));
                }
            } else if (state.saved && command >= first_group_command && command - first_group_command < choices.size() &&
                       home_proxy().allow_change(timer_feedback)) {
                publish_tray_home(select_group(state, choices[command - first_group_command].id));
            }
            Shell_NotifyIconW(NIM_SETFOCUS, &icon);
        }
    } catch (...) {
        // Keep the window accessible if building the native menu failed.
        if (window) show();
    }
};

Tray tray;

// EnumWindows includes windows hidden to the tray. A property identifies
// our main HWND independently of the build's title and executable path.
BOOL CALLBACK find_main_window(HWND hwnd, LPARAM context) noexcept {
    if (GetPropW(hwnd, main_window_tag) != hwnd) return TRUE;
    DWORD pid = 0;
    if (!GetWindowThreadProcessId(hwnd, &pid)) return TRUE;
    AllowSetForegroundWindow(pid);
    if (!PostMessageW(hwnd, show_message, 0, 0)) return TRUE;
    *reinterpret_cast<bool*>(context) = true;
    return FALSE;
}

LRESULT CALLBACK tray_proc(HWND hwnd, UINT message, WPARAM wparam, LPARAM lparam,
                           UINT_PTR id, DWORD_PTR) noexcept {
    if (message == WM_TIMER && wparam == setup_cleanup) {
        KillTimer(hwnd, setup_cleanup);
        if (!preparing_relaunch()) cleanup_previous_setup();
        return 0;
    }
    // Hidden JMN windows can defer frame-driven timers. A tray toggle must
    // still complete verification, and ownership checks must keep running.
    if (message == WM_TIMER && wparam == background_poll) {
        if (!tray.exiting) try {
            const bool visible = desktop_visible();
            if (tray.background) tray.background->set_visible(visible);
            if ((!visible || tray.in_setup) && finish_relaunch(tray.timer_feedback)) {
                tray.exiting = PostMessageW(hwnd, WM_CLOSE, 0, 0) != FALSE;
                return 0;
            }
            // Disabled windows can also defer JMN timers while the wizard is
            // open. Finish pending ownership checks before taking a snapshot.
            if ((!visible || tray.in_setup) && tray.poll) tray.poll();
            if (!preparing_relaunch() && !restarting() &&
                poll_hook_timer(tray.read_home, tray.publish_tray_home, tray.timer_feedback)) {
                tray.exiting = PostMessageW(hwnd, WM_CLOSE, 0, 0) != FALSE;
                if (!tray.exiting) tray.timer_feedback.error("timer.failed");
            }
        } catch (...) {}
        return 0;
    }
    if (message == WM_HOTKEY) {
        const int action = global_shortcut_action(wparam, LOWORD(lparam), HIWORD(lparam));
        if (action >= 0) {
            tray.hotkey(action);
            return 0;
        }
    }
    if (message == lan_message) {
        if (tray.lan && !tray.exiting) try {
            const auto notice = tray.lan->take(tray.notify_join, tray.notify_leave);
            if (notice) tray.notify(notice->title.c_str(), notice->body.c_str());
        } catch (...) {}
        return 0;
    }
    if (message == show_message) {
        if (!tray.exiting) tray.show();
        return 0;
    }
    if (message == WM_SIZE) {
        const bool was_minimized = tray.minimized;
        tray.minimized = wparam == SIZE_MINIMIZED;
        if (tray.background && tray.minimized != was_minimized)
            tray.background->set_visible(desktop_visible());
        if (tray.minimized && !was_minimized && IsWindowVisible(hwnd)) tray.notify_background(false);
        if (!tray.minimized && was_minimized) tray.dismiss_notice();
    }
    // JMN's resize limits apply to dragging. Windows handles maximize separately.
    if (message == WM_SYSCOMMAND && (wparam & 0xFFF0) == SC_MAXIMIZE) return 0;
    if ((message == WM_KEYDOWN && wparam == VK_ESCAPE && !(lparam & (1L << 30))) ||
        (message == WM_XBUTTONDOWN && GET_XBUTTON_WPARAM(wparam) == XBUTTON1)) {
        // The view ignores Back while a modal editor owns Escape.
        try {
            if (message != WM_KEYDOWN || !tray.session || !tray.has_input_popover()) tray.back();
        } catch (...) {
            // Never unwind through a Win32 window procedure.
        }
    }
    if (message == tray_message) {
        const auto event = LOWORD(lparam);
        if (event == NIN_BALLOONUSERCLICK) {
            tray.background_pending = false;
            if (!tray.exiting) tray.show();
        } else if (event == NIN_BALLOONHIDE || event == NIN_BALLOONTIMEOUT) {
            tray.background_pending = false;
        } else if (tray.version4 ? (event == NIN_SELECT || event == NIN_KEYSELECT)
                                 : event == WM_LBUTTONUP) {
            tray.show();
        } else if (event == (tray.version4 ? WM_CONTEXTMENU : WM_RBUTTONUP)) {
            POINT point{GET_X_LPARAM(wparam), GET_Y_LPARAM(wparam)};
            if (!tray.version4 || (point.x == -1 && point.y == -1))
                GetCursorPos(&point);
            tray.menu(point);
        }
        return 0;
    }
    if (message == WM_NCDESTROY) {
        KillTimer(hwnd, background_poll);
        KillTimer(hwnd, setup_cleanup);
        set_shortcut_host(nullptr);
        tray.lan.reset();
        RemovePropW(hwnd, main_window_tag);
        if (tray.installed) Shell_NotifyIconW(NIM_DELETE, &tray.icon);
        RemoveWindowSubclass(hwnd, tray_proc, id);
        tray = {};
    } else if (tray.taskbar_created && message == tray.taskbar_created) {
        // Explorer lost all notification icons. Never leave a hidden window stranded.
        if (!tray.ensure_icon() && !tray.window->visible()) tray.show();
    }
    return DefSubclassProc(hwnd, message, wparam, lparam);
}
} // namespace

bool request_main_window() noexcept {
    bool sent = false;
    EnumWindows(find_main_window, reinterpret_cast<LPARAM>(&sent));
    return sent;
}

void configure_lan_notices(const mihomo::Profile&, const Preferences& prefs) noexcept {
    tray.notify_join = prefs.lan_join_notice;
    tray.notify_leave = prefs.lan_leave_notice;
    if (!tray.notify_join && !tray.notify_leave) {
        tray.lan.reset();
        return;
    }
    if (tray.lan || !tray.icon.hWnd || tray.exiting) return;
    try {
        tray.lan = std::make_unique<LanMonitor>([] { return desktop_core().lan_listener(); },
            read_lan_clients, [hwnd = tray.icon.hWnd] { return PostMessageW(hwnd, lan_message, 0, 0) != FALSE; });
    } catch (...) {
        // A failed sampler must not prevent using the tray or configuring the app.
    }
}

std::string lan_notice_status(Language lang) {
    if (!tray.notify_join && !tray.notify_leave) return tr(lang, "tray.no_notices");
    return tray.lan ? tray.lan->status(lang) : tr(lang, "tray.no_access");
}

bool test_lan_notice(bool joined) noexcept try {
    const auto notice = preview_lan_notice(joined);
    return tray.notify(notice.title.c_str(), notice.body.c_str());
} catch (...) { return false; }

void bind_tray_home(std::function<Home()> read, std::function<void(Home)> publish, std::function<void()> poll, const TitleFeedback& feedback) {
    tray.timer_feedback = feedback;
    tray.read_home = std::move(read);
    tray.publish_tray_home = std::move(publish);
    tray.poll = std::move(poll);
}

void bind_home_back(std::function<void()> back) {
    tray.home_back = std::move(back);
}

void bind_traffic_back(std::function<void()> back) {
    tray.traffic_back = std::move(back);
}

void collapse_active_detail() {
    if (tray.home_back) tray.home_back();
    if (tray.traffic_back) tray.traffic_back();
}

DaffyBackground* desktop_background() noexcept { return tray.background.get(); }

void install_tray(saya::jmn::WindowSession& session) noexcept {
    auto& window = session.native();
    const auto hwnd = static_cast<HWND>(window.native_window());
    if (!hwnd || !IsWindow(hwnd) || tray.window) return;
    if (!SetWindowSubclass(hwnd, tray_proc, icon_id, 0)) return;
    tray.session = &session;
    tray.window = &window;
    tray.background = std::make_unique<DaffyBackground>(session);
    tray.shortcuts = window.subscribe(&tray, &Tray::key_pressed);
    tray.taskbar_created = RegisterWindowMessageW(L"TaskbarCreated");
    auto& icon = tray.icon;
    icon.cbSize = sizeof(icon);
    icon.hWnd = hwnd;
    set_shortcut_host(&tray);
    icon.uID = icon_id;
    icon.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP | NIF_SHOWTIP;
    icon.uCallbackMessage = tray_message;
    icon.hIcon = static_cast<HICON>(LoadImageW(GetModuleHandleW(nullptr), MAKEINTRESOURCEW(1),
                                              IMAGE_ICON, GetSystemMetrics(SM_CXSMICON),
                                              GetSystemMetrics(SM_CYSMICON), LR_SHARED));
    if (!icon.hIcon) icon.hIcon = LoadIconW(nullptr, IDI_APPLICATION);
    wcscpy_s(icon.szTip, L"daffy-loong");
    SetPropW(hwnd, main_window_tag, hwnd);
    SetTimer(hwnd, background_poll, 500, nullptr);
    // Allow a just-finished Inno loader to release the previous staging file.
    SetTimer(hwnd, setup_cleanup, 10000, nullptr);
    tray.ensure_icon();
}

void setup_modal(bool active) noexcept {
    const auto hwnd = tray.icon.hWnd;
    if (!hwnd || tray.in_setup == active) return;
    tray.in_setup = active;
    if (active) tray.was_topmost = (GetWindowLongPtrW(hwnd, GWL_EXSTYLE) & WS_EX_TOPMOST) != 0;
    if (tray.was_topmost)
        SetWindowPos(hwnd, active ? HWND_NOTOPMOST : HWND_TOPMOST, 0, 0, 0, 0,
                     SWP_NOSIZE | SWP_NOMOVE | SWP_NOACTIVATE);
    EnableWindow(hwnd, !active);
}

bool desktop_visible() noexcept {
    return !tray.window || (!tray.minimized && !tray.exiting && tray.window->visible());
}

bool minimize_to_tray() noexcept {
    if (!tray.window || tray.exiting) return false;
    if (tray.ensure_icon() && tray.window->hide_window()) {
        tray.notify_background(true);
        return true;
    }
    return tray.window->minimize();
}

} // namespace fc
