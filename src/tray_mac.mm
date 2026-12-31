#include "tray.h"
#include "daffy_background.h"
#include "desktop_core.h"
#include "home_proxy.h"
#include "hook_timer_desktop.h"
#include "preferences.h"
#include "mihomo_profile.h"
#include "shortcut_settings.h"
#include "lan_notices.h"
#include <include/ui_application.h>
#include <include/ui_input.h>
#import <AppKit/AppKit.h>
#import <Carbon/Carbon.h>
#import <QuartzCore/QuartzCore.h>

@interface DaffyMenuDelegate : NSObject <NSMenuDelegate>
@end

namespace fc {
namespace {
NSString* native(const std::string& value) {
    return [NSString stringWithUTF8String:value.c_str()] ?: @"";
}

bool can_toggle(const ProxyActivity& activity, bool saved, bool checked) {
    return !activity.pending && (checked || (saved && activity.prepare == PreparePhase::ready));
}

// Carbon registers hardware key codes. Keep shortcut preferences portable by
// translating the logical codes only for the system-wide registration.
int key_code(unsigned key) {
    static constexpr int alpha[] = {
        kVK_ANSI_A,kVK_ANSI_B,kVK_ANSI_C,kVK_ANSI_D,kVK_ANSI_E,kVK_ANSI_F,kVK_ANSI_G,
        kVK_ANSI_H,kVK_ANSI_I,kVK_ANSI_J,kVK_ANSI_K,kVK_ANSI_L,kVK_ANSI_M,kVK_ANSI_N,
        kVK_ANSI_O,kVK_ANSI_P,kVK_ANSI_Q,kVK_ANSI_R,kVK_ANSI_S,kVK_ANSI_T,kVK_ANSI_U,
        kVK_ANSI_V,kVK_ANSI_W,kVK_ANSI_X,kVK_ANSI_Y,kVK_ANSI_Z};
    static constexpr int digits[] = {kVK_ANSI_0,kVK_ANSI_1,kVK_ANSI_2,kVK_ANSI_3,kVK_ANSI_4,
                                    kVK_ANSI_5,kVK_ANSI_6,kVK_ANSI_7,kVK_ANSI_8,kVK_ANSI_9};
    static constexpr int functions[] = {kVK_F1,kVK_F2,kVK_F3,kVK_F4,kVK_F5,kVK_F6,
                                       kVK_F7,kVK_F8,kVK_F9,kVK_F10,kVK_F11,kVK_F12};
    if (key >= 'A' && key <= 'Z') return alpha[key-'A'];
    if (key >= '0' && key <= '9') return digits[key-'0'];
    if (key >= 0x70 && key <= 0x7b) return functions[key-0x70];
    return -1;
}

struct Tray final : ShortcutHost {
    saya::jmn::WindowSession* session = nullptr;
    saya::WindowEventSubscription keys;
    NSStatusItem* item = nil;
    DaffyMenuDelegate* delegate = nil;
    NSTimer* timer = nil;
    bool quitting = false, menu_open = false, join = false, leave = false, animations = true;
    std::unique_ptr<LanMonitor> lan;
    std::unique_ptr<DaffyBackground> background;
    NSPanel* banner = nil;
    TitleFeedback timer_feedback;
    std::function<Home()> read;
    std::function<void(Home)> publish;
    std::function<void()> poll, home_back, traffic_back;
    struct Registration {
        EventHotKeyRef ref = nullptr;
        unsigned token{}, modifiers{}, key{};
    };
    // A transaction may reserve all nine new chords before releasing old ones.
    std::array<Registration, 18> registered{};
    EventHandlerRef handler = nullptr;
    static constexpr OSType signature = 0x444c4f4e; // DLON

    bool acquire(int token, unsigned modifiers, unsigned key) noexcept override {
        const int code = key_code(key);
        if (code < 0 || !handler) return false;
        const UInt32 flags = (modifiers & 2 ? controlKey : 0) | (modifiers & 4 ? shiftKey : 0);
        for (auto& binding : registered) {
            if (binding.ref) continue;
            EventHotKeyID ident{signature, static_cast<UInt32>(token)};
            EventHotKeyRef ref = nullptr;
            if (RegisterEventHotKey(code, flags, ident, GetApplicationEventTarget(), 0, &ref) != noErr) return false;
            binding = {ref, ident.id, modifiers, key};
            return true;
        }
        return false;
    }
    void release(int token) noexcept override {
        for (auto& binding : registered) {
            if (binding.ref && binding.token == unsigned(token)) {
                UnregisterEventHotKey(binding.ref);
                binding = {};
            }
        }
    }
    bool modal() const {
        const auto& nodes = session->nodes();
        for (auto id : saya::jmn::popover_roots(nodes, session->root())) {
            const auto* layer = nodes.get<saya::jmn::PopoverCap>(id);
            if (layer && layer->kind != saya::jmn::PopoverKind::Display) return true;
        }
        return false;
    }
    void show() {
        if (!session || quitting) return;
        [NSApp unhide:nil];
        [NSApp activateIgnoringOtherApps:YES];
        session->native().show_window();
        session->native().set_keyboard_focus();
        session->request_frame();
    }
    void key_pressed(const saya::WindowKeyPressedEvent& event) const noexcept try {
        if (!session || quitting || menu_open || !session->native().visible()) return;
        auto& input = session->input();
        if (!input.is_window_focused() || input.has_pointer_contact() || modal() ||
            session->nodes().has<saya::jmn::KeyboardInputCap>(input.focused_node())) return;
        if (event.key == saya::Key::Escape && !event.repeated) {
            collapse_active_detail();
            session->request_frame();
        } else if (dispatch_shortcut(event)) session->request_frame();
    } catch (...) {}

    static OSStatus hotkey(EventHandlerCallRef, EventRef event, void* context) noexcept try {
        auto& self = *static_cast<Tray*>(context);
        EventHotKeyID ident{};
        if (GetEventParameter(event, kEventParamDirectObject, typeEventHotKeyID, nullptr,
                              sizeof ident, nullptr, &ident) != noErr || ident.signature != signature)
            return eventNotHandledErr;
        if (!self.session || self.quitting || self.menu_open || NSApp.modalWindow) return noErr;
        for (const auto& binding : self.registered) {
            if (binding.token != ident.id || !binding.ref) continue;
            const int action = global_shortcut_action(ident.id, binding.modifiers, binding.key);
            const auto& input = self.session->input();
            if (action < 0 || input.has_pointer_contact()) return noErr;
            const bool recording = self.modal();
            if (recording && !NSApp.active) return noErr;
            if (!recording && NSApp.active &&
                self.session->nodes().has<saya::jmn::KeyboardInputCap>(input.focused_node())) return noErr;
            if (!recording && (action <= 5 || action == 8)) self.show();
            dispatch_global_shortcut(action, recording);
            self.session->request_frame();
            return noErr;
        }
        return eventNotHandledErr;
    } catch (...) { return eventNotHandledErr; }

    Home state() {
        if (!read || !publish) return Home{.saved = false};
        auto previous = read();
        auto fresh = refresh_home(previous);
        if (previous != fresh) publish(fresh);
        return fresh;
    }
};
Tray tray;

// A passive menu-bar banner needs neither notification authorization nor
// keyboard focus. It also works with the main window hidden in the tray.
bool notify(const LanNotice& notice) {
    if (!tray.item || tray.quitting) return false;
    NSScreen* screen = tray.item.button.window.screen ?: NSScreen.mainScreen;
    if (!screen) return false;
    [tray.banner orderOut:nil];
    NSRect frame = screen.visibleFrame;
    NSRect rect = NSMakeRect(NSMaxX(frame) - 354, NSMaxY(frame) - 104, 342, 92);
    NSPanel* panel = [[NSPanel alloc] initWithContentRect:rect styleMask:NSWindowStyleMaskNonactivatingPanel
                                                 backing:NSBackingStoreBuffered defer:NO];
    if (!panel) return false;
    panel.releasedWhenClosed = NO;
    panel.opaque = NO;
    panel.backgroundColor = NSColor.clearColor;
    panel.ignoresMouseEvents = YES;
    panel.hidesOnDeactivate = NO;
    panel.canHide = NO;
    panel.hasShadow = YES;
    panel.level = NSStatusWindowLevel;
    panel.collectionBehavior = NSWindowCollectionBehaviorCanJoinAllSpaces | NSWindowCollectionBehaviorFullScreenAuxiliary;
    auto* background = [[NSVisualEffectView alloc] initWithFrame:NSMakeRect(0, 0, 342, 92)];
    background.material = NSVisualEffectMaterialPopover;
    background.state = NSVisualEffectStateActive;
    background.wantsLayer = YES;
    background.layer.cornerRadius = 14;
    background.layer.masksToBounds = YES;
    panel.contentView = background;
    auto* title = [NSTextField labelWithString:native(notice.title)];
    title.frame = NSMakeRect(16, 59, 310, 20);
    title.font = [NSFont boldSystemFontOfSize:14];
    [background addSubview:title];
    auto* body = [NSTextField wrappingLabelWithString:native(notice.body)];
    body.frame = NSMakeRect(16, 9, 310, 45);
    body.font = [NSFont systemFontOfSize:12];
    body.textColor = NSColor.secondaryLabelColor;
    [background addSubview:body];
    tray.banner = panel;
    const bool animate = tray.animations && !NSWorkspace.sharedWorkspace.accessibilityDisplayShouldReduceMotion;
    panel.alphaValue = animate ? 0.0 : 1.0;
    [panel orderFrontRegardless];
    if (animate) [NSAnimationContext runAnimationGroup:^(NSAnimationContext* context) {
        context.duration = 0.18;
        [[panel animator] setAlphaValue:1.0];
    } completionHandler:nil];
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 4 * NSEC_PER_SEC), dispatch_get_main_queue(), ^{
        if (tray.banner != panel) return;
        [NSAnimationContext runAnimationGroup:^(NSAnimationContext* context) {
            context.duration = animate ? 0.28 : 0.0;
            [[panel animator] setAlphaValue:0.0];
        } completionHandler:^{
            [panel orderOut:nil];
            if (tray.banner == panel) tray.banner = nil;
        }];
    });
    return true;
}
} // namespace

bool request_main_window() noexcept {
    @autoreleasepool {
        NSString* bundleID = NSBundle.mainBundle.bundleIdentifier;
        if (!bundleID) return false;
        for (NSRunningApplication* app in [NSRunningApplication runningApplicationsWithBundleIdentifier:bundleID]) {
            if (app.processIdentifier == NSProcessInfo.processInfo.processIdentifier) continue;
            if ([app activateWithOptions:NSApplicationActivateAllWindows]) return true;
        }
        return false;
    }
}

void bind_tray_home(std::function<Home()> read, std::function<void(Home)> publish, std::function<void()> poll, const TitleFeedback& feedback) {
    tray.timer_feedback = feedback;
    tray.read = std::move(read);
    tray.publish = std::move(publish);
    tray.poll = std::move(poll);
}
void bind_home_back(std::function<void()> back) { tray.home_back = std::move(back); }
void bind_traffic_back(std::function<void()> back) { tray.traffic_back = std::move(back); }
void collapse_active_detail() {
    if (tray.home_back) tray.home_back();
    if (tray.traffic_back) tray.traffic_back();
}

void configure_lan_notices(const mihomo::Profile&, const Preferences& prefs) noexcept {
    tray.join = prefs.lan_join_notice;
    tray.leave = prefs.lan_leave_notice;
    tray.animations = prefs.animations;
    if (!tray.join && !tray.leave) tray.lan.reset();
    else if (!tray.lan) {
        try { tray.lan = std::make_unique<LanMonitor>([] { return desktop_core().lan_listener(); }, read_lan_clients); }
        catch (...) {}
    }
}
std::string lan_notice_status(Language lang) {
    if (!tray.join && !tray.leave) return tr(lang, "tray.no_notices");
    return tray.lan ? tray.lan->status(lang) : tr(lang, "tray.no_access");
}
bool test_lan_notice(bool joined) noexcept try { return notify(preview_lan_notice(joined)); }
catch (...) { return false; }

DaffyBackground* desktop_background() noexcept { return tray.background.get(); }

void install_tray(saya::jmn::WindowSession& session) noexcept {
    if (tray.session) return;
    tray.session = &session;
    tray.background = std::make_unique<DaffyBackground>(session);
    tray.keys = session.native().subscribe(&tray, &Tray::key_pressed);
    EventTypeSpec type{kEventClassKeyboard, kEventHotKeyPressed};
    InstallApplicationEventHandler(Tray::hotkey, 1, &type, &tray, &tray.handler);
    set_shortcut_host(&tray);
    tray.item = [NSStatusBar.systemStatusBar statusItemWithLength:NSVariableStatusItemLength];
    tray.item.button.title = @"DL";
    tray.item.button.toolTip = @"daffy-loong";
    tray.delegate = [DaffyMenuDelegate new];
    NSMenu* menu = [NSMenu new];
    menu.delegate = tray.delegate;
    menu.autoenablesItems = NO;
    tray.item.menu = menu;
    tray.timer = [NSTimer scheduledTimerWithTimeInterval:0.5 repeats:YES block:^(NSTimer*) {
        if (!tray.session || tray.quitting) return;
        try {
            const bool visible = desktop_visible();
            if (tray.background) tray.background->set_visible(visible);
            if (!visible && tray.poll) tray.poll();
            if (poll_hook_timer(tray.read, tray.publish, tray.timer_feedback)) {
                tray.quitting = true;
                tray.session->request_close();
                tray.session->request_frame();
                return;
            }
            if (tray.lan) {
                if (auto notice = tray.lan->take(tray.join, tray.leave)) notify(*notice);
            }
        } catch (...) {}
    }];
}

void uninstall_tray() noexcept {
    [tray.timer invalidate];
    tray.timer = nil;
    tray.background.reset();
    tray.lan.reset();
    [tray.banner orderOut:nil];
    tray.banner = nil;
    if (tray.item) [NSStatusBar.systemStatusBar removeStatusItem:tray.item];
    tray.item = nil;
    tray.delegate = nil;
    set_shortcut_host(nullptr);
    if (tray.handler) RemoveEventHandler(tray.handler);
    tray.handler = nullptr;
    tray.keys.reset();
    tray.session = nullptr;
    tray.read = {};
    tray.publish = {};
    tray.poll = tray.home_back = tray.traffic_back = {};
}

bool minimize_to_tray() noexcept {
    if (!tray.session || tray.quitting || !tray.item) return false;
    [NSApp hide:nil];
    return NSApp.hidden;
}
} // namespace fc

@implementation DaffyMenuDelegate
- (void)choose:(NSMenuItem*)sender {
    using namespace fc;
    if (!tray.session || tray.quitting) return;
    try {
        if (sender.tag == 1) { tray.show(); return; }
        if (sender.tag == 2) {
            tray.quitting = true;
            tray.session->request_close();
            tray.session->request_frame();
            return;
        }
        if (!tray.read || !tray.publish) return;
        auto state = tray.state();
        if (sender.tag == 3 || sender.tag == 4) {
            const bool is_system = sender.tag == 3;
            const bool checked = is_system ? state.system_proxy : state.tun;
            if (checked != (sender.state == NSControlStateValueOn) ||
                !can_toggle(home_proxy().activity(), state.saved, checked)) return;
            auto next = is_system ? toggle_system(state) : toggle_tun(state);
            if (!is_system && checked) next.tun = false; // allow shutdown even if preview.ini failed
            tray.publish(std::move(next));
        } else if (sender.tag == 5 && state.saved && sender.representedObject) {
            NSString* identifier = sender.representedObject;
            if (identifier.UTF8String) tray.publish(select_group(state, identifier.UTF8String));
        }
        tray.session->request_frame();
    } catch (...) {}
}
- (void)menuDidClose:(NSMenu*)menu { fc::tray.menu_open = false; }
- (void)menuNeedsUpdate:(NSMenu*)menu {
    using namespace fc;
    tray.menu_open = true;
    [menu removeAllItems];
    auto add = [&](NSMenu* parent, std::string text, int tag, bool enabled = true, bool checked = false) {
        auto* item = [[NSMenuItem alloc] initWithTitle:native(text) action:@selector(choose:) keyEquivalent:@""];
        item.target = self;
        item.tag = tag;
        item.enabled = enabled;
        item.state = checked ? NSControlStateValueOn : NSControlStateValueOff;
        [parent addItem:item];
        return item;
    };
    try {
        add(menu, tr("tray.show"), 1);
        [menu addItem:NSMenuItem.separatorItem];
        const auto state = tray.state();
        const auto activity = home_proxy().activity();
        add(menu, tr(state.saved ? "tray.preview" : "tray.broken"), 0, false);
        add(menu, tr("tray.system"), 3, can_toggle(activity, state.saved, state.system_proxy), state.system_proxy);
        add(menu, tr("tray.tun"), 4, can_toggle(activity, state.saved, state.tun), state.tun);
        NSMenu* choices = [NSMenu new];
        choices.autoenablesItems = NO;
        const auto active = current_group(state).id;
        auto list = groups(state);
        std::rotate(list.begin(), list.begin() + endpoints().size(), list.end());
        for (size_t i = 0; i < list.size(); ++i) {
            const auto& group = list[i];
            if (i >= state.custom.size() && endpoints().at(group.path.front()).retired) continue;
            const auto label = group_label(current_language(), group) + "   " + latency_text(group_delay(group));
            auto* item = add(choices, label, 5, state.saved, group.id == active);
            item.representedObject = native(group.id);
        }
        auto* parent = add(menu, tr("tray.route"), 0, state.saved && choices.numberOfItems > 0);
        parent.submenu = choices;
    } catch (...) {}
    [menu addItem:NSMenuItem.separatorItem];
    add(menu, tr("tray.quit"), 2);
}
@end
