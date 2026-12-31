#include "daffy_background.h"
#include <include/ui_application.h>
#include <include/video.h>
#include <algorithm>
#include <chrono>
#include <cstddef>
#include <filesystem>
#include <utility>
#include <vector>
#ifdef _WIN32
#include <windows.h>
#else
#include <CoreFoundation/CoreFoundation.h>
#include <limits.h>
#endif

namespace fc {
namespace {
namespace video = saya::jmn::multimedia::video;

bool play_clip(bool proxy_on, bool transition, video::Player& player) {
#ifdef _WIN32
    // Only copy the selected clip, and only when the effect is enabled.
    const int id = transition ? (proxy_on ? 303 : 304) : (proxy_on ? 302 : 301);
    const auto resource = FindResourceW(nullptr, MAKEINTRESOURCEW(id), MAKEINTRESOURCEW(10));
    if (!resource) return false;
    const auto size = SizeofResource(nullptr, resource);
    const auto* data = static_cast<const std::byte*>(LockResource(LoadResource(nullptr, resource)));
    if (!data || !size) return false;
    auto bytes = std::make_shared<const std::vector<std::byte>>(data, data + size);
    return player.play_memory(std::move(bytes), "video/mp4").accepted();
#else
    const auto bundle = CFBundleGetMainBundle();
    if (!bundle) return false;
    const auto name = transition ? (proxy_on ? CFSTR("proxy-activate") : CFSTR("proxy-deactivate"))
                                 : (proxy_on ? CFSTR("proxy-on") : CFSTR("proxy-off"));
    auto url = CFBundleCopyResourceURL(bundle, name,
                                       CFSTR("mp4"), CFSTR("assets/daffy-loong"));
    if (!url) return false;
    UInt8 path[PATH_MAX];
    const bool ok = CFURLGetFileSystemRepresentation(url, true, path, sizeof(path));
    CFRelease(url);
    return ok && player.play(std::filesystem::path(reinterpret_cast<const char*>(path))).accepted();
#endif
}
} // namespace

struct DaffyBackground::Clip {
    bool proxy_on, transition;
    bool paused = false, ended = false;
    video::RequestId seek = 0;
    std::shared_ptr<const video::Frame> outgoing;
    std::vector<std::uint8_t> mix;
    video::Time blend_start{};
    video::Player player; // Default constructor decodes only the video track.
    video::Subscription events;
    Clip(bool on, bool once) : proxy_on(on), transition(once) { player.set_loop(!once); }

    // A gesture can interrupt the idle loop at any point in its breathing cycle.
    // Match the poses briefly, then let JMN present video directly as usual.
    void present(saya::jmn::WindowSession& window) {
        const auto frame = player.presented_frame();
        if (!frame) return;
        constexpr video::Time fade = std::chrono::milliseconds(140);
        const auto elapsed = frame->pts - blend_start;
        if (outgoing && outgoing->width == frame->width && outgoing->height == frame->height &&
            outgoing->stride == frame->stride && outgoing->pixels.size() == frame->pixels.size() &&
            elapsed >= video::Time::zero() && elapsed < fade) {
            const unsigned weight = static_cast<unsigned>(256 * elapsed.count() / fade.count());
            mix.resize(frame->pixels.size());
            for (std::size_t i = 0; i < mix.size(); ++i)
                mix[i] = static_cast<std::uint8_t>((outgoing->pixels[i] * (256 - weight)
                                                    + frame->pixels[i] * weight + 128) >> 8);
            window.set_background_frame({frame->width, frame->height, mix, frame->stride});
            return;
        }
        outgoing.reset();
        std::vector<std::uint8_t>().swap(mix);
        window.set_background_video(player, saya::jmn::ImageFit::Cover);
    }
};

DaffyBackground::DaffyBackground(saya::jmn::WindowSession& window) : window_(window) {}
DaffyBackground::~DaffyBackground() = default;

void DaffyBackground::configure(bool enabled, bool proxy_on, bool visible, std::function<void(bool)> ready) {
    ready_ = std::move(ready);
    if (enabled_ != enabled || proxy_on_ != proxy_on) failed_ = false;
    enabled_ = enabled;
    proxy_on_ = proxy_on;
    visible_ = visible;
    sync();
}

void DaffyBackground::set_visible(bool visible) {
    if (visible_ == visible) return;
    visible_ = visible;
    sync();
}

void DaffyBackground::clear_current() {
    window_.clear_background_frame();
    if (!current_) return;
    current_.reset();
    if (ready_) ready_(false);
}

void DaffyBackground::clear() {
    if (!opening_ && !current_) return;
    opening_.reset();
    clear_current();
}

void DaffyBackground::sync() {
    if (!enabled_ || failed_) return clear();
    if (opening_ && (!visible_ || opening_->proxy_on != proxy_on_)) opening_.reset();
    if (!visible_) {
        if (current_ && !current_->paused && !current_->ended) {
            if (!current_->player.pause().accepted()) return clear();
            current_->paused = true;
        }
        return;
    }
    if (current_ && current_->proxy_on == proxy_on_ && !current_->ended) {
        if (current_->paused && !current_->player.play().accepted()) return clear();
        current_->paused = false;
        return;
    }
    if (opening_) return;
    // Enter the appropriate loop directly on startup and after a transition.
    start(current_ && current_->proxy_on != proxy_on_);
}

void DaffyBackground::start(bool transition) {
    // Keep the outgoing picture until the next clip has a decoded frame.
    // Discarding a superseded Clip also revokes its event subscription.
    try {
        opening_ = std::make_unique<Clip>(proxy_on_, transition);
        auto& next = *opening_;
        next.events = next.player.subscribe([this, &next](const video::Event& event) {
            // The reverse film must never present its unseeked first frame.
            if (next.seek && event.kind != video::EventKind::Failed) {
                if (event.request != next.seek || event.kind != video::EventKind::Completed) return;
            }
            receive(next, event.kind == video::EventKind::Failed, event.kind == video::EventKind::Ended);
        });
        if (play_clip(proxy_on_, transition, next.player)) return;
    } catch (const std::exception&) {
        // An optional resource must never prevent the main window from opening.
    }
    if (transition) return start(false);
    failed_ = true;
    clear();
}

void DaffyBackground::receive(Clip& clip, bool failed, bool ended) {
    if (failed) {
        if (opening_ && current_.get() == &clip) return clear_current();
        if (clip.transition) {
            clip.ended = true;
            opening_.reset();
            if (visible_) start(false);
            return;
        }
        failed_ = true;
        return clear();
    }
    try {
        if (opening_.get() == &clip) {
            const auto frame = clip.player.presented_frame();
            if (!frame) return;
            if (clip.transition && current_) {
                const auto old = current_->player.presented_frame();
                if (old && current_->transition && !current_->ended && !clip.seek) {
                    // Both films trace the same poses in opposite directions,
                    // but their durations differ. Reverse at the visible pose.
                    const auto from = current_->player.snapshot().duration;
                    const auto to = clip.player.snapshot().duration;
                    if (from && to && from->count() > 0 && to->count() > 0) {
                        const double ratio = std::clamp(double(old->pts.count()) / from->count(), 0., 1.);
                        const auto at = std::chrono::duration_cast<video::Time>(*to * (1. - ratio));
                        clip.seek = clip.player.seek(std::min(at, *to - video::Time{1})).id;
                        if (clip.seek) return;
                    }
                }
                clip.outgoing = old;
                clip.blend_start = frame->pts;
            }
            clip.seek = 0;
            clip.present(window_);
            const bool first = !current_;
            current_ = std::move(opening_);
            if (first && ready_) ready_(true);
        } else if (current_.get() == &clip && clip.outgoing) {
            clip.present(window_);
        }
        if (ended && current_.get() == &clip && clip.transition) {
            clip.ended = true;
            sync();
        }
    } catch (const std::exception&) {
        // The decoder may accept a size the renderer cannot allocate.
        failed_ = true;
        return clear();
    }
}
} // namespace fc
