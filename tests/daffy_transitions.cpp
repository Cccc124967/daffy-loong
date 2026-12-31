#include "daffy_background.h"
#include <include/ui_application.h>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <stdexcept>
#include <thread>
#include <vector>

using namespace std::chrono_literals;
using Clock = std::chrono::steady_clock;

static void check(bool ok, const char* what) {
    if (!ok) throw std::runtime_error(what);
}

int main() try {
    constexpr int width = 180, height = 120;
    saya::jmn::WindowSession window({.initial_width = width, .initial_height = height,
                                     .background = saya::BlackF}, true);
    std::vector<bool> changes;
    fc::DaffyBackground video(window);
    auto configure = [&](bool proxy, bool enabled = true) {
        video.configure(enabled, proxy, true, [&](bool shown) { changes.push_back(shown); });
    };
    enum Stage { blank, day, activate, night, deactivate, dawn_mix, dusk_mix, reverse_mix };
    std::vector<std::uint8_t> rgba;
    auto sample = [&] {
        window.poll_and_present({});
        std::this_thread::sleep_for(4ms);
        check(window.read_pixels(rgba) && rgba.size() == width*height*4, "offscreen readback");
        const auto r = rgba[0], g = rgba[1], b = rgba[2];
        if (r > 200 && g < 40 && b < 40) return day;
        if (r < 40 && g > 200 && b < 40) return activate;
        if (r < 40 && g < 40 && b > 200) return night;
        if (r > 200 && g > 200 && b < 40) return deactivate;
        // The initial blend can interpolate in either sRGB or linear colour.
        if (b < 40 && g > 200 && r >= 40) return reverse_mix;
        if (b < 40 && r + g > 180) return dawn_mix;
        if (b >= 40 && g + b > 180 && r + b > 180) return dusk_mix;
        check(r < 40 && g < 40 && b < 40, "unrecognised video fixture");
        return blank;
    };
    auto marked = [&] {
        // Both transitions have a bright green channel outside the black start mark.
        return rgba[((height / 2) * width + width / 2) * 4 + 1] < 40;
    };
    auto wait = [&](Stage from, Stage to) {
        const auto end = Clock::now() + 4s;
        do {
            const Stage stage = sample();
            if (stage == to) return;
            if (from == day && (stage == dawn_mix || stage == reverse_mix)) continue;
            if (from == night && stage == dusk_mix) continue;
            check(stage == from, "blank or out-of-order frame during switch");
        } while (Clock::now() < end);
        throw std::runtime_error("expected clip did not start");
    };
    auto hold = [&](Stage stage, auto duration) {
        const auto end = Clock::now() + duration;
        do { check(sample() == stage, "unexpected change of clip"); } while (Clock::now() < end);
    };
    auto loop = [&](Stage stage) {
        hold(stage, 600ms); // Past the end of the 0.4 s idle clip.
        const auto seq = window.last_frame_stats().frame_seq;
        hold(stage, 350ms);
        check(window.last_frame_stats().frame_seq > seq, "idle clip froze on last frame");
    };
    auto finish = [&](Stage transition, Stage idle) {
        // Reconfigure after the mark disappears. A second trip through the
        // beginning, whether by loop or by restarting the player, is a failure.
        const auto end = Clock::now() + 4s;
        bool unmarked = false;
        do {
            const auto stage = sample();
            if (stage == idle) {
                check(unmarked, "transition cut short");
                loop(idle);
                return;
            }
            check(stage == transition, "dropped or superseded transition");
            if (marked()) {
                check(!unmarked, "transition played twice");
            } else if (!unmarked) {
                unmarked = true;
                configure(idle == night);
            }
        } while (Clock::now() < end);
        throw std::runtime_error("transition did not hand off to idle");
    };

    configure(false);
    wait(blank, day);
    configure(true);
    wait(day, activate);
    finish(activate, night);
    configure(false);
    wait(night, deactivate);
    hold(deactivate, 60ms); // Let the blend finish before pausing the decoder.
    video.set_visible(false);
    hold(deactivate, 150ms);
    const auto paused = window.last_frame_stats().frame_seq;
    hold(deactivate, 650ms); // Longer than an entire transition.
    check(window.last_frame_stats().frame_seq == paused, "hidden transition kept playing");
    video.set_visible(true);
    finish(deactivate, day);
    check(changes == std::vector<bool>{true}, "foreground flickered between clips");

    // Change the target while the activation is already visible. The player
    // may finish activating before reversing, but must honour the last request.
    configure(true);
    wait(day, activate);
    hold(activate, 170ms); // ~0.30 s including the blend, near the middle of the clip.
    configure(false);
    const auto deadline = Clock::now() + 4s;
    for (;;) {
        const auto stage = sample();
        if (stage == deactivate) break;
        check(stage == activate || stage == night || stage == reverse_mix || stage == dusk_mix,
              "reversal skipped closing transition");
        check(Clock::now() < deadline, "reversal ignored");
    }
    finish(deactivate, day);
    configure(true);
    wait(day, activate);
    configure(true, false);
    hold(blank, 750ms);
    check(changes == std::vector<bool>{true, false}, "late frame or callback after disabling");
    configure(true);
    wait(blank, night);
    check(changes == std::vector<bool>{true, false, true}, "startup should show current idle");
    std::puts("Daffy background transitions passed");
    return 0;
} catch (const std::exception& e) {
    std::fprintf(stderr, "%s\n", e.what());
    return 1;
}
