#include "daffy_background.h"
#include <include/ui_application.h>
#include <chrono>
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
    saya::jmn::WindowSession window({.initial_width = 180, .initial_height = 120,
                                     .background = saya::BlackF}, true);
    fc::DaffyBackground video(window);
    std::vector<bool> changes;
    auto configure = [&](bool enabled, bool proxy, bool visible = true) {
        video.configure(enabled, proxy, visible, [&](bool shown) { changes.push_back(shown); });
    };
    auto step = [&] {
        window.poll_and_present({});
        std::this_thread::sleep_for(3ms);
    };
    auto advance = [&](auto duration) {
        const auto end = Clock::now() + duration;
        do { step(); } while (Clock::now() < end);
    };
    enum Colour { black, red, blue };
    auto colour = [&] {
        std::vector<std::uint8_t> rgba;
        check(window.read_pixels(rgba) && rgba.size() == 180*120*4, "offscreen readback");
        if (rgba[0] > 200 && rgba[2] < 40) return red;
        if (rgba[2] > 200 && rgba[0] < 40) return blue;
        check(!rgba[0] && !rgba[1] && !rgba[2], "unexpected colour");
        return black;
    };
    auto wait = [&](Colour next, Colour previous) {
        const auto end = Clock::now() + 4s;
        do {
            step();
            const auto pixel = colour();
            if (pixel == next) return;
            check(pixel == previous, "blank frame or superseded video during switch");
        } while (Clock::now() < end);
        throw std::runtime_error("expected video did not arrive");
    };

    configure(false, true);
    step();
    check(colour() == black && changes.empty(), "default appearance");
    configure(true, false, false);
    advance(80ms);
    check(colour() == black && changes.empty(), "opened video while hidden");
    video.set_visible(true);
    wait(red, black);
    check(changes == std::vector<bool>{true}, "off video ready");
    advance(650ms); // longer than the entire clip
    const auto loop = window.last_frame_stats().frame_seq;
    advance(300ms);
    check(window.last_frame_stats().frame_seq > loop && colour() == red, "loop stopped");

    configure(true, true);
    wait(blue, red);
    configure(true, false);
    configure(true, true);
    advance(200ms);
    check(colour() == blue && changes.size() == 1, "outdated open won or foreground flickered");
    video.set_visible(false);
    advance(200ms);
    const auto paused = window.last_frame_stats().frame_seq;
    advance(300ms);
    check(window.last_frame_stats().frame_seq == paused, "hidden video still rendering");
    video.set_visible(true);
    advance(300ms);
    check(window.last_frame_stats().frame_seq > paused && colour() == blue, "resume");
    video.set_visible(false);
    configure(true, false, false);
    video.set_visible(true);
    wait(red, blue);
    configure(true, true);
    configure(false, true);
    advance(200ms);
    check(colour() == black && changes == std::vector<bool>{true, false}, "late frame after disable");
    std::puts("Daffy background playback passed");
    return 0;
} catch (const std::exception& e) {
    std::fprintf(stderr, "%s\n", e.what());
    return 1;
}
