#include "diagnostics.h"
#include "artwork.h"
#include <include/ui_input.h>
#include <chrono>
#include <iostream>
#include <stdexcept>

// No desktop, artwork bundle, diagnostics service or real connections.
namespace fixture { std::vector<fc::diag::Row> rows; }
namespace fc { saya::jmn::ImageSource icon(Glyph) { return {}; } }
#include "jmn_application.jmn.h"
#include <dsl/runtime/application.h>

int main() try {
    using namespace saya::jmn;
    set_application_render({RenderBackend::Software, RenderFallback::None});
    JmnApplicationEntry app;
    jmn::dsl_runtime::ApplicationWindows windows(true);
    auto now = std::chrono::steady_clock::now();
    auto step = [&] {
        for (int i = 0; i < 10; ++i) {
            windows.tick_at(now, [&] { app.update(windows); });
            now += std::chrono::milliseconds(17);
        }
    };
    step();
    auto* session = windows.find_session(windows.list_windows().at(0));
    if (!session || session->native().native_window()) throw std::runtime_error("Expected an offscreen session");
    auto show = [&](int count) {
        fixture::rows.clear();
        for (int i = 0; i < count; ++i) {
            const auto id = std::to_string(i);
            fixture::rows.push_back({id, "target-" + id + ".test", "sample.exe", "TCP", "HTTP", "Match", "test"});
        }
        session->request_frame();
        step();
        std::vector<std::uint8_t> pixels;
        std::uint32_t width = 0, height = 0;
        if (!session->read_pixels(pixels, &width, &height) || width < 200 || height < 340)
            throw std::runtime_error("Missing offscreen pixels");
        // Look for rendered target names below both headers, not the count above.
        for (int row = 0; row < 4; ++row) {
            int ink = 0;
            const int top = 15 + 40 + 38 + 62 * row;
            for (int y = top; y < top + 58; ++y)
                for (int x = 30; x < 200; ++x)
                    if (pixels[4 * (y * width + x)] > 140) ++ink;
            if ((ink > 20) != (row < count))
                throw std::runtime_error("Wrong visible rows for " + std::to_string(count) + " connections");
        }
    };
    show(0);
    show(1);
    show(2);
    show(3);
    show(100);
    if (session->input().dispatch_scroll(session->root(), {120, 120}, 0, 4800).is_null())
        throw std::runtime_error("Cannot scroll the connection list");
    step();
    show(1);
    std::cout << "PASS offscreen connection rows and scroll recovery\n";
    return 0;
} catch (const std::exception& e) {
    std::cerr << e.what() << '\n';
    return 1;
}
