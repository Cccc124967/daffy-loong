#pragma once

#include <include/ui_image_source.h>
#include <algorithm>
#include <cstdint>
#include <initializer_list>
#include <string_view>
#include <utility>
#include <vector>

namespace fc {
namespace skyline_detail {

// White coverage at four samples per DIP in each direction. The tile supplies the ink.
struct Stamp {
    struct Point { float x, y; };
    static constexpr int w = 352, h = 208;
    std::vector<std::uint8_t> ink = std::vector<std::uint8_t>(w * h);

    void line(std::initializer_list<Point> path, int opacity = 245, float width = 1.35f) {
        const float r = width / 2;
        Point a = *path.begin();
        for (Point b : path) {
            const float dx = b.x - a.x, dy = b.y - a.y, d = dx*dx + dy*dy;
            if (!d) continue;
            int x0 = (std::max)(0, int(4 * ((std::min)(a.x, b.x) - r)));
            int y0 = (std::max)(0, int(4 * ((std::min)(a.y, b.y) - r)));
            for (int y = y0; y < h && y <= 4 * ((std::max)(a.y, b.y) + r); ++y)
                for (int x = x0; x < w && x <= 4 * ((std::max)(a.x, b.x) + r); ++x) {
                    const float u = (x + .5f) / 4 - a.x, v = (y + .5f) / 4 - a.y;
                    const float t = std::clamp((u*dx + v*dy) / d, 0.f, 1.f);
                    const float px = u - t*dx, py = v - t*dy;
                    if (px*px + py*py <= r*r)
                        ink[y*w+x] = (std::max)(ink[y*w+x], std::uint8_t(opacity));
                }
            a = b;
        }
    }

    void block(int x, int roof, int width) {
        float l = float(x), r = float(x+width), y = float(roof);
        line({{l,44},{l,y},{r,y},{r,44}}, 157, 1);
        line({{l+2,43},{l+2,y+2}}, 58, 3);
    }

    void draw(std::string_view city) {
        if (city == "HK") {
            block(7,37,8); block(15,29,6); block(21,34,8);
            line({{29,44},{29,22},{33,18},{37,22},{37,44}},185);
            line({{33,22},{33,40}},80,5);
            line({{40,44},{40,19},{49,10},{49,15},{56,22},{56,44}});
            line({{49,10},{49,4}}); line({{46,13},{46,6}},198,1);
            line({{40,44},{56,22},{40,22},{56,44},{40,44}},223,1.1f);
            line({{51,21},{51,41}},55,8);
            block(59,32,7); block(66,25,9); block(75,36,6);
            line({{68,25},{68,22},{73,22},{73,25}},160);
        } else if (city == "JP") {
            block(8,38,7); block(15,29,8); block(23,34,7);
            line({{33,44},{39,32},{44,28},{47,15},{49,15},{52,28},{57,32},{63,44}});
            line({{40,44},{43,39},{48,37},{53,39},{56,44}});
            line({{39,32},{57,32}},255,2);
            line({{42,29},{54,29},{54,32},{42,32},{42,29}});
            line({{48,15},{48,4}}); line({{45,15},{51,15}},245,2);
            line({{45,26},{51,26},{46,20},{50,20},{45,26}},184,1);
            line({{40,33},{53,39}},142,1); line({{56,33},{43,39}},142,1);
            block(66,32,8); block(74,37,6);
            line({{19,29},{19,24}},151,1);
        } else if (city == "SG") {
            block(6,38,6); block(12,32,6); block(18,36,5);
            line({{20,18},{42,16},{64,15},{78,12},{75,17},{70,19},{25,21},{20,18}});
            line({{26,19},{69,17}},103,2);
            for (float x : {28.f,44.f,60.f}) {
                const float y = 21 - (x-28)/8;
                line({{x-3,44},{x,y},{x+9,y},{x+10,44}});
                line({{x+3,y},{x+1,44}},200,1);
                line({{x+6,y+2},{x+6,42}},77,5);
            }
            line({{71,44},{71,38},{77,33},{76,38},{83,35},{80,42},{76,44}},182);
        } else if (city == "US") {
            block(7,37,8); block(15,31,6); block(21,35,7);
            line({{29,44},{29,23},{34,19},{38,20},{38,44}});
            line({{34,19},{34,12}},185,1);
            line({{34,23},{34,41}},76,5);
            line({{41,44},{41,29},{48,29},{48,44}},178);
            block(48,24,7); block(55,36,6);
            line({{63,44},{67,31},{67,23},{65,16}},244,2);
            line({{65,16},{60,11},{55,11},{51,14},{58,13},{65,16}});
            line({{65,16},{58,16},{54,19},{53,23},{59,18},{65,16}});
            line({{65,16},{65,10},{68,6},{70,5},{65,16}});
            line({{65,16},{72,11},{77,11},{81,14},{74,13},{65,16}});
            line({{65,16},{73,16},{78,21},{72,18},{65,16}});
            line({{65,16},{71,22},{72,26}},205,1.8f);
        } else if (city == "KR") {
            line({{7,41},{22,33},{32,35},{44,28},{52,28},{64,35},{71,32},{81,39}},140);
            line({{10,44},{28,39},{39,37},{48,32},{55,33},{69,41},{78,44}},214);
            line({{47,32},{48,19},{51,19},{52,32}});
            line({{44,14},{55,14},{54,19},{45,19},{44,14}});
            line({{45,16},{54,16}},199,1);
            line({{48,14},{48,11},{51,11},{51,14}});
            line({{49.5f,11},{49.5f,4}});
            line({{25,37},{25,31},{33,31},{33,35}});
            line({{21,29},{24,30},{29,25},{34,30},{37,29},{33,32},{25,32},{21,29}});
            line({{28,41},{48,36},{59,39}},65,3);
        } else {
            block(7,37,8); block(15,30,6); block(21,35,8); block(29,27,7);
            line({{43,44},{45,36},{54,36},{56,44}});
            for (float y = 16; y <= 32; y += 4) {
                line({{45,y+4},{43,y},{56,y},{54,y+4}});
                line({{46,y+2},{51,y+2}},72,2);
            }
            line({{46,16},{46,12},{53,12},{53,16}});
            line({{49.5f,12},{49.5f,4}});
            block(61,32,8); block(69,26,6); block(75,38,6);
        }
        line({{5,44},{83,44}},195,1.2f);
        line({{15,47},{35,47}},115,1); line({{43,48},{57,48}},110,1);
        line({{64,47},{74,47}},140,1);
    }

    auto raster(unsigned width, unsigned height) const {
        std::vector<std::uint8_t> pixels(width * height * 4);
        for (unsigned y=0; y<height; ++y) for (unsigned x=0; x<width; ++x) {
            unsigned sum = 0;
            for (unsigned j=0; j<4; ++j) for (unsigned i=0; i<4; ++i)
                sum += ink[((y*8+j*2+1)*h/(height*8))*w + (x*8+i*2+1)*w/(width*8)];
            std::fill_n(pixels.data() + (y*width+x)*4, 4, std::uint8_t((sum+8)/16));
        }
        return pixels;
    }
};

inline auto stamp(std::string_view city) {
    Stamp mask;
    mask.draw(city);
    return saya::jmn::ImageSource::generated(Stamp::w, Stamp::h,
        [mask = std::move(mask)](unsigned w, unsigned h) { return mask.raster(w,h); });
}
} // namespace skyline_detail

inline saya::jmn::ImageSource skyline(std::string_view code) {
    using skyline_detail::stamp;
    static const auto hk = stamp("HK"), jp = stamp("JP"), sg = stamp("SG"),
                      us = stamp("US"), kr = stamp("KR"), tw = stamp("TW");
    if (code == "HK") return hk;
    if (code == "JP") return jp;
    if (code == "SG") return sg;
    if (code == "US") return us;
    if (code == "KR") return kr;
    if (code == "TW") return tw;
    return {};
}
} // namespace fc
