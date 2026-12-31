#include "artwork.h"
#include "landscape_clock.h"

#ifdef __APPLE__
#include <CoreFoundation/CoreFoundation.h>
#include <CoreGraphics/CoreGraphics.h>
#include <ImageIO/ImageIO.h>
#include <memory>
#include <type_traits>
#else
#include <windows.h>
#include <wincodec.h>
#include <wrl/client.h>
#endif
#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <list>
#include <span>
#include <stdexcept>
#include <utility>
#include <vector>

namespace fc {
namespace {
using saya::jmn::ImageSource;
constexpr int first_scene = 200;
constexpr int original_scene = 27; // JP night, shared with the theme preview.

#ifdef _WIN32
using Microsoft::WRL::ComPtr;

void check(HRESULT result) {
    if (FAILED(result)) throw std::runtime_error("Cannot decode embedded PNG");
}

struct Apartment {
    HRESULT result = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    ~Apartment() { if (SUCCEEDED(result)) CoUninitialize(); }
};
#endif

// flag-icons 7.9.0, https://github.com/lipis/flag-icons (MIT, resource 104).
constexpr std::string_view flag_codes[] = {
#include "../assets/flag_codes.inc"
};
static_assert(std::ranges::is_sorted(flag_codes));

size_t flag_index(std::string_view code) {
    if (code.size() != 2) return std::size(flag_codes);
    auto upper = [](char c) { return c >= 'a' && c <= 'z' ? char(c - 'a' + 'A') : c; };
    const char pair[] = {upper(code[0]), upper(code[1])};
    code = std::string_view(pair, 2);
    if (code == "UK") code = "GB";
    auto match = std::ranges::lower_bound(flag_codes, code);
    return match != std::end(flag_codes) && *match == code ? size_t(match - flag_codes) : std::size(flag_codes);
}

#ifdef __APPLE__
template<class T>
auto checked_resource(T resource) {
    if (!resource) throw std::runtime_error("Missing or unreadable PNG in the application bundle");
    return std::unique_ptr<std::remove_pointer_t<T>, decltype(&CFRelease)>(resource, &CFRelease);
}

void read_png(int id, auto consume) {
    // Use the same indices as resources.rc and the shared destination clock.
    // Resolve in the application bundle, independent of the launch directory.
    auto bundle = CFBundleGetMainBundle();
    if (!bundle) throw std::runtime_error("Missing application bundle");
    CFStringRef name = nullptr;
    std::string directory = "assets";
    if (id == 101) name = CFSTR("glyphs");
    else if (id == 103) name = CFSTR("flags");
    else {
        const int key = id - first_scene;
        if (key < 0 || key >= 2 * int(std::size(scenery::locations)))
            throw std::runtime_error("Unknown artwork index");
        directory += "/landscapes/";
        directory += scenery::locations[key / 2].code;
        name = key % 2 ? CFSTR("night") : CFSTR("day");
    }
    auto folder = checked_resource(CFStringCreateWithCString(nullptr, directory.c_str(), kCFStringEncodingUTF8));
    auto url = checked_resource(CFBundleCopyResourceURL(bundle, name, CFSTR("png"), folder.get()));
    auto source = checked_resource(CGImageSourceCreateWithURL(url.get(), nullptr));
    auto image = checked_resource(CGImageSourceCreateImageAtIndex(source.get(), 0, nullptr));
    const auto width = CGImageGetWidth(image.get()), height = CGImageGetHeight(image.get());
    if (!width || !height || width > (32u * 1024u * 1024u) / height)
        throw std::runtime_error("Invalid artwork dimensions");
    std::vector<std::uint8_t> pixels(width * height * 4);
    auto color_space = checked_resource(CGColorSpaceCreateWithName(kCGColorSpaceSRGB));
    constexpr auto format = CGBitmapInfo(kCGImageAlphaPremultipliedLast) | CGBitmapInfo(kCGBitmapByteOrder32Big);
    auto context = checked_resource(CGBitmapContextCreate(pixels.data(), width, height, 8, width * 4,
                                                          color_space.get(), format));
    // Default bitmap coordinates give JMN top-row-first, premultiplied RGBA8.
    CGContextSetBlendMode(context.get(), kCGBlendModeCopy);
    CGContextDrawImage(context.get(), CGRectMake(0, 0, CGFloat(width), CGFloat(height)), image.get());
    consume(std::uint32_t(width), std::uint32_t(height), std::span<const std::uint8_t>(pixels));
}
#else
void read_png(int id, auto consume) {
    Apartment apartment;
    ComPtr<IWICImagingFactory> factory;
    check(CoCreateInstance(CLSID_WICImagingFactory, nullptr, CLSCTX_INPROC_SERVER,
                           IID_PPV_ARGS(&factory)));
    auto resource = FindResourceW(nullptr, MAKEINTRESOURCEW(id), MAKEINTRESOURCEW(10));
    auto data = static_cast<BYTE*>(LockResource(LoadResource(nullptr, resource)));
    if (!data) throw std::runtime_error("Missing image resource");
    ComPtr<IWICStream> stream;
    check(factory->CreateStream(&stream));
    check(stream->InitializeFromMemory(data, SizeofResource(nullptr, resource)));
    ComPtr<IWICBitmapDecoder> decoder;
    check(factory->CreateDecoderFromStream(stream.Get(), nullptr, WICDecodeMetadataCacheOnLoad, &decoder));
    ComPtr<IWICBitmapFrameDecode> frame;
    check(decoder->GetFrame(0, &frame));
    ComPtr<IWICBitmapSource> rgba;
    check(WICConvertBitmapSource(GUID_WICPixelFormat32bppPRGBA, frame.Get(), &rgba));
    UINT width, height;
    check(rgba->GetSize(&width, &height));
    std::vector<BYTE> pixels(width * height * 4);
    check(rgba->CopyPixels(nullptr, width * 4, UINT(pixels.size()), pixels.data()));
    consume(width, height, std::span<const BYTE>(pixels));
}
#endif

// Each tile owns its pixels. Filter at the actual display density, including fractional DPI.
template<std::uint32_t width, std::uint32_t height, std::uint32_t columns, size_t N>
void read_sheet(int id, std::array<ImageSource, N>& tiles) {
    static_assert(N % columns == 0);
    read_png(id, [&](std::uint32_t stride, std::uint32_t rows, auto pixels) {
        if (stride != columns * width || rows != N / columns * height)
            throw std::runtime_error("Bad embedded image sheet");
        for (size_t i = 0; i < N; ++i) {
            const auto offset = ((i / columns) * height * stride + (i % columns) * width) * 4;
            std::vector<std::uint8_t> tile(width * height * 4);
            for (std::uint32_t row = 0; row < height; ++row)
                std::memcpy(tile.data() + row * width * 4, pixels.data() + offset + row * stride * 4, width * 4);
            tiles[i] = ImageSource::generated(width, height, [tile = std::move(tile)](std::uint32_t w, std::uint32_t h) {
                std::vector<std::uint8_t> out(w * h * 4);
                constexpr std::uint32_t n = 6;
                for (std::uint32_t y = 0; y < h; ++y) for (std::uint32_t x = 0; x < w; ++x) {
                    unsigned sum[4]{};
                    for (std::uint32_t j = 0; j < n; ++j) for (std::uint32_t k = 0; k < n; ++k) {
                        auto tx = ((x * n + k) * width + width / 2) / (w * n);
                        auto ty = ((y * n + j) * height + height / 2) / (h * n);
                        for (int c = 0; c < 4; ++c) sum[c] += tile[(ty * width + tx) * 4 + c];
                    }
                    for (int c = 0; c < 4; ++c) out[(y * w + x) * 4 + c] = std::uint8_t(sum[c] / (n * n));
                }
                return out;
            });
        }
    });
}

struct Panorama {
    ImageSource landscape, sky;
};

Panorama panorama(std::uint32_t w, std::uint32_t h, std::span<const std::uint8_t> pixels) {
    // Keep the landmark and sun/moon in the 3:1 crop used by the destination card.
    const std::uint32_t banner = (std::min)(w, 3 * h);
    const std::uint32_t left = (std::min)(w - banner, std::uint32_t(0.60 * w) - banner / 2);
    // Fade into the panorama's original sky colour behind the node name.
    // Bake this once so software rendering doesn't need an extra layer per frame.
    std::vector<std::uint8_t> card(banner * h * 4);
    for (std::uint32_t y = 0; y < h; ++y) {
        const auto row = pixels.data() + y * w * 4;
        auto dst = card.data() + y * banner * 4;
        std::memcpy(dst, row + left * 4, banner * 4);
        for (std::uint32_t x = 0; x < banner * 0.65f; ++x) {
            const float t = std::clamp((float(x) / banner - 0.24f) / 0.41f, 0.f, 1.f);
            const float opacity = t * t * (3.f - 2.f * t);
            for (unsigned c = 0; c < 3; ++c) {
                auto& v = dst[4 * x + c];
                v = std::uint8_t(row[c] + (v - row[c]) * opacity + 0.5f);
            }
        }
    }
    return {ImageSource::rgba8(banner, h, card), ImageSource::rgba8(1, h, pixels, w * 4)};
}

struct Artwork {
    std::array<ImageSource, 40> icons;
    ImageSource landscape, thumbnail;
    Panorama original;

    Artwork() {
        read_sheet<96, 96, 8>(101, icons);
        read_png(first_scene + original_scene, [&](std::uint32_t w, std::uint32_t h, auto pixels) {
            landscape = ImageSource::rgba8(w, h, pixels);
            original = panorama(w, h, pixels);
            // Square detail of the main illustration, centred between the mountain and the moon.
            const std::uint32_t side = (std::min)(w, h);
            auto x = (std::min)(w - side, std::uint32_t(0.73 * w) - side / 2);
            thumbnail = ImageSource::rgba8(side, side, pixels.subspan(x * 4), w * 4);
        });
    }
};

const Artwork& artwork() {
    static const Artwork assets;
    return assets;
}

const Panorama& scene(int key) {
    if (key < 0 || key == original_scene || key >= 2 * int(std::size(scenery::locations))) return artwork().original;
    // Bindings run on the UI thread. Keep the two animation layers plus the
    // last two destinations hot without decoding every embedded PNG at launch.
    struct Cached { int key; Panorama image; };
    static std::list<Cached> recent;
    auto it = std::ranges::find(recent, key, &Cached::key);
    if (it != recent.end()) {
        recent.splice(recent.begin(), recent, it);
    } else {
        try {
            read_png(first_scene + key, [&](std::uint32_t w, std::uint32_t h, auto pixels) {
                recent.push_front({key, panorama(w, h, pixels)});
            });
            if (recent.size() > 4) recent.pop_back();
        } catch (const std::runtime_error&) {
            return artwork().original;
        }
    }
    return recent.front().image;
}
} // namespace

ImageSource icon(Glyph glyph) { return artwork().icons.at(static_cast<size_t>(glyph)); }
bool has_flag(std::string_view code) { return flag_index(code) < std::size(flag_codes); }

ImageSource flag(std::string_view code) {
    const auto index = flag_index(code);
    if (index == std::size(flag_codes)) return icon(Glyph::globe);
    // Decode the large sheet just once, when the first flag is requested.
    static const auto flags = [] {
        std::array<ImageSource, std::size(flag_codes)> images;
        read_sheet<96, 72, 16>(103, images);
        return images;
    }();
    return flags[index];
}

ImageSource landscape() { return artwork().landscape; }
ImageSource theme_landscape(bool dark) {
    // The daylight image immediately precedes the original JP night in the resource pair.
    return dark ? landscape() : scene(original_scene - 1).landscape;
}
int destination_key(int exit_index, std::time_t utc) {
    if (exit_index < 0 || size_t(exit_index) >= endpoints().size()) {
        static const Endpoint background{"", "", "JP", {}, 0};
        return landscape_key(background, utc);
    }
    return landscape_key(endpoints().at(exit_index), utc);
}
int ip_landscape(const std::string& code, const std::string& city, std::time_t utc) {
    return landscape_key(Endpoint{"", city, code, {}, 0}, utc);
}
ImageSource node_landscape(int key) { return scene(key).landscape; }
ImageSource node_sky(int key) { return scene(key).sky; }
ImageSource thumbnail() { return artwork().thumbnail; }
ImageSource sky() { return artwork().original.sky; }
} // namespace fc
