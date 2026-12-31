#include "../src/update_detail.h"
#include "fake_package.h"

#include <iostream>

namespace {
using namespace fc::core::update;
using namespace fc::core::update::test;
using View = std::string_view;
constexpr auto amd64 = Architecture::amd64;
constexpr auto arm64 = Architecture::arm64;
constexpr View name = "mihomo-windows-amd64-v1.exe";
constexpr View old_name = "mihomo-windows-amd64-compatible.exe";
constexpr View arm_name = "mihomo-windows-arm64.exe";
constexpr std::size_t payload = 30 + name.size();
const auto image = fake_pe(amd64);
int checks = 0;
#define CHECK(expr) do { ++checks; if (!(expr)) throw __LINE__; } while (false)

void bad(View bytes) {
    const auto result = extract_image(bytes, name, amd64);
    CHECK(!result.ok() && result.value.empty());
}

// A raw DEFLATE stream with a single final stored block, independent of zlib.
std::string raw_stream() {
    std::string data(5, '\0');
    data[0] = 1;
    put16(data, 1, static_cast<std::uint16_t>(image.size()));
    put16(data, 3, static_cast<std::uint16_t>(~image.size()));
    return data + image;
}

std::string deflated(View compressed, View local_extra = {}, View central_extra = {}) {
    auto bytes = fake_zip(name, image);
    bytes.replace(payload, image.size(), compressed);
    bytes.insert(payload, local_extra);
    const auto directory = payload + local_extra.size() + compressed.size();
    bytes.insert(directory + 46 + name.size(), central_extra);
    const auto end = bytes.size() - 22;
    for (const auto at : {std::size_t{0}, directory + 2}) {
        put16(bytes, at + 6, 2);
        put16(bytes, at + 8, 8);
        put32(bytes, at + 18, static_cast<std::uint32_t>(compressed.size()));
    }
    put16(bytes, 28, static_cast<std::uint16_t>(local_extra.size()));
    put16(bytes, directory + 30, static_cast<std::uint16_t>(central_extra.size()));
    put32(bytes, end + 12, static_cast<std::uint32_t>(end - directory));
    put32(bytes, end + 16, static_cast<std::uint32_t>(directory));
    return bytes;
}

void names() {
    for (const auto filename : {name, old_name}) {
        const auto result = extract_image(fake_zip(filename, image), filename, amd64);
        CHECK(result.ok() && result.value == image);
    }
    const auto arm = fake_pe(arm64);
    const auto native = extract_image(fake_zip(arm_name, arm), arm_name, arm64);
    CHECK(native.ok() && native.value == arm);
    const auto wrong = extract_image(fake_zip(name, arm), name, amd64);
    CHECK(wrong.status.error == Error::wrong_architecture && wrong.value.empty());
    CHECK(!extract_image(fake_zip(name, arm), name, arm64).ok());
    bad(fake_zip(old_name, image)); // A valid name cannot substitute for the selected release.
    for (const std::string filename : {"", "mihomo.exe", "../mihomo-windows-amd64-v1.exe",
                                       "dir\\mihomo-windows-amd64-v1.exe", "C:\\mihomo.exe",
                                       "mihomo-windows-amd64-v1.exe:hidden", "mihomo-windows-amd64-v1.exe.",
                                       "mihomo-windows-amd64.exe", "MIHOMO-WINDOWS-AMD64-V1.EXE"}) {
        const auto bytes = fake_zip(filename, image);
        bad(bytes);
        CHECK(!extract_image(bytes, filename, amd64).ok());
    }
    const auto embedded = std::string(name) + '\0' + ".exe";
    bad(fake_zip(embedded, image));
    CHECK(!extract_image(fake_zip(embedded, image), embedded, amd64).ok());
}

void archive_layout() {
    const auto zip = fake_zip(name, image);
    const auto directory = payload + image.size();
    const auto end = zip.size() - 22;
    for (std::size_t i = 0; i < zip.size(); ++i) bad(View(zip).substr(0, i));
    bad("prefix" + zip);
    bad(zip + "trailer");
    bad(zip + zip);
    // One EOCD entry claimed but two records physically present.
    auto duplicate = zip;
    duplicate.insert(end, zip.substr(directory, end - directory));
    put32(duplicate, duplicate.size() - 10, static_cast<std::uint32_t>(2 * (end - directory)));
    bad(duplicate);
    auto mutate = [&](auto change) {
        auto bytes = zip;
        change(bytes);
        bad(bytes);
    };
    mutate([](auto& b) { b[0] = 0; });
    mutate([&](auto& b) { b[directory] = 0; });
    mutate([&](auto& b) { b[end] = 0; });
    mutate([](auto& b) { b[30] = '.'; });
    mutate([&](auto& b) { b[directory + 46] = '.'; });
    mutate([&](auto& b) { b[directory - 1] ^= 1; }); // CRC mismatch with intact PE headers.
    mutate([](auto& b) { b[14] ^= 1; });
    mutate([](auto& b) { put16(b, 28, 65535); });
    mutate([&](auto& b) { put16(b, directory + 30, 65535); });
    mutate([&](auto& b) { put16(b, directory + 32, 1); });
    mutate([&](auto& b) { put16(b, directory + 34, 1); });
    mutate([&](auto& b) { put32(b, directory + 42, 1); });
    mutate([&](auto& b) { put16(b, end + 4, 1); });
    mutate([&](auto& b) { put16(b, end + 10, 2); });
    mutate([&](auto& b) { put32(b, end + 16, 0xffffffffu); });
    mutate([&](auto& b) { put32(b, end + 12, 0xffffffffu); });
    mutate([&](auto& b) { put16(b, end + 20, 1); });
    for (const auto attr : {0x10u, 0x400u, 0xa1ff0000u, 0x41ed0000u})
        mutate([&](auto& b) { put32(b, directory + 38, attr); });
    for (const auto flags : {1, 8, 0x40, 0x2000}) {
        mutate([&](auto& b) {
            put16(b, 6, static_cast<std::uint16_t>(flags));
            put16(b, directory + 8, static_cast<std::uint16_t>(flags));
        });
    }
    mutate([&](auto& b) { put16(b, 8, 99); put16(b, directory + 10, 99); });
    mutate([&](auto& b) { put32(b, 22, 42); put32(b, directory + 24, 42); });
}

void streams() {
    auto stream = raw_stream();
    const auto valid = deflated(stream);
    CHECK(extract_image(valid, name, amd64).value == image);
    using namespace std::string_literals;
    const auto time = "UT\x09\0\x03\0\0\0\0\0\0\0\0"s;
    const auto short_time = "UT\x05\0\x03\0\0\0\0"s;
    const auto owner = "ux\x0b\0\x01\x04\0\0\0\0\x04\0\0\0\0"s;
    CHECK(extract_image(deflated(stream, time + owner, short_time + owner), name, amd64).value == image);
    bad(deflated(stream, time + time));
    bad(deflated(stream, {}, owner + owner));
    bad(deflated(stream, "up\x01\0x"s)); // Alternate Unicode name.
    bad(deflated(stream, "\x01\0\0\0"s)); // ZIP64.
    bad(deflated(stream, "UT\xff\xff"s));
    bad(deflated(stream, {}, "ux\x05\0\x01\xff\0\0\0"s));
    bad(deflated(stream + "trailer"));
    bad(deflated(stream + stream));
    bad(deflated(View(stream).substr(0, stream.size() - 1)));
    auto declared = [&](std::uint32_t size) {
        auto bytes = valid;
        put32(bytes, 22, size);
        put32(bytes, payload + stream.size() + 24, size);
        return extract_image(bytes, name, amd64);
    };
    CHECK(declared(1023).status.error == Error::invalid_archive);
    CHECK(declared(1025).status.error == Error::invalid_archive);
    CHECK(declared(1024 * 1024).status.error == Error::too_large);
    CHECK(declared(0xffffffffu).status.error == Error::too_large);
    stream[0] = 7; // Reserved block type.
    bad(deflated(stream));
}

void headers() {
    CHECK(validate_image(image, amd64).ok());
    CHECK(validate_image(image, arm64).error == Error::wrong_architecture);
    CHECK(!validate_image(image, static_cast<Architecture>(9)).ok());
    for (std::size_t i = 0; i < image.size(); ++i)
        CHECK(!validate_image(View(image).substr(0, i), amd64).ok());
    constexpr std::size_t pe = 128, opt = pe + 24, section = opt + 240;
    auto reject = [&](auto change) {
        auto bytes = image;
        change(bytes);
        CHECK(!validate_image(bytes, amd64).ok());
        bad(fake_zip(name, bytes));
    };
    reject([](auto& b) { b[0] = 'Z'; });
    reject([](auto& b) { put32(b, 60, 0xffffffffu); });
    reject([](auto& b) { b[pe + 2] = 'X'; });
    reject([](auto& b) { put16(b, pe + 4, 0x14c); });
    reject([](auto& b) { put16(b, pe + 6, 97); });
    reject([](auto& b) { put16(b, pe + 20, 224); });
    reject([](auto& b) { put16(b, pe + 22, 0x2002); });
    reject([](auto& b) { put16(b, opt, 0x10b); });
    reject([](auto& b) { put32(b, opt + 16, 4096 + 100); });
    reject([](auto& b) { put32(b, opt + 36, 0); });
    reject([](auto& b) { put32(b, opt + 56, 4096); });
    reject([](auto& b) { put32(b, opt + 60, 0); });
    reject([](auto& b) { put16(b, opt + 68, 1); });
    reject([](auto& b) { put32(b, section + 12, 0xfffff000u); });
    reject([](auto& b) { put32(b, section + 16, 0xfffffe00u); });
    reject([](auto& b) { put32(b, section + 20, 0); });
    reject([](auto& b) { put32(b, section + 36, 0x40000020); });
    reject([](auto& b) {
        put16(b, pe + 6, 2);
        b.replace(section + 40, 40, b.substr(section, 40));
    });
}

} // namespace

int main() {
    try {
        CHECK(fixture_crc("123456789") == 0xcbf43926u);
        names();
        archive_layout();
        streams();
        headers();
        std::cout << checks << " offline archive checks passed\n";
        return 0;
    } catch (int line) {
        std::cerr << "Archive check failed on line " << line << '\n';
        return 1;
    }
}
