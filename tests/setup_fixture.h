#pragma once
#include "fake_package.h"

namespace fc::core::update::test {
inline std::string desktop_fixture(Architecture arch = Architecture::amd64) {
    auto bytes = test::fake_pe(arch);
    put16(bytes, 128 + 24 + 68, 2);
    return bytes;
}

// Synthetic version resource, no executable code or installable payload.
inline std::string setup_fixture(Architecture arch = Architecture::amd64) {
    auto bytes = desktop_fixture(arch);
    constexpr std::size_t pe = 128, opt = pe + 24, section = opt + 240 + 40, raw = 1024;
    bytes.resize(2048, '\0');
    put16(bytes, pe + 6, 2);
    put32(bytes, opt + 56, 12288);
    put32(bytes, opt + 128, 8192);
    put32(bytes, opt + 132, 1024);
    bytes.replace(section, 5, ".rsrc");
    put32(bytes, section + 8, 1024);
    put32(bytes, section + 12, 8192);
    put32(bytes, section + 16, 1024);
    put32(bytes, section + 20, raw);
    put32(bytes, section + 36, 0x40000040);
    for (unsigned i = 0; i < 3; ++i) {
        const auto directory = raw + 24 * i;
        put16(bytes, directory + 14, 1);
        put32(bytes, directory + 16, i == 0 ? 16 : i == 1 ? 1 : 1033);
        put32(bytes, directory + 20, i == 2 ? 72 : 0x80000000u + 24 * (i + 1));
    }
    put32(bytes, raw + 72, 8192 + 96);
    constexpr auto info = raw + 96;
    put32(bytes, info + 40, 0xfeef04bd);
    put32(bytes, info + 48, 0x1000a); // 1.10.0.0
    std::size_t cursor = info + 92;
    auto record = [&](std::u16string_view key, std::u16string_view value) {
        const auto start = cursor;
        put16(bytes, start + 2, static_cast<std::uint16_t>(value.size() + 1));
        put16(bytes, start + 4, 1);
        cursor += 6;
        for (auto c : key) { put16(bytes, cursor, c); cursor += 2; }
        cursor = (cursor + 5) & ~std::size_t(3);
        for (auto c : value) { put16(bytes, cursor, c); cursor += 2; }
        cursor += 2;
        put16(bytes, start, static_cast<std::uint16_t>(cursor - start));
        cursor = (cursor + 3) & ~std::size_t(3);
    };
    record(u"FileDescription", u"daffy-loong 1.10.0 Setup  ");
    record(u"ProductName", u"daffy-loong ");
    record(u"ProductVersion", u"1.10.0");
    put16(bytes, info, static_cast<std::uint16_t>(cursor - info));
    put32(bytes, raw + 76, static_cast<std::uint32_t>(cursor - info));
    bytes.append("Inno Setup Setup Data (7.1.1)");
    bytes.resize(2112, '\0');
    return bytes;
}
} // namespace fc::core::update::test
