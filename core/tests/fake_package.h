#pragma once

#include <fc/core_update.h>
#include <cstdint>
#include <string>
#include <string_view>

namespace fc::core::update::test {

inline void put16(std::string& bytes, std::size_t at, std::uint16_t value) {
    bytes.at(at) = static_cast<char>(value & 0xffu);
    bytes.at(at + 1) = static_cast<char>(value >> 8);
}

inline void put32(std::string& bytes, std::size_t at, std::uint32_t value) {
    put16(bytes, at, static_cast<std::uint16_t>(value));
    put16(bytes, at + 2, static_cast<std::uint16_t>(value >> 16));
}

// Static fixture only. The single section contains zero bytes, no program.
inline std::string fake_pe(Architecture arch) {
    std::string bytes(1024, '\0');
    constexpr std::size_t pe = 128, opt = pe + 24, section = opt + 240;
    bytes.replace(0, 2, "MZ");
    put32(bytes, 60, pe);
    bytes.replace(pe, 2, "PE");
    put16(bytes, pe + 4, arch == Architecture::amd64 ? 0x8664 : 0xaa64);
    put16(bytes, pe + 6, 1);
    put16(bytes, pe + 20, 240);
    put16(bytes, pe + 22, 0x22);
    put16(bytes, opt, 0x20b);
    put32(bytes, opt + 4, 512);
    put32(bytes, opt + 16, 4096);
    put32(bytes, opt + 20, 4096);
    put32(bytes, opt + 24, 0x40000000);
    put32(bytes, opt + 28, 1);
    put32(bytes, opt + 32, 4096);
    put32(bytes, opt + 36, 512);
    put16(bytes, opt + 40, 6);
    put16(bytes, opt + 48, 6);
    put32(bytes, opt + 56, 8192);
    put32(bytes, opt + 60, 512);
    put16(bytes, opt + 68, 3);
    put32(bytes, opt + 108, 16);
    bytes.replace(section, 5, ".text");
    put32(bytes, section + 8, 64);
    put32(bytes, section + 12, 4096);
    put32(bytes, section + 16, 512);
    put32(bytes, section + 20, 512);
    put32(bytes, section + 36, 0x60000020);
    return bytes;
}

// Keep all consumers of this fixture independent of the archive library.
inline std::uint32_t fixture_crc(std::string_view bytes) {
    std::uint32_t crc = 0xffffffffu;
    for (unsigned char byte : bytes) {
        crc ^= byte;
        for (unsigned i = 0; i < 8; ++i) crc = (crc >> 1) ^ ((crc & 1) ? 0xedb88320u : 0u);
    }
    return ~crc;
}

inline std::string fake_zip(std::string_view filename, std::string_view image) {
    const auto length = static_cast<std::uint16_t>(filename.size());
    const auto size = static_cast<std::uint32_t>(image.size());
    const auto crc = fixture_crc(image);
    std::string bytes(30, '\0');
    put32(bytes, 0, 0x04034b50);
    put16(bytes, 4, 20);
    put32(bytes, 14, crc);
    put32(bytes, 18, size);
    put32(bytes, 22, size);
    put16(bytes, 26, length);
    bytes.append(filename).append(image);
    const auto directory = bytes.size();
    bytes.resize(directory + 46);
    put32(bytes, directory, 0x02014b50);
    put16(bytes, directory + 4, 0x031e);
    put16(bytes, directory + 6, 20);
    put32(bytes, directory + 16, crc);
    put32(bytes, directory + 20, size);
    put32(bytes, directory + 24, size);
    put16(bytes, directory + 28, length);
    put32(bytes, directory + 38, 0x81ed0000u);
    bytes.append(filename);
    const auto end = bytes.size();
    bytes.resize(end + 22);
    put32(bytes, end, 0x06054b50);
    put16(bytes, end + 8, 1);
    put16(bytes, end + 10, 1);
    put32(bytes, end + 12, static_cast<std::uint32_t>(end - directory));
    put32(bytes, end + 16, static_cast<std::uint32_t>(directory));
    return bytes;
}

} // namespace fc::core::update::test
