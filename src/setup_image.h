#pragma once

#include "update_detail.h"
#include <cstring>

namespace fc::setup_detail {
using Bytes = std::string_view;

// All fields below are little-endian (Windows x64). Read unaligned data as
// bytes. The caller bounds the entire enclosing record before reading it.
template<class T> inline T field(Bytes data, std::size_t offset) {
    T value;
    std::memcpy(&value, data.data() + offset, sizeof value);
    return value;
}

// The Inno loader has one RT_VERSION / 1 / language resource. No loading of
// executable code or writing downloaded bytes to disk during inspection.
inline Bytes version_resource(Bytes resources, std::uint32_t rva) {
    std::size_t offset = 0;
    for (unsigned level = 0; level < 3; ++level) {
        if (offset > resources.size() || resources.size() - offset < 16) return {};
        const auto dir = resources.substr(offset);
        const auto named = field<std::uint16_t>(dir, 12);
        const auto count = field<std::uint16_t>(dir, 14);
        if (16u + 8u * (named + count) > dir.size() || (level && (named || count != 1))) return {};
        auto entry = dir.substr(16 + 8u * named, 8u * count);
        if (level == 0)
            while (!entry.empty() && field<std::uint32_t>(entry, 0) != 16) entry.remove_prefix(8);
        if (entry.empty() || (level == 1 && field<std::uint32_t>(entry, 0) != 1)) return {};
        const auto child = field<std::uint32_t>(entry, 4);
        if (bool(child & 0x80000000u) != (level < 2)) return {};
        offset = child & 0x7fffffffu;
    }
    if (offset > resources.size() || resources.size() - offset < 16) return {};
    const auto start = field<std::uint32_t>(resources, offset);
    const auto size = field<std::uint32_t>(resources, offset + 4);
    if (start < rva || start - rva > resources.size() || size > resources.size() - (start - rva)) return {};
    return resources.substr(start - rva, size);
}

// Inno pads its UTF-16 version strings with spaces. Require the complete
// expected value in its own length-delimited String record.
inline bool matches(Bytes resource, std::u16string_view key, Bytes value) {
    const auto pos = resource.find(Bytes(reinterpret_cast<const char*>(key.data()), 2 * key.size()));
    if (pos == Bytes::npos || pos < 6 || (pos - 6) % 4) return false;
    const auto record = resource.substr(pos - 6);
    const auto length = field<std::uint16_t>(record, 0);
    const auto words = field<std::uint16_t>(record, 2);
    const auto start = (6 + 2 * (key.size() + 1) + 3) & ~std::size_t(3);
    if (length > record.size() || field<std::uint16_t>(record, 4) != 1 ||
        words <= value.size() || start + 2 * words != length ||
        field<char16_t>(record, 6 + 2 * key.size()) || field<char16_t>(record, length - 2)) return false;
    for (std::size_t i = 0; i + 1 < words; ++i)
        if (field<char16_t>(record, start + 2 * i) != (i < value.size() ? value[i] : ' ')) return false;
    return true;
}
} // namespace fc::setup_detail

namespace fc {
// A GitHub digest binds the file to the release metadata. The following
// additional format checks catch a renamed desktop binary or a mis-tagged
// setup. They do not authenticate the publisher.
inline core::update::Status validate_setup_image(std::string_view bytes, std::string_view tag) {
    using namespace setup_detail;
    using namespace core::update;
    if (auto status = validate_desktop_image(bytes); !status.ok()) return status;
    if (!valid_version(tag)) return {Error::invalid_release};

    // validate_desktop_image checked the PE32+ headers, section table, raw
    // section bounds and order. Inno stores resources in the last section.
    const auto pe = bytes.substr(field<std::uint32_t>(bytes, 60));
    const auto section = pe.substr(24 + 240 + 40u * (field<std::uint16_t>(pe, 6) - 1), 40);
    const auto rva = field<std::uint32_t>(pe, 24 + 128); // IMAGE_DIRECTORY_ENTRY_RESOURCE
    const auto size = field<std::uint32_t>(pe, 24 + 132);
    const auto raw = field<std::uint32_t>(section, 20);
    const auto extent = field<std::uint32_t>(section, 16);
    if (!size || !rva || rva != field<std::uint32_t>(section, 12) || size > extent ||
        bytes.substr(raw + extent).find("Inno Setup Setup Data (") == bytes.npos) return {Error::invalid_image};
    const auto info = version_resource(bytes.substr(raw, size), rva);
    if (info.size() < 92 || field<std::uint16_t>(info, 0) != info.size() ||
        field<std::uint32_t>(info, 40) != 0xfeef04bdu) return {Error::invalid_image};
    const auto version = std::to_string(field<std::uint16_t>(info, 50)) + "." +
                         std::to_string(field<std::uint16_t>(info, 48)) + "." +
                         std::to_string(field<std::uint16_t>(info, 54));
    if (version != tag.substr(1) || field<std::uint16_t>(info, 52) != 0 ||
        !matches(info, u"ProductName", "daffy-loong") || !matches(info, u"ProductVersion", version) ||
        !matches(info, u"FileDescription", "daffy-loong " + version + " Setup")) return {Error::invalid_image};
    return {};
}
} // namespace fc
