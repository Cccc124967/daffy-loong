#include "update_detail.h"

#include <zlib.h>

#include <algorithm>
#include <bit>
#include <new>
#include <utility>

namespace fc::core::update {
namespace {

using View = std::string_view;

// Read little-endian fields only after bounding their complete record. Neither
// format requires native structure packing, alignment or a Windows loader.
std::uint16_t u16(View data, std::size_t at) {
    const auto low = static_cast<unsigned char>(data[at]);
    const auto high = static_cast<unsigned char>(data[at + 1]);
    return static_cast<std::uint16_t>(low | (high << 8));
}

std::uint32_t u32(View data, std::size_t at) {
    return u16(data, at) | (std::uint32_t{u16(data, at + 2)} << 16);
}

bool official_name(View filename, Architecture arch) {
    // The upstream workflow versions the archive, never the member name.
    if (arch == Architecture::arm64) return filename == "mihomo-windows-arm64.exe";
    return arch == Architecture::amd64 &&
           (filename == "mihomo-windows-amd64-v1.exe" || filename == "mihomo-windows-amd64-compatible.exe");
}

// Info-ZIP on the upstream Linux builder emits timestamps and Unix UID/GID.
// Reject other metadata, including ZIP64, encryption and alternate path names.
bool safe_extra(View extra) {
    bool timestamp = false, owner = false;
    while (!extra.empty()) {
        if (extra.size() < 4) return false;
        const auto tag = u16(extra, 0);
        const auto length = u16(extra, 2);
        extra.remove_prefix(4);
        if (length > extra.size()) return false;
        if (tag == 0x5455 && !timestamp) {
            if (length != 5 && length != 9 && length != 13) return false;
            timestamp = true;
        } else if (tag == 0x7875 && !owner) {
            if (length < 5 || length > 19 || extra[0] != 1) return false;
            const auto uid = static_cast<unsigned char>(extra[1]);
            if (!uid || uid > 8 || length < 4 + uid) return false;
            const auto gid = static_cast<unsigned char>(extra[2 + uid]);
            if (!gid || gid > 8 || length != 3 + uid + gid) return false;
            owner = true;
        } else return false;
        extra.remove_prefix(length);
    }
    return true;
}

struct Member {
    View bytes;
    std::uint32_t size = 0;
    std::uint32_t crc = 0;
    bool deflated = false;
};

Result<Member> member(View zip, View filename) {
    // The accepted layout is exactly local header + data + one central record
    // + EOCD. No prefix, gap, data descriptor, second disk, comment or trailer.
    if (zip.size() > max_archive) return {{Error::too_large}};
    if (zip.size() < 30 + 46 + 22) return {{Error::invalid_archive}};
    const auto end = zip.size() - 22;
    const auto eocd = zip.substr(end);
    if (u32(eocd, 0) != 0x06054b50 || u32(eocd, 4) != 0 ||
        u16(eocd, 8) != 1 || u16(eocd, 10) != 1 || u16(eocd, 20) != 0)
        return {{Error::invalid_archive}};
    const auto offset = u32(eocd, 16);
    if (offset < 30 || offset > end || end - offset < 46 || u32(eocd, 12) != end - offset)
        return {{Error::invalid_archive}};
    const auto central = zip.substr(offset, end - offset);
    const auto local = zip.substr(0, offset);
    if (u32(central, 0) != 0x02014b50 || u32(local, 0) != 0x04034b50 ||
        u32(central, 42) != 0 || u16(central, 32) || u16(central, 34) ||
        local.substr(4, 24) != central.substr(6, 24)) return {{Error::invalid_archive}};

    // Exact byte equality with a fixed ASCII basename is stronger than
    // normalizing attacker-controlled paths. No entry name reaches a file API.
    const auto local_extra = u16(local, 28);
    const auto data = 30 + filename.size() + local_extra;
    if (u16(central, 28) != filename.size() || central.size() != 46 + filename.size() + u16(central, 30) ||
        data > local.size() || local.substr(30, filename.size()) != filename ||
        central.substr(46, filename.size()) != filename ||
        !safe_extra(local.substr(30 + filename.size(), local_extra)) ||
        !safe_extra(central.substr(46 + filename.size()))) return {{Error::invalid_archive}};

    const auto attributes = u32(central, 38);
    const auto unix_type = (attributes >> 16) & 0xf000u;
    if ((unix_type && unix_type != 0x8000u) || (attributes & 0x0418u))
        return {{Error::invalid_archive}}; // link, directory, volume label or reparse point
    const auto flags = u16(local, 6);
    const auto method = u16(local, 8);
    const auto version = u16(local, 4);
    // UTF-8 and the two compression-level bits for raw DEFLATE are harmless.
    if ((method != 0 && method != 8) || (version != 20 && !(method == 0 && version == 10)) ||
        (flags & ~(method == 8 ? 0x0806u : 0x0800u))) return {{Error::invalid_archive}};
    const auto packed = u32(local, 18);
    const auto unpacked = u32(local, 22);
    if (!packed || !unpacked || packed != local.size() - data || (!method && packed != unpacked))
        return {{Error::invalid_archive}};
    if (unpacked > max_image || unpacked > std::uint64_t{packed} * 128)
        return {{Error::too_large}};
    return {{}, {local.substr(data), unpacked, u32(local, 14), method == 8}};
}

Status unpack(const Member& file, std::string& image) {
    if (!file.deflated) {
        image.assign(file.bytes);
        return {};
    }
    // One extra byte distinguishes exact output from an overrun without
    // ever growing the buffer based on a decoder request.
    image.resize(static_cast<std::size_t>(file.size) + 1);
    z_stream stream{};
    stream.next_in = reinterpret_cast<Bytef*>(const_cast<char*>(file.bytes.data()));
    stream.avail_in = static_cast<uInt>(file.bytes.size());
    stream.next_out = reinterpret_cast<Bytef*>(image.data());
    stream.avail_out = static_cast<uInt>(image.size());
    if (inflateInit2(&stream, -MAX_WBITS) != Z_OK) return {Error::internal};
    const int status = inflate(&stream, Z_FINISH);
    const bool complete = status == Z_STREAM_END && !stream.avail_in && stream.total_out == file.size;
    const int ended = inflateEnd(&stream);
    if (status == Z_MEM_ERROR || ended != Z_OK) return {Error::internal};
    if (!complete) return {Error::invalid_archive};
    image.resize(file.size);
    return {};
}

} // namespace

static Status validate_pe(std::string_view image, Architecture arch, std::uint16_t subsystem) {
    if (image.size() > max_image) return {Error::too_large};
    if (image.size() < 64 || !image.starts_with("MZ")) return {Error::invalid_image};
    const auto offset = u32(image, 60);
    if (offset < 64 || offset > image.size() - 24) return {Error::invalid_image};
    const auto pe = image.substr(offset);
    if (u32(pe, 0) != 0x00004550) return {Error::invalid_image};
    const auto machine = u16(pe, 4);
    if (!((arch == Architecture::amd64 && machine == 0x8664) ||
          (arch == Architecture::arm64 && machine == 0xaa64))) return {Error::wrong_architecture};
    const auto count = u16(pe, 6);
    const auto flags = u16(pe, 22);
    constexpr std::size_t optional = 240; // PE32+ with 16 data directories
    const auto table_end = 24 + optional + 40u * count;
    if (!count || count > 96 || !(flags & 0x0002) || (flags & 0x3100) ||
        u16(pe, 20) != optional || table_end > pe.size()) return {Error::invalid_image};
    const auto opt = pe.substr(24, optional);
    const auto entry = u32(opt, 16);
    const auto page = u32(opt, 32);
    const auto alignment = u32(opt, 36);
    const auto mapped = u32(opt, 56);
    const auto headers = u32(opt, 60);
    if (u16(opt, 0) != 0x20b || u16(opt, 68) != subsystem || u32(opt, 108) != 16 ||
        !std::has_single_bit(alignment) || alignment < 512 || alignment > 65536 ||
        !std::has_single_bit(page) || page < alignment ||
        !mapped || mapped % page || headers < offset + table_end || headers > image.size() ||
        headers % alignment || entry < headers || entry >= mapped) return {Error::invalid_image};

    // Supported linkers lay out sections monotonically. Check both address spaces
    // in widened arithmetic and require a file-backed executable entry point.
    std::uint64_t raw_end = headers, virtual_end = headers;
    bool executable = false;
    for (unsigned i = 0; i < count; ++i) {
        const auto section = pe.substr(24 + optional + i * 40, 40);
        const auto virtual_size = u32(section, 8);
        const auto start = u32(section, 12);
        const auto size = u32(section, 16);
        const auto raw = u32(section, 20);
        if (start % page || start < virtual_end || (!virtual_size && !size)) return {Error::invalid_image};
        virtual_end = std::uint64_t{start} + std::max(virtual_size, size);
        if (virtual_end > mapped) return {Error::invalid_image};
        if (!size) continue;
        if (raw % alignment || raw < raw_end || size % alignment) return {Error::invalid_image};
        raw_end = std::uint64_t{raw} + size;
        if (raw_end > image.size()) return {Error::invalid_image};
        if (entry >= start && entry - start < std::min(virtual_size, size) &&
            (u32(section, 36) & 0x20000020u) == 0x20000020u) executable = true;
    }
    return executable ? Status{} : Status{Error::invalid_image};
}

Status validate_image(std::string_view image, Architecture arch) {
    return validate_pe(image, arch, 3); // IMAGE_SUBSYSTEM_WINDOWS_CUI
}

Status validate_desktop_image(std::string_view image) {
    return validate_pe(image, Architecture::amd64, 2); // IMAGE_SUBSYSTEM_WINDOWS_GUI
}

Result<std::string> extract_image(std::string_view zip, std::string_view expected_filename, Architecture arch) {
    if (!official_name(expected_filename, arch)) return {{Error::invalid_archive}};
    const auto file = member(zip, expected_filename);
    if (!file.ok()) return {file.status};
    try {
        std::string image;
        if (auto status = unpack(file.value, image); !status.ok()) return {status};
        const auto crc = crc32(0, reinterpret_cast<const Bytef*>(image.data()), static_cast<uInt>(image.size()));
        if (crc != file.value.crc) return {{Error::invalid_archive}};
        if (auto status = validate_image(image, arch); !status.ok()) return {status};
        return {{}, std::move(image)};
    } catch (const std::bad_alloc&) {
        return {{Error::internal}};
    }
}

} // namespace fc::core::update
