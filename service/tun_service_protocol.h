#pragma once

#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace fc::tun_service {

inline constexpr wchar_t service_name[] = L"FuckingClashTunService";
inline constexpr wchar_t service_title[] = L"daffy-loong TUN Service";
// v1 may only be polled for an idle migration. Never send it a launch body.
inline constexpr wchar_t legacy_pipe_name[] = L"\\\\.\\pipe\\FuckingClash.TunService.v1";
inline constexpr wchar_t pipe_name[] = L"\\\\.\\pipe\\FuckingClash.TunService.v2";
inline constexpr std::uint32_t frame_magic = 0x53544346u; // "FCTS"
inline constexpr std::uint16_t protocol_version = 2;
inline constexpr std::uint32_t max_payload = 12u * 1024u * 1024u;

enum class RequestKind : std::uint32_t { start = 1, stop = 2, poll = 3, working_set = 4, identity = 5 };

enum class Code : std::uint32_t {
    ok = 0,
    invalid_options,
    invalid_path,
    invalid_request,
    busy,
    not_running,
    launch_failed,
    job_failed,
    stdin_failed,
    timeout,
    process_failed,
    process_exited,
    stop_failed,
    access_denied,
    image_mismatch,
    controller_unavailable,
    config_mismatch,
    internal,
};

struct StatusWire {
    std::uint32_t code = 0;
    std::uint32_t native_code = 0;
    bool forced = false;
};

struct FrameHeader {
    std::uint32_t magic = frame_magic;
    std::uint16_t version = protocol_version;
    std::uint16_t reserved = 0;
    std::uint32_t kind = 0;
    std::uint32_t size = 0;
};

struct Writer {
    std::vector<std::uint8_t> bytes;
    void u8(std::uint8_t v) { bytes.push_back(v); }
    void u16(std::uint16_t v) {
        std::uint8_t b[2]{static_cast<std::uint8_t>(v), static_cast<std::uint8_t>(v >> 8)};
        bytes.insert(bytes.end(), b, b + 2);
    }
    void u32(std::uint32_t v) {
        for (int i = 0; i < 4; ++i) bytes.push_back(static_cast<std::uint8_t>(v >> (i * 8)));
    }
    void u64(std::uint64_t v) {
        for (int i = 0; i < 8; ++i) bytes.push_back(static_cast<std::uint8_t>(v >> (i * 8)));
    }
    void str(const std::string& v) {
        u32(static_cast<std::uint32_t>(v.size()));
        bytes.insert(bytes.end(), v.begin(), v.end());
    }
    void path(std::wstring_view value) {
        u32(static_cast<std::uint32_t>(value.size()));
        for (wchar_t c : value) u16(static_cast<std::uint16_t>(c));
    }
};

struct Reader {
    const std::uint8_t* data = nullptr;
    std::size_t size = 0;
    std::size_t offset = 0;
    bool ok = true;
    Reader() = default;
    Reader(const std::vector<std::uint8_t>& v) : data(v.data()), size(v.size()) {}
    bool need(std::size_t n) {
        if (!ok || n > size - offset) { ok = false; return false; }
        return true;
    }
    std::uint8_t u8() {
        if (!need(1)) return 0;
        return data[offset++];
    }
    std::uint16_t u16() {
        if (!need(2)) return 0;
        const auto v = static_cast<std::uint16_t>(data[offset]) |
                       static_cast<std::uint16_t>(data[offset + 1]) << 8;
        offset += 2;
        return static_cast<std::uint16_t>(v);
    }
    std::uint32_t u32() {
        if (!need(4)) return 0;
        std::uint32_t v = 0;
        for (int i = 0; i < 4; ++i) v |= static_cast<std::uint32_t>(data[offset + i]) << (i * 8);
        offset += 4;
        return v;
    }
    std::uint64_t u64() {
        if (!need(8)) return 0;
        std::uint64_t v = 0;
        for (int i = 0; i < 8; ++i) v |= static_cast<std::uint64_t>(data[offset + i]) << (i * 8);
        offset += 8;
        return v;
    }
    std::string str(std::size_t limit) {
        const auto n = u32();
        if (!need(n) || n > limit) { ok = false; return {}; }
        std::string v(reinterpret_cast<const char*>(data + offset), n);
        offset += n;
        return v;
    }
    std::wstring path() {
        const auto n = u32();
        if (!n || n >= 32767 || !need(n * 2)) { ok = false; return {}; }
        std::wstring value(n, L'\0');
        for (auto& c : value) {
            c = static_cast<wchar_t>(u16());
            if (!c) { ok = false; return {}; }
        }
        return value;
    }
    bool done() const { return ok && offset == size; }
};

inline StatusWire status_wire(std::uint32_t code, std::uint32_t native = 0, bool forced = false) {
    return {code, native, forced};
}

inline bool valid_sha256(std::string_view digest) {
    return digest.size() == 64 && digest.find_first_not_of("0123456789abcdef") == digest.npos;
}

// Only the service selects an executable. The client's copy of this identity
// in a start request is an assertion, never a privileged launch instruction.
struct ImageIdentity {
    std::wstring executable;
    std::string sha256;
    bool operator==(const ImageIdentity&) const = default;
};
struct IdentityReply {
    ImageIdentity image;
    std::uint32_t owner_pid = 0;
    bool temporary = false;
};

inline std::vector<std::uint8_t> encode(const IdentityReply& value) {
    Writer w;
    w.path(value.image.executable);
    w.str(value.image.sha256);
    w.u32(value.owner_pid);
    w.u8(value.temporary ? 1 : 0);
    return std::move(w.bytes);
}
inline bool decode(const std::vector<std::uint8_t>& bytes, IdentityReply& value) {
    Reader r(bytes);
    value.image.executable = r.path();
    value.image.sha256 = r.str(64);
    value.owner_pid = r.u32();
    const auto mode = r.u8();
    value.temporary = mode == 1;
    return r.done() && mode <= 1 &&
        (value.temporary ? value.image.sha256.empty() : valid_sha256(value.image.sha256));
}

struct StartRequest {
    ImageIdentity expected;
    std::uint32_t client_pid = 0;
    std::uint16_t port = 0;
    bool tun = false;
    std::string yaml, secret, tun_name;
};

inline std::vector<std::uint8_t> encode(const StartRequest& r) {
    Writer w;
    w.path(r.expected.executable);
    w.str(r.expected.sha256);
    w.u32(r.client_pid);
    w.u16(r.port);
    w.u8(r.tun ? 1 : 0);
    w.str(r.yaml);
    w.str(r.secret);
    w.str(r.tun_name);
    return std::move(w.bytes);
}

inline bool decode(const std::vector<std::uint8_t>& bytes, StartRequest& out) {
    Reader r(bytes);
    out.expected.executable = r.path();
    out.expected.sha256 = r.str(64);
    out.client_pid = r.u32();
    out.port = r.u16();
    out.tun = r.u8() == 1;
    out.yaml = r.str(max_payload);
    out.secret = r.str(256);
    out.tun_name = r.str(256);
    return r.done() && out.tun && valid_sha256(out.expected.sha256);
}

struct StartReply {
    StatusWire status;
    std::uint32_t pid = 0;
};

inline std::vector<std::uint8_t> encode(const StartReply& r) {
    Writer w;
    w.u32(r.status.code); w.u32(r.status.native_code); w.u8(r.status.forced ? 1 : 0); w.u32(r.pid);
    return std::move(w.bytes);
}

inline bool decode(const std::vector<std::uint8_t>& bytes, StartReply& out) {
    Reader r(bytes);
    out.status.code = r.u32(); out.status.native_code = r.u32(); out.status.forced = r.u8() != 0; out.pid = r.u32();
    return r.done();
}

struct StopRequest {
    std::uint32_t timeout_ms = 0;
};

inline std::vector<std::uint8_t> encode(const StopRequest& r) {
    Writer w; w.u32(r.timeout_ms); return std::move(w.bytes);
}
inline bool decode(const std::vector<std::uint8_t>& bytes, StopRequest& out) {
    Reader r(bytes); out.timeout_ms = r.u32(); return r.done();
}

inline std::vector<std::uint8_t> encode(const StatusWire& s) {
    Writer w; w.u32(s.code); w.u32(s.native_code); w.u8(s.forced ? 1 : 0); return std::move(w.bytes);
}
inline bool decode(const std::vector<std::uint8_t>& bytes, StatusWire& out) {
    Reader r(bytes); out.code = r.u32(); out.native_code = r.u32(); out.forced = r.u8() != 0; return r.done();
}

struct PollReply {
    StatusWire status;
    bool running = false;
    std::uint32_t exit_code = 0;
};

inline std::vector<std::uint8_t> encode(const PollReply& r) {
    Writer w; w.u32(r.status.code); w.u32(r.status.native_code); w.u8(r.status.forced ? 1 : 0);
    w.u8(r.running ? 1 : 0); w.u32(r.exit_code); return std::move(w.bytes);
}
inline bool decode(const std::vector<std::uint8_t>& bytes, PollReply& out) {
    Reader r(bytes); out.status.code = r.u32(); out.status.native_code = r.u32(); out.status.forced = r.u8() != 0;
    out.running = r.u8() != 0; out.exit_code = r.u32(); return r.done();
}

struct WorkingSetReply {
    StatusWire status;
    bool has = false;
    std::uint64_t value = 0;
};

inline std::vector<std::uint8_t> encode(const WorkingSetReply& r) {
    Writer w; w.u32(r.status.code); w.u32(r.status.native_code); w.u8(r.status.forced ? 1 : 0);
    w.u8(r.has ? 1 : 0); w.u64(r.value); return std::move(w.bytes);
}
inline bool decode(const std::vector<std::uint8_t>& bytes, WorkingSetReply& out) {
    Reader r(bytes); out.status.code = r.u32(); out.status.native_code = r.u32(); out.status.forced = r.u8() != 0;
    out.has = r.u8() != 0; out.value = r.u64(); return r.done();
}

inline bool valid_secret(const std::string& s) {
    if (s.size() != 64) return false;
    for (const auto c : s)
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    return true;
}

inline bool valid_tun_name(const std::string& s) {
    if (s.empty() || s.size() > 64) return false;
    for (const auto c : s)
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '-' || c == '_')) return false;
    return true;
}

} // namespace fc::tun_service
