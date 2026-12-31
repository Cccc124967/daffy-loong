#include "tun_service_identity.h"
#include "tun_service_transport.h"
#include <future>
#include <iostream>
#include <stdexcept>
#include <string>

using namespace fc::tun_service;
#define CHECK(x) do { if (!(x)) throw std::runtime_error("line " + std::to_string(__LINE__) + ": " #x); } while (false)

namespace {
const std::string a(64, 'a'), b(64, 'b');
const std::wstring local = L"C:\\用户\\Core\\mihomo.exe";
const std::wstring managed = L"C:\\ProgramData\\Example Service\\core\\mihomo.exe";
constexpr std::uint32_t owner = 778;

void frames() {
    CHECK(protocol_version == 2 && std::wstring_view(pipe_name) != legacy_pipe_name);
    IdentityReply idle{{managed, a}}, reply;
    auto bytes = encode(idle);
    CHECK(decode(bytes, reply) && reply.image == idle.image && !reply.owner_pid && !reply.temporary);
    for (std::size_t n = bytes.size(); n > 0; --n) {
        bytes.resize(n - 1);
        CHECK(!decode(bytes, reply));
    }
    CHECK(!decode(encode(IdentityReply{{managed, {}}}), reply));
    CHECK(!decode(encode(IdentityReply{{managed, std::string(64,'G')}}), reply));
    CHECK(!decode(encode(IdentityReply{{managed + L'\0' + L"x", a}}), reply));
    CHECK(decode(encode(IdentityReply{{local, {}}, owner, true}), reply));
    CHECK(reply.owner_pid == owner && reply.temporary && reply.image.executable == local);
    StartRequest request{{managed, a}, owner, 17892, true, "port: 0", b, "fc-tun-test"};
    StartRequest parsed;
    bytes = encode(request);
    CHECK(decode(bytes, parsed) && parsed.expected == request.expected);
    CHECK(authorize_start(idle, parsed, owner) == Code::ok);
    bytes.push_back(0);
    CHECK(!decode(bytes, parsed));
    CHECK(authorize_start(idle, request, owner + 1) == Code::access_denied);
    auto occupied = idle;
    occupied.owner_pid = owner;
    CHECK(authorize_start(occupied, request, owner) == Code::busy);
    // Replacement between preflight and start, including equal names or
    // equal versions with different contents, must not start a child.
    idle.image.sha256 = b;
    CHECK(authorize_start(idle, request, owner) == Code::image_mismatch);
    idle.image = {local, a};
    CHECK(authorize_start(idle, request, owner) == Code::image_mismatch);
    request.expected = {local, a};
    CHECK(authorize_start(reply, request, owner) == Code::busy);
    reply.owner_pid = 0;
    CHECK(authorize_start(reply, request, owner) == Code::ok);
    request.expected.sha256.clear();
    CHECK(!decode(encode(request), parsed));
    CHECK(authorize_start(reply, request, owner) == Code::image_mismatch);
    request.expected.sha256 = a;
    request.tun = false;
    CHECK(!decode(encode(request), parsed));
    CHECK(authorize_start(reply, request, owner) == Code::invalid_request);
}

void lifecycle() {
    PollReply old{};
    CHECK(legacy_match(old) == Match::sync_required);
    old.running = true;
    CHECK(legacy_match(old) == Match::in_use);
    old.status.code = static_cast<std::uint32_t>(Code::not_running);
    CHECK(legacy_match(old) == Match::in_use);
    old.running = false;
    CHECK(legacy_match(old) == Match::sync_required);
    old.status.code = static_cast<std::uint32_t>(Code::busy);
    CHECK(legacy_match(old) == Match::in_use);
    old.status.code = static_cast<std::uint32_t>(Code::process_failed);
    CHECK(legacy_match(old) == Match::unverified);
    ImageIdentity chosen{local, a};
    IdentityReply live;
    unsigned installs = 0;
    auto probe = [&]() {
        if (live.image.executable.empty()) return Match::sync_required;
        return compare_image(live, chosen, managed, owner, false);
    };
    auto sync = [&] {
        ++installs;
        live = {{managed, chosen.sha256}};
        return EnsureResult::ok;
    };
    CHECK(ensure_matching_service(probe, sync) == EnsureResult::ok && installs == 1);
    CHECK(ensure_matching_service(probe, sync) == EnsureResult::ok && installs == 1);
    live.owner_pid = owner;
    CHECK(probe() == Match::ready);
    chosen.sha256 = b;
    CHECK(ensure_matching_service(probe, sync) == EnsureResult::busy && installs == 1);
    live.owner_pid = 0;
    for (auto failure : {EnsureResult::missing, EnsureResult::cancelled, EnsureResult::failed}) {
        CHECK(ensure_matching_service(probe, [=] { return failure; }) == failure);
        CHECK(live.image.sha256 == a);
    }
    CHECK(ensure_matching_service(probe, [] { return EnsureResult::ok; }) == EnsureResult::mismatch);
    CHECK(ensure_matching_service(probe, sync) == EnsureResult::ok && installs == 2);
    CHECK(live.image.sha256 == b);
    chosen.sha256 = a;
    CHECK(ensure_matching_service(probe, sync) == EnsureResult::ok && installs == 3);
    CHECK(live.image.sha256 == a);
    live.owner_pid = owner + 1;
    CHECK(ensure_matching_service(probe, sync) == EnsureResult::busy && installs == 3);
    live = {{local, a}};
    CHECK(ensure_matching_service(probe, sync) == EnsureResult::mismatch && installs == 3);
    live = {{local, {}}, 0, true};
    CHECK(compare_image(live, chosen, managed, owner, false) == Match::unverified);
    CHECK(compare_image(live, chosen, managed, owner, true) == Match::ready);
    live.image.executable = managed;
    CHECK(compare_image(live, chosen, managed, owner, true) == Match::unverified);
}

// Real byte transport with an isolated, per-process responder. No SCM,
// application pipe, user settings, service installation or child process.
void pipe_exchange() {
    using namespace std::chrono_literals;
    const auto pid = GetCurrentProcessId();
    const auto name = L"\\\\.\\pipe\\daffy-offline-identity-" + std::to_wstring(pid) +
                      L"-" + std::to_wstring(GetTickCount64());
    struct Fixture {
        HANDLE handle;
        ~Fixture() { if (handle != INVALID_HANDLE_VALUE) CloseHandle(handle); }
    } server{CreateNamedPipeW(name.c_str(), PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
                              PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                              1, 65536, 65536, 0, nullptr)};
    CHECK(server.handle != INVALID_HANDLE_VALUE);
    auto exchange = [&](bool start, bool stale, bool wrong_pid) {
        const auto kind = start ? RequestKind::start : RequestKind::identity;
        const StartRequest launch{{managed, a}, pid, 17892, true, "port: 0", b, "fc-test"};
        std::vector<std::uint8_t> response;
        auto call = std::async(std::launch::async, [&] {
            return transport::exchange(name.c_str(), kind, start ? encode(launch) : std::vector<std::uint8_t>{},
                                       response, wrong_pid ? pid + 1 : pid, 2s);
        });
        const bool connected = ConnectNamedPipe(server.handle, nullptr) != FALSE;
        const auto error = GetLastError();
        CHECK(connected || error == ERROR_PIPE_CONNECTED || (wrong_pid && error == ERROR_NO_DATA));
        FrameHeader header{};
        DWORD count = 0;
        const bool read = ReadFile(server.handle, &header, sizeof(header), &count, nullptr) != FALSE;
        if (wrong_pid) {
            CHECK(!read && !count && !call.get()); // No header and no controller key sent.
        } else {
            CHECK(read && count == sizeof(header) && header.kind == static_cast<unsigned>(kind));
            ULONG caller = 0;
            CHECK(GetNamedPipeClientProcessId(server.handle, &caller) && caller == pid);
            const IdentityReply service{{managed, a}};
            auto body = encode(service);
            if (start) {
                CHECK(header.size == encode(launch).size());
                std::vector<std::uint8_t> payload(header.size);
                CHECK(ReadFile(server.handle, payload.data(), header.size, &count, nullptr) && count == header.size);
                StartRequest decoded;
                CHECK(decode(payload, decoded) && authorize_start(service, decoded, caller) == Code::ok);
                body = encode(StartReply{{}, 100});
            } else CHECK(!header.size);
            if (stale) header.version = 1;
            header.size = static_cast<DWORD>(body.size());
            CHECK(WriteFile(server.handle, &header, sizeof(header), &count, nullptr));
            if (!stale) CHECK(WriteFile(server.handle, body.data(), header.size, &count, nullptr));
            CHECK(call.get() == !stale);
            if (!stale && start) {
                StartReply out;
                CHECK(decode(response, out) && out.pid == 100);
            } else if (!stale) {
                IdentityReply out;
                CHECK(decode(response, out) && out.image == service.image);
            }
        }
        DisconnectNamedPipe(server.handle);
    };
    exchange(false, false, false);
    exchange(true, false, false);
    exchange(false, true, false);
    exchange(true, false, true);
    std::vector<std::uint8_t> ignored;
    CHECK(!transport::exchange(name.c_str(), RequestKind::start, {}, ignored, pid, 100ms, true));
}
}

int main() try {
    frames();
    lifecycle();
    pipe_exchange();
    std::cout << "PASS offline TUN identity, ownership, migration, update and rollback\n";
} catch (const std::exception& e) {
    std::cerr << e.what() << '\n';
    return 1;
}
