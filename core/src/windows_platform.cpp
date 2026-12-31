#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <windows.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <bcrypt.h>
#include <objbase.h>

#include "windows_process.h"
#include "windows_conflicts.h"
#include "http_reply.h"
#include "routes.h"
#include <fc/health_timing.h>

#include <array>
#include <cstddef>
#include <filesystem>
#include <set>
#include <thread>
#include <vector>

namespace fc::core {
namespace {
using Clock = std::chrono::steady_clock;
using Millis = std::chrono::milliseconds;
using namespace std::chrono_literals;

Clock::time_point deadline(Millis budget) {
    const auto now = Clock::now();
    const auto available = std::chrono::duration_cast<Millis>(Clock::time_point::max() - now);
    return now + std::clamp(budget, 0ms, available);
}

Millis remaining(Clock::time_point end) {
    return std::max(0ms, std::chrono::duration_cast<Millis>(end - Clock::now()));
}

struct Sensitive {
    std::string bytes;
    Sensitive() = default;
    Sensitive(const Sensitive&) = delete;
    void clear() noexcept {
        if (!bytes.empty()) SecureZeroMemory(bytes.data(), bytes.size());
        bytes.clear();
    }
    ~Sensitive() { clear(); }
};

Status unavailable(int code = WSAGetLastError()) {
    return {code == WSAETIMEDOUT ? Error::timeout : Error::controller_unavailable,
            static_cast<std::uint32_t>(code)};
}

// Check the server endpoint of this exact established connection, not a
// listener that another process could close and replace before connect().
Status verify_peer(SOCKET socket, std::uint16_t port, DWORD pid, Clock::time_point end) {
    health::Span span("win.peer");
    sockaddr_in local{}, remote{};
    int size = sizeof(local);
    if (getsockname(socket, reinterpret_cast<sockaddr*>(&local), &size) != 0) return unavailable();
    size = sizeof(remote);
    if (getpeername(socket, reinterpret_cast<sockaddr*>(&remote), &size) != 0) return unavailable();
    if (!pid || local.sin_family != AF_INET || remote.sin_family != AF_INET ||
        local.sin_addr.s_addr != htonl(INADDR_LOOPBACK) || remote.sin_addr.s_addr != local.sin_addr.s_addr ||
        !local.sin_port || local.sin_port == remote.sin_port || remote.sin_port != htons(port))
        return {Error::controller_identity};

    health::Span table("win.connections");
    constexpr auto header = offsetof(MIB_TCPTABLE_OWNER_PID, table);
    DWORD bytes = 0;
    for (int attempt = 0; attempt < 5; ++attempt) {
        if (Clock::now() >= end) return {Error::timeout};
        const auto capacity = bytes;
        if (capacity > 32 * 1024 * 1024) return {Error::controller_identity, ERROR_BUFFER_OVERFLOW};
        auto memory = capacity ? std::make_unique<std::byte[]>(capacity) : nullptr;
        const DWORD error = GetExtendedTcpTable(memory.get(), &bytes, FALSE, AF_INET,
                                                TCP_TABLE_OWNER_PID_CONNECTIONS, 0);
        if (error == ERROR_INSUFFICIENT_BUFFER) continue;
        if (error != NO_ERROR) return {Error::controller_identity, error};
        if (!memory || bytes < header || bytes > capacity)
            return {Error::controller_identity, ERROR_INVALID_DATA};
        const auto* rows = reinterpret_cast<const MIB_TCPTABLE_OWNER_PID*>(memory.get());
        if (rows->dwNumEntries > (bytes - header) / sizeof(MIB_TCPROW_OWNER_PID))
            return {Error::controller_identity, ERROR_INVALID_DATA};
        bool found = false;
        for (DWORD i = 0; i < rows->dwNumEntries; ++i) {
            const auto& row = rows->table[i];
            if (row.dwState != MIB_TCP_STATE_ESTAB || row.dwLocalAddr != remote.sin_addr.s_addr ||
                row.dwRemoteAddr != local.sin_addr.s_addr ||
                static_cast<u_short>(row.dwLocalPort) != remote.sin_port ||
                static_cast<u_short>(row.dwRemotePort) != local.sin_port) continue;
            if (found || row.dwOwningPid != pid) return {Error::controller_identity};
            found = true;
        }
        return found ? Status{} : Status{Error::controller_identity};
    }
    return {Error::controller_identity, ERROR_RETRY};
}

class LocalConnection {
    bool initialized_ = false;
    SOCKET socket_ = INVALID_SOCKET;
    Clock::time_point end_;

    Status wait(bool writing) const {
        const auto budget = std::min(remaining(end_), Millis{24h});
        if (budget <= 0ms) return {Error::timeout};
        timeval timeout{static_cast<long>(budget.count() / 1000),
                        static_cast<long>((budget.count() % 1000) * 1000)};
        fd_set events{}, errors{};
        FD_SET(socket_, &events);
        FD_SET(socket_, &errors);
        const int ready = select(0, writing ? nullptr : &events, writing ? &events : nullptr, &errors, &timeout);
        if (ready == SOCKET_ERROR) return unavailable();
        if (!ready || Clock::now() >= end_) return {Error::timeout};
        if (FD_ISSET(socket_, &errors)) {
            int code = 0, count = sizeof(code);
            if (getsockopt(socket_, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&code), &count) != 0)
                return unavailable();
            return unavailable(code);
        }
        return {};
    }

public:
    explicit LocalConnection(Clock::time_point end) : end_(end) {}
    LocalConnection(const LocalConnection&) = delete;
    ~LocalConnection() {
        if (socket_ != INVALID_SOCKET) closesocket(socket_);
        if (initialized_) WSACleanup();
    }

    Status open(std::uint16_t port, DWORD pid) {
        health::Span span("win.open");
        WSADATA data{};
        if (const auto rc = WSAStartup(MAKEWORD(2, 2), &data)) return unavailable(rc);
        initialized_ = true;
        socket_ = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, nullptr, 0, WSA_FLAG_NO_HANDLE_INHERIT);
        if (socket_ == INVALID_SOCKET) return unavailable();
        u_long nonblocking = 1;
        if (ioctlsocket(socket_, FIONBIO, &nonblocking) != 0) return unavailable();
        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (bind(socket_, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) != 0) return unavailable();
        address.sin_port = htons(port);
        if (Clock::now() >= end_) return {Error::timeout};
        {
            health::Span connecting("win.connect");
            if (connect(socket_, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) != 0) {
                const auto code = WSAGetLastError();
                if (code != WSAEWOULDBLOCK) return unavailable(code);
                if (auto s = wait(true); !s.ok()) return s;
            }
        }
        return verify_peer(socket_, port, pid, end_);
    }

    Result<std::string> exchange(std::string_view request, std::string_view path, bool* sent,
                                 std::stop_token stop = {}, const Platform::LogSink* sink = nullptr,
                                 bool require_no_content = false) {
        const auto wait_ready = [&](bool writing) -> Status {
            if (!stop.stop_possible() || sink) return wait(writing);
            const auto deadline = end_;
            while (!stop.stop_requested()) {
                end_ = std::min(deadline, Clock::now() + 100ms);
                const auto result = wait(writing);
                end_ = deadline;
                if (result.error != Error::timeout || Clock::now() >= deadline) return result;
            }
            return {Error::cancelled};
        };
        while (!request.empty()) {
            health::Span sendTime("win.send");
            if (auto s = wait_ready(true); !s.ok()) return {s, {}};
            const int n = send(socket_, request.data(), static_cast<int>(request.size()), 0);
            if (n == SOCKET_ERROR) {
                const auto code = WSAGetLastError();
                if (code == WSAEWOULDBLOCK) continue;
                return {unavailable(code), {}};
            }
            if (!n) return {{Error::controller_unavailable}, {}};
            // A positive send, even a short one, ends the guaranteed-unsent
            // window. Later failures must be treated as potentially applied.
            if (sent) *sent = true;
            request.remove_prefix(static_cast<std::size_t>(n));
        }
        health::Span receiveTime("win.receive");
        http::Reply reply(path, sink, require_no_content);
        std::array<char, 8192> buffer;
        while (!reply.done()) {
            if (sink) {
                if (stop.stop_requested()) return {{Error::cancelled}, {}};
                end_ = Clock::now() + 100ms;
            }
            if (auto s = wait_ready(false); !s.ok()) {
                if (sink && s.error == Error::timeout) continue;
                return {s, {}};
            }
            const int n = recv(socket_, buffer.data(), static_cast<int>(buffer.size()), 0);
            if (n == SOCKET_ERROR) {
                const auto code = WSAGetLastError();
                if (code == WSAEWOULDBLOCK) continue;
                return {unavailable(code), {}};
            }
            if (!n) break;
            reply.feed({buffer.data(), static_cast<std::size_t>(n)});
        }
        if (!sink && Clock::now() >= end_) return {{Error::timeout}, {}};
        return std::move(reply).take();
    }
};

std::string guid_text(const GUID& guid) {
    wchar_t raw[39]{};
    if (guid == GUID{} || StringFromGUID2(guid, raw, 39) != 39) return {};
    std::string id(36, '-');
    for (std::size_t i = 0; i < id.size(); ++i) {
        const wchar_t c = raw[i + 1];
        id[i] = static_cast<char>(c >= L'A' && c <= L'F' ? c + ('a' - 'A') : c);
    }
    return id;
}

class TunnelWatch {
    std::wstring alias_;
    std::set<std::string> old_ids_;
    std::set<std::uint64_t> old_luids_;
    std::optional<Adapter> pinned_;
    bool confirmed_ = false;
    bool changed_ = false;

    enum class Check { before, live, stopped };
    Status inspect(Check check) {
        if (alias_.empty()) return {};
        health::Span span("win.adapter");
        MIB_IF_TABLE2* raw = nullptr;
        const auto rc = GetIfTable2(&raw);
        if (rc != NO_ERROR) return {Error::tunnel_unavailable, rc};
        std::unique_ptr<MIB_IF_TABLE2, decltype(&FreeMibTable)> interfaces(raw, &FreeMibTable);
        if (!raw || !raw->NumEntries) return {Error::tunnel_unavailable, ERROR_NO_DATA};
        std::optional<Adapter> found;
        bool up = false;
        for (ULONG i = 0; i < raw->NumEntries; ++i) {
            const auto& row = raw->Table[i];
            const auto compared = CompareStringOrdinal(row.Alias, -1, alias_.c_str(), -1, TRUE);
            if (!compared) return {Error::tunnel_unavailable, GetLastError()};
            const bool named = compared == CSTR_EQUAL;
            const auto luid = row.InterfaceLuid.Value;
            const auto id = guid_text(row.InterfaceGuid);
            if (check == Check::before) {
                if (named) return {Error::tunnel_conflict};
                old_ids_.insert(id);
                old_luids_.insert(luid);
                continue;
            }
            const bool tracked = pinned_ && (pinned_->luid == luid || pinned_->id == id);
            if (check == Check::stopped) {
                // A rename or down transition is not evidence of deletion.
                if (named || tracked) return {Error::tunnel_unavailable, ERROR_BUSY};
                continue;
            }
            if (!named) {
                if (tracked) return {Error::tunnel_changed};
                continue;
            }
            if (found || !luid || !row.InterfaceIndex || id.empty() ||
                old_luids_.contains(luid) || old_ids_.contains(id) ||
                row.InterfaceAndOperStatusFlags.FilterInterface ||
                row.InterfaceAndOperStatusFlags.HardwareInterface ||
                row.Type != IF_TYPE_PROP_VIRTUAL || row.MediaType != NdisMediumIP)
                return {pinned_ ? Error::tunnel_changed : Error::tunnel_conflict};
            found = Adapter{id, luid};
            if (pinned_ && *pinned_ != *found) return {Error::tunnel_changed};
            up = row.OperStatus == IfOperStatusUp && row.AdminStatus == NET_IF_ADMIN_STATUS_UP;
        }
        if (check != Check::live) return {};
        if (!found) return pinned_ ? Status{Error::tunnel_changed} : Status{};
        pinned_ = std::move(found);
        if (!up) return {confirmed_ ? Error::tunnel_changed : Error::tunnel_unavailable, ERROR_NOT_READY};
        confirmed_ = true;
        return {};
    }

public:
    Status prepare(std::string_view alias) {
        if (alias.empty() || alias.size() > 4 * IF_MAX_STRING_SIZE || alias.find('\0') != alias.npos)
            return {Error::invalid_options};
        wchar_t name[IF_MAX_STRING_SIZE + 1]{};
        const auto length = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, alias.data(),
                                                static_cast<int>(alias.size()), name, IF_MAX_STRING_SIZE);
        if (!length) return {Error::invalid_options, GetLastError()};
        alias_.assign(name, length);
        return inspect(Check::before);
    }
    Result<std::optional<Adapter>> current() {
        if (changed_) return {{Error::tunnel_changed}, {}};
        const auto status = inspect(Check::live);
        if (!status.ok()) {
            changed_ = status.error == Error::tunnel_changed || status.error == Error::tunnel_conflict;
            return {status, {}};
        }
        return {{}, pinned_};
    }
    Status wait_removed(Clock::time_point end) {
        while (!alias_.empty()) {
            const auto status = inspect(Check::stopped);
            if (status.ok() || status.native_code != ERROR_BUSY) return status;
            const auto budget = remaining(end);
            if (!budget.count()) return {Error::timeout, ERROR_BUSY};
            std::this_thread::sleep_for(std::min(budget, 25ms));
        }
        return {};
    }
};

Status read_link(std::uint64_t luid, bool physical, routes::Link& link) {
    health::Span span(physical ? "win.link.physical" : "win.link.tun");
    MIB_IF_ROW2 row{};
    row.InterfaceLuid.Value = luid;
    const auto rc = GetIfEntry2(&row);
    if (rc != NO_ERROR) return {Error::route_changed, rc};
    if (row.InterfaceLuid.Value != luid || !row.InterfaceIndex ||
        row.OperStatus != IfOperStatusUp || row.AdminStatus != NET_IF_ADMIN_STATUS_UP ||
        row.InterfaceAndOperStatusFlags.FilterInterface ||
        (row.InterfaceAndOperStatusFlags.HardwareInterface != 0) != physical ||
        (!physical && (row.Type != IF_TYPE_PROP_VIRTUAL || row.MediaType != NdisMediumIP)))
        return {Error::route_changed};
    link = {luid, row.InterfaceIndex};
    return {};
}

Status check_defaults(routes::Link tun, bool ipv6) {
    health::Span span("win.defaults");
    MIB_IPFORWARD_TABLE2* table = nullptr;
    const auto rc = GetIpForwardTable2(ipv6 ? AF_UNSPEC : AF_INET, &table);
    if (rc != NO_ERROR) return {Error::route_changed, rc};
    std::unique_ptr<MIB_IPFORWARD_TABLE2, decltype(&FreeMibTable)> owner(table, &FreeMibTable);
    if (!table) return {Error::route_changed, ERROR_NO_DATA};
    std::vector<routes::Route> defaults;
    for (ULONG i = 0; i < table->NumEntries; ++i) {
        const auto& row = table->Table[i];
        const auto& prefix = row.DestinationPrefix;
        if (prefix.PrefixLength > 1 || row.Loopback || !row.ValidLifetime) continue;
        const auto family = prefix.Prefix.si_family;
        if (family != AF_INET && family != AF_INET6) continue;
        MIB_IPINTERFACE_ROW iface{};
        iface.Family = family;
        iface.InterfaceLuid = row.InterfaceLuid;
        const auto error = GetIpInterfaceEntry(&iface);
        if (error != NO_ERROR) return {Error::route_changed, error};
        if (iface.InterfaceLuid.Value != row.InterfaceLuid.Value || iface.InterfaceIndex != row.InterfaceIndex)
            return {Error::route_changed, ERROR_RETRY};
        if (!iface.Connected || (!prefix.PrefixLength && iface.DisableDefaultRoutes)) continue;
        const bool v6 = family == AF_INET6;
        const bool upper = v6 ? (prefix.Prefix.Ipv6.sin6_addr.u.Byte[0] & 0x80) != 0
                              : (ntohl(prefix.Prefix.Ipv4.sin_addr.s_addr) & 0x80000000u) != 0;
        defaults.push_back({{row.InterfaceLuid.Value, row.InterfaceIndex}, v6, prefix.PrefixLength,
                            upper, row.Metric, iface.Metric});
    }
    return routes::covers_defaults(defaults, tun, ipv6) ? Status{} : Status{Error::route_changed};
}

// Numeric, local IP Helper lookups only. An ordinary destination must choose
// the TUN without an interface hint. A proxy server is dialled on a specific
// physical uplink, so its unbound default route is deliberately irrelevant.
Status check_destination(routes::Link expected, const char* ip, bool bound) {
    health::Span span(bound ? "win.destination.bound" : "win.destination.unbound");
    SOCKADDR_INET dest{};
    dest.si_family = std::string_view(ip).find(':') == std::string_view::npos ? AF_INET : AF_INET6;
    const auto parsed = dest.si_family == AF_INET ? InetPtonA(AF_INET, ip, &dest.Ipv4.sin_addr)
                                                  : InetPtonA(AF_INET6, ip, &dest.Ipv6.sin6_addr);
    if (parsed != 1) return {Error::route_changed, ERROR_INVALID_DATA};
    if (!bound) {
        DWORD index = 0;
        const auto error = GetBestInterfaceEx(reinterpret_cast<sockaddr*>(&dest), &index);
        if (error != NO_ERROR) return {Error::route_changed, error};
        if (index != expected.index) return {Error::route_changed};
    }
    NET_LUID luid{};
    luid.Value = expected.luid;
    MIB_IPFORWARD_ROW2 best{};
    SOCKADDR_INET source{};
    auto rc = GetBestRoute2(&luid, 0, nullptr, &dest, 0, &best, &source);
    if (rc != NO_ERROR) return {Error::route_changed, rc};
    if (source.si_family != dest.si_family || best.DestinationPrefix.Prefix.si_family != dest.si_family ||
        best.Loopback || !best.ValidLifetime) return {Error::route_changed};
    MIB_UNICASTIPADDRESS_ROW address{};
    address.InterfaceLuid = luid;
    address.Address = source;
    rc = GetUnicastIpAddressEntry(&address);
    if (rc != NO_ERROR) return {Error::route_changed, rc};
    if (address.DadState != IpDadStatePreferred || address.SkipAsSource || !address.ValidLifetime ||
        !routes::selected(expected, {best.InterfaceLuid.Value, best.InterfaceIndex},
                          {address.InterfaceLuid.Value, address.InterfaceIndex}))
        return {Error::route_changed};
    return {};
}

class WindowsPlatform final : public Platform {
    class LocalProcess final : public ProcessBackend {
        win::Process process_;
    public:
        Status start(const Launch& launch, Millis timeout) override { return process_.start(launch, timeout); }
        Result<ProcessState> poll() override { return process_.poll(); }
        Status stop(Millis timeout) override { return process_.stop(timeout); }
        std::uint32_t pid() const noexcept override { return process_.pid(); }
        std::optional<std::uint64_t> working_set() const noexcept override { return process_.working_set(); }
    };
    std::shared_ptr<ProcessBackend> process_;
    TunnelWatch watch_;
    Sensitive token_;
    std::uint16_t port_ = 0;
    std::uint32_t child_ = 0;
    bool pending_ = false;
    bool stopped_ = false;
    bool forced_ = false;

public:
    WindowsPlatform() : process_(std::make_shared<LocalProcess>()) {}
    explicit WindowsPlatform(std::shared_ptr<ProcessBackend> process)
        : process_(process ? std::move(process) : std::make_shared<LocalProcess>()) {}

private:
    Status check_child() {
        health::Span span("win.child");
        if (!child_ || child_ != process_->pid()) return {Error::controller_identity};
        const auto state = process_->poll();
        if (!state.ok()) return state.status;
        if (!state.value.running) return {Error::process_exited, state.value.exit_code};
        return {};
    }

    Result<std::string> exchange(const Sensitive& request, std::string_view path, Clock::time_point end,
                                 bool* sent = nullptr, std::stop_token stop = {}, const LogSink* sink = nullptr,
                                 bool require_no_content = false) {
        health::Span span("win.http");
        if (Clock::now() >= end) return {{Error::timeout}, {}};
        if (auto status = check_child(); !status.ok()) return {status, {}};
        LocalConnection connection(end);
        if (auto status = connection.open(port_, child_); !status.ok()) return {status, {}};
        // open verified this exact established connection's server PID.
        // Check our pinned process handle again before sending credentials.
        if (auto status = check_child(); !status.ok()) return {status, {}};
        return connection.exchange(request.bytes, path, sent, stop, sink, require_no_content);
    }

public:
    ~WindowsPlatform() override {
        if (pending_) {
            try { stop(2s); } catch (...) {}
        }
    }

    conflict::Observation inspect(const conflict::Target& target) override {
        return conflict::inspect_windows(target);
    }

    Result<std::unique_ptr<ImagePin>> pin_image(const std::wstring& path, std::string_view hash,
                                                Millis timeout) override {
        return win::pin_image(path, hash, timeout);
    }

    Result<std::wstring> runtime_executable(const Launch& launch, Millis timeout) override {
        return process_->runtime_executable(launch, timeout);
    }

    Result<std::string> secret() override {
        std::string encoded(64, '0');
        std::array<UCHAR, 32> bytes{};
        const auto rc = BCryptGenRandom(nullptr, bytes.data(), static_cast<ULONG>(bytes.size()),
                                       BCRYPT_USE_SYSTEM_PREFERRED_RNG);
        if (rc < 0) {
            SecureZeroMemory(bytes.data(), bytes.size());
            return {{Error::entropy, static_cast<std::uint32_t>(rc)}, {}};
        }
        constexpr char hex[] = "0123456789abcdef";
        for (std::size_t i = 0; i < bytes.size(); ++i) {
            encoded[2 * i] = hex[bytes[i] >> 4];
            encoded[2 * i + 1] = hex[bytes[i] & 15];
        }
        SecureZeroMemory(bytes.data(), bytes.size());
        return {{}, std::move(encoded)};
    }

    Status start(const Launch& launch, Millis timeout) override {
        const auto end = deadline(timeout);
        if (pending_) return {Error::busy};
        if (!launch.controller_port || launch.secret.size() != 64 ||
            launch.secret.find_first_not_of("0123456789abcdef") != launch.secret.npos)
            return {Error::invalid_options};
        if (timeout <= 0ms) return {Error::timeout};
        TunnelWatch next;
        if (launch.tun) {
            if (auto s = next.prepare(launch.tun_name); !s.ok()) return s;
        }
        const auto left = remaining(end);
        if (left <= 0ms) return {Error::timeout};
        watch_ = std::move(next);
        pending_ = true; // start can fail after creation. stop must still reap the job.
        auto result = health::timed("win.start", [&] { return process_->start(launch, left); });
        forced_ = result.forced;
        if (!result.ok()) return result;
        child_ = process_->pid();
        if (!child_) return {Error::process_failed};
        if (Clock::now() >= end) return {Error::timeout};
        token_.bytes = launch.secret;
        port_ = launch.controller_port;
        return {};
    }

    Result<ProcessState> poll() override {
        auto result = health::timed("win.poll", [&] { return process_->poll(); });
        if (result.ok() && result.value.running && port_) {
            const auto current = watch_.current();
            // A new adapter can appear before Windows sets OperStatus to Up.
            const bool settling = current.status.error == Error::tunnel_unavailable &&
                                  current.status.native_code == ERROR_NOT_READY;
            if (!current.ok() && !settling) return {current.status, {}};
        }
        return result;
    }
    std::uint32_t pid() const noexcept override { return process_->pid(); }
    bool supports_metrics() const noexcept override { return true; }
    std::optional<std::uint64_t> working_set() const noexcept override {
        return process_->working_set();
    }

    Result<std::string> get(std::string_view path, Millis timeout) override {
        return get_probe(path, timeout, {});
    }
    Result<std::string> get_probe(std::string_view path, Millis timeout, std::stop_token stop) override {
        if (!http::valid_path(path)) return {{Error::invalid_request}, {}};
        if (stop.stop_requested()) return {{Error::cancelled}, {}};
        return read_controller(path, timeout, stop);
    }
    Status stream_logs(std::stop_token stop, const LogSink& sink) override {
        return read_controller(log_path, 300ms, stop, &sink).status;
    }

private:
    Result<std::string> read_controller(std::string_view path, Millis timeout,
                                        std::stop_token stop = {}, const LogSink* sink = nullptr) {
        const auto end = deadline(timeout);
        if (!port_) return {{Error::not_running}, {}};
        if (timeout <= 0ms) return {{Error::timeout}, {}};
        Sensitive request;
        auto& text = request.bytes;
        text.reserve(path.size() + 256);
        text.append("GET ").append(path).append(" HTTP/1.1\r\nHost: 127.0.0.1:");
        text.append(std::to_string(port_)).append("\r\nAccept: application/json\r\n"
            "Accept-Encoding: identity\r\nConnection: close\r\nAuthorization: Bearer ");
        text.append(token_.bytes).append("\r\n\r\n");
        return exchange(request, path, end, nullptr, stop, sink);
    }

public:
    Status prepare_home(const std::wstring& home) override {
        // The process launcher verifies the full directory chain before use.
        std::error_code ec;
        std::filesystem::create_directory(home, ec);
        return ec ? Status{Error::invalid_path, static_cast<std::uint32_t>(ec.value())} : Status{};
    }

    Status validate_start(const Launch& launch, Millis timeout) override {
        if (pending_ || port_ || child_) return {Error::busy};
        return win::validate_config(launch, timeout);
    }

    Status validate_replacement(const Launch& launch, Millis timeout) override {
        if (!port_ || launch.controller_port != port_ || launch.expected_sha256.empty())
            return {Error::controller_identity};
        if (auto status = check_child(); !status.ok()) return status;
        if (auto status = win::validate_config(launch, timeout); !status.ok()) return status;
        return check_child();
    }

    Status validate_config(const Launch& launch, Millis timeout) override {
        const auto end = deadline(timeout);
        if (!port_) return {Error::not_running};
        if (timeout <= 0ms) return {Error::timeout};
        if (launch.controller_port != port_ || launch.secret != token_.bytes) return {Error::controller_identity};
        if (auto status = check_child(); !status.ok()) return status;
        if (auto status = win::validate_config(launch, remaining(end)); !status.ok()) return status;
        if (auto status = check_child(); !status.ok()) return status;
        return Clock::now() < end ? Status{} : Status{Error::timeout};
    }

    Status reload_config(std::string_view yaml, Millis timeout) override {
        const auto end = deadline(timeout);
        if (!port_ || timeout <= 0ms) return {Error::reload_unsent};
        Sensitive request;
        if (!http::reload_request(request.bytes, port_, token_.bytes, yaml)) return {Error::reload_unsent};
        bool sent = false;
        const auto status = exchange(request, http::reload_path, end, &sent).status;
        if (!sent) return {Error::reload_unsent, status.native_code};
        return status.ok() ? check_child() : status;
    }

    Result<std::optional<Adapter>> tunnel() override { return watch_.current(); }

    Status verify_routes(const Adapter& adapter, bool ipv6, std::uint64_t uplink_luid,
                         const std::vector<strict::ProxyEndpoint>& first_hops) override {
        if (!port_ || !adapter.luid || !uplink_luid || adapter.luid == uplink_luid || first_hops.empty())
            return {Error::route_changed};
        const auto still_ours = [&] {
            const auto current = watch_.current();
            return current.ok() && current.value && *current.value == adapter;
        };
        if (!still_ours()) return {Error::route_changed};
        routes::Link tun, uplink;
        if (auto s = read_link(adapter.luid, false, tun); !s.ok()) return s;
        if (auto s = read_link(uplink_luid, true, uplink); !s.ok()) return s;
        if (tun.index == uplink.index) return {Error::route_changed};
        if (auto s = check_defaults(tun, ipv6); !s.ok()) return s;

        // Additional spot checks catch common, more specific overrides. These
        // are lookup keys only. No sockets, resolution or test packets.
        for (const auto ip : {"23.1.1.1", "94.1.1.1", "149.1.1.1", "202.1.1.1"})
            if (auto s = check_destination(tun, ip, false); !s.ok()) return s;
        if (ipv6) {
            for (const auto ip : {"2001:db8::1", "3fff::1"})
                if (auto s = check_destination(tun, ip, false); !s.ok()) return s;
        }
        std::set<std::string_view> checked;
        for (const auto& peer : first_hops) {
            if (!strict::valid_peer(peer)) return {Error::route_changed, ERROR_INVALID_DATA};
            if (checked.insert(peer.ip).second) {
                if (auto s = check_destination(uplink, peer.ip.c_str(), true); !s.ok()) return s;
            }
        }
        return still_ours() ? Status{} : Status{Error::route_changed};
    }

    Status stop(Millis timeout) override {
        if (!pending_) return {};
        const auto end = deadline(timeout);
        return health::measure("shutdown", end, [&] { return finish_stop(end); });
    }

private:
    // A process killed with its job cannot close its Wintun adapter. Give the
    // verified controller a chance to close it first, reserving at least half
    // the remaining budget for reaping the job and checking actual removal.
    void release_tunnel(Clock::time_point end) {
        const auto adapter = watch_.current();
        if (!adapter.ok() || !adapter.value || !port_) return;
        const auto budget = std::min(remaining(end) / 2, Millis{1200});
        if (budget <= 0ms) return;
        const auto until = Clock::now() + budget;
        Sensitive request;
        if (!http::disable_tun_request(request.bytes, port_, token_.bytes)) return;
        const auto reply = health::timed("win.tun.disable", [&] {
            return exchange(request, http::disable_tun_path, until, nullptr, {}, nullptr, true);
        });
        // 204 acknowledges the command, not adapter removal. Check again
        // after the process exits, even when the controller reports success.
        if (reply.ok()) {
            health::Span span("win.tun.ack");
            (void)watch_.wait_removed(until);
        }
    }

    Status finish_stop(Clock::time_point end) {
        if (!stopped_) {
            // Also capture the adapter identity on a partially failed start.
            // A lost or hung controller must never prevent process cleanup.
            try { release_tunnel(end); } catch (...) {}
        }
        token_.clear();
        port_ = 0;
        if (!stopped_) {
            auto result = health::timed("win.stop", [&] { return process_->stop(remaining(end)); });
            forced_ = forced_ || result.forced;
            if (!result.ok()) return {result.error, result.native_code, forced_};
            stopped_ = true;
        }
        // Keep the identity and forced-stop flag across failed cleanup calls.
        auto removed = health::timed("win.tun.removed", [&] { return watch_.wait_removed(end); });
        removed.forced = forced_;
        if (!removed.ok()) return removed;
        watch_ = {};
        pending_ = stopped_ = forced_ = false;
        child_ = 0;
        return removed;
    }
};
} // namespace

std::unique_ptr<Platform> make_windows_platform(std::shared_ptr<ProcessBackend> process) {
    return std::make_unique<WindowsPlatform>(std::move(process));
}
} // namespace fc::core
