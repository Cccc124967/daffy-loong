#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include "tun_service_client.h"

#include "../service/tun_service_paths.h"
#include "../service/tun_service_transport.h"
#include "../core/src/windows_process.h"

#include <windows.h>
#include <shellapi.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

namespace fc::tun_service {
namespace {

core::Error from_code(Code code) {
    switch (code) {
    case Code::ok: return core::Error::none;
    case Code::invalid_options: return core::Error::invalid_options;
    case Code::invalid_path: return core::Error::invalid_path;
    case Code::invalid_request: return core::Error::invalid_request;
    case Code::busy: return core::Error::busy;
    case Code::not_running: return core::Error::not_running;
    case Code::launch_failed: return core::Error::launch_failed;
    case Code::job_failed: return core::Error::job_failed;
    case Code::stdin_failed: return core::Error::stdin_failed;
    case Code::timeout: return core::Error::timeout;
    case Code::process_failed: return core::Error::process_failed;
    case Code::process_exited: return core::Error::process_exited;
    case Code::stop_failed: return core::Error::stop_failed;
    case Code::access_denied: return core::Error::access_denied;
    case Code::image_mismatch: return core::Error::image_mismatch;
    case Code::controller_unavailable: return core::Error::controller_unavailable;
    case Code::config_mismatch: return core::Error::config_mismatch;
    default: return core::Error::internal;
    }
}

core::Status from_wire(const StatusWire& wire) {
    return {from_code(static_cast<Code>(wire.code)), wire.native_code, wire.forced};
}

using namespace std::chrono_literals;

struct ServiceState {
    enum State { absent, stopped, running, changing, unknown } state = unknown;
    DWORD pid = 0;
};

ServiceState service_state() {
    auto scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return {};
    auto service = OpenServiceW(scm, service_name, SERVICE_QUERY_STATUS);
    const DWORD error = GetLastError();
    CloseServiceHandle(scm);
    if (!service) return {error == ERROR_SERVICE_DOES_NOT_EXIST ? ServiceState::absent : ServiceState::unknown};
    SERVICE_STATUS_PROCESS status{};
    DWORD needed = 0;
    const bool queried = QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO, reinterpret_cast<BYTE*>(&status),
                                               sizeof(status), &needed) != FALSE;
    CloseServiceHandle(service);
    if (!queried || status.dwServiceType != SERVICE_WIN32_OWN_PROCESS) return {};
    if (status.dwCurrentState == SERVICE_STOPPED) return {ServiceState::stopped};
    if (status.dwCurrentState != SERVICE_RUNNING || !status.dwProcessId) return {ServiceState::changing};
    return {ServiceState::running, status.dwProcessId};
}

// A pipe name alone is not a service identity. Check the SCM process on
// every connection, before transmitting a configuration or controller key.
bool rpc(RequestKind kind, const std::vector<std::uint8_t>& payload, std::vector<std::uint8_t>& reply,
         DWORD server_pid, std::chrono::milliseconds budget, bool legacy = false) {
#ifndef DAFFY_WIN_ACCEPTANCE
    if (!server_pid) return false;
#endif
    return transport::exchange(legacy ? legacy_pipe_name : pipe_name, kind, payload,
                               reply, server_pid, budget, legacy);
}

bool inspect(DWORD server_pid, IdentityReply& info, std::chrono::milliseconds timeout) {
    std::vector<std::uint8_t> response;
    return rpc(RequestKind::identity, {}, response, server_pid, timeout) && decode(response, info);
}

Match inspect_copy(const ImageIdentity& target, const InstallPaths& paths) {
    const auto service = service_state();
    if (paths.core.empty() || service.state == ServiceState::unknown) return Match::unverified;
    if (service.state == ServiceState::changing) return Match::in_use;
    if (service.state != ServiceState::running) return Match::sync_required;
    IdentityReply info;
    if (!inspect(service.pid, info, 900ms)) {
        // With v1 we can only confirm that the old service owns no child.
        std::vector<std::uint8_t> bytes;
        PollReply old;
        if (!rpc(RequestKind::poll, {}, bytes, service.pid, 600ms, true) || !decode(bytes, old))
            return Match::unverified;
        return legacy_match(old);
    }
    auto match = compare_image(info, target, paths.core, GetCurrentProcessId(), false);
    if (match != Match::ready) return match;
    // The SCM digest describes the intended file. Verify the current bytes
    // before reuse as well, so an idle damaged copy can be repaired.
    auto pinned = core::win::pin_image(paths.core, target.sha256, 5s);
    if (pinned.ok() && pinned.value) return Match::ready;
    return info.owner_pid ? Match::in_use : Match::sync_required;
}

core::Result<std::wstring> resolve_image(const core::Launch& launch, std::chrono::milliseconds timeout,
                                         DWORD& server_pid) {
    if (!launch.tun) return {{}, launch.executable};
    const auto service = service_state();
    bool temporary = false;
#ifdef DAFFY_WIN_ACCEPTANCE
    // Console-run acceptance has no service registration. It must run
    // the exact original pinned file and cannot redirect to another path.
    temporary = service.state == ServiceState::absent;
#endif
    if (service.state != ServiceState::running && !temporary)
        return {{core::Error::launch_failed, ERROR_SERVICE_NOT_ACTIVE}};
    IdentityReply info;
    server_pid = service.pid;
    if (!inspect(server_pid, info, std::min(timeout, 1500ms)) || info.temporary != temporary)
        return {{core::Error::image_mismatch}};
    const ImageIdentity target{launch.executable, launch.expected_sha256};
    const auto match = compare_image(info, target, install_paths().core, GetCurrentProcessId(), temporary);
    if (match == Match::in_use) return {{core::Error::busy}};
    if (match != Match::ready) return {{core::Error::image_mismatch}};
    return {{}, info.image.executable};
}

class Backend final : public core::ProcessBackend {
public:
    ~Backend() override {
        std::lock_guard lock(mutex_);
        if (remote_) (void)stop_remote(3000);
        if (local_active_) (void)local_.stop(std::chrono::milliseconds(3000));
    }

    core::Result<std::wstring> runtime_executable(const core::Launch& launch,
                                                 std::chrono::milliseconds timeout) override {
        DWORD pid = 0;
        return resolve_image(launch, timeout, pid);
    }

    core::Status start(const core::Launch& launch, std::chrono::milliseconds timeout) override {
        std::lock_guard lock(mutex_);
        if (remote_ || local_active_) return {core::Error::busy};
        // The elevated service exists only for TUN. Ordinary system-proxy
        // cores stay in the current user's session and keep their short
        // process handles and ownership checks.
        if (launch.tun) {
            // Another session or installer might have won the race between
            // preflight and start. Recheck the endpoint and assert the exact
            // path that the manager pinned and authorized.
            auto checked = resolve_image(launch, timeout, server_pid_);
            if (!checked.ok()) return checked.status;
            if (checked.value != launch.executable) return {core::Error::image_mismatch};
            StartRequest request;
            request.expected = {launch.executable, launch.expected_sha256};
            request.client_pid = GetCurrentProcessId();
            request.port = launch.controller_port;
            request.tun = launch.tun;
            request.yaml = launch.yaml;
            request.secret = launch.secret;
            request.tun_name = launch.tun_name;
            std::vector<std::uint8_t> reply;
            StartReply parsed;
            if (!rpc(RequestKind::start, encode(request), reply, server_pid_, 15s) ||
                !decode(reply, parsed) || (!parsed.status.code && !parsed.pid)) {
                // A lost reply may already have created our child. The
                // service rejects stop from a different pipe client PID.
                remote_ = true;
                (void)stop_remote(3000);
                return {core::Error::launch_failed, ERROR_BROKEN_PIPE};
            }
            if (parsed.status.code != static_cast<std::uint32_t>(Code::ok)) {
                return from_wire(parsed.status);
            }
            remote_ = true;
            pid_.store(parsed.pid);
            return {};
        }
        const auto status = local_.start(launch, timeout);
        if (status.ok()) {
            local_active_ = true;
            pid_.store(local_.pid());
        }
        return status;
    }

    core::Result<core::ProcessState> poll() override {
        std::lock_guard lock(mutex_);
        if (remote_) {
            std::vector<std::uint8_t> reply;
            if (!rpc(RequestKind::poll, {}, reply, server_pid_, 1s)) {
                return {{core::Error::process_failed, ERROR_BROKEN_PIPE}, {}};
            }
            PollReply parsed;
            if (!decode(reply, parsed)) return {{core::Error::internal}, {}};
            if (parsed.status.code != static_cast<std::uint32_t>(Code::ok)) {
                return {from_wire(parsed.status), {}};
            }
            return {{}, {parsed.running, parsed.exit_code}};
        }
        if (local_active_) return local_.poll();
        return {};
    }

    core::Status stop(std::chrono::milliseconds timeout) override {
        std::lock_guard lock(mutex_);
        if (remote_) return stop_remote(static_cast<std::uint32_t>(
            std::clamp<long long>(timeout.count(), 0, 30000)));
        if (local_active_) {
            const auto status = local_.stop(timeout);
            if (status.ok()) {
                local_active_ = false;
                pid_.store(0);
            }
            return status;
        }
        return {};
    }

    std::uint32_t pid() const noexcept override { return pid_.load(); }

    std::optional<std::uint64_t> working_set() const noexcept override {
        std::lock_guard lock(mutex_);
        if (remote_) {
            std::vector<std::uint8_t> reply;
            if (!rpc(RequestKind::working_set, {}, reply, server_pid_, 200ms)) return {};
            WorkingSetReply parsed;
            if (!decode(reply, parsed) || parsed.status.code != static_cast<std::uint32_t>(Code::ok) ||
                !parsed.has) return {};
            return parsed.value;
        }
        if (local_active_) return local_.working_set();
        return {};
    }

private:
    core::Status stop_remote(std::uint32_t timeout_ms) {
        StopRequest request;
        request.timeout_ms = std::clamp<std::uint32_t>(timeout_ms, 0, 30000);
        std::vector<std::uint8_t> reply;
        if (!rpc(RequestKind::stop, encode(request), reply, server_pid_, std::chrono::milliseconds(request.timeout_ms) + 4s)) {
            return {core::Error::stop_failed, ERROR_BROKEN_PIPE};
        }
        StatusWire status;
        if (!decode(reply, status)) return {core::Error::internal};
        if (status.code != static_cast<std::uint32_t>(Code::ok)) return from_wire(status);
        remote_ = false;
        pid_.store(0);
        return from_wire(status);
    }

    mutable std::mutex mutex_;
    core::win::Process local_;
    bool local_active_ = false;
    bool remote_ = false;
    DWORD server_pid_ = 0;
    std::atomic<std::uint32_t> pid_{0};
};

std::wstring module_directory() {
    std::wstring path(32768, L'\0');
    const DWORD n = GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size()));
    path.resize(n);
    const auto slash = path.find_last_of(L"\\/");
    return slash == std::wstring::npos ? path : path.substr(0, slash);
}

} // namespace

bool available() {
    return WaitNamedPipeW(pipe_name, 0) != FALSE;
}

std::shared_ptr<core::ProcessBackend> make_backend() {
    return std::make_shared<Backend>();
}

EnsureResult ensure_service(const core::update::Installed& image) {
    if (image.version.empty() || !core::valid_path(image.path, false) || !valid_sha256(image.sha256))
        return EnsureResult::mismatch;
    const auto paths = install_paths();
    const ImageIdentity target{image.path, image.sha256};
    return ensure_matching_service([&] { return inspect_copy(target, paths); }, [&]() -> EnsureResult {
        const auto directory = module_directory();
        if (directory.empty()) return EnsureResult::missing;
        const auto helper = directory + L"\\" FC_TUN_HELPER_NAME;
        const DWORD attrs = GetFileAttributesW(helper.c_str());
        if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)))
            return EnsureResult::missing;
        // Hold the selected bytes across the UAC prompt. The installer
        // verifies the source and staged copy independently.
        auto pin = core::win::pin_image(image.path, image.sha256, 5s);
        if (!pin.ok() || !pin.value) return EnsureResult::mismatch;
        // A previous helper accepting "--install <path>" must not accidentally
        // treat a digest-bearing command as a successful legacy install.
        const auto parameters = L"--install-verified \"" + image.path + L"\" " +
                                std::wstring(image.sha256.begin(), image.sha256.end());
        SHELLEXECUTEINFOW info{};
        info.cbSize = sizeof(info);
        info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_FLAG_NO_UI;
        info.lpVerb = L"runas";
        info.lpFile = helper.c_str();
        info.lpParameters = parameters.c_str();
        info.nShow = SW_HIDE;
        if (!ShellExecuteExW(&info))
            return GetLastError() == ERROR_CANCELLED ? EnsureResult::cancelled : EnsureResult::failed;
        if (!info.hProcess) return EnsureResult::failed;
        const DWORD wait = WaitForSingleObject(info.hProcess, 90000);
        DWORD code = 1;
        if (wait == WAIT_OBJECT_0) (void)GetExitCodeProcess(info.hProcess, &code);
        CloseHandle(info.hProcess);
        if (wait != WAIT_OBJECT_0) return EnsureResult::failed;
        if (code == 1 || code == 2) return EnsureResult::mismatch;
        if (code == 5) return EnsureResult::busy;
        return code == 0 ? EnsureResult::ok : EnsureResult::failed;
    });
}

} // namespace fc::tun_service
