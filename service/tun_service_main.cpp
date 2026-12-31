#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <aclapi.h>
#include <shellapi.h>
#include <sddl.h>

#include <fc/core_platform.h>
#include "../core/src/windows_process.h"
#include "tun_service_protocol.h"
#include "tun_service_identity.h"
#include "tun_service_paths.h"
#include "tun_service_files.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cwchar>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace {

using namespace fc;
using namespace fc::tun_service;

ImageIdentity g_image;
bool g_temporary = false;
std::wstring g_core_home;
HANDLE g_stop_event = nullptr;
SERVICE_STATUS_HANDLE g_status_handle = nullptr;
DWORD g_checkpoint = 1;

std::mutex g_session_mutex;
struct Session;
std::unique_ptr<Session> g_session;

Code wire_code(core::Error e) {
    switch (e) {
    case core::Error::none: return Code::ok;
    case core::Error::invalid_options: return Code::invalid_options;
    case core::Error::invalid_path: return Code::invalid_path;
    case core::Error::invalid_request: return Code::invalid_request;
    case core::Error::busy: return Code::busy;
    case core::Error::not_running: return Code::not_running;
    case core::Error::access_denied: return Code::access_denied;
    case core::Error::launch_failed: return Code::launch_failed;
    case core::Error::job_failed: return Code::job_failed;
    case core::Error::stdin_failed: return Code::stdin_failed;
    case core::Error::timeout: return Code::timeout;
    case core::Error::process_failed: return Code::process_failed;
    case core::Error::process_exited: return Code::process_exited;
    case core::Error::stop_failed: return Code::stop_failed;
    case core::Error::image_mismatch: return Code::image_mismatch;
    case core::Error::controller_unavailable: return Code::controller_unavailable;
    case core::Error::config_mismatch: return Code::config_mismatch;
    default: return Code::internal;
    }
}

StatusWire wire_status(const core::Status& s) {
    return status_wire(static_cast<std::uint32_t>(wire_code(s.error)), s.native_code, s.forced);
}
StatusWire wire_status(Code c, std::uint32_t native = 0) {
    return status_wire(static_cast<std::uint32_t>(c), native, false);
}

struct Session {
    std::mutex mutex;
    core::win::Process process;
    HANDLE client = nullptr;
    HANDLE cancel = nullptr;
    std::thread watcher;
    bool started = false;
    std::uint32_t process_id = 0;
    std::uint32_t owner_pid = 0;

    ~Session() { shutdown(3000); }

    core::Status start(const StartRequest& request, std::uint32_t timeout_ms) {
        // Retain the pipe caller before the potentially slow launch so a
        // recycled PID cannot become the owner during process creation.
        owner_pid = request.client_pid;
        client = OpenProcess(SYNCHRONIZE, FALSE, owner_pid);
        cancel = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!client || !cancel || WaitForSingleObject(client, 0) != WAIT_TIMEOUT)
            return {core::Error::access_denied};
        core::Launch launch;
        launch.executable = g_image.executable;
        launch.expected_sha256 = g_temporary ? request.expected.sha256 : g_image.sha256;
        launch.home = g_core_home;
        launch.yaml = request.yaml;
        launch.controller_port = request.port;
        launch.secret = request.secret;
        launch.tun = request.tun;
        launch.tun_name = request.tun_name;
        auto status = process.start(launch, std::chrono::milliseconds(timeout_ms));
        if (!status.ok()) return status;
        process_id = process.pid();
        started = true;
        if (WaitForSingleObject(client, 0) != WAIT_TIMEOUT) return {core::Error::access_denied};
        watcher = std::thread([this] {
            HANDLE waits[2] = {client, cancel};
            const auto result = WaitForMultipleObjects(2, waits, FALSE, INFINITE);
            if (result == WAIT_OBJECT_0) {
                std::lock_guard lock(mutex);
                if (started) (void)process.stop(std::chrono::milliseconds(3000));
            }
        });
        return {};
    }

    core::Result<core::ProcessState> poll() {
        std::lock_guard lock(mutex);
        if (!started) return {{core::Error::not_running}, {}};
        return process.poll();
    }

    std::optional<std::uint64_t> working_set() {
        std::lock_guard lock(mutex);
        if (!started) return {};
        auto polled = process.poll();
        if (!polled.ok() || !polled.value.running) return {};
        return process.working_set();
    }

    core::Status stop(std::uint32_t timeout_ms) {
        std::lock_guard lock(mutex);
        if (!started) return {};
        const auto result = process.stop(std::chrono::milliseconds(timeout_ms));
        if (result.ok()) started = false;
        return result;
    }

    void shutdown(std::uint32_t timeout_ms) {
        if (cancel) SetEvent(cancel);
        (void)stop(timeout_ms);
        if (watcher.joinable()) watcher.join();
        if (client) { CloseHandle(client); client = nullptr; }
        if (cancel) { CloseHandle(cancel); cancel = nullptr; }
    }
};

bool wait_io(HANDLE pipe, OVERLAPPED& ov, DWORD& done) {
    HANDLE waits[2] = {ov.hEvent, g_stop_event};
    const auto result = WaitForMultipleObjects(2, waits, FALSE, INFINITE);
    if (result == WAIT_OBJECT_0) {
        return GetOverlappedResult(pipe, &ov, &done, FALSE) != FALSE;
    }
    CancelIoEx(pipe, &ov);
    DWORD ignored = 0;
    (void)GetOverlappedResult(pipe, &ov, &ignored, TRUE);
    return false;
}

bool io_exact(HANDLE pipe, void* buffer, DWORD size, bool write) {
    auto* bytes = static_cast<unsigned char*>(buffer);
    DWORD offset = 0;
    while (offset < size) {
        OVERLAPPED ov{};
        ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!ov.hEvent) return false;
        DWORD written = 0;
        const BOOL ok = write ? WriteFile(pipe, bytes + offset, size - offset, nullptr, &ov)
                              : ReadFile(pipe, bytes + offset, size - offset, nullptr, &ov);
        bool success = false;
        if (ok) {
            success = GetOverlappedResult(pipe, &ov, &written, FALSE) != FALSE;
        } else if (GetLastError() == ERROR_IO_PENDING) {
            success = wait_io(pipe, ov, written);
        }
        CloseHandle(ov.hEvent);
        if (!success || written == 0) return false;
        offset += written;
    }
    return true;
}

bool read_frame(HANDLE pipe, FrameHeader& header, std::vector<std::uint8_t>& payload) {
    if (!io_exact(pipe, &header, sizeof(header), false)) return false;
    if (header.magic != frame_magic || header.version != protocol_version || header.reserved ||
        header.size > max_payload) return false;
    payload.resize(header.size);
    return header.size == 0 || io_exact(pipe, payload.data(), header.size, false);
}

bool write_frame(HANDLE pipe, RequestKind kind, const std::vector<std::uint8_t>& payload) {
    FrameHeader header;
    header.kind = static_cast<std::uint32_t>(kind);
    header.size = static_cast<std::uint32_t>(payload.size());
    return io_exact(pipe, &header, sizeof(header), true) &&
           (payload.empty() || io_exact(pipe, const_cast<std::uint8_t*>(payload.data()),
                                         static_cast<DWORD>(payload.size()), true));
}

bool connect_pipe(HANDLE pipe) {
    OVERLAPPED ov{};
    ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!ov.hEvent) return false;
    bool connected = false;
    const BOOL ok = ConnectNamedPipe(pipe, &ov);
    if (ok) {
        connected = true;
    } else {
        const DWORD error = GetLastError();
        if (error == ERROR_PIPE_CONNECTED) {
            connected = true;
        } else if (error == ERROR_IO_PENDING) {
            DWORD done = 0;
            connected = wait_io(pipe, ov, done);
        }
    }
    CloseHandle(ov.hEvent);
    return connected;
}

// A PID can be reused after a desktop exits. Keep its original process
// handle and retire an abandoned session before answering another client.
void reap_session() {
    if (g_session && WaitForSingleObject(g_session->client, 0) == WAIT_OBJECT_0) g_session.reset();
}

IdentityReply identity() {
    return {g_image, g_session ? g_session->owner_pid : 0, g_temporary};
}

std::vector<std::uint8_t> handle_request(std::uint32_t kind, const std::vector<std::uint8_t>& payload,
                                         std::uint32_t caller) {
    std::lock_guard lock(g_session_mutex);
    // Preserve the reply shape on a race with another session. Otherwise
    // a rejected start looks like a lost reply and triggers a spurious stop.
    auto reject = [kind](Code code) {
        const auto status = wire_status(code);
        switch (static_cast<RequestKind>(kind)) {
        case RequestKind::start: return encode(StartReply{status});
        case RequestKind::poll: return encode(PollReply{status});
        case RequestKind::working_set: return encode(WorkingSetReply{status});
        default: return encode(status);
        }
    };
    if (WaitForSingleObject(g_stop_event, 0) != WAIT_TIMEOUT) return reject(Code::busy);
    reap_session();
    if (!caller) return reject(Code::access_denied);
    if (kind == static_cast<std::uint32_t>(RequestKind::identity)) {
        if (!payload.empty()) return encode(wire_status(Code::invalid_request));
        return encode(identity());
    }
    if (g_session && caller != g_session->owner_pid) return reject(Code::busy);
    switch (static_cast<RequestKind>(kind)) {
    case RequestKind::start: {
        StartRequest request;
        StartReply reply;
        const Code decision = decode(payload, request) ? authorize_start(identity(), request, caller) :
                                                       Code::invalid_request;
        if (decision != Code::ok) {
            reply.status = wire_status(decision);
            return encode(reply);
        }
        auto next = std::make_unique<Session>();
        auto status = next->start(request, 12000);
        reply.status = wire_status(status);
        if (status.ok()) {
            reply.pid = next->process_id;
            g_session = std::move(next);
        }
        return encode(reply);
    }
    case RequestKind::stop: {
        StopRequest request;
        if (!decode(payload, request) || request.timeout_ms > 30000) {
            return encode(wire_status(Code::invalid_request));
        }
        if (!g_session) return encode(wire_status(Code::ok));
        // Retain the process handles and death watcher if a retry is needed.
        const auto result = g_session->stop(request.timeout_ms);
        if (result.ok()) g_session.reset();
        return encode(wire_status(result));
    }
    case RequestKind::poll: {
        PollReply reply;
        if (!g_session) {
            reply.status = wire_status(Code::not_running);
            return encode(reply);
        }
        auto polled = g_session->poll();
        reply.status = wire_status(polled.status);
        if (polled.ok()) {
            reply.running = polled.value.running;
            reply.exit_code = polled.value.exit_code;
        }
        return encode(reply);
    }
    case RequestKind::working_set: {
        WorkingSetReply reply;
        reply.status = wire_status(Code::ok);
        if (g_session) {
            const auto value = g_session->working_set();
            if (value) { reply.has = true; reply.value = *value; }
        }
        return encode(reply);
    }
    default:
        return encode(wire_status(Code::invalid_request));
    }
}

HANDLE create_pipe() {
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;IU)", SDDL_REVISION_1, &sd, nullptr))
        return INVALID_HANDLE_VALUE;
    SECURITY_ATTRIBUTES sa{sizeof(sa), sd, FALSE};
    HANDLE pipe = CreateNamedPipeW(pipe_name,
                            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
                            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                            1, 64 * 1024, 64 * 1024, 0, &sa);
    const auto error = GetLastError();
    LocalFree(sd);
    if (pipe == INVALID_HANDLE_VALUE) SetLastError(error);
    return pipe;
}

void pipe_loop(HANDLE pipe) {
    while (WaitForSingleObject(g_stop_event, 0) != WAIT_OBJECT_0) {
        if (connect_pipe(pipe)) {
            FrameHeader header;
            std::vector<std::uint8_t> payload;
            ULONG caller = 0;
            if (GetNamedPipeClientProcessId(pipe, &caller) && caller && read_frame(pipe, header, payload)) {
                const auto reply = handle_request(header.kind, payload, caller);
                (void)write_frame(pipe, static_cast<RequestKind>(header.kind), reply);
            }
            FlushFileBuffers(pipe);
        }
        DisconnectNamedPipe(pipe);
    }
    CloseHandle(pipe);
}

std::wstring module_path() {
    std::wstring path(32768, L'\0');
    const DWORD n = GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size()));
    path.resize(n);
    return path;
}

#include "tun_service_install.h"

void WINAPI service_handler(DWORD control) {
    if (control == SERVICE_CONTROL_STOP || control == SERVICE_CONTROL_SHUTDOWN) {
        // A refresh racing a start must not tear down a live tunnel.
        // OS shutdown still always requests cleanup.
        std::unique_lock lock(g_session_mutex, std::defer_lock);
        if (control == SERVICE_CONTROL_STOP && (!lock.try_lock() ||
            (g_session && WaitForSingleObject(g_session->client, 0) != WAIT_OBJECT_0))) return;
        if (g_stop_event) SetEvent(g_stop_event);
        if (g_status_handle) {
            SERVICE_STATUS status{};
            status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
            status.dwCurrentState = SERVICE_STOP_PENDING;
            status.dwControlsAccepted = 0;
            status.dwCheckPoint = ++g_checkpoint;
            status.dwWaitHint = 5000;
            SetServiceStatus(g_status_handle, &status);
        }
    }
}

std::string digest_arg(std::wstring_view value) {
    if (value.size() != 64 || value.find_first_not_of(L"0123456789abcdef") != value.npos) return {};
    std::string digest;
    for (wchar_t c : value) digest += static_cast<char>(c);
    return digest;
}

void WINAPI service_main(DWORD, LPWSTR*) {
    g_status_handle = RegisterServiceCtrlHandlerW(service_name, service_handler);
    if (!g_status_handle) return;
    SERVICE_STATUS status{};
    status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    status.dwCurrentState = SERVICE_START_PENDING;
    status.dwCheckPoint = ++g_checkpoint;
    status.dwWaitHint = 5000;
    SetServiceStatus(g_status_handle, &status);

    const auto paths = install_paths();
    if (paths.core.empty() || g_image.executable != paths.core || g_core_home != paths.home ||
        !valid_sha256(g_image.sha256) ||
        !core::win::pin_image(g_image.executable, g_image.sha256, std::chrono::seconds(5)).ok()) {
        status.dwCurrentState = SERVICE_STOPPED;
        status.dwWin32ExitCode = ERROR_BAD_ARGUMENTS;
        SetServiceStatus(g_status_handle, &status);
        return;
    }
    g_stop_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!g_stop_event) {
        status.dwCurrentState = SERVICE_STOPPED;
        status.dwWin32ExitCode = GetLastError();
        SetServiceStatus(g_status_handle, &status);
        return;
    }
    // Do not let the installer commit an upgrade if the new service cannot
    // acquire its control pipe. Retain the instance across requests.
    HANDLE pipe = create_pipe();
    if (pipe == INVALID_HANDLE_VALUE) {
        status.dwCurrentState = SERVICE_STOPPED;
        status.dwWin32ExitCode = GetLastError();
        CloseHandle(g_stop_event);
        g_stop_event = nullptr;
        SetServiceStatus(g_status_handle, &status);
        return;
    }
    std::thread worker(pipe_loop, pipe);
    status.dwCurrentState = SERVICE_RUNNING;
    status.dwControlsAccepted = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN;
    status.dwCheckPoint = 0;
    status.dwWaitHint = 0;
    SetServiceStatus(g_status_handle, &status);

    WaitForSingleObject(g_stop_event, INFINITE);
    {
        std::lock_guard lock(g_session_mutex);
        g_session.reset();
    }
    if (worker.joinable()) worker.join();
    CloseHandle(g_stop_event);
    g_stop_event = nullptr;

    status.dwCurrentState = SERVICE_STOPPED;
    status.dwControlsAccepted = 0;
    SetServiceStatus(g_status_handle, &status);
}

} // namespace

int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR, int) {
    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (!argv) return 1;
    if (argc == 4 && std::wcscmp(argv[1], L"--install-verified") == 0) {
        const auto digest = digest_arg(argv[3]);
        const int result = digest.empty() ? 2 : install_service(argv[2], digest);
        LocalFree(argv);
        return result;
    }
    if (argc == 2 && std::wcscmp(argv[1], L"--uninstall") == 0) {
        const int result = uninstall_service();
        LocalFree(argv);
        return result;
    }
    if ((argc != 4 && argc != 5) || std::wcscmp(argv[1], L"--service") != 0) {
        LocalFree(argv);
        return 1;
    }
    g_image.executable = argv[2];
    g_core_home = argv[3];
    if (argc == 5) g_image.sha256 = digest_arg(argv[4]);
    LocalFree(argv);
    SERVICE_TABLE_ENTRYW table[] = {
        {const_cast<LPWSTR>(service_name), service_main},
        {nullptr, nullptr},
    };
    if (StartServiceCtrlDispatcherW(table)) return 0;
#ifdef DAFFY_WIN_ACCEPTANCE
    if (GetLastError() != ERROR_FAILED_SERVICE_CONTROLLER_CONNECT || argc != 4) return 1;
    // Existing console helper for isolated acceptance only. An SCM launch
    // always needs the digest and never falls back to this path.
    g_temporary = true;
    (void)CreateDirectoryW(g_core_home.c_str(), nullptr);
    g_stop_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!g_stop_event) return 1;
    HANDLE pipe = create_pipe();
    if (pipe == INVALID_HANDLE_VALUE) return 1;
    pipe_loop(pipe);
    return 0;
#else
    return 1;
#endif
}
