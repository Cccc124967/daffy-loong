#include "windows_process.h"
#include "paths.h"
#include "update_pin.h"

#include <windows.h>
#include <psapi.h>

#include <algorithm>
#include <cstddef>
#include <utility>
#include <vector>

namespace fc::core::win {
namespace {

using Clock = std::chrono::steady_clock;
using Deadline = Clock::time_point;
using Millis = std::chrono::milliseconds;
using View = std::wstring_view;

Status failure(Error error, DWORD code = GetLastError()) noexcept {
    if (code == ERROR_ACCESS_DENIED || code == ERROR_PRIVILEGE_NOT_HELD) error = Error::access_denied;
    return {error, code};
}

DWORD remaining(Deadline until) noexcept {
    const auto left = std::chrono::ceil<Millis>(until - Clock::now());
    return left.count() > 0 ? static_cast<DWORD>(left.count()) : 0;
}

struct Handle {
    HANDLE value = nullptr;
    Handle() = default;
    explicit Handle(HANDLE raw) noexcept : value(raw) {}
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
    Handle(Handle&& other) noexcept : value(std::exchange(other.value, nullptr)) {}
    ~Handle() { reset(); }
    explicit operator bool() const noexcept { return value && value != INVALID_HANDLE_VALUE; }
    void reset() noexcept {
        if (*this) CloseHandle(value);
        value = nullptr;
    }
};

bool equal_path(View a, View b) noexcept {
    return a.size() == b.size() && CompareStringOrdinal(a.data(), static_cast<int>(a.size()),
        b.data(), static_cast<int>(b.size()), TRUE) == CSTR_EQUAL;
}

// Open each component without following reparse points, and deny deletion
// while the owned process is alive. Also deny writes to the executable.
Status pin(const std::wstring& path, bool directory, std::vector<Handle>& pins, Deadline until) {
    wchar_t drive[] = {path[0], L':', L'\\', 0};
    const wchar_t device[] = {path[0], L':', 0};
    wchar_t target[4096]{};
    if (!QueryDosDeviceW(device, target, 4096)) return failure(Error::invalid_path);
    if (!View(target).starts_with(L"\\Device\\HarddiskVolume") ||
        GetDriveTypeW(drive) != DRIVE_FIXED) return {Error::invalid_path};

    std::wstring resolved(32768, L'\0');
    for (auto end = path.find(L'\\', 3); ; end = path.find(L'\\', end + 1)) {
        if (!remaining(until)) return {Error::timeout};
        const bool folder = directory || end != std::wstring::npos;
        const auto prefix = L"\\\\?\\" + path.substr(0, end);
        const DWORD access = folder ? (FILE_TRAVERSE | FILE_READ_ATTRIBUTES) : GENERIC_READ;
        Handle file{CreateFileW(prefix.c_str(), access,
            FILE_SHARE_READ | (folder ? FILE_SHARE_WRITE : 0u), nullptr, OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr)};
        if (!file) return failure(Error::invalid_path);
        BY_HANDLE_FILE_INFORMATION info{};
        if (!GetFileInformationByHandle(file.value, &info)) return failure(Error::invalid_path);
        if (GetFileType(file.value) != FILE_TYPE_DISK ||
            (info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_OFFLINE)) ||
            ((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) != folder)
            return {Error::invalid_path};
        const DWORD length = GetFinalPathNameByHandleW(file.value, resolved.data(),
            static_cast<DWORD>(resolved.size()), FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
        if (!length) return failure(Error::invalid_path);
        if (length >= resolved.size() || !equal_path(prefix, View(resolved.data(), length)))
            return {Error::invalid_path};
        pins.push_back(std::move(file));
        if (end == std::wstring::npos) return {};
    }
}

// A replacement environment avoids all inherited CLASH_*, proxy, post-up,
// post-down, debug and key-log settings. Do not copy parent environment data.
Status environment(const std::wstring& home, std::wstring& block) {
    std::wstring windows(32768, L'\0'), system(32768, L'\0');
    auto length = GetSystemWindowsDirectoryW(windows.data(), static_cast<UINT>(windows.size()));
    if (!length || length >= windows.size()) return failure(Error::launch_failed);
    windows.resize(length);
    length = GetSystemDirectoryW(system.data(), static_cast<UINT>(system.size()));
    if (!length || length >= system.size()) return failure(Error::launch_failed);
    system.resize(length);
    const auto add = [&](View key, View value) {
        block.append(key);
        block.append(value);
        block.push_back(L'\0');
    };
    add(L"APPDATA=", home);
    add(L"GOTRACEBACK=", L"none");
    add(L"LOCALAPPDATA=", home);
    add(L"PATH=", system);
    add(L"SystemRoot=", windows);
    add(L"TEMP=", home);
    add(L"TMP=", home);
    add(L"USERPROFILE=", home);
    add(L"WINDIR=", windows);
    block.push_back(L'\0');
    return {};
}

struct Attributes {
    std::vector<std::byte> storage;
    LPPROC_THREAD_ATTRIBUTE_LIST list = nullptr;
    Attributes() = default;
    Attributes(const Attributes&) = delete;
    Attributes& operator=(const Attributes&) = delete;
    ~Attributes() { if (list) DeleteProcThreadAttributeList(list); }

    Status prepare(HANDLE (&inherit)[2], HANDLE& job) {
        SIZE_T size = 0;
        InitializeProcThreadAttributeList(nullptr, 2, 0, &size);
        if (!size) return failure(Error::launch_failed);
        storage.resize(size);
        auto raw = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(storage.data());
        if (!InitializeProcThreadAttributeList(raw, 2, 0, &size)) return failure(Error::launch_failed);
        list = raw;
        // Assign during creation, closing the crash window before a separate
        // AssignProcessToJobObject call. Never retry without the job.
        if (!UpdateProcThreadAttribute(list, 0, PROC_THREAD_ATTRIBUTE_JOB_LIST,
                                       &job, sizeof(job), nullptr, nullptr))
            return failure(Error::job_failed);
        for (const auto handle : inherit)
            if (!SetHandleInformation(handle, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT))
                return failure(Error::launch_failed);
        if (!UpdateProcThreadAttribute(list, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                                       inherit, sizeof(inherit), nullptr, nullptr))
            return failure(Error::launch_failed);
        return {};
    }
};

} // namespace

Result<std::unique_ptr<ImagePin>> pin_image(const std::wstring& path, std::string_view sha, Millis timeout) {
    if (!valid_path(path, false)) return {{Error::invalid_path}};
    struct Guard final : ImagePin { std::vector<Handle> pins; };
    auto hold = std::make_unique<Guard>();
    const auto end = Clock::now() + timeout;
    if (auto s = pin(path, false, hold->pins, end); !s.ok()) return {s};
    const auto status = update::verify_file(hold->pins.back().value, sha);
    if (!status.ok()) return {{Error::image_mismatch, status.native_code}};
    if (Clock::now() >= end) return {{Error::timeout}};
    return {{}, std::move(hold)};
}

struct Process::State {
    enum class Mode { run, validate };
    std::vector<Handle> pins;
    Handle writer;
    Handle process;
    Handle job; // Last owned job handle closes first, even after a failed start.
    DWORD id = 0;
    bool joined = false;
    bool forced = false;
    bool terminating = false;

    Status spawn(const Launch& launch, Deadline until, Mode mode) {
        if (auto s = pin(launch.executable, false, pins, until); !s.ok()) return s;
        if (!launch.expected_sha256.empty()) {
            auto result = update::verify_file(pins.back().value, launch.expected_sha256);
            if (!result.ok()) return {Error::image_mismatch, result.native_code};
        }
        if (auto s = pin(launch.home, true, pins, until); !s.ok()) return s;
        std::wstring env;
        if (auto s = environment(launch.home, env); !s.ok()) return s;
        // Both validated paths exclude quotes and trailing backslashes.
        std::wstring command = L"\"" + launch.executable + L"\"";
        if (mode == Mode::validate) command += L" -t";
        command += L" -d \"" + launch.home + L"\" -f -";
        if (command.size() >= 32767) return {Error::invalid_path};

        job.value = CreateJobObjectW(nullptr, nullptr);
        if (!job) return failure(Error::job_failed);
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if (mode == Mode::validate) {
            // Validation needs only the pinned executable. The verifier's
            // signalled process handle then accounts for the entire job.
            limits.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
            limits.BasicLimitInformation.ActiveProcessLimit = 1;
        }
        if (!SetInformationJobObject(job.value, JobObjectExtendedLimitInformation, &limits, sizeof(limits)))
            return failure(Error::job_failed);

        Handle reader;
        if (!CreatePipe(&reader.value, &writer.value, nullptr, 65536)) return failure(Error::stdin_failed);
        // Only change the writer. Go's io.ReadAll requires a blocking reader
        // and EOF. A full byte pipe must yield a short write instead of hanging.
        DWORD pipe_mode = PIPE_READMODE_BYTE | PIPE_NOWAIT;
        if (!SetNamedPipeHandleState(writer.value, &pipe_mode, nullptr, nullptr))
            return failure(Error::stdin_failed);
        Handle sink{CreateFileW(L"NUL", GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr)};
        if (!sink) return failure(Error::launch_failed);
        if (GetFileType(sink.value) != FILE_TYPE_CHAR) return {Error::launch_failed};
        HANDLE inherit[]{reader.value, sink.value};
        Attributes attributes;
        if (auto s = attributes.prepare(inherit, job.value); !s.ok()) return s;
        STARTUPINFOEXW info{};
        info.StartupInfo.cb = sizeof(info);
        info.StartupInfo.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
        info.StartupInfo.wShowWindow = SW_HIDE;
        info.StartupInfo.hStdInput = reader.value;
        info.StartupInfo.hStdOutput = info.StartupInfo.hStdError = sink.value;
        info.lpAttributeList = attributes.list;

        if (!remaining(until)) return {Error::timeout};
        constexpr DWORD flags = EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW |
                                CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT;
        PROCESS_INFORMATION child{};
        if (!CreateProcessW(launch.executable.c_str(), command.data(), nullptr, nullptr, TRUE,
                            flags, env.data(), launch.home.c_str(), &info.StartupInfo, &child))
            return failure(Error::launch_failed);
        reader.reset();
        sink.reset();
        Handle thread{child.hThread};
        process.value = child.hProcess;
        id = child.dwProcessId;
        if (!remaining(until)) return {Error::timeout};
        BOOL assigned = FALSE;
        if (!IsProcessInJob(process.value, job.value, &assigned)) return failure(Error::job_failed);
        if (!assigned) return {Error::job_failed};
        joined = true;
        const DWORD suspended = ResumeThread(thread.value);
        if (suspended == static_cast<DWORD>(-1)) return failure(Error::launch_failed);
        if (suspended != 1) return {Error::launch_failed};

        std::string_view input = launch.yaml;
        while (!input.empty()) {
            if (!remaining(until)) return {Error::timeout};
            const auto amount = static_cast<DWORD>((std::min)(input.size(), std::size_t{65536}));
            DWORD sent = 0;
            if (!WriteFile(writer.value, input.data(), amount, &sent, nullptr)) return failure(Error::stdin_failed);
            input.remove_prefix(sent);
            if (sent) continue;
            const auto wait = WaitForSingleObject(process.value, (std::min)(remaining(until), 2ul));
            if (wait == WAIT_FAILED) return failure(Error::process_failed);
            if (wait == WAIT_OBJECT_0) return {Error::process_exited};
        }
        if (!remaining(until)) return {Error::timeout};
        writer.reset(); // EOF only after the complete YAML has been sent.
        if (mode == Mode::validate) {
            // A fast checker can already be gone at EOF. Only a confirmed
            // zero exit means the exact document passed native validation.
            const auto wait = WaitForSingleObject(process.value, remaining(until));
            if (wait == WAIT_TIMEOUT || Clock::now() >= until) return {Error::timeout};
            if (wait != WAIT_OBJECT_0) return failure(Error::process_failed);
            DWORD code = 0;
            if (!GetExitCodeProcess(process.value, &code)) return failure(Error::process_failed);
            return code ? Status{Error::invalid_profile, code} : Status{};
        }
        const auto state = poll();
        if (!state.ok()) return state.status;
        if (!state.value.running) return {Error::process_exited, state.value.exit_code};
        return {};
    }

    Result<ProcessState> poll() const noexcept {
        const auto wait = WaitForSingleObject(process.value, 0);
        if (wait == WAIT_TIMEOUT) return {{}, {true, 0}};
        if (wait != WAIT_OBJECT_0) return {failure(Error::process_failed)};
        DWORD code = 0;
        if (!GetExitCodeProcess(process.value, &code)) return {failure(Error::process_failed)};
        return {{}, {false, code}};
    }

    Status shutdown(Deadline until, bool grace) noexcept {
        // CREATE_NO_WINDOW has no shared console. Never attach to the caller's
        // console or broadcast a signal. Give a natural exit a short grace period.
        const DWORD delay = grace && !forced ? (std::min)(remaining(until) / 4, 200ul) : 0;
        auto wait = WaitForSingleObject(process.value, delay);
        for (;;) {
            if (wait == WAIT_FAILED) return {Error::stop_failed, GetLastError(), forced};
            if (wait == WAIT_OBJECT_0) {
                JOBOBJECT_BASIC_ACCOUNTING_INFORMATION info{};
                if (!QueryInformationJobObject(job.value, JobObjectBasicAccountingInformation,
                                               &info, sizeof(info), nullptr))
                    return {Error::stop_failed, GetLastError(), forced};
                if (!info.ActiveProcesses) return {Error::none, 0, forced};
            }
            if (!terminating) {
                // An assignment verification failure leaves the primary thread
                // suspended. Its creation handle still identifies our exact child.
                const auto killed = joined ? TerminateJobObject(job.value, ERROR_PROCESS_ABORTED)
                                           : TerminateProcess(process.value, ERROR_PROCESS_ABORTED);
                if (!killed) {
                    const auto rc = GetLastError();
                    // Do not leave the child executing (or waiting on a partial
                    // stdin stream) merely because terminating the tree failed.
                    // The job remains owned and must be checked again on retry.
                    if (joined && wait == WAIT_TIMEOUT &&
                        TerminateProcess(process.value, ERROR_PROCESS_ABORTED)) forced = true;
                    return {Error::stop_failed, rc, forced};
                }
                terminating = forced = true;
            }
            const DWORD left = remaining(until);
            if (!left) return {Error::timeout, WAIT_TIMEOUT, forced};
            if (wait == WAIT_OBJECT_0) Sleep((std::min)(left, 2ul));
            else wait = WaitForSingleObject(process.value, left);
        }
    }
};

Status validate_config(const Launch& launch, Millis timeout) {
    if (timeout.count() <= 0 || timeout.count() >= INFINITE) return {Error::timeout};
    const auto until = Clock::now() + timeout;
    if (!valid_path(launch.executable, false) || !valid_path(launch.home, true)) return {Error::invalid_path};
    if (launch.expected_sha256.empty()) return {Error::image_mismatch};
    if (launch.yaml.empty() || launch.yaml.find('\0') != std::string::npos) return {Error::invalid_profile};

    // Do not touch the active Process. The verifier has its own process,
    // pipes and job, so a hung check can only terminate the verifier's tree.
    Process::State verifier;
    Status result;
    try {
        result = verifier.spawn(launch, until, Process::State::Mode::validate);
    } catch (...) {
        result = {Error::internal};
    }
    // On a normal exit the process is already signalled. Job accounting can
    // lag that signal, so do not mistake that delay for a live descendant.
    if (verifier.process && !result.ok() && result.error != Error::invalid_profile)
        verifier.shutdown(until, false);
    return result;
}

Process::Process() noexcept = default;
Process::~Process() = default;

Status Process::start(const Launch& launch, Millis timeout) {
    if (state_) return {Error::busy};
    if (timeout.count() <= 0 || timeout.count() >= INFINITE) return {Error::invalid_options};
    const auto until = Clock::now() + timeout;
    Status result;
    try {
        if (!valid_path(launch.executable, false) || !valid_path(launch.home, true))
            return {Error::invalid_path};
        if (!launch.controller_port || launch.secret.empty() || launch.yaml.empty() ||
            launch.yaml.find('\0') != std::string::npos) return {Error::invalid_profile};
        state_ = std::make_unique<State>();
        result = state_->spawn(launch, until, State::Mode::run);
    } catch (...) {
        // Never copy exception text or command/configuration data to diagnostics.
        result = {Error::internal};
    }
    if (result.ok()) return {};
    if (state_ && state_->process) {
        const auto closed = state_->shutdown(until, false);
        if (!closed.ok()) return closed; // Keep handles for an explicit retry.
        result.forced = closed.forced;
    }
    state_.reset();
    return result;
}

Result<ProcessState> Process::poll() {
    return state_ ? state_->poll() : Result<ProcessState>{};
}

Status Process::stop(Millis timeout) {
    if (!state_) return {};
    if (timeout.count() < 0 || timeout.count() >= INFINITE) return {Error::invalid_options};
    auto status = state_->shutdown(Clock::now() + timeout, true);
    if (status.ok()) state_.reset();
    return status;
}

std::uint32_t Process::pid() const noexcept { return state_ ? state_->id : 0; }

std::optional<std::uint64_t> Process::working_set() const noexcept {
    // Only use the handle retained from CreateProcess. Never reopen a PID.
    if (!state_ || !state_->process || WaitForSingleObject(state_->process.value, 0) != WAIT_TIMEOUT)
        return {};
    PROCESS_MEMORY_COUNTERS counters{};
    if (!GetProcessMemoryInfo(state_->process.value, &counters, sizeof counters)) return {};
    return counters.WorkingSetSize;
}

} // namespace fc::core::win
