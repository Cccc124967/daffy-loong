#include "mac_session.h"
#include "home_runtime.h"
#include "wire_graph.h"

#include <yyjson.h>
#include <mach-o/dyld.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>
#include <array>
#include <cerrno>
#include <cstdlib>
#include <filesystem>
#include <future>
#include <iostream>

extern char** environ;
namespace fc {
// Only the two disposable loopback fixtures used by --route. This catalog
// never reads the Windows profile or requires the user's node credentials.
const std::vector<Endpoint>& endpoints() {
    static const std::vector<Endpoint> list{
        {"lab-relay", "Relay", "", "SOCKS5", 0},
        {"lab-exit", "Exit", "", "HTTP", 0}
    };
    return list;
}

namespace mac {
namespace {
std::string bytes(std::uint64_t n) {
    if (n < 1024) return std::to_string(n) + " B";
    if (n < 1024 * 1024) return std::format("{:.1f} KB", n / 1024.);
    return std::format("{:.1f} MB", n / 1048576.);
}

std::string executable() {
    uint32_t n = 0;
    _NSGetExecutablePath(nullptr, &n);
    std::vector<char> buf(n);
    if (_NSGetExecutablePath(buf.data(), &n) != 0) throw std::runtime_error("app path");
    return std::filesystem::canonical(buf.data()).string();
}

// No shell, no credentials, no inherited proxy selection. The helper checks
// launchd and the exact loopback sockets before reading its private token.
std::optional<std::string> run(const char* name) {
    const char* home = std::getenv("HOME");
    if (!home || home[0] != '/') return {};
    const auto tool = std::string(home) + "/.local/share/daffy-loong/wsm-mihomo/bin/fc-mihomo";
    const auto app = executable();
    const bool test = std::string_view(name) == "test";
    const char* args[]{tool.c_str(),name,test ? app.c_str() : nullptr,nullptr};
    int pipes[2];
    if (pipe(pipes)) return {};
    posix_spawn_file_actions_t actions;
    int status = posix_spawn_file_actions_init(&actions);
    pid_t pid = 0;
    if (status == 0) {
        status = posix_spawn_file_actions_addclose(&actions, pipes[0]);
        if (!status) status = posix_spawn_file_actions_adddup2(&actions, pipes[1], STDOUT_FILENO);
        if (!status) status = posix_spawn_file_actions_addclose(&actions, pipes[1]);
        if (!status) status = posix_spawn(&pid,tool.c_str(),&actions,nullptr,const_cast<char**>(args),environ);
        posix_spawn_file_actions_destroy(&actions);
    }
    close(pipes[1]);
    std::string out;
    if (!status) {
        char buffer[1024];
        for (;;) {
            auto count = read(pipes[0],buffer,sizeof(buffer));
            if (count < 0 && errno == EINTR) continue;
            if (count <= 0) break;
            if (out.size() < 8192) out.append(buffer,static_cast<size_t>(count));
        }
    }
    close(pipes[0]);
    if (status) return {};
    while (waitpid(pid,&status,0) < 0) if (errno != EINTR) return {};
    if (!WIFEXITED(status) || WEXITSTATUS(status)) return {};
    return out;
}

Snapshot execute(Command command) try {
    Snapshot next;
    const char* action = command == Command::start ? "start" : command == Command::stop ? "stop" :
                         command == Command::reload ? "reload" : command == Command::test ? "test" : nullptr;
    if (action) next.message = !run(action) ? "mac.failed" : command == Command::test ? "mac.passed" :
        command == Command::reload ? "mac.reloaded" : command == Command::start ? "host.running" : "host.stopped";
    auto result = run("snapshot");
    if (!result) throw std::runtime_error("lab unavailable");
    std::unique_ptr<yyjson_doc,decltype(&yyjson_doc_free)> doc(
        yyjson_read(result->data(),result->size(),YYJSON_READ_NOFLAG), yyjson_doc_free);
    auto* obj = yyjson_doc_get_root(doc.get());
    auto counter = [&](const char* key) {
        auto* number = yyjson_obj_get(obj,key);
        if (!yyjson_is_uint(number)) throw std::runtime_error("counter");
        return yyjson_get_uint(number);
    };
    if (counter("pid")) {
        auto* version = yyjson_get_str(yyjson_obj_get(obj,"version"));
        if (!version) throw std::runtime_error("version");
        next.version = version;
        next.sent = bytes(counter("up"));
        next.received = bytes(counter("down"));
        next.connections = std::to_string(counter("connections"));
        next.online = true;
    }
    return next;
} catch (...) {
    Snapshot error;
    error.message = "mac.unavailable";
    return error;
}

struct Session {
    Snapshot state;
    std::future<Snapshot> work;
    std::optional<Command> queued;
    Command action = Command::status;
    std::chrono::steady_clock::time_point next{};
};
Session session;

void launch(Command action) {
    session.action = action;
    session.work = std::async(std::launch::async, execute, action);
    if (action != Command::status) {
        session.state.busy = true;
        session.state.message = action == Command::test ? "mac.testing" : "mac.working";
    }
}
} // namespace

void request(Command command) {
    if (session.state.busy) return;
    if (session.work.valid()) session.queued = command;
    else launch(command);
}

Snapshot snapshot() {
    using namespace std::chrono_literals;
    auto now = std::chrono::steady_clock::now();
    if (session.work.valid() && session.work.wait_for(0s) == std::future_status::ready) {
        auto value = session.work.get();
        if (session.action == Command::status && value.message.empty() && session.state.message != "mac.unavailable")
            value.message = session.state.message;
        session.state = std::move(value);
        session.next = now + 2s;
    }
    if (!session.work.valid()) {
        if (session.queued) {
            launch(*session.queued);
            session.queued.reset();
        } else if (now >= session.next) launch(Command::status);
    }
    return session.state;
}

bool check_session() {
    auto result = execute(Command::status);
    if (result.online) std::cout << result.version << " upload=" << result.sent << " download=" << result.received
                                 << " connections=" << result.connections << '\n';
    return result.online;
}

int emit_route(const char* upstream, const char* exit) {
    const int a = parse_mixed_port(upstream), b = parse_mixed_port(exit);
    if (!a || !b || a == b) return 2;
    WireGraph graph;
    if (!graph.add(0) || !graph.add(1) || !graph.connect(WireGraph::start, 0) ||
        !graph.connect(0, 1) || !graph.connect(1, WireGraph::finish) || !graph.complete()) return 3;
    Home home;
    home.custom.push_back(graph.export_group({"lab", "LocalChain", {}, {}}));
    home.active_group = home.custom.front().id;
    auto path = graph.resolved_path();
    home.selected = path.back();
    home.relays.assign(path.begin(),path.end()-1);
    ConfigDemo plans;
    auto& p = plans.profiles.at(plans.selected);
    p = {};
    p.dns_enabled = false;
    p.groups = {{"local", "Lab", "select", {}}};
    p.groups.front().follow_home = true;
    p.rules = {{"IP-CIDR","127.0.0.1/32","local",true},{"MATCH","","@reject"}};
    const auto result = home_document(home, plans, endpoints(), 17891,
        [&](const std::vector<RouteHop>& hops) -> std::optional<std::vector<std::string>> {
            if (hops.size()!=2 || hops[0].id!="lab-relay" || hops[1].id!="lab-exit" ||
                hops[1].dialer!=hops[0].name) return {};
            return std::vector<std::string>{
                "{name: '" + hops[0].name + "', type: socks5, server: 127.0.0.1, port: " + std::to_string(a) + "}",
                "{name: '" + hops[1].name + "', type: http, server: 127.0.0.1, port: " + std::to_string(b) +
                ", dialer-proxy: '" + hops[1].dialer + "'}"};
        });
    if (!result.document) return 4;
    std::cout << result.document->body();
    return 0;
}
} // namespace mac
} // namespace fc
