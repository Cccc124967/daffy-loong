// No login item, setuid bit or background service. The GUI owns the sole
// writer of stdin. Losing the GUI closes the pipe, including on a crash.
#include <sys/stat.h>
#include <sys/wait.h>
#include <signal.h>
#include <cstring>
#include <unistd.h>
#include <fcntl.h>
#include <poll.h>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <filesystem>
#include <chrono>
#include <charconv>
#include "mac_sockets.h"

namespace {
using namespace fc::mac;
constexpr auto image=core_path;
bool transfer(int fd, char* buf, size_t size, bool input) {
    while (size) {
        auto n = input ? read(fd,buf,size) : write(fd,buf,size);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        size -= n;
        buf += n;
    }
    return true;
}
// A one-shot query can inspect only the installed core spawned by our guard.
// Check parentage and process start time on both sides of the snapshot.
std::optional<proc_bsdinfo> managed(pid_t pid) {
    proc_bsdinfo info{};
    char path[PROC_PIDPATHINFO_MAXSIZE]{};
    if (pid < 2 || proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, sizeof info) != sizeof info ||
        info.pbi_pid != unsigned(pid) || info.pbi_ppid < 2 ||
        proc_pidpath(pid, path, sizeof path) <= 0 || std::strcmp(path, image) ||
        proc_pidpath(info.pbi_ppid, path, sizeof path) <= 0 || std::strcmp(path, helper_path)) return {};
    return info;
}
int sockets(std::string_view argument) {
    pid_t pid{};
    const auto* end = argument.data() + argument.size();
    const auto [p, ec] = std::from_chars(argument.data(), end, pid);
    if (ec != std::errc{} || p != end) return 2;
    auto before = managed(pid);
    if (!before) return 10;
    auto rows = socket_snapshot(pid, SocketClock::now() + std::chrono::milliseconds(300));
    auto after = managed(pid);
    if (!rows || !after || before->pbi_ppid != after->pbi_ppid ||
        before->pbi_start_tvsec != after->pbi_start_tvsec ||
        before->pbi_start_tvusec != after->pbi_start_tvusec) return 11;
    auto reply = fc::diag::encode_listeners(pid, *rows);
    return transfer(STDOUT_FILENO, reply.data(), reply.size(), false) ? 0 : 12;
}
}
int main(int argc, char** argv) {
    if (argc == 3 && std::string_view(argv[1]) == "sockets") return sockets(argv[2]);
    const bool test = argc == 2 && std::string_view(argv[1]) == "check";
    if (argc != 2 || (!test && std::string_view(argv[1]) != "run")) return 2;
    signal(SIGPIPE, SIG_IGN);
    umask(0077);
    uint32_t size = 0;
    if (!transfer(0,reinterpret_cast<char*>(&size),sizeof size,true) || !size || size > 8388608) return 3;
    std::string yaml(size,0);
    if (!transfer(0,yaml.data(),size,true)) return 4;
    int cfg[2];
    if (pipe(cfg)) return 5;
    struct stat st{};
    if (lstat(image,&st) || st.st_uid || !S_ISREG(st.st_mode) || (st.st_mode & 022)) return 6;
    char dir[]="/private/tmp/daffy-loong.XXXXXXXX";
    if (!mkdtemp(dir)) return 7;
    const auto child=fork();
    if (child == 0) {
        dup2(cfg[0],0);
        close(cfg[0]);
        close(cfg[1]);
        const int sink = open("/dev/null",O_WRONLY);
        if (sink < 0 || dup2(sink,1)<0 || dup2(sink,2)<0 || chdir(dir)) _exit(126);
        close(sink);
        const char* args[]={image,"-d",dir,"-f","-",test?"-t":nullptr,nullptr};
        const char* env[]={"PATH=/usr/bin:/bin:/usr/sbin:/sbin","HOME=/var/empty",nullptr};
        execve(image,const_cast<char**>(args),const_cast<char**>(env));
        _exit(127);
    }
    close(cfg[0]);
    if (child < 0) { rmdir(dir); return 8; }
    const bool sent=transfer(cfg[1],yaml.data(),yaml.size(),false);
    close(cfg[1]);
    memset_s(yaml.data(),size,0,size);
    auto expires=std::chrono::steady_clock::now()+std::chrono::seconds(15);
    std::string pid=std::to_string(child)+"\n";
    bool stop=!sent || !transfer(1,pid.data(),pid.size(),false);
    int status=0;
    while (!stop) {
        auto rc=waitpid(child,&status,WNOHANG);
        if (rc==child || (rc<0 && errno!=EINTR)) break;
        pollfd watch{0,POLLIN,0};
        stop = poll(&watch,1,80)>0 || (test && std::chrono::steady_clock::now()>expires);
    }
    if (stop) {
        kill(child,SIGTERM);
        for (int i=0;;++i) {
            const auto rc=waitpid(child,&status,WNOHANG);
            if (rc==child || (rc<0 && errno!=EINTR)) break;
            if (i==25) kill(child,SIGKILL);
            usleep(60000);
        }
    }
    std::error_code ec;
    std::filesystem::remove_all(dir,ec);
    return sent && WIFEXITED(status) ? WEXITSTATUS(status) : 9;
}
