#include <fc/core_platform.h>
#include <fc/health_timing.h>
#import <Foundation/Foundation.h>
#import <SystemConfiguration/SystemConfiguration.h>
#include <CommonCrypto/CommonDigest.h>
#include <curl/curl.h>
#include <arpa/inet.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <poll.h>
#include <unistd.h>
#include <net/if.h>
#include <fcntl.h>
#include <libproc.h>
#include <thread>
#include <format>
#include <sstream>
#include <filesystem>
#include "mac_listener.h"

namespace fc::core {
namespace {
using namespace std::chrono_literals;
using Millis = std::chrono::milliseconds;
using Clock = std::chrono::steady_clock;
constexpr auto folder="/Library/Application Support/daffy-loong";
constexpr auto binary="/Library/Application Support/daffy-loong/mihomo";
NSString* const guard=@"/Library/Application Support/daffy-loong/daffy-core-guard";

bool trusted(const char* path, bool dir=false) {
    struct stat st{};
    return lstat(path,&st)==0 && !st.st_uid && !(st.st_mode & 022) &&
        (dir ? S_ISDIR(st.st_mode) : S_ISREG(st.st_mode));
}

struct Pin final : ImagePin {
    int fd=open(binary,O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
    ~Pin() {if (fd>=0) close(fd);}
    bool verify(std::string_view hash) {
        if (fd<0 || !trusted(folder,true) || !trusted(binary) || !trusted(guard.fileSystemRepresentation)) return false;
        CC_SHA256_CTX c;
        CC_SHA256_Init(&c);
        char data[65536];
        for (;;) {
            auto n=read(fd,data,sizeof data);
            if (!n) break;
            if (n<0) return false;
            CC_SHA256_Update(&c,data,static_cast<CC_LONG>(n));
        }
        unsigned char bytes[32];
        CC_SHA256_Final(bytes,&c);
        std::string out;
        for (auto v : bytes) out+=std::format("{:02x}",v);
        return out==hash;
    }
};

NSTask* task(NSString* tool, NSArray<NSString*>* args) {
    NSTask* t=[NSTask new];
    t.executableURL=[NSURL fileURLWithPath:tool];
    t.arguments=args;
    t.standardInput=NSFileHandle.fileHandleWithNullDevice;
    t.standardError=NSFileHandle.fileHandleWithNullDevice;
    t.environment=@{@"PATH":@"/usr/bin:/bin:/usr/sbin:/sbin",@"LC_ALL":@"C"};
    return t;
}

struct Worker {
    NSTask* service=nil;
    NSFileHandle* control=nil;
    uint32_t child=0;
    bool active() const {
        fc::core::health::Span span("mac.active");
        return service && service.running;
    }
    bool start(const Launch& launch, Millis limit, bool validate=false) {
        @autoreleasepool {
            if (service || !trusted(guard.fileSystemRepresentation) || launch.yaml.size()>8388608) return false;
            NSString* mode=validate?@"check":@"run";
            const bool admin=launch.tun && !validate;
            service=admin ? task(@"/usr/bin/sudo",@[@"-n",@"--",guard,mode]) : task(guard,@[mode]);
            auto* in=[NSPipe pipe];
            auto* out=[NSPipe pipe];
            service.standardInput=in;
            service.standardOutput=out;
            if (![service launchAndReturnError:nullptr]) { service=nil; return false; }
            control=in.fileHandleForWriting;
            uint32_t count=uint32_t(launch.yaml.size());
            const int fd=control.fileDescriptor;
            if (::write(fd,&count,sizeof count)!=sizeof count) return false;
            auto source=std::string_view(launch.yaml);
            while (!source.empty()) {
                const auto n=::write(fd,source.data(),source.size());
                if (n<0 && errno==EINTR) continue;
                if (n<=0) return false;
                source.remove_prefix(n);
            }
            pollfd p{out.fileHandleForReading.fileDescriptor,POLLIN,0};
            if (::poll(&p,1,int(limit.count()))<=0) return false;
            char line[24]{};
            if (read(p.fd,line,sizeof(line)-1)<=0) return false;
            const int value=atoi(line);
            if (value<2) return false;
            child=uint32_t(value);
            return true;
        }
    }
    bool wait(Millis budget) {
        const auto end=Clock::now()+budget;
        while (active() && Clock::now()<end) std::this_thread::sleep_for(25ms);
        return !active();
    }
    bool stop(Millis budget) {
        @autoreleasepool {
            if (control) { [control closeFile]; control=nil; }
            if (!wait(budget)) return false;
            service=nil;
            child=0;
            return true;
        }
    }
    ~Worker() { stop(2500ms); }
};

std::string route_interface() {
    fc::core::health::Span span("mac.route");
    auto text = mac::read_command("/sbin/route", {"-n", "get", "1.1.1.1"}, Clock::now()+250ms, 16384);
    if (!text) return {};
    std::istringstream read(*text);
    std::string key,value;
    while (read>>key) if (key=="interface:" && read>>value) return value;
    return {};
}

void observe_proxy(conflict::Observation& o) {
    fc::core::health::Span span("mac.sc_proxy");
    @autoreleasepool {
        NSDictionary* proxies=CFBridgingRelease(SCDynamicStoreCopyProxies(nullptr));
        o.proxy_known=proxies!=nil;
        o.proxy.autodetect=[proxies[@"ProxyAutoDiscoveryEnable"] boolValue];
        o.proxy.pac=[proxies[@"ProxyAutoConfigEnable"] boolValue] && [proxies[@"ProxyAutoConfigURLString"] length];
#ifdef DAFFY_WSM_GUEST
        // This WSM guest has a pre-existing PAC. Preserve it like an automatic
        // setting, to be swapped only by the explicit Home proxy switch.
        o.proxy.autodetect=o.proxy.autodetect || o.proxy.pac;
        o.proxy.pac=false;
#endif
        for (NSString* scheme in @[@"HTTP",@"HTTPS",@"SOCKS"]) {
            if (![proxies[[scheme stringByAppendingString:@"Enable"]] boolValue]) continue;
            NSString* host=proxies[[scheme stringByAppendingString:@"Proxy"]];
            int port=[proxies[[scheme stringByAppendingString:@"Port"]] intValue];
            o.proxy.manual=true;
            if (!host.length || port<1 || port>65535) o.proxy.malformed=true;
            else if ([host isEqualToString:@"localhost"] || [host isEqualToString:@"127.0.0.1"] || [host isEqualToString:@"::1"])
                o.proxy.local.push_back({host.UTF8String,uint16_t(port)});
            else o.proxy.remote=true;
        }
    }
}

void observe_network(conflict::Observation& o, const std::string& device) {
    @autoreleasepool {
        auto nic=route_interface();
        o.routes.known=!nic.empty();
        o.routes.foreign_tun=nic.starts_with("utun") && nic!=device;
        o.routes.own_tun_missing=!device.empty() && nic!=device;
        fc::core::health::Span dnsTime("mac.sc_dns");
        auto store=SCDynamicStoreCreate(nullptr,CFSTR("daffy-loong"),nullptr,nullptr);
        if (store) {
            NSDictionary* dns=CFBridgingRelease(SCDynamicStoreCopyValue(store,CFSTR("State:/Network/Global/DNS")));
            o.routes.dns_known=dns!=nil;
            for (NSString* addr in dns[@"ServerAddresses"]) {
                if ([addr hasPrefix:@"127."] || [addr isEqualToString:@"::1"]) o.routes.local_dns=true;
            }
            CFRelease(store);
        }
    }
}

bool free_port(uint16_t port,bool udp) {
    int sock=socket(AF_INET,udp?SOCK_DGRAM:SOCK_STREAM,0);
    if (sock<0) return false;
    // Match Go's TCP listener policy. A recent request on the previous
    // profile can leave TIME_WAIT sockets behind during rollback. Do not
    // enable SO_REUSEPORT, which could admit a second live listener.
    if (!udp) {
        const int yes=1;
        if (setsockopt(sock,SOL_SOCKET,SO_REUSEADDR,&yes,sizeof yes)) {
            close(sock);
            return false;
        }
    }
    sockaddr_in sin{};
    sin.sin_len=sizeof sin;
    sin.sin_family=AF_INET;
    sin.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
    sin.sin_port=htons(port);
    int rc=bind(sock,reinterpret_cast<sockaddr*>(&sin),sizeof sin);
    close(sock);
    return rc==0;
}

void observe_ports(const conflict::Target& t, conflict::Observation& o) {
    fc::core::health::Span ports("mac.ports");
    @autoreleasepool {
        using namespace conflict;
        if (t.own_pid) {
            fc::core::health::Span span("mac.socket_snapshot");
            const auto rows = mac::listeners(t.own_pid, mac::socket_deadline());
            if (!rows) return;
            for (const auto& row : *rows) {
                const auto proto = row.protocol == diag::Listener::tcp ? Protocol::tcp : Protocol::udp;
                const auto& extra = proto == Protocol::udp ? t.extra_udp : t.extra_tcp;
                if (row.port != t.mixed_port && row.port != t.controller_port &&
                    std::ranges::find(extra, row.port) == extra.end()) continue;
                char ip[INET6_ADDRSTRLEN]{};
                if (!inet_ntop(row.family == 4 ? AF_INET : AF_INET6, row.address.data(), ip, sizeof ip)) return;
                o.bindings.push_back({proto, {ip, row.port}, t.own_pid});
            }
        }
        fc::core::health::Span checks("mac.port_checks");
        auto check = [&](uint16_t port, bool udp) {
            auto proto=udp?Protocol::udp:Protocol::tcp;
            if (std::ranges::any_of(o.bindings,[&](auto& item){return item.local.port==port && item.protocol==proto;})) return;
            if (!free_port(port,udp)) o.bindings.push_back({proto,{"127.0.0.1",port},0});
        };
        check(t.mixed_port,false);
        if (!t.lan_tcp_only) check(t.mixed_port,true);
        check(t.controller_port,false);
        for (auto port : t.extra_tcp) check(port,false);
        for (auto port : t.extra_udp) check(port,true);
        o.tcp_known=o.udp_known=true;
    }
}

class Mac final : public Platform {
    Worker worker;
    std::string token, device;
    uint16_t controller=0;

    Result<std::string> http(std::string_view path, Millis timeout, std::string_view yaml={},
                             std::stop_token stop={}) {
        fc::core::health::Span requestTime("mac.http");
        const auto until = Clock::now() + timeout;
        {
            health::Span listener("mac.listener");
            if (!worker.active() || !mac::loopback(worker.child,controller,std::min(until,mac::socket_deadline())))
                return {{Clock::now() >= until ? Error::timeout : Error::controller_unavailable}};
        }
        auto c=std::unique_ptr<CURL,decltype(&curl_easy_cleanup)>(curl_easy_init(),curl_easy_cleanup);
        if (!c) return {{Error::controller_unavailable}};
        const auto url="http://127.0.0.1:"+std::to_string(controller)+std::string(path);
        std::string body,request;
        curl_slist* h=curl_slist_append(nullptr,("Authorization: Bearer "+token).c_str());
        if (!yaml.empty()) {
            @autoreleasepool {
                NSString* content=[[NSString alloc] initWithBytes:yaml.data() length:yaml.size() encoding:NSUTF8StringEncoding];
                if (!content) {curl_slist_free_all(h);return {{Error::invalid_profile}};}
                auto* raw=[NSJSONSerialization dataWithJSONObject:@{@"payload":content} options:0 error:nullptr];
                request.assign(static_cast<const char*>(raw.bytes),raw.length);
            }
            h=curl_slist_append(h,"Content-Type: application/json");
            h=curl_slist_append(h,"Expect:");
            curl_easy_setopt(c.get(),CURLOPT_CUSTOMREQUEST,"PUT");
            curl_easy_setopt(c.get(),CURLOPT_POSTFIELDS,request.data());
            curl_easy_setopt(c.get(),CURLOPT_POSTFIELDSIZE,long(request.size()));
        }
        curl_easy_setopt(c.get(),CURLOPT_URL,url.c_str());
        curl_easy_setopt(c.get(),CURLOPT_PROXY,"");
        curl_easy_setopt(c.get(),CURLOPT_NOSIGNAL,1L);
        const auto remaining = std::chrono::duration_cast<Millis>(until - Clock::now());
        if (remaining <= 0ms) { curl_slist_free_all(h); return {{Error::timeout}}; }
        curl_easy_setopt(c.get(),CURLOPT_TIMEOUT_MS,long(remaining.count()));
        if (stop.stop_possible()) {
            curl_easy_setopt(c.get(),CURLOPT_NOPROGRESS,0L);
            curl_easy_setopt(c.get(),CURLOPT_XFERINFODATA,&stop);
            curl_easy_setopt(c.get(),CURLOPT_XFERINFOFUNCTION,+[](void* p,curl_off_t,curl_off_t,curl_off_t,curl_off_t)->int {
                return static_cast<std::stop_token*>(p)->stop_requested() ? 1 : 0;
            });
        }
        curl_easy_setopt(c.get(),CURLOPT_HTTPHEADER,h);
        curl_easy_setopt(c.get(),CURLOPT_WRITEDATA,&body);
        curl_easy_setopt(c.get(),CURLOPT_WRITEFUNCTION,+[](char* buf,size_t n,size_t count,void* context)->size_t{
            auto& result=*static_cast<std::string*>(context);
            if (!n || count>(8388608-result.size())/n) return 0;
            result.append(buf,n*count);
            return n*count;
        });
        long code=0;
        CURLcode rc;
        {
            fc::core::health::Span span("curl.perform");
            rc=curl_easy_perform(c.get());
        }
        curl_easy_getinfo(c.get(),CURLINFO_RESPONSE_CODE,&code);
        curl_slist_free_all(h);
        if (stop.stop_requested()) return {{Error::cancelled}};
        if (rc!=CURLE_OK) return {{Error::controller_unavailable}};
        if (code!=(yaml.empty()?200:204)) return {{code==401?Error::controller_auth:Error::controller_http,uint32_t(code)}};
        return {{},std::move(body)};
    }
public:
    conflict::Observation inspect(const conflict::Target& target) override {
        conflict::Observation o;
        observe_ports(target,o);
        if (target.inspect_proxy) observe_proxy(o);
        observe_network(o,device);
        return o;
    }
    Result<std::unique_ptr<ImagePin>> pin_image(const std::wstring& path,std::string_view hash,Millis) override {
        auto pin=std::make_unique<Pin>();
        if (path!=std::filesystem::path(binary).wstring() || !pin->verify(hash)) return {{Error::image_mismatch}};
        return {{},std::move(pin)};
    }
    Result<std::string> secret() override {
        std::string secret;
        unsigned char random[32];
        arc4random_buf(random,sizeof random);
        for (auto byte:random) secret+=std::format("{:02x}",byte);
        return {{},std::move(secret)};
    }
    Status start(const Launch& launch,Millis timeout) override {
        controller=launch.controller_port;
        token=launch.secret;
        device=launch.tun_name;
        if (!worker.start(launch,timeout)) return {launch.tun?Error::access_denied:Error::launch_failed};
        return {};
    }
    Status validate_replacement(const Launch& launch,Millis timeout) override {
        if (!worker.active() || launch.controller_port != controller) return {Error::controller_identity};
        return validate_config(launch,timeout);
    }
    Status validate_config(const Launch& launch,Millis timeout) override {
        Worker probe;
        if (!probe.start(launch,timeout,true)) return {Error::precheck_failed};
        if (!probe.wait(timeout)) return {Error::precheck_timeout};
        return probe.service.terminationStatus==0 ? Status{} : Status{Error::precheck_failed};
    }
    Status reload_config(std::string_view yaml,Millis timeout) override {
        return http("/configs?force=true",timeout,yaml).status;
    }
    Result<ProcessState> poll() override {
        return {{},{worker.active(),0}};
    }
    uint32_t pid() const noexcept override {return worker.child;}
    Result<std::string> get(std::string_view path,Millis timeout) override {
        return get_probe(path,timeout,{});
    }
    Result<std::string> get_probe(std::string_view path,Millis timeout,std::stop_token stop) override {
        if (path!="/version" && path!="/configs" && path!="/connections" && !path.starts_with("/proxies/"))
            return {{Error::invalid_request}};
        if (stop.stop_requested()) return {{Error::cancelled}};
        return http(path,timeout,{},stop);
    }
    Status stream_logs(std::stop_token stop,const LogSink& sink) override {
        @autoreleasepool {
            if (!worker.active() || !mac::loopback(worker.child,controller))
                return {Error::controller_identity};
        }
        // Dedicated handle, pinned to this child's loopback listener. No
        // redirects, inherited proxies, URL credentials or shared cookies.
        const auto url="http://127.0.0.1:"+std::to_string(controller)+std::string(log_path);
        std::unique_ptr<curl_slist,decltype(&curl_slist_free_all)> headers(
            curl_slist_append(nullptr,("Authorization: Bearer "+token).c_str()),curl_slist_free_all);
        std::unique_ptr<CURL,decltype(&curl_easy_cleanup)> c(curl_easy_init(),curl_easy_cleanup);
        std::unique_ptr<CURLM,decltype(&curl_multi_cleanup)> multi(curl_multi_init(),curl_multi_cleanup);
        if (!headers || !c || !multi) return {Error::controller_unavailable};
        struct Feed { CURL* handle; const LogSink& sink; std::stop_token stop; };
        Feed feed{c.get(),sink,stop};
        const auto write=+[](char* data,size_t n,size_t count,void* context)->size_t {
            auto& feed=*static_cast<Feed*>(context);
            long code=0;
            if (feed.stop.stop_requested() ||
                curl_easy_getinfo(feed.handle,CURLINFO_RESPONSE_CODE,&code)!=CURLE_OK || code!=200) return 0;
            try { feed.sink({data,n*count}); }
            catch (...) { return 0; }
            return n*count;
        };
        if (curl_easy_setopt(c.get(),CURLOPT_URL,url.c_str())!=CURLE_OK ||
            curl_easy_setopt(c.get(),CURLOPT_PROXY,"")!=CURLE_OK ||
            curl_easy_setopt(c.get(),CURLOPT_NOSIGNAL,1L)!=CURLE_OK ||
            curl_easy_setopt(c.get(),CURLOPT_CONNECTTIMEOUT_MS,300L)!=CURLE_OK ||
            curl_easy_setopt(c.get(),CURLOPT_HTTPHEADER,headers.get())!=CURLE_OK ||
            curl_easy_setopt(c.get(),CURLOPT_WRITEDATA,&feed)!=CURLE_OK ||
            curl_easy_setopt(c.get(),CURLOPT_WRITEFUNCTION,write)!=CURLE_OK ||
            curl_multi_add_handle(multi.get(),c.get())!=CURLM_OK) return {Error::controller_unavailable};
        // Bound stop latency even if the core sends no logs for hours.
        int active=0;
        while (!stop.stop_requested() && curl_multi_perform(multi.get(),&active)==CURLM_OK && active) {
            if (curl_multi_wait(multi.get(),nullptr,0,100,nullptr)!=CURLM_OK) break;
        }
        curl_multi_remove_handle(multi.get(),c.get());
        return {stop.stop_requested()?Error::cancelled:Error::controller_unavailable};
    }
    bool supports_metrics() const noexcept override {return true;}
    std::optional<uint64_t> working_set() const noexcept override {
        proc_taskinfo task{};
        if (proc_pidinfo(worker.child,PROC_PIDTASKINFO,0,&task,sizeof task)==sizeof task)
            return task.pti_resident_size;
        return {};
    }
    Result<std::optional<Adapter>> tunnel() override {
        if (device.empty()) return {};
        const auto index=if_nametoindex(device.c_str());
        if (!index) return {};
        return {{},Adapter{device,index}};
    }
    Status verify_routes(const Adapter& a,bool,uint64_t,const std::vector<strict::ProxyEndpoint>&) override {
        return a.id==device && a.luid==if_nametoindex(device.c_str()) && route_interface()==device ?
            Status{} : Status{Error::route_changed};
    }
    Status stop(Millis timeout) override {
        if (!worker.stop(timeout)) return {Error::stop_failed};
        device.clear();
        memset_s(token.data(),token.size(),0,token.size());
        token.clear();
        return {};
    }
};
}
std::unique_ptr<Platform> make_mac_platform() {return std::make_unique<Mac>();}
} // namespace fc::core
