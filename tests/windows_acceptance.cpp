// Linked only in DAFFY_WIN_ACCEPTANCE. Exercise the real desktop controllers
// in an isolated data directory. Never install a service or update a feed.
#include "home_proxy.h"
#include "core_updates.h"
#include "network_settings.h"
#include "diagnostics.h"
#include "tun_service_client.h"
#include "system_proxy_wininet.h"
#include <fc/health_timing.h>
#include <algorithm>
#include <charconv>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <random>
#include <sstream>
#include <thread>

namespace {
using namespace fc;
using namespace std::chrono_literals;
using Clock = std::chrono::steady_clock;
using Path = diag::Path;
auto started = Clock::now();
std::mutex output_lock;
std::ofstream output;
template<class... Ts> void record(Ts&&... parts) {
    const auto t = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now()-started);
    std::lock_guard lock(output_lock);
    output << t.count() << ' ';
    (output << ... << parts);
    output << std::endl;
}

void health_report(const core::health::Report& r) noexcept try {
    std::ostringstream line;
    line << "health phase=" << r.phase << " budget_us=" << r.budget_us
         << " elapsed_us=" << r.elapsed_us << " error=" << int(r.error)
         << " dropped=" << r.dropped << " steps=";
    for (size_t i=0; i<r.count; ++i) {
        const auto& s = r.steps[(i+r.dropped) % r.steps.size()];
        if (i) line << ';';
        line << s.depth << ',' << s.name << ',' << s.start_us << ',' << s.end_us
             << ',' << r.budget_us-s.end_us;
    }
    record(line.str());
} catch (...) {}

std::string env(const char* name) {
    char buf[1024]{};
    auto n = GetEnvironmentVariableA(name,buf,sizeof buf);
    return n && n < sizeof buf ? std::string(buf,n) : std::string{};
}

// Require an explicit private /24 for the management LAN. The supervisor
// independently checks the SSH peer and the selected interface.
bool management_lan(std::string_view lan) {
    if (!lan.ends_with(".0/24")) return false;
    lan.remove_suffix(5);
    int octet[3]{};
    for (int i=0; i<3; ++i) {
        const auto sep=lan.find('.');
        auto token=lan.substr(0,sep);
        if (token.empty() || token.size()>3 || (token.size()>1 && token[0]=='0')) return false;
        const auto end=token.data()+token.size();
        auto [p,ec]=std::from_chars(token.data(),end,octet[i]);
        if (ec!=std::errc{} || p!=end || octet[i]<0 || octet[i]>255 || (sep==lan.npos)!=(i==2)) return false;
        if (i<2) lan.remove_prefix(sep+1);
    }
    return octet[0]==10 || (octet[0]==192 && octet[1]==168) ||
           (octet[0]==172 && octet[1]>=16 && octet[1]<=31);
}

void diagnostic() {
    const auto state=desktop_core().snapshot();
    record("phase=",int(state.phase)," error=",int(state.result.error),
           " native=",state.result.native_code," prepare=",int(home_proxy().activity().prepare));
    if (state.preflight) for (const auto& x : state.preflight->report.findings)
        record("preflight=",int(x.issue)," level=",int(x.level));
    if (state.observed) for (const auto& x : state.observed->findings)
        record("readback=",int(x.issue)," level=",int(x.level));
}

int test(DesktopPreview& ui, bool system, bool tun, const TitleFeedback& feedback,
         bool cycle, const proxy_detail::Settings& initial) {
    auto& proxy=home_proxy();
    auto& core=desktop_core();
    const auto switch_limit=cycle ? started+200s : Clock::time_point::max();
    const auto probe_limit=cycle ? started+185s : Clock::time_point::max();
    proxy_detail::LanOptions inet{InternetQueryOptionW,InternetSetOptionW};
    network::Controller* controller=nullptr;
    std::optional<proxy_detail::Settings> held;
    bool changed=false;
    auto poll=[&]{
        proxy.poll(ui,endpoints(),feedback);
        // During a cycle only the child may change. A lost WinINet claim,
        // even if subsequently recovered, invalidates the experiment.
        if (held && !changed && (controller!=core.network_controller() ||
            proxy.active()!=system || proxy.restoring() || inet.read()!=held)) {
            changed=true;
            record("cycle_changed=1");
        }
    };
    auto wait=[&](auto ready) {
        const auto deadline=std::min(switch_limit,Clock::now()+18s);
        while (Clock::now()<deadline) {
            poll();
            if (changed) break;
            if (ready()) return true;
            if (proxy.activity().prepare!=PreparePhase::preparing &&
                proxy.activity().prepare!=PreparePhase::ready) break;
            std::this_thread::sleep_for(80ms);
        }
        diagnostic();
        return false;
    };
    proxy.recover(feedback);
    start_desktop_updates(false);
    proxy.begin_prepare();
    if (!wait([&]{return proxy.activity().prepare==PreparePhase::ready;})) return 21;
    record("ready");
    auto change=[&](bool os,bool tunnel) {
        const auto start=Clock::now();
        auto prior=ui.home;
        prior.system_proxy=proxy.active();
        ui.home.system_proxy=os;
        ui.home.proxy_request=prior.system_proxy!=os;
        ui.home.tun=tunnel;
        proxy.change(prior,ui,endpoints(),feedback);
        const bool ok=wait([&]{
            auto state=core.snapshot();
            return !proxy.activity().pending && state.phase==core::Phase::running && state.tun_known &&
                proxy.active()==os && state.tun.has_value()==tunnel &&
                core.network_controller() && core.network_controller()->snapshot().ready();
        });
        record("switch system=",os," tun=",tunnel," ok=",ok," switch_ms=",
               std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now()-start).count());
        return ok;
    };
    if (cycle) {
        if (system && !change(true,false)) return 23;
        controller=core.network_controller();
        held=inet.read();
        if (!controller || !held || (system ? (!(held->flags & PROXY_TYPE_PROXY) ||
            held->server!=L"127.0.0.1:17891") : *held!=initial)) return 28;
    } else {
        // Match the macOS TUN-first sequence. Shut down in reverse order.
        if (tun && !change(false,true)) return 22;
        if (system && !change(true,tun)) return 23;
    }
    auto expected_tun=core.snapshot().tun;
    auto route=core.speed_route();
    auto current=[&] {
        const auto s=core.snapshot();
        if (!route || core.speed_route()!=route || s.phase!=core::Phase::running ||
            !s.tun_known || s.tun!=expected_tun || proxy.active()!=system || proxy.restoring()) return false;
        if (!cycle) return true;
        if (changed || controller!=core.network_controller()) return false;
        const auto net=controller->snapshot();
        return !proxy.activity().pending && net.ready() && net.result==network::Error::none &&
            net.core_running.value_or(false) && net.tun_known && net.tun==expected_tun &&
            s.instance==route->instance && s.pid==route->pid && s.applied==route->applied &&
            core.owns_system_proxy(route->instance)==system &&
            (!s.tun || (s.tun->instance==s.instance && s.tun->luid && !s.tun->id.empty()));
    };
    auto hold=[&](Clock::time_point deadline) {
        if (deadline>probe_limit) return false;
        while (Clock::now()<deadline) {
            std::this_thread::sleep_until(std::min(deadline,Clock::now()+100ms));
            poll();
            if (!current()) return false;
        }
        return current();
    };
    const auto active=Clock::now();
    int probes=0,passed=0;
    std::mt19937 random(std::random_device{}());
    bool limited=false;
    Clock::time_point last_request{};
    auto probe=[&](Path path,int site) {
        if (limited) return false;
        if (probes) {
            const auto gap=std::chrono::milliseconds(std::uniform_int_distribution<>(5000,30000)(random));
            const auto start=cycle ? last_request : Clock::now();
            if (!hold(start+gap)) return false;
            record("pace plannedMs=",gap.count()," waitedMs=",
                   std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now()-start).count());
        }
        if (!current() || Clock::now()+16s>probe_limit) return false;
        ++probes;
        diag::start(site,10000,path);
        const auto deadline=Clock::now()+16s;
        diag::View v;
        do {
            std::this_thread::sleep_for(60ms);
            poll();
            v=diag::poll(2);
        } while (v.busy && current() && Clock::now()<deadline);
        if (v.busy) diag::cancel();
        diag::poll(0);
        const bool fresh=!v.busy && !v.stale && v.has_result && v.path==path && v.site==site && current();
        const bool selected=!v.match.outbound.empty() && v.match.outbound!="DIRECT" &&
                            v.match.configured==endpoints()[ui.home.selected].name;
        const bool domain=v.match.rule.find(site?"chatgpt.com":"www.cloudflare.com")!=std::string::npos;
        const bool ok=fresh && v.associated && selected && v.issue.empty() && v.http==200 &&
                      !v.address.empty() && (path!=Path::system || domain);
        if (ok) ++passed;
        record("path=",int(path)," site=",site," current=",fresh," matched=",v.associated,
               " selected=",selected," domain=",domain," http=",v.http," ms=",v.ms,
               " status=",v.issue.empty()?"ok":v.issue," pass=",ok);
        limited=v.http==429;
        last_request=Clock::now();
        return fresh && !limited;
    };
    if (cycle) {
        // A Windows adapter GUID or LUID can be recycled. The manager's
        // verified tunnel instance must still be new on the second open.
        std::optional<network::Tunnel> first;
        auto transition=[&](int pass,bool on) {
            if (!current() || Clock::now()>=probe_limit) return false;
            const auto prior=route->instance;
            if (!change(system,on)) return false;
            route=core.speed_route();
            expected_tun=core.snapshot().tun;
            const bool replaced=route && route->instance!=prior;
            const bool fresh=on ? expected_tun && (!first || expected_tun->instance!=first->instance)
                                : !expected_tun;
            // Allow the ordinary system-proxy watchdog to re-pin the new
            // listener and at least one normal health check after close.
            const bool ok=replaced && fresh && current() && owns_speed_listener(*route) &&
                hold(Clock::now()+(on ? 1400ms : 2200ms)) && owns_speed_listener(*route);
            record("cycle=",pass," state=",on?"open":"closed"," replaced=",replaced,
                   " fresh=",fresh," system=",proxy.active()," verified=",ok);
            if (ok && on && !first) first=expected_tun;
            return ok;
        };
        int code=0;
        for (int pass=1; pass<=2; ++pass) {
            if (!transition(pass,true)) { code=28; break; }
            const bool checked=probe(Path::tun4,0) && probe(Path::tun4,1);
            if (!transition(pass,false)) { code=28; break; }
            if (!checked) { code=limited?29:24; break; }
            if (pass==1 && system && !probe(Path::system,0)) { code=limited?29:24; break; }
        }
        record("active_ms=",std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now()-active).count(),
               " stable=",code==0," passed=",passed," probes=",probes);
        if (code) diagnostic();
        held.reset();
        if (system && proxy.active() && current() && !change(false,expected_tun.has_value())) return 25;
        if (code) return code;
        return passed==probes ? 0 : 27;
    }
    bool stable=hold(active+1400ms);
    for (int site=0; site<2 && stable; ++site) {
        if (site==1 && tun) stable=probe(Path::tun4,site);
        if (stable && system) stable=probe(Path::system,site);
        if (stable && site==0 && tun) stable=probe(Path::tun4,site);
    }
    // Monitor beyond the ~62-second failure point, without extra web traffic.
    if (stable) stable=hold(active+85s);
    const auto duration=std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now()-active);
    record("active_ms=",duration.count()," stable=",stable," passed=",passed," probes=",probes);
    if (!stable) diagnostic();
    if (current()) {
        if (system && !change(false,tun)) return 25;
        if (tun && !change(false,false)) return 26;
    }
    if (limited) return 29;
    if (!stable) return 24;
    return passed==probes ? 0 : 27;
}

int run(std::string_view args) {
    const bool cycle=args=="--accept-takeover tun-cycle" || args=="--accept-takeover both-cycle";
    const bool system=args=="--accept-takeover system" || args=="--accept-takeover both-tun-first" ||
                      args=="--accept-takeover both-cycle";
    const bool tun=cycle || args=="--accept-takeover tun" || args=="--accept-takeover both-tun-first";
    const bool catalog=args=="--accept-catalog";
    if (!system && !tun && !catalog) return 2;
    const auto lan=env("DAFFY_TEST_LAN");
    if (!management_lan(lan)) return 3;
    const auto home=load_home();
    if (!home.saved || home.system_proxy || home.tun) return 4;
    int selected=-1, count=0;
    for (int i=0;i<int(endpoints().size());++i) {
        const auto& node=endpoints()[i];
        if (!node.retired && node.subscription_node) {
            if (node.feed_order==5) selected=i;
            ++count;
        }
    }
    record("catalog nodes=",count," selected=",selected>=0," helper=",tun_service::available());
    if (selected<0) return 5;
    if (tun && !tun_service::available()) return 6;
    Home temp;
    temp.selected=selected;
    DesktopPreview ui(temp,endpoints());
    auto profile=ui.config.profile();
    profile.mixed_port=17891;
    profile.mode="rule";
    profile.ipv6=false;
    profile.log_level="silent";
    profile.rules={{"DOMAIN","www.cloudflare.com","default"},{"DOMAIN","chatgpt.com","default"},
                   {"IP-CIDR","127.0.0.0/8","@direct",true},{"MATCH","","default"}};
    ui.config.update(std::move(profile));
    ui.config.yaml+="\ntun:\n  strict-route: false\n  route-exclude-address:\n    - \""+lan+"\"\n";
    auto parsed=mihomo::import_yaml(ui.config.yaml,ui.config.profile());
    if (!parsed.ok()) return 7;
    ui.config.documents[ui.config.selected]={ui.config.yaml,parsed.profile,parsed.coverage};
    ui.config.select(ui.config.selected);
    // Fail closed if the desktop compiler dropped the management exception.
    ui.config.update(ui.config.document()->baseline);
    auto compiled=profile_document(ui.home,ui.config,endpoints(),17891,route_nodes,true);
    if (!compiled.document || compiled.document->tunnel().exclusions.find(lan)==std::string::npos) {
        record("profile rejected code=",compiled.error);
        return 8;
    }
    proxy_detail::LanOptions os{InternetQueryOptionW, InternetSetOptionW};
    const auto initial=os.read();
    if (!initial || (initial->flags & ~(PROXY_TYPE_DIRECT|PROXY_TYPE_AUTO_DETECT))) return 9;
    if (catalog) return 0;
    TitleFeedback feedback;
    feedback.listen([](TitleNotice msg) {record("desktop=",msg.key);});
    set_tun_service_provider([](DesktopCore&){
        return tun_service::available() ? TunServiceResult::ok : TunServiceResult::missing;
    });
    core::health::set_sink(health_report);
    int code=1;
    {
        struct Cleanup {
            ~Cleanup() {
                diag::shutdown();
                home_proxy().shutdown();
                desktop_core().shutdown();
                desktop_updates().stop();
                core::health::set_sink(nullptr);
            }
        } cleanup;
        code=test(ui,system,tun,feedback,cycle,*initial);
    }
    const bool restored=os.read()==initial;
    record("restored=",restored);
    return restored?code:30;
}
}

int windows_acceptance(std::string_view args) try {
    char host[MAX_COMPUTERNAME_LENGTH+1]{};
    DWORD length=sizeof host;
    const auto target=env("DAFFY_TEST_MACHINE");
    if (target.empty() || !GetComputerNameA(host,&length) || _stricmp(target.c_str(),host)!=0 ||
        std::filesystem::current_path()/"data"!=std::filesystem::path(env("LOCALAPPDATA")) ||
        !std::filesystem::is_directory("logs")) return 1;
    output.open("logs/current.txt",std::ios::trunc);
    if (!output) return 1;
    SetThreadExecutionState(ES_CONTINUOUS | ES_SYSTEM_REQUIRED);
    while (!args.empty() && args.back()==' ') args.remove_suffix(1);
    const auto code=run(args);
    record("exit=",code);
    SetThreadExecutionState(ES_CONTINUOUS);
    return code;
} catch (...) { return 31; }
