// Only linked when DAFFY_MAC_ACCEPTANCE is enabled. Runs the desktop's real
// catalog, route compiler, controller and recovery worker. No persistent toggles.
#import <Foundation/Foundation.h>
#include "home_proxy.h"
#include "home_runtime.h"
#include "diagnostics.h"
#include "mac_takeover_direct.h"
#include "mac_takeover_dns.h"
#include "core_updates.h"
#include "feeds.h"
#include "feed_store.h"
#include "feed_rows.h"
#include "protected_file.h"
#include "network_settings.h"
#include "platform_text.h"
#include <fc/health_timing.h>
#include <curl/curl.h>
#include <unistd.h>
#include <algorithm>
#include <atomic>
#include <cstdlib>
#include <utility>
#include <iostream>
#include <sstream>
#include <thread>
#include <charconv>

// Cross-check the OS policy with a native HTTPS client. No port, proxy
// dictionary, credentials or URL supplied by the application are installed.
@interface DaffyProxyMetrics : NSObject <NSURLSessionTaskDelegate>
@property(nonatomic) BOOL proxied;
@end
@implementation DaffyProxyMetrics
- (void)URLSession:(NSURLSession*)session task:(NSURLSessionTask*)task
 didFinishCollectingMetrics:(NSURLSessionTaskMetrics*)metrics {
    self.proxied = metrics.transactionMetrics.count == 1 && metrics.transactionMetrics.firstObject.isProxyConnection;
}
- (void)URLSession:(NSURLSession*)session task:(NSURLSessionTask*)task
 willPerformHTTPRedirection:(NSHTTPURLResponse*)response newRequest:(NSURLRequest*)request
 completionHandler:(void (^)(NSURLRequest*))completionHandler {
    completionHandler(nil);
}
@end

namespace {
using namespace fc;
using namespace std::chrono_literals;
using Clock=std::chrono::steady_clock;

// The manager completes checks on a worker independent of the probe driver.
std::atomic<unsigned> monitor_count{0}, monitor_errors{0};

#ifdef DAFFY_WSM_GUEST
// A single line per completed check, outside the measured interval. Each
// entry is depth,name,start_us,end_us,remaining_us relative to this check.
void report_health(const core::health::Report& r) noexcept try {
    if (r.phase == "monitor") {
        if (r.error != core::Error::none) ++monitor_errors;
        ++monitor_count;
    }
    std::ostringstream line;
    line << "health phase=" << r.phase << " budget_us=" << r.budget_us
         << " elapsed_us=" << r.elapsed_us << " error=" << static_cast<int>(r.error)
         << " dropped=" << r.dropped << " steps=";
    for (std::size_t i=0; i<r.count; ++i) {
        const auto& step = r.steps[(i+r.dropped) % r.steps.size()];
        if (i) line << ';';
        line << step.depth << ',' << step.name << ',' << step.start_us << ',' << step.end_us
             << ',' << r.budget_us-step.end_us;
    }
    line << '\n';
    std::cout << line.str() << std::flush;
} catch (...) {} // Diagnostic output must not affect recovery.
#endif

int receive_feed(Home& home) {
    using namespace fc::feed;
    if (isatty(0) || std::ranges::any_of(subscriptions(),[](auto& s){return s.name=="FixtureFeed" && !s.removed;})) return 5;
    std::string buffer;
    char part[16384];
    for (;;) {
        auto n=::read(0,part,sizeof part);
        if (n==0) break;
        if (n<0 || buffer.size()+n>feed::detail::max_body+131200) return 6;
        buffer.append(part,n);
    }
    if (!buffer.starts_with("DLFEED01")) return 7;
    protected_file::Input in{std::string_view(buffer).substr(8)};
    Snapshot s;
    s.location=in.text(131072);
    s.body=in.text(feed::detail::max_body);
    s.refreshed=in.number(INT64_MAX);
    s.usage.known=in.number(1);
    s.usage.upload=in.number(); s.usage.download=in.number();
    s.usage.total=in.number(); s.usage.expire=in.number();
    platform_text::wipe(buffer.data(),buffer.size());
    if (!in.data.empty() || !valid_url(s.location) || s.body.empty() || !s.refreshed) return 8;
    const auto nodes=feed::detail::parse_for_cache(s.body);
    if (!nodes.error.empty() || !merge(s,nodes.nodes)) return 9;
    Change change;
    if (!prepare(change,"FixtureFeed",-1).empty()) return 10;
    if (!stage(change.id,change.version,s)) return 11;
    auto stored=feed::read(change.id,change.version);
    if (!stored || stored->body!=s.body || stored->location!=s.location ||
        !publish(change,*stored,home).empty()) {
        discard(change.id,change.version);
        return 12;
    }
    std::cout<<"Encrypted import verified, nodes="<<nodes.nodes.size()<<" skipped="<<nodes.skipped<<std::endl;
    return 0;
}
int source() {
    for (int i=1;i<int(subscriptions().size());i++) {
        const auto& sub=subscriptions()[i];
        if (sub.name=="FixtureFeed" && sub.real() && !sub.removed) return i;
    }
    return -1;
}

void diagnostic() {
    auto s=desktop_core().snapshot();
    std::cerr<<"phase="<<int(s.phase)<<" result="<<core::describe(s.result.error)<<" native="<<s.result.native_code<<std::endl;
    if (s.preflight) for (auto& f:s.preflight->report.findings)
        std::cerr<<"preflight "<<core::conflict::describe(f.issue)<<std::endl;
    if (s.observed) for (auto& f:s.observed->findings)
        std::cerr<<"readback "<<core::conflict::describe(f.issue)<<std::endl;
}

bool https(bool tunnel, bool confirm_proxy=false, bool* limited=nullptr) {
    if (tunnel) {
        // No explicit proxy, no environment fallback. The kernel routing table
        // must carry the request through the app's verified utun interface.
        std::unique_ptr<CURL,decltype(&curl_easy_cleanup)> c(curl_easy_init(),curl_easy_cleanup);
        if (!c) return false;
        curl_easy_setopt(c.get(),CURLOPT_PROXY,"");
        curl_easy_setopt(c.get(),CURLOPT_URL,"https://www.apple.com/library/test/success.html");
        curl_easy_setopt(c.get(),CURLOPT_TIMEOUT,12L);
        curl_easy_setopt(c.get(),CURLOPT_IPRESOLVE,CURL_IPRESOLVE_V4);
        curl_easy_setopt(c.get(),CURLOPT_WRITEFUNCTION,+[](char*,size_t a,size_t b,void*){return a*b;});
        long response=0;
        auto rc=curl_easy_perform(c.get());
        curl_easy_getinfo(c.get(),CURLINFO_RESPONSE_CODE,&response);
        std::cout<<"TUN HTTPS status="<<response<<" curl="<<int(rc)<<std::endl;
        return rc==CURLE_OK && response==200;
    }
    // NSURLSession inherits the guest's system proxy. The request doesn't
    // contain a proxy address and never prints the response or the exit IP.
    auto* config=NSURLSessionConfiguration.ephemeralSessionConfiguration;
    config.timeoutIntervalForResource=12;
    config.requestCachePolicy=NSURLRequestReloadIgnoringLocalCacheData;
    auto* metrics = [[DaffyProxyMetrics alloc] init];
    auto* client=[NSURLSession sessionWithConfiguration:config delegate:metrics delegateQueue:nil];
    auto done=dispatch_semaphore_create(0);
    __block NSInteger code=0, error=0;
    auto* url=[NSURL URLWithString:confirm_proxy ? @"https://www.cloudflare.com/cdn-cgi/trace"
                                               : @"https://www.apple.com/library/test/success.html"];
    auto* task=[client dataTaskWithURL:url completionHandler:^(NSData*,NSURLResponse* result,NSError* issue) {
        code=((NSHTTPURLResponse*)result).statusCode;
        error=issue.code;
        dispatch_semaphore_signal(done);
    }];
    [task resume];
    auto completed=dispatch_semaphore_wait(done,dispatch_time(DISPATCH_TIME_NOW,15*NSEC_PER_SEC))==0;
    [client invalidateAndCancel];
    if (!completed) return false;
    if (limited) *limited = code == 429;
    std::cout<<"native http="<<code<<" proxy="<<bool(metrics.proxied)<<" error="<<error<<std::endl;
    return !error && code==200 && (!confirm_proxy || metrics.proxied);
}

// Exercise the shipped helper, real subscription resolver and the desktop's
// own controller. No networksetup, TUN, proxy recovery, or persisted edits.
int verify_probe(int index, int relay, int site, bool rule, const Home* selected = nullptr) {
    auto valid = [](int id) {
        return size_t(id) < endpoints().size() && !endpoints()[id].retired &&
               endpoints()[id].source == source() && endpoints()[id].subscription_node;
    };
    // For the selected two-hop check, use exactly the already paired exit
    // and relay. Never combine an arbitrary manual credential with a relay.
    const bool paired = selected && !selected->active_group.empty() && selected->selected == index &&
        selected->relays == std::vector<int>{relay} && valid(relay) && size_t(index) < endpoints().size() &&
        !endpoints()[index].retired && endpoints()[index].source == local_source;
    if ((!valid(index) && !paired) || (relay >= 0 && (!valid(relay) || index == relay)) || site < 0 || site > 1) return 20;
    Home local;
    local.mode = ProxyMode::global;
    local.selected = index;
    if (relay >= 0) {
        local.relays = {relay};
        local.active_group = "probe-path";
        local.custom.push_back(Group{local.active_group, "probe", {}, {relay, index}});
    }
    auto compiled = home_document(local, ConfigDemo{}, endpoints(), 17891, route_nodes);
    if (!compiled.document) return 21;
    const std::string domain = site ? "chatgpt.com" : "www.cloudflare.com";
    if (rule) {
        // Replace only the generated acceptance template, never a saved
        // profile. The sole allowed domain must select the bound exit.
        std::string text(compiled.document->without_tun());
        const auto mode = text.find("\nmode: global\n");
        const auto rules = text.find("\nrules: ['MATCH,REJECT']");
        if (mode == text.npos || rules == text.npos || mode >= rules) return 21;
        text.insert(rules + 9, "'DOMAIN," + domain + (relay >= 0 ? ",FC-Hop-2', " : ",FC-Hop-1', "));
        text.replace(mode + 7, 6, "rule");
        auto document = mihomo::compile_client_yaml(text, DesktopCore::controller_port, true, nullptr,
                                                     compiled.document->route_labels());
        platform_text::wipe(text.data(), text.size());
        if (!document) return 21;
        compiled.document = std::move(document);
    }
    auto& kernel = desktop_core();
    struct Cleanup {
        ~Cleanup() { diag::shutdown(); desktop_core().shutdown(); }
    } cleanup;
    start_desktop_updates(false);
    const auto inventory = Clock::now() + 3s;
    while (desktop_updates().view().busy && Clock::now() < inventory) std::this_thread::sleep_for(30ms);
    if (!kernel.start_home(compiled.document)) { diagnostic(); return 22; }
    const auto limit = Clock::now() + 15s;
    while (!kernel.speed_route() && Clock::now() < limit) std::this_thread::sleep_for(50ms);
    const auto state = kernel.snapshot();
    if (!kernel.speed_route() || !state.tun_known || state.tun) { diagnostic(); return 23; }
    diag::start(site, 10000);
    const auto deadline = Clock::now() + 17s;
    bool seen = false, valid_frame = false;
    diag::View report;
    do {
        std::this_thread::sleep_for(60ms);
        report = diag::poll(2);
        valid_frame |= report.valid;
        for (const auto& row : report.rows) {
            if (!row.matches(site ? "chatgpt.com" : "www.cloudflare.com")) continue;
            if (!seen) std::cout << "live tcp=" << (row.network == "tcp")
                << " port443=" << (row.destination_port == 443) << " hasSource=" << bool(row.source_port)
                << " https=" << (row.inbound == "HTTPS" || row.inbound == "Https")
                << " childName=" << (row.process == "daffy-probe")
                << " noName=" << row.process.empty() << std::endl;
            seen = true;
        }
    } while (report.busy && Clock::now() < deadline);
    const auto& matched = report.match;
    const bool rule_hit = matched.rule.find(domain) != std::string::npos;
    const bool exit_ok = matched.chain.find(relay >= 0 ? "FC-Hop-2" : "FC-Hop-1") != std::string::npos;
    const bool relay_seen = relay >= 0 && matched.chain.find("FC-Hop-1") != std::string::npos;
    std::cout << "frame=" << valid_frame << " live=" << seen << " matched=" << report.associated
              << " http=" << report.http << " elapsedMs=" << report.ms << " public=" << !report.address.empty()
              << " exitAlias=" << exit_ok << " relayAlias=" << relay_seen
              << " label=" << (matched.configured.find(endpoints()[index].name) != std::string::npos)
              << " configuredRelay=" << (relay >= 0 && matched.configured.find(endpoints()[relay].name) != std::string::npos)
              << " domainRule=" << rule_hit << " stale=" << report.stale
              << " status=" << (report.issue.empty() ? "ok" : report.issue) << std::endl;
    diag::poll(0);
    std::this_thread::sleep_for(350ms);
    const bool retired = !kernel.snapshot().trace;
    std::cout << "released=" << retired << std::endl;
    return report.has_result && !report.stale && report.associated && report.http == 200 &&
           !report.address.empty() && report.issue.empty() && seen && exit_ok && retired &&
           (!rule || rule_hit) ? 0 : 24;
}

// Opt-in WSM matrix. Only a unique desktop/child socket match plus an
// authenticated HTTPS echo and the selected outbound count as a pass.
bool verify_takeover(DesktopPreview& ui, const TitleFeedback& feedback, bool system, bool tun,
                     bool& incomplete) {
    auto& core = desktop_core();
    auto& proxy = home_proxy();
    const auto before = core.snapshot();
    const auto route = core.speed_route();
    if (!route || !before.tun_known || before.tun.has_value() != tun || proxy.active() != system)
        return false;
    using diag::Path;
    const bool both = system && tun;
    const auto started = Clock::now();
    const auto initial_errors = monitor_errors.load();
    const auto initial_checks = monitor_count.load();
    auto unchanged = [&] {
        const auto state = core.snapshot();
        return core.speed_route() == route && state.tun_known && state.tun == before.tun &&
               proxy.active() == system && !proxy.restoring() &&
               (!both || monitor_errors.load() == initial_errors);
    };
    // Only space out public requests. Release the trace lease while idle
    // and keep the desktop's recovery and ownership checks running.
    bool stopped = false, sent = false;
    auto finish = [&] {
        if (!both) return !stopped;
        // Keep observing beyond the previously failing 34th check without
        // issuing extra requests or extending an already long probe run.
        const auto deadline = started + 130s;
        auto enough = [&] {
            return Clock::now() >= started + 90s && monitor_count.load() - initial_checks >= 45;
        };
        while (!stopped && unchanged() && !enough() && Clock::now() < deadline) {
            std::this_thread::sleep_until(std::min(deadline, Clock::now() + 100ms));
            proxy.poll(ui, endpoints(), feedback);
        }
        const bool stable = !stopped && unchanged() && enough();
        std::ostringstream line;
        line << "both active_ms="
             << std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - started).count()
             << " monitors=" << monitor_count.load() - initial_checks
             << " monitor_errors=" << monitor_errors.load() - initial_errors
             << " stopped=" << stopped << " stable=" << stable << '\n';
        std::cout << line.str() << std::flush;
        return stable;
    };
    auto next_request = [&](bool external) {
        if (stopped) return false;
        if (!unchanged()) { stopped = true; return false; }
        if (!external || !std::exchange(sent, true)) return true;
        constexpr auto minimum = 5000ms, maximum = 30000ms;
        const auto delay = minimum + std::chrono::milliseconds(arc4random_uniform((maximum - minimum).count() + 1));
        const auto start = Clock::now();
        const auto until = start + delay;
        while (Clock::now() < until) {
            std::this_thread::sleep_until(std::min(until, Clock::now() + 100ms));
            proxy.poll(ui, endpoints(), feedback);
            if (!unchanged()) {
                stopped = true;
                return false;
            }
        }
        std::cout << "pace plannedMs=" << delay.count() << " waitedMs="
                  << std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - start).count()
                  << std::endl;
        return true;
    };
    auto test_path = [&](Path path, int site, bool enabled) {
        if (!next_request(enabled)) return false;
        diag::start(site, 10000, path);
        const auto deadline = Clock::now() + 16s;
        diag::View v;
        do {
            std::this_thread::sleep_for(60ms);
            proxy.poll(ui, endpoints(), feedback);
            v = diag::poll(2);
            if (both && !unchanged()) { stopped = true; break; }
        } while (v.busy && Clock::now() < deadline);
        if (v.busy) diag::cancel();
        diag::poll(0);
        const bool current = !stopped && !v.busy && !v.stale && v.has_result && v.path == path &&
            v.site == site && unchanged();
        stopped = !current || v.http == 429;
        if (!enabled) {
            const bool blocked = current && v.issue == (path == Path::system ? "diag.error.system" : "diag.error.tun")
                && !v.source_port && v.address.empty() && !v.associated;
            std::cout << "gate path=" << int(path) << " declined=" << blocked << std::endl;
            return blocked;
        }
        const auto& m = v.match;
        const std::string domain = site ? "chatgpt.com" : "www.cloudflare.com";
        const bool domain_rule = m.rule.find(domain) != std::string::npos;
        const bool selected = !m.outbound.empty() && m.outbound != "DIRECT" &&
            m.configured == endpoints()[ui.home.selected].name;
        const bool ok = current && v.associated && selected && v.issue.empty() &&
                        v.http == 200 && !v.address.empty() && (path != Path::system || domain_rule);
        std::cout << "path=" << int(path) << " site=" << site << " current=" << current
                  << " matched=" << v.associated << " http=" << v.http << " ms=" << v.ms
                  << " public=" << !v.address.empty() << " public6=" << (v.address.find(':') != std::string::npos)
                  << " inlet=" << (v.associated ? (path == Path::system ? "HTTPS" : "TUN") : "unknown")
                  << " domainRule=" << domain_rule << " fallback=" << (m.rule == "Match")
                  << " selected=" << selected << " status=" << (v.issue.empty() ? "ok" : v.issue)
                  << " pass=" << ok << std::endl;
        return ok;
    };
    bool passed = test::verify_direct();
    diag::poll(0);
    if (tun) {
        bool os_match = false;
        passed &= test::verify_dns(before.tun->luid, os_match);
        incomplete |= !os_match;
    }
    if (system) {
        if (!next_request(true)) return finish();
        passed &= https(false, true, &stopped);
        if (stopped) return finish();
    }
    // Counterbalance the two paths so one does not always go second.
    const bool tun_first = system && tun && arc4random_uniform(2);
    bool system_cf = false, tun_cf = false, system_chat = false, tun_chat = false;
    if (tun_first) tun_cf = test_path(Path::tun4, 0, tun);
    system_cf = test_path(Path::system, 0, system);
    if (!tun_first) tun_cf = test_path(Path::tun4, 0, tun);
    // A failure specific to a second target or address family must not
    // erase the first observation or be silently counted as a full pass.
    if (tun_first) system_chat = test_path(Path::system, 1, true);
    if (tun) tun_chat = test_path(Path::tun4, 1, true);
    if (system && !tun_first) system_chat = test_path(Path::system, 1, true);
    if (tun) incomplete |= !test_path(Path::tun6, 0, true);
    incomplete |= (system && !(system_cf && system_chat)) || (tun && !(tun_cf && tun_chat));
    // Disabled paths must pass their negative controls. Enabled paths need
    // at least one end-to-end observation, with all failures still reported.
    return finish() && passed && (system_cf || system_chat) && (tun_cf || tun_chat);
}

int verify(Home home, int index, bool tunnel, bool rule, bool both, bool takeover=false, bool dual_stack=false) {
    if (size_t(index)>=endpoints().size() || endpoints()[index].retired ||
        endpoints()[index].source!=source() || !endpoints()[index].subscription_node) return 20;
    if (takeover) home = Home{};
    home.selected=index;
    home.relays.clear();
    home.active_group.clear();
    home.mode=rule ? ProxyMode::rule : ProxyMode::global;
    home.tun=home.system_proxy=false;
    DesktopPreview ui(home,endpoints());
    // The acceptance harness explicitly chooses its own in-memory profile.
    // Never turn the user's unsaved template into a persisted configuration.
    auto p = ui.config.profile();
    p.mixed_port = 17891;
    p.mode = rule ? "rule" : "global";
    if (takeover) {
        // In-memory only. Exercise hostname dispatch, IP-only fallback and a
        // loopback exception without exposing an unproxied public baseline.
        p.log_level = "silent";
        p.ipv6 = dual_stack;
        p.rules = {{"DOMAIN", "www.cloudflare.com", "default"},
                   {"DOMAIN", "chatgpt.com", "default"},
                   {"IP-CIDR", "127.0.0.0/8", "@direct", true},
                   {"MATCH", "", "default"}};
    }
    ui.config.update(std::move(p));
    if (takeover) {
        auto dns = ui.config.yaml.find("\ndns:\n");
        if (dns == std::string::npos) return 21;
        ui.config.yaml.insert(dns + 6, dual_stack ? "  ipv6: true\n  use-hosts: true\n" : "  use-hosts: true\n");
        ui.config.yaml += test::dns_config();
        if (dual_stack) ui.config.yaml += "tun:\n  inet6-address: ['fdfe:dcba:9876::1/126']\n";
    }
    auto parsed = mihomo::import_yaml(ui.config.yaml, ui.config.profile());
    if (!parsed.ok()) return 21;
    ui.config.documents[ui.config.selected] = {ui.config.yaml, parsed.profile, parsed.coverage};
    ui.config.select(ui.config.selected);
    auto& proxy=home_proxy();
    auto& core=desktop_core();
    TitleFeedback feedback;
    feedback.listen([](TitleNotice msg){std::cout<<"desktop "<<msg.key<<std::endl;});
    proxy.recover(feedback);
    struct Cleanup {
        ~Cleanup(){diag::shutdown(); home_proxy().shutdown(); desktop_core().shutdown();}
    } cleanup;
    auto wait=[&](auto ready,int seconds=14) {
        const auto deadline=Clock::now()+std::chrono::seconds(seconds);
        while (Clock::now()<deadline) {
            proxy.poll(ui,endpoints(),feedback);
            if (ready()) return true;
            if (proxy.activity().prepare==PreparePhase::failed) break;
            std::this_thread::sleep_for(100ms);
        }
        diagnostic();
        return false;
    };
    start_desktop_updates(false);
    proxy.begin_prepare();
    if (!wait([&]{return proxy.activity().prepare==PreparePhase::ready;})) return 21;
    std::cout<<"Warm core ready, mode="<<(rule?"rule":"global")<<std::endl;
    // Bring switches up one at a time, then release in reverse order.
    const bool start_tun = tunnel;
    auto change=[&](bool want_system, bool want_tun) {
        auto before=ui.home;
        before.system_proxy = proxy.active();
        ui.home.system_proxy = want_system;
        ui.home.proxy_request = want_system != before.system_proxy;
        ui.home.tun = want_tun;
        proxy.change(before,ui,endpoints(),feedback);
        return wait([&]{
            auto s=core.snapshot();
            return !proxy.activity().pending && s.phase==core::Phase::running && s.tun_known &&
                proxy.active()==want_system && s.tun.has_value()==want_tun &&
                core.network_controller()->snapshot().ready();
        });
    };
    if (!change(!start_tun, start_tun)) return 22;
    if (both) {
        tunnel=true;
        if (!change(true, true)) return 25;
    }
    std::this_thread::sleep_for(1400ms);
    auto prior=core.snapshot();
    std::cout<<"Active "<<(tunnel?"utun":"System")<<" PID="<<prior.pid<<" tun-index="<<(prior.tun?prior.tun->luid:0)<<std::endl;
    bool incomplete = false;
    const bool success=takeover ? verify_takeover(ui, feedback, !tunnel || both, tunnel, incomplete) : https(tunnel);
    auto up=prior.metrics?prior.metrics->upload_total:0;
    auto down=prior.metrics?prior.metrics->download_total:0;
    const bool passed=success && wait([&]{
        auto current=core.snapshot();
        return prior.pid==current.pid && current.metrics && current.metrics->upload_total>up &&
            current.metrics->download_total>down && (!tunnel || current.tun==prior.tun);
    },4);
    if (both && !change(!start_tun, start_tun)) return 23;
    if (!change(false, false)) return both ? 26 : 23;
    std::cout<<"Disabled and released. Request and live core traffic "
             <<(!passed ? "FAIL" : incomplete ? "PARTIAL" : "PASS")<<std::endl;
    return !passed ? 24 : incomplete ? 27 : 0;
}
}
int mac_acceptance(int argc,char** argv) try {
    @autoreleasepool {
        auto home=fc::load_home();
        if (!home.saved) return 2;
        const std::string_view cmd(argv[1]);
        if (cmd=="--accept-import") return receive_feed(home);
        if (source()<1) return 3;
        if ((cmd=="--accept-probe-selected" || cmd=="--accept-probe-relay") && argc==3) {
            if (home.relays.size()!=1 || home.active_group.empty() || !home.yaml_target.empty()) return 20;
            if (cmd=="--accept-probe-relay") return verify_probe(home.relays.front(), -1, std::stoi(argv[2]), true);
            return verify_probe(home.selected, home.relays.front(), std::stoi(argv[2]), true, &home);
        }
        if ((cmd=="--accept-probe" || cmd=="--accept-probe-rule") && argc == 5)
            return verify_probe(std::stoi(argv[2]), std::stoi(argv[3]), std::stoi(argv[4]), cmd=="--accept-probe-rule");
#ifdef DAFFY_WSM_GUEST
        if (cmd=="--accept-takeover" && (argc==4 || argc==5)) {
            if (home.system_proxy || home.tun) return 19;
            const std::string_view mode(argv[3]);
            const bool tun_first = mode=="both-tun-first";
            if (mode!="system" && mode!="tun" && mode!="both" && !tun_first) return 1;
            if (argc==5 && std::string_view(argv[4])!="dual-stack") return 1;
            fc::core::health::set_sink(report_health);
            return verify(home,std::stoi(argv[2]),mode=="tun" || tun_first,true,
                          mode=="both" || tun_first,true,argc==5);
        }
#endif
        if (cmd=="--accept-catalog") {
            int count=0;
            for (size_t i=0;i<endpoints().size();++i) {
                auto& n=endpoints()[i];
                if (n.retired || n.source!=source()) continue;
                if (++count<=10) std::cout<<i<<" "<<n.code<<" "<<n.protocol<<std::endl;
            }
            std::cout<<"active="<<count<<" selected="<<home.selected<<std::endl;
            return count?0:4;
        }
        if (argc==3 && (cmd=="--accept-system" || cmd=="--accept-tun" || cmd=="--accept-rule" || cmd=="--accept-both")) {
            if (home.system_proxy || home.tun) return 19;
            return verify(home,std::stoi(argv[2]),cmd=="--accept-tun",cmd=="--accept-rule",cmd=="--accept-both");
        }
        return 1;
    }
} catch (...) {return 99;}
