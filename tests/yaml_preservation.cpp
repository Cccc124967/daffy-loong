#include "yaml_apply.h"
#include "local_ini.h"

#include <iostream>
#include <iterator>
#include <stdexcept>

namespace fs = std::filesystem;
using namespace fc;

#define CHECK(x) do { if (!(x)) throw std::runtime_error( \
    std::format("line {}: {}", __LINE__, #x)); } while (false)

namespace {
constexpr auto lang = Language::zh;

// No platform, controller, process or socket. An extended document must never
// be applied as the incomplete model displayed by the forms.
struct FakeCore {
    bool running = false;
    int calls = 0;
    std::shared_ptr<const mihomo::ClientYaml> received;
    DesktopCoreView view(Language) const {
        DesktopCoreView v;
        v.running = running;
        return v;
    }
    CoreApply begin_apply(const mihomo::Profile&) {
        ++calls;
        return CoreApply::failed;
    }
    CoreApply begin_apply_yaml(std::shared_ptr<const mihomo::ClientYaml> doc) {
        ++calls;
        received = std::move(doc);
        return CoreApply::pending;
    }
    CoreApply poll_apply() const { return CoreApply::ready; }
    CoreApply finish_apply(bool ok) const { return ok ? CoreApply::committed : CoreApply::restored; }
    std::optional<std::string> current_yaml() const { return received->source(); }
};

std::string read_bytes(const fs::path& file) {
    std::ifstream in(file, std::ios::binary);
    CHECK(in);
    return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

// Include a BOM and non-BMP character before the first edited token. YAML
// parser character indices and UTF-8 byte offsets differ throughout the file.
const std::string head =
    "\xEF\xBB\xBF# 🌙 我的配置 · preserve spacing\r\n"
    "---\r\n"
    "x-template: &base {type: vless, tls: true, network: ws}\r\n"
    "sniffer: {enable: true, sniff: {TLS: {ports: [443, 8443]}}}\r\n";
const std::string general =
    "mixed-port: 7890  # 混合端口\r\n"
    "mode: rule\r\n"
    "ipv6: false\r\n";
const std::string dns_head =
    "dns:\r\n"
    "  enable: true\r\n"
    "  nameserver-policy:\r\n"
    "    '+.example.invalid': [system, 'https://dns.invalid/dns-query']  # local\r\n";
const std::string dns_servers =
    "  nameserver: [system, '192.0.2.1']\r\n";
const std::string tail =
    "  # keep the sibling after the edited list\r\n"
    "  fallback-filter: {geoip: true, ipcidr: [240.0.0.0/4]}\r\n"
    "tun: {enable: true, auto-route: true}\r\n"
    "external-controller: '127.0.0.1:9090'\r\n"
    "secret: 'synthetic:#test-only'\r\n"
    "proxy-providers:\r\n"
    "  remote: {type: http, url: 'https://provider.invalid/a?x=1&y=2', interval: 3600}\r\n"
    "proxies:\r\n"
    "  - <<: *base\r\n"
    "    name: '东京: A'\r\n"
    "    server: node.invalid\r\n"
    "    port: 443\r\n"
    "    uuid: 00000000-0000-4000-8000-000000000000\r\n"
    "    ws-opts: {path: /demo, headers: {Host: edge.invalid}}\r\n"
    "  - {name: B, type: socks5, server: test.invalid, port: 1234, username: demo, password: 'x#y'}\r\n"
    "proxy-groups:\r\n"
    "  - {name: Auto, type: load-balance, use: [remote], proxies: ['东京: A', B]}\r\n"
    "rule-providers:\r\n"
    "  Sites: {type: file, behavior: domain, path: ./sites.yaml}\r\n"
    "rules:\r\n"
    "  - RULE-SET,Sites,Auto\r\n"
    "  - MATCH,DIRECT\r\n"
    "x-extra: |-\r\n"
    "  mixed-port: 7890\r\n"
    "  ipv6: false\r\n"
    "  # literal, not a comment\r\n"
    "...\r\n"
    "# no trailing newline";

void check_extended(const fs::path& path) {
    const auto raw = head + general + dns_head + dns_servers + tail;
    FakeCore core;
    YamlDrafts drafts;
    ConfigDemo plan;
    const auto untouched = plan;
    auto& first = drafts.entries[0] = YamlDraft::begin(plan);
    first.text = raw;
    core.running = true;
    CHECK(!yaml_apply(drafts, plan, lang, true, core));
    CHECK(!drafts.busy() && core.calls == 0 && plan == untouched && !fs::exists(path));
    CHECK(!first.issue.empty() && first.issue.find("synthetic") == std::string::npos);
    CHECK(first.text == raw);
    CHECK(yaml_save_local(drafts, plan, lang));
    CHECK(!drafts.get(plan).editing && plan.stored() && plan.extended());
    CHECK(plan.yaml == raw && read_bytes(path) == raw);

    ConfigDemo loaded;
    load_yaml_documents(loaded);
    CHECK(loaded.selected == 0 && loaded.yaml == raw && loaded.extended());
    CHECK(!loaded.text_only(0) && !loaded.text_only(1));
    CHECK(loaded.profile().mixed_port == 7890 && !loaded.profile().ipv6);
    CHECK(loaded.profile().dns_enabled && loaded.profile().dns.size() == 2);
    CHECK(YamlDraft::begin(loaded).text == raw);
    const auto baseline = loaded.profile();
    auto changed = baseline;
    changed.mixed_port = 18765;
    changed.ipv6 = true;
    loaded.update(changed);
    CHECK(loaded.modified() && loaded.yaml.starts_with(head));
    CHECK(loaded.yaml.ends_with(dns_head + dns_servers + tail));
    CHECK(loaded.yaml.find("  # 混合端口\r\nmode: rule\r\n") != std::string::npos);
    loaded.update(baseline);
    CHECK(!loaded.modified() && loaded.yaml == raw);

    changed.dns = {"192.0.2.2", "system", "192.0.2.3"};
    loaded.update(changed);
    const auto patched = loaded.yaml;
    CHECK(loaded.modified() && patched.starts_with(head) && patched.ends_with(tail));
    CHECK(patched.find(dns_head) != std::string::npos);
    CHECK(read_bytes(path) == raw);
    loaded.select(1);
    CHECK(loaded.yaml == mihomo::yaml(untouched.profiles.at(1)));
    loaded.select(0);
    CHECK(loaded.modified() && loaded.yaml == patched);
    drafts.entries[0] = YamlDraft::begin(loaded);
    CHECK(yaml_save_local(drafts, loaded, lang));
    CHECK(loaded.yaml == patched && read_bytes(path) == patched);
    ConfigDemo reopened;
    load_yaml_documents(reopened);
    CHECK(reopened.yaml == patched && reopened.extended());
    CHECK(reopened.profile().mixed_port == 18765 && reopened.profile().ipv6);
    CHECK(reopened.profile().dns == changed.dns);

    // Neither a form update nor an external rewrite can be overwritten from
    // an outdated editor. The draft remains available for recovery.
    auto& stale = drafts.entries[0] = YamlDraft::begin(reopened);
    stale.text += " (draft)";
    changed.ipv6 = false;
    reopened.update(changed);
    CHECK(!yaml_save_local(drafts, reopened, lang));
    CHECK(!stale.issue.empty() && stale.text == patched + " (draft)");
    CHECK(read_bytes(path) == patched);
    stale = YamlDraft::begin(reopened);
    stale.text += " (new draft)";
    const auto external = patched + " (external)";
    std::ofstream(path, std::ios::binary) << external;
    CHECK(!yaml_save_local(drafts, reopened, lang));
    CHECK(read_bytes(path) == external && !stale.issue.empty() && stale.text.ends_with(" (new draft)"));
}

void check_local_validation(const fs::path& path) {
    FakeCore stopped;
    YamlDrafts drafts;
    ConfigDemo plan;
    load_yaml_documents(plan);
    for (const auto& prefix : {"", "mixed-port: 0\n"}) {
        auto& edit = drafts.entries[0] = YamlDraft::begin(plan);
        const auto raw = std::string(prefix) + "port: 8080\nmode: direct\nx-new: {a: 1}\n";
        edit.text = raw;
        CHECK(yaml_apply(drafts, plan, lang, false, stopped));
        CHECK(stopped.calls == 0 && plan.yaml == raw && read_bytes(path) == raw);
        ConfigDemo reopened;
        load_yaml_documents(reopened);
        CHECK(reopened.yaml == raw && reopened.stored());
    }
    const auto before = plan;
    for (const auto* bad : {"mixed-port: hi", "mixed-port: 65536", "x-new: {a: 1, a: 2}",
                            "x-new: *absent", "x-new: [1,", "---\nmode: rule\n---\nmode: direct"}) {
        auto& edit = drafts.entries[0] = YamlDraft::begin(plan);
        edit.text = std::string(bad) + "\nsecret: synthetic-test-only\n";
        CHECK(!yaml_save_local(drafts, plan, lang));
        CHECK(!edit.issue.empty() && edit.issue.find("synthetic") == std::string::npos);
        CHECK(edit.editing && edit.text.starts_with(bad));
        CHECK(plan == before && read_bytes(path) == before.yaml);
    }
}

void check_live_document(const fs::path& path) {
    FakeCore core;
    core.running = true;
    YamlDrafts drafts;
    ConfigDemo plan;
    load_yaml_documents(plan);
    const std::string raw =
        "mixed-port: 19100 # 保留此注释\n"
        "port: 19102\nsocks-port: 19103\nauthentication: ['alice:test']\n"
        "dns: {enable: true, listen: '127.0.0.1:19104', nameserver: [system]}\n"
        "tun: {enable: true, stack: mixed, mtu: 1390}\n"
        "secret: user's-key\n"
        "external-controller: 127.0.0.1:8080\n"
        "proxies: [{name: A, type: trojan, server: node.example, port: 443, password: '00123'}]\n"
        "rules: ['MATCH,A']\n";
    auto& draft = drafts.entries[0] = YamlDraft::begin(plan);
    draft.text = raw;
    const auto original = read_bytes(path);
    CHECK(!yaml_apply(drafts, plan, lang, true, core));
    CHECK(core.calls == 1 && drafts.busy() && core.received && read_bytes(path) == original);
    CHECK(core.received->body().find("password: '00123'") != std::string::npos);
    CHECK(core.received->body().find("user's-key") == std::string::npos);
    CHECK(yaml_poll(drafts, plan, lang, core) && plan.yaml == raw && read_bytes(path) == raw);
    drafts.entries[0] = YamlDraft::begin(plan);
    CHECK(!yaml_apply(drafts, plan, lang, true, core) && drafts.busy());
    CHECK(yaml_poll(drafts, plan, lang, core) && core.calls == 2);
    auto& bad = drafts.entries[0] = YamlDraft::begin(plan);
    bad.text = raw + "listeners: [{name: a, type: http, listen: '127.0.0.1', port: 19102}]\n";
    const auto proposed = bad.text;
    CHECK(!yaml_apply(drafts, plan, lang, true, core));
    CHECK(bad.text == proposed && bad.issue.find("listeners.port") != std::string::npos);
    CHECK(bad.issue.find("alice") == std::string::npos && read_bytes(path) == raw && core.calls == 2);

    // With a clean text draft, saving after a form edit must use the updated
    // display text. A later explicit load should still show the running copy.
    drafts.entries[0] = YamlDraft::begin(plan);
    auto edited = plan.profile();
    edited.mixed_port = 19101;
    plan.update(edited);
    CHECK(yaml_save_local(drafts, plan, lang));
    CHECK(plan.yaml.starts_with("mixed-port: 19101 # 保留此注释") && core.calls == 2);
    drafts.entries[0] = YamlDraft::begin(plan);
    yaml_from_core(drafts, plan, lang, core);
    CHECK(drafts.get(plan).text == raw && read_bytes(path) == plan.yaml);
}
} // namespace

int main() try {
    const auto temp = fs::temp_directory_path() /
        std::format("fc-yaml-preservation-{}-{}", GetCurrentProcessId(), GetTickCount64());
    CHECK(fs::create_directory(temp));
    CHECK(SetEnvironmentVariableW(L"LOCALAPPDATA", temp.c_str()));
    const auto dir = temp / "FuckingClash" / "profiles";
    CHECK(ini::path(ini::File::ui).parent_path() == dir.parent_path());
    const auto path = dir / "daily.yaml";
    check_extended(path);
    check_local_validation(path);
    check_live_document(path);
    CHECK(fs::remove(path));
    CHECK(fs::remove(dir)); // No leaked staging files, including after rejected apply.
    CHECK(fs::remove(dir.parent_path()));
    CHECK(fs::remove(temp));
    std::cout << "PASS extended YAML preservation, form patches, offline saves and conflict handling\n";
} catch (const std::exception& e) {
    std::cerr << "FAIL " << e.what() << '\n';
    return 1;
}
