#include <fc/strict_policy.h>
#include "direct_ports.h"
#include <algorithm>
#include <set>
#include <tuple>
#include <utility>
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#endif

namespace fc::strict {
namespace {

using Bytes = std::array<std::uint8_t, 16>;

bool parse(const ProxyEndpoint& peer, Family& family, Bytes& ip) noexcept {
    if (peer.transport != Transport::tcp && peer.transport != Transport::udp) return false;
    if (!peer.port || peer.ip.empty() || peer.ip.size() > 45 || peer.ip.find('\0') != peer.ip.npos)
        return false;
    ip = {};
    // Numeric addresses only. No DNS lookup or network initialization.
    if (inet_pton(AF_INET, peer.ip.c_str(), ip.data()) == 1) {
        family = Family::ipv4;
        return ip[0] != 0 && ip[0] != 127 && ip[0] < 224 &&
               !(ip[0] == 169 && ip[1] == 254);
    }
    if (inet_pton(AF_INET6, peer.ip.c_str(), ip.data()) != 1) return false;
    family = Family::ipv6;
    // Ordinary global unicast or unique-local only. Excludes mapped IPv4,
    // unspecified, loopback, link-local, multicast and scoped addresses.
    return (ip[0] & 0xe0) == 0x20 || (ip[0] & 0xfe) == 0xfc;
}

bool local_executable(std::wstring_view path) {
    if (path.size() < 8 || path.size() >= 32767 ||
        !((path[0] >= L'A' && path[0] <= L'Z') || (path[0] >= L'a' && path[0] <= L'z')) ||
        path.substr(1, 2) != L":\\") return false;
    if (std::ranges::any_of(path.substr(3), [](wchar_t ch) {
        return ch < 32 || std::wstring_view{L"\"<>:|?*/"}.find(ch) != std::wstring_view::npos;
    })) return false;
    for (auto parts = path.substr(3); ; ) {
        auto pos = parts.find(L'\\');
        auto component = parts.substr(0, pos);
        if (component.empty() || component.back() == L'.' || component.back() == L' ') return false;
        if (pos == parts.npos) break;
        parts.remove_prefix(pos + 1);
    }
    auto suffix = path.substr(path.size() - 4);
    return suffix[0] == L'.' && (suffix[1] == L'e' || suffix[1] == L'E') &&
           (suffix[2] == L'x' || suffix[2] == L'X') && (suffix[3] == L'e' || suffix[3] == L'E');
}

void append_control(Plan& out, std::uint16_t port) {
    // The manager dials the core on 127.0.0.1. Replies are outbound too.
    // IPPACKET exposes neither ports nor protocol, so both directions share
    // a single loopback-address permit there.
    const auto add = [&](Layer layer, std::uint16_t remote, std::uint16_t local) {
        Permit p{layer, Family::ipv4, Match::control, 0, {127, 0, 0, 1}, remote};
        p.local_port = local;
        out.permits.push_back(p);
    };
    add(Layer::connect, port, 0);
    add(Layer::accept, 0, port);
    add(Layer::transport, port, 0);
    add(Layer::transport, 0, port);
    add(Layer::packet, 0, 0);
}

} // namespace

bool valid_peer(const ProxyEndpoint& peer) noexcept {
    Family family{};
    Bytes bytes{};
    return parse(peer, family, bytes);
}

Result<Plan> compile(const Policy& policy) {
    if (!local_executable(policy.core_path) || !policy.uplink_luid || (policy.create_tun && policy.tun_luid) ||
        policy.tun_luid == policy.uplink_luid || policy.first_hops.empty() ||
        policy.first_hops.size() > 256) return {{Error::invalid_policy}};
    Plan out{policy.core_path, {}, {}, policy.allow_direct};
    const auto transport = {Layer::connect, Layer::transport, Layer::packet};
    for (auto family : {Family::ipv4, Family::ipv6}) {
        for (auto layer : {Layer::connect, Layer::accept, Layer::transport, Layer::packet})
            out.permits.push_back({layer, family, Match::loopback});
        if (policy.tun_luid)
            for (auto layer : transport)
                out.permits.push_back({layer, family, Match::tunnel, policy.tun_luid});
    }
    std::set<std::tuple<Family, Bytes, std::uint16_t, Transport>> endpoints;
    std::set<std::pair<Family, Bytes>> hosts;
    for (const auto& peer : policy.first_hops) {
        Bytes address{};
        Family family{};
        if (!parse(peer, family, address)) return {{Error::invalid_policy}};
        // A peer exception on a forbidden port would also permit physical
        // DNS to that endpoint, independently of the DIRECT port ranges.
        if (policy.allow_direct && (family != Family::ipv4 || peer.port == 53 || peer.port == 853))
            return {{Error::invalid_policy}};
        if (!endpoints.emplace(family, address, peer.port, peer.transport).second) continue;
        for (auto layer : transport) {
            // At IPPACKET only the destination address is available. The
            // transport and ALE layers still require exact protocol and port.
            if (layer == Layer::packet && !hosts.emplace(family, address).second) continue;
            out.permits.push_back({layer, family, Match::peer, policy.uplink_luid, address, peer.port,
                                   layer == Layer::packet ? Transport::tcp : peer.transport});
        }
    }
    if (policy.allow_direct) {
        // Only the online plan gains physical DIRECT access. ALE binds each
        // flow to the managed image. The lower layers recheck the interface
        // and all fields available at that layer.
        for (auto layer : {Layer::connect, Layer::transport})
            for (auto proto : {Transport::tcp, Transport::udp})
                for (auto range : detail::direct_ports) {
                    Permit permit{layer, Family::ipv4, Match::direct, policy.uplink_luid, {}, range.first, proto};
                    permit.last_port = range.last;
                    out.permits.push_back(permit);
                }
        out.permits.push_back({Layer::packet, Family::ipv4, Match::direct, policy.uplink_luid});
    }
    return {{}, std::move(out)};
}

Plan handshake_plan(const Plan& full, std::uint16_t controller_port) {
    Plan out{full.core_path, {}, {}};
    for (const auto& rule : full.permits)
        if (rule.match == Match::peer) out.permits.push_back(rule);
    if (controller_port) append_control(out, controller_port);
    return out;
}

Result<Plan> control_plan(std::wstring_view path, std::uint16_t port) {
    if (!port || !local_executable(path)) return {{Error::invalid_policy}};
    Plan out{std::wstring(path), {}, {}};
    append_control(out, port);
    return {{}, std::move(out)};
}

Result<PlanLinks> verified_links(const Plan& input) {
    // Infer only the minimum parameters needed to regenerate a canonical
    // plan. Never accept arbitrary prepacked rules at the privilege boundary.
    Policy p{input.core_path, 0, 0, {}};
    p.allow_direct = input.allow_direct;
    bool handshake = true;
    for (const auto& rule : input.permits) {
        if (rule.match != Match::peer && rule.match != Match::control) handshake = false;
        if (rule.match == Match::tunnel) p.tun_luid = rule.luid;
        if (rule.match == Match::control && rule.layer == Layer::connect)
            p.controller_port = rule.port;
        if (rule.match != Match::peer || rule.layer != Layer::connect) continue;
        if (p.first_hops.size() >= 256) return {{Error::invalid_policy}};
        p.uplink_luid = rule.luid;
        char ip[INET6_ADDRSTRLEN]{};
        if (!inet_ntop(rule.family == Family::ipv4 ? AF_INET : AF_INET6,
                       rule.address.data(), ip, sizeof(ip))) return {{Error::invalid_policy}};
        p.first_hops.push_back({ip, rule.port, rule.transport});
    }
    const bool control_only = p.first_hops.empty();
    auto expected = control_only ? control_plan(input.core_path, p.controller_port) : compile(p);
    if (!expected.ok()) return {expected.status};
    if (!control_only && handshake) {
        expected.value = handshake_plan(expected.value, p.controller_port);
    } else if (!control_only && input.hotspot) {
        expected = with_hotspot(expected.value, *input.hotspot);
        if (!expected.ok()) return {expected.status};
    }
    if (expected.value != input) return {{Error::invalid_policy}};
    return {{}, {p.uplink_luid, p.tun_luid}};
}

bool private_subnet(std::uint32_t network, std::uint8_t prefix) noexcept {
    if (prefix < 8 || prefix > 30 || (network & (0xffffffffu >> prefix))) return false;
    return (network >> 24) == 10 ||
           (prefix >= 12 && (network & 0xfff00000u) == 0xac100000u) ||
           (prefix >= 16 && (network & 0xffff0000u) == 0xc0a80000u);
}

Result<Plan> with_hotspot(const Plan& online, const HotspotPath& path) {
    if (online.hotspot || !path.tun_luid || !path.private_luid || !path.tun_index ||
        !path.private_index || path.tun_luid == path.private_luid || path.tun_index == path.private_index ||
        path.prefix < 8 || path.prefix > 30 || path.gateway.find('\0') != path.gateway.npos)
        return {{Error::hotspot_mismatch}};
    bool tun = false, peer = false;
    for (const auto& r : online.permits) {
        if (r.luid == path.private_luid || r.layer == Layer::forward || r.match == Match::service)
            return {{Error::hotspot_mismatch}};
        if (r.match == Match::tunnel) {
            if (r.luid != path.tun_luid) return {{Error::hotspot_mismatch}};
            tun = true;
        }
        if (r.match == Match::peer && r.layer == Layer::connect) peer = true;
    }
    in_addr ip{};
    if (!tun || !peer || inet_pton(AF_INET, path.gateway.c_str(), &ip) != 1)
        return {{Error::hotspot_mismatch}};
    const std::uint32_t gateway = ntohl(ip.s_addr);
    const auto hosts = 0xffffffffu >> path.prefix;
    const auto subnet = gateway & ~hosts;
    if (!private_subnet(subnet, path.prefix) || gateway == subnet || gateway == (subnet | hosts))
        return {{Error::hotspot_mismatch}};

    Plan out = online;
    out.hotspot = path;
    for (bool downstream : {false, true}) {
        Permit f{Layer::forward, Family::ipv4, downstream ? Match::forward_return : Match::forward_out};
        f.luid = downstream ? path.tun_luid : path.private_luid;
        f.destination_luid = downstream ? path.private_luid : path.tun_luid;
        f.source_index = downstream ? path.tun_index : path.private_index;
        f.destination_index = downstream ? path.private_index : path.tun_index;
        out.permits.push_back(f);
    }

    // Only the AP's local DHCP and DNS replies. No listener exceptions on
    // physical NICs, no system-wide DNS allowance and no IPv6 forwarding.
    const Bytes net{static_cast<std::uint8_t>(subnet >> 24), static_cast<std::uint8_t>(subnet >> 16),
                    static_cast<std::uint8_t>(subnet >> 8), static_cast<std::uint8_t>(subnet)};
    const Bytes broadcast{255, 255, 255, 255};
    for (auto layer : {Layer::accept, Layer::connect, Layer::transport, Layer::packet}) {
        Permit service{layer, Family::ipv4, Match::service, path.private_luid, net};
        service.prefix = path.prefix;
        if (layer != Layer::packet) {
            service.local_port = 53;
            out.permits.push_back(service);
            service.transport = Transport::udp;
            out.permits.push_back(service);
            service.local_port = 67;
            service.port = 68;
        }
        out.permits.push_back(service);
        service.address = layer == Layer::accept ? Bytes{} : broadcast;
        service.prefix = 32;
        out.permits.push_back(service);
    }
    return {{}, std::move(out)};
}

const char* describe(Error e) noexcept {
    switch (e) {
    case Error::none: return "完成";
    case Error::invalid_policy: return "代理入口或接口绑定无效";
    case Error::access_denied: return "缺少网络过滤权限";
    case Error::unavailable: return "系统过滤服务不可用";
    case Error::conflict: return "网络锁对象归属冲突";
    case Error::wfp_open: return "无法打开系统过滤服务";
    case Error::wfp_transaction: return "过滤事务失败";
    case Error::wfp_read: return "读取过滤策略失败";
    case Error::wfp_write: return "写入过滤策略失败";
    case Error::wfp_remove: return "移除过滤策略失败";
    case Error::verify_failed: return "无法确认全部拦截规则生效";
    case Error::internal: return "网络锁后台异常";
    case Error::not_armed: return "尚未确认系统阻断";
    case Error::busy: return "已有控制器或会话";
    case Error::proxy_failed: return "代理健康检查失败";
    case Error::stale: return "代理健康信号超时";
    case Error::app_identity: return "无法验证内核程序路径";
    case Error::interface_lost: return "指定上行或 TUN 已失效";
    case Error::revoked: return "已撤回代理通行权限";
    case Error::weak_host: return "系统允许跨接口使用源地址，无法确认 TUN 出口";
    case Error::hotspot_mismatch: return "热点共享路径与网络锁不匹配";
    case Error::hotspot_busy: return "请先确认代理热点及共享已停止";
    }
    return "未知错误";
}
} // namespace fc::strict
