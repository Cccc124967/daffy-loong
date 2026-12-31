#include "windows_manifest.h"
#include "windows_conditions.h"

#include <algorithm>
#include <iostream>
#include <type_traits>

namespace {
using namespace fc::strict;
using win::PackedFilter;

static_assert(!std::is_copy_constructible_v<PackedFilter> && !std::is_copy_assignable_v<PackedFilter>);
static_assert(!std::is_move_constructible_v<PackedFilter> && !std::is_move_assignable_v<PackedFilter>);

int checks = 0;
struct Failure { int line; };
#define CHECK(expr) do { ++checks; if (!(expr)) throw Failure{__LINE__}; } while (false)

constexpr GUID sublayer{0x01234567, 0xabc0, 0x4321, {0x82, 1, 2, 3, 4, 5, 6, 7}};
constexpr UINT64 uplink = 0x76543210abcdef01ULL;
constexpr UINT64 tunnel = 0x1234567800000042ULL;
constexpr UINT64 wifi = 0x8765432100000043ULL;
constexpr UINT32 tunnel_index = 45;
constexpr UINT32 wifi_index = 71;
using Address = std::array<UINT8, 16>;
constexpr Address subnet{192, 168, 137, 0};
constexpr Address broadcast{255, 255, 255, 255};
constexpr std::array<UINT8, 16> ipv4{203, 0, 113, 29};
constexpr std::array<UINT8, 16> ipv6{0x20, 1, 0x0d, 0xb8, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};
UINT8 id_bytes[]{0x78, 0, 0, 0};
FWP_BYTE_BLOB app{sizeof(id_bytes), id_bytes};

struct Case {
    Layer layer;
    Family family;
    const GUID& key;
};
const Case layers[]{
    {Layer::connect, Family::ipv4, FWPM_LAYER_ALE_AUTH_CONNECT_V4},
    {Layer::connect, Family::ipv6, FWPM_LAYER_ALE_AUTH_CONNECT_V6},
    {Layer::accept, Family::ipv4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4},
    {Layer::accept, Family::ipv6, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6},
    {Layer::transport, Family::ipv4, FWPM_LAYER_OUTBOUND_TRANSPORT_V4},
    {Layer::transport, Family::ipv6, FWPM_LAYER_OUTBOUND_TRANSPORT_V6},
    {Layer::packet, Family::ipv4, FWPM_LAYER_OUTBOUND_IPPACKET_V4},
    {Layer::packet, Family::ipv6, FWPM_LAYER_OUTBOUND_IPPACKET_V6}
};

const FWP_CONDITION_VALUE0& find(const FWPM_FILTER0& f, const GUID& key,
                                FWP_DATA_TYPE type, FWP_MATCH_TYPE match = FWP_MATCH_EQUAL) {
    const FWP_CONDITION_VALUE0* found = nullptr;
    for (UINT32 i = 0; i < f.numFilterConditions; ++i) {
        const auto& c = f.filterCondition[i];
        if (c.fieldKey != key) continue;
        CHECK(!found);
        CHECK(c.matchType == match && c.conditionValue.type == type);
        found = &c.conditionValue;
    }
    CHECK(found != nullptr);
    return *found;
}

void common(const FWPM_FILTER0& f, const Case& c, UINT32 count) {
    CHECK(f.filterKey == GUID{});
    CHECK(f.layerKey == c.key && f.subLayerKey == sublayer);
    CHECK(f.displayData.name && f.displayData.name[0]);
    CHECK(f.action.type == FWP_ACTION_PERMIT && f.flags == 0);
    CHECK(f.weight.type == FWP_UINT64 && f.weight.uint64 && *f.weight.uint64 == 100);
    CHECK(f.numFilterConditions == count && f.filterCondition);
}

void persistent_rules() {
    namespace base = win::manifest;
    auto layer = base::sublayer();
    CHECK(layer.subLayerKey != GUID{} && layer.flags == FWPM_SUBLAYER_FLAG_PERSISTENT);
    CHECK(base::matches(layer));
    layer.subLayerKey = sublayer;
    CHECK(!base::matches(layer)); // Identical name is not sufficient.
    layer = base::sublayer();
    layer.flags = 0;
    CHECK(!base::matches(layer));
    const GUID* expected[] = {
        &FWPM_LAYER_ALE_AUTH_CONNECT_V4, &FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        &FWPM_LAYER_OUTBOUND_TRANSPORT_V4, &FWPM_LAYER_OUTBOUND_TRANSPORT_V6,
        &FWPM_LAYER_OUTBOUND_IPPACKET_V4, &FWPM_LAYER_OUTBOUND_IPPACKET_V6,
        &FWPM_LAYER_IPFORWARD_V4, &FWPM_LAYER_IPFORWARD_V6
    };
    static_assert(std::size(expected) == std::size(base::blocks));
    for (auto* guid : expected)
        CHECK(std::ranges::count_if(base::blocks, [&](auto& b) { return *b.layer == *guid; }) == 1);
    for (const auto& item : base::blocks) {
        UINT64 weight = 0;
        auto f = base::deny(item, weight);
        CHECK(f.filterKey != GUID{} && f.filterKey != base::layer_id);
        CHECK(std::ranges::count(base::blocks, f.filterKey, &base::Block::key) == 1);
        CHECK(f.subLayerKey == base::layer_id && f.layerKey == *item.layer);
        CHECK(f.flags == FWPM_FILTER_FLAG_PERSISTENT && f.action.type == FWP_ACTION_BLOCK);
        CHECK(!f.numFilterConditions && !f.filterCondition);
        CHECK(f.weight.uint64 == &weight && weight == 1);
        CHECK(!base::matches(f, item)); // No engine-assigned effective weight yet.
        f.effectiveWeight = f.weight;
        CHECK(base::matches(f, item));
        auto changed = [&](auto mutate) {
            auto copy = f;
            mutate(copy);
            CHECK(!base::matches(copy, item));
        };
        changed([](auto& c) { c.filterKey = sublayer; });
        changed([](auto& c) { c.displayData.name = nullptr; });
        changed([](auto& c) { c.layerKey = sublayer; });
        changed([](auto& c) { c.subLayerKey = sublayer; });
        changed([](auto& c) { c.action.type = FWP_ACTION_PERMIT; });
        changed([](auto& c) { c.flags |= FWPM_FILTER_FLAG_DISABLED; });
        changed([](auto& c) { c.numFilterConditions = 1; });
        changed([](auto& c) { c.providerKey = &c.layerKey; });
        changed([](auto& c) { c.effectiveWeight.uint64 = nullptr; });
        changed([](auto& c) { c.weight.uint64 = nullptr; });
    }
}

void permits() {
    PackedFilter packed;
    for (const auto& c : layers) {
        const auto& f = packed.filter();
        CHECK(packed.build({c.layer, c.family, Match::loopback}, sublayer, nullptr).ok());
        common(f, c, 1);
        CHECK(find(f, FWPM_CONDITION_FLAGS, FWP_UINT32, FWP_MATCH_FLAGS_ALL_SET).uint32 ==
              FWP_CONDITION_FLAG_IS_LOOPBACK);

        const Permit tun{c.layer, c.family, Match::tunnel, tunnel};
        const bool v4 = c.family == Family::ipv4;
        Permit peer{c.layer, c.family, Match::peer, uplink, v4 ? ipv4 : ipv6, 0x1234};
        if (c.layer == Layer::accept) {
            CHECK(!packed.build(tun, sublayer, &app).ok());
            CHECK(!packed.build(peer, sublayer, &app).ok());
            continue;
        }
        const bool ale = c.layer == Layer::connect;
        const auto& luid_field = ale ? FWPM_CONDITION_IP_NEXTHOP_INTERFACE : FWPM_CONDITION_IP_LOCAL_INTERFACE;
        CHECK(packed.build(tun, sublayer, nullptr, ale ? 0u : 45u).ok());
        common(f, c, ale ? 1u : 2u);
        if (!ale) CHECK(find(f, FWPM_CONDITION_INTERFACE_INDEX, FWP_UINT32).uint32 == 45);
        const auto* id = find(f, luid_field, FWP_UINT64).uint64;
        CHECK(id && *id == tunnel);

        for (const auto protocol : {Transport::tcp, Transport::udp}) {
            auto input = peer;
            input.transport = protocol;
            const bool packet = c.layer == Layer::packet;
            if (packet && protocol == Transport::udp) {
                CHECK(!packed.build(input, sublayer, &app, 46).ok());
                continue;
            }
            CHECK(packed.build(input, sublayer, &app, ale ? 0u : 46u).ok());
            input = {}; // Packed values may not refer to the input record.
            common(f, c, packet ? 3u : 5u);
            if (!ale) CHECK(find(f, FWPM_CONDITION_INTERFACE_INDEX, FWP_UINT32).uint32 == 46);
            id = find(f, luid_field, FWP_UINT64).uint64;
            CHECK(id && *id == uplink);
            if (v4) {
                CHECK(find(f, FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_UINT32).uint32 == 0xcb00711du);
            } else {
                const auto* ip = find(f, FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_BYTE_ARRAY16_TYPE).byteArray16;
                CHECK(ip && std::ranges::equal(ip->byteArray16, ipv6));
            }
            if (!packet) {
                CHECK(find(f, FWPM_CONDITION_IP_PROTOCOL, FWP_UINT8).uint8 ==
                      (protocol == Transport::tcp ? 6 : 17));
                CHECK(find(f, FWPM_CONDITION_IP_REMOTE_PORT, FWP_UINT16).uint16 == 0x1234);
            }
            if (ale) CHECK(find(f, FWPM_CONDITION_ALE_APP_ID, FWP_BYTE_BLOB_TYPE).byteBlob == &app);
        }
    }
}

void control_filters() {
    constexpr UINT16 port = 55438;
    const auto plan = control_plan(LR"(C:\Core\fake.exe)", port);
    CHECK(plan.ok() && plan.value.permits.size() == 5);
    PackedFilter packed;
    for (const auto& p : plan.value.permits) {
        const auto c = std::ranges::find(layers, p.layer, &Case::layer);
        CHECK(c != std::end(layers) && c->family == Family::ipv4);
        const bool listener = p.layer == Layer::accept;
        const bool packet = p.layer == Layer::packet;
        CHECK(packed.build(p, sublayer, listener ? &app : nullptr).ok());
        const auto& f = packed.filter();
        common(f, *c, packet ? 2u : listener ? 6u : 5u);
        CHECK(find(f, FWPM_CONDITION_FLAGS, FWP_UINT32, FWP_MATCH_FLAGS_ALL_SET).uint32 ==
              FWP_CONDITION_FLAG_IS_LOOPBACK);
        CHECK(find(f, FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_UINT32).uint32 == 0x7f000001u);
        if (!packet) {
            CHECK(find(f, FWPM_CONDITION_IP_LOCAL_ADDRESS, FWP_UINT32).uint32 == 0x7f000001u);
            CHECK(find(f, FWPM_CONDITION_IP_PROTOCOL, FWP_UINT8).uint8 == 6);
            const auto& field = p.port ? FWPM_CONDITION_IP_REMOTE_PORT : FWPM_CONDITION_IP_LOCAL_PORT;
            CHECK(find(f, field, FWP_UINT16).uint16 == port);
        }
        if (listener) {
            CHECK(find(f, FWPM_CONDITION_ALE_APP_ID, FWP_BYTE_BLOB_TYPE).byteBlob == &app);
            CHECK(!packed.build(p, sublayer, nullptr).ok());
            FWP_BYTE_BLOB empty{};
            CHECK(!packed.build(p, sublayer, &empty).ok());
        }
        CHECK(!packed.build(p, sublayer, &app, 46).ok());
        auto reject = [&](auto mutate) {
            auto invalid = p;
            mutate(invalid);
            CHECK(!packed.build(invalid, sublayer, &app).ok());
            CHECK(!packed.filter().numFilterConditions && !packed.filter().filterCondition);
        };
        reject([](auto& r) { r.luid = uplink; });
        reject([](auto& r) { r.destination_index = wifi_index; });
        reject([](auto& r) { r.source_index = tunnel_index; });
        reject([](auto& r) { r.prefix = 32; });
        reject([](auto& r) { r.family = Family::ipv6; });
        reject([](auto& r) { r.transport = Transport::udp; });
        reject([](auto& r) { r.address[3] = 2; });
        reject([](auto& r) { r.address[15] = 1; });
        reject([](auto& r) { r.address = ipv4; });
        reject([](auto& r) { r.layer = Layer::forward; });
        reject([](auto& r) { r.local_port = r.port = 1234; });
        if (packet) {
            reject([](auto& r) { r.local_port = 80; });
            reject([](auto& r) { r.port = 80; });
        } else {
            reject([](auto& r) { r.local_port = r.port = 0; });
            if (p.layer != Layer::transport)
                reject([](auto& r) { std::swap(r.local_port, r.port); });
        }
    }
}

void smart_direct() {
    Policy policy{LR"(C:\Daffy\mihomo.exe)", uplink, tunnel, {{"192.0.2.8", 443}}};
    policy.allow_direct = true;
    const auto plan = compile(policy);
    CHECK(plan.ok());
    PackedFilter packed;
    int count = 0;
    for (const auto& p : plan.value.permits) {
        if (p.match != Match::direct) continue;
        ++count;
        const auto c = std::ranges::find_if(layers, [&](const auto& l) {
            return l.layer == p.layer && l.family == Family::ipv4;
        });
        CHECK(c != std::end(layers) && p.family == Family::ipv4 && c->layer != Layer::accept);
        const bool ale = p.layer == Layer::connect;
        const bool packet = p.layer == Layer::packet;
        const UINT32 index = ale ? 0u : 46u;
        auto input = p;
        CHECK(packed.build(input, sublayer, ale ? &app : nullptr, index).ok());
        input = {};
        const auto& f = packed.filter();
        common(f, *c, packet ? 2u : ale ? 5u : 4u);
        auto observed = f;
        observed.effectiveWeight = f.weight;
        std::vector<FWPM_FILTER_CONDITION0> copy(f.filterCondition, f.filterCondition + f.numFilterConditions);
        std::ranges::reverse(copy);
        observed.filterCondition = copy.data();
        CHECK(packed.matches(observed));
        const auto& link = ale ? FWPM_CONDITION_IP_NEXTHOP_INTERFACE : FWPM_CONDITION_IP_LOCAL_INTERFACE;
        const auto* luid = find(f, link, FWP_UINT64).uint64;
        CHECK(luid && *luid == uplink);
        if (!ale) CHECK(find(f, FWPM_CONDITION_INTERFACE_INDEX, FWP_UINT32).uint32 == index);
        if (!packet) {
            const auto* ports = find(f, FWPM_CONDITION_IP_REMOTE_PORT, FWP_RANGE_TYPE, FWP_MATCH_RANGE).rangeValue;
            CHECK(ports && ports->valueLow.type == FWP_UINT16 && ports->valueHigh.type == FWP_UINT16);
            CHECK(ports->valueLow.uint16 == p.port && ports->valueHigh.uint16 == p.last_port);
            CHECK((p.port > 53 || p.last_port < 53) && (p.port > 853 || p.last_port < 853));
            CHECK(find(f, FWPM_CONDITION_IP_PROTOCOL, FWP_UINT8).uint8 == static_cast<UINT8>(p.transport));
            auto changed = *ports;
            auto& field = std::ranges::find(copy, FWPM_CONDITION_IP_REMOTE_PORT, &FWPM_FILTER_CONDITION0::fieldKey)
                              ->conditionValue;
            auto* range = field.rangeValue;
            field.rangeValue = &changed;
            changed.valueHigh.uint16 = 853;
            CHECK(!packed.matches(observed));
            changed = *ports;
            changed.valueLow.type = FWP_UINT32;
            CHECK(!packed.matches(observed));
            field.rangeValue = nullptr;
            CHECK(!packed.matches(observed));
            field.rangeValue = range;
            CHECK(packed.matches(observed));
        }
        if (ale) {
            CHECK(find(f, FWPM_CONDITION_ALE_APP_ID, FWP_BYTE_BLOB_TYPE).byteBlob == &app);
            CHECK(find(f, FWPM_CONDITION_FLAGS, FWP_UINT32, FWP_MATCH_FLAGS_NONE_SET).uint32 ==
                  FWP_CONDITION_FLAG_IS_RAW_ENDPOINT);
            auto& image = std::ranges::find(copy, FWPM_CONDITION_ALE_APP_ID, &FWPM_FILTER_CONDITION0::fieldKey)
                              ->conditionValue;
            image.byteBlob = nullptr;
            CHECK(!packed.matches(observed));
            CHECK(!packed.build(p, sublayer, nullptr).ok());
            FWP_BYTE_BLOB empty{};
            CHECK(!packed.build(p, sublayer, &empty).ok());
        }
        CHECK(!packed.build(p, sublayer, &app, index ? 0u : 46u).ok());
        auto reject = [&](auto change) {
            auto bad = p;
            change(bad);
            CHECK(!packed.build(bad, sublayer, &app, index).ok());
            CHECK(!packed.filter().numFilterConditions && !packed.filter().filterCondition);
        };
        reject([](auto& r) { r.family = Family::ipv6; });
        reject([](auto& r) { r.layer = Layer::accept; });
        reject([](auto& r) { r.luid = 0; });
        reject([](auto& r) { r.address = ipv4; });
        reject([](auto& r) { r.local_port = 53; });
        reject([](auto& r) { r.last_port = 853; });
        reject([](auto& r) { r.port = 53; });
        reject([](auto& r) { r.port = 1; r.last_port = 65535; });
        reject([](auto& r) { r.transport = static_cast<Transport>(1); });
    }
    CHECK(count == 13);
    Permit peer{Layer::connect, Family::ipv4, Match::peer, uplink, ipv4, 443};
    peer.last_port = 8443;
    CHECK(!packed.build(peer, sublayer, &app).ok());
}

void forwarding() {
    PackedFilter packed;
    const Case c{Layer::forward, Family::ipv4, FWPM_LAYER_IPFORWARD_V4};
    for (const bool downstream : {false, true}) {
        Permit p{c.layer, c.family, downstream ? Match::forward_return : Match::forward_out};
        p.luid = downstream ? tunnel : wifi;
        p.destination_luid = downstream ? wifi : tunnel;
        p.source_index = downstream ? tunnel_index : wifi_index;
        p.destination_index = downstream ? wifi_index : tunnel_index;
        CHECK(packed.build(p, sublayer, nullptr).ok());
        const auto& f = packed.filter();
        common(f, c, 4);
        auto input = p;
        p = {};
        const auto* from = find(f, FWPM_CONDITION_IP_LOCAL_INTERFACE, FWP_UINT64).uint64;
        const auto* to = find(f, FWPM_CONDITION_IP_FORWARD_INTERFACE, FWP_UINT64).uint64;
        CHECK(from && *from == input.luid);
        CHECK(to && *to == input.destination_luid);
        CHECK(find(f, FWPM_CONDITION_SOURCE_INTERFACE_INDEX, FWP_UINT32).uint32 == input.source_index);
        CHECK(find(f, FWPM_CONDITION_DESTINATION_INTERFACE_INDEX, FWP_UINT32).uint32 == input.destination_index);
        CHECK(!packed.build(input, sublayer, &app, wifi_index).ok());
        auto reject = [&](auto mutate) {
            auto copy = input;
            mutate(copy);
            CHECK(!packed.build(copy, sublayer, &app).ok());
        };
        reject([](auto& a) { a.luid = 0; });
        reject([](auto& a) { a.destination_luid = 0; });
        reject([](auto& a) { a.destination_luid = a.luid; });
        reject([](auto& a) { a.source_index = 0; });
        reject([](auto& a) { a.destination_index = 0; });
        reject([](auto& a) { a.destination_index = a.source_index; });
        reject([](auto& a) { a.family = Family::ipv6; });
        reject([](auto& a) { a.layer = Layer::connect; });
        reject([](auto& a) { a.address = subnet; });
        reject([](auto& a) { a.port = 68; });
        reject([](auto& a) { a.local_port = 67; });
        reject([](auto& a) { a.prefix = 24; });
        reject([](auto& a) { a.transport = Transport::udp; });
    }
}

void services() {
    PackedFilter packed;
    for (const auto& c : layers) {
        if (c.family != Family::ipv4) continue;
        const bool packet = c.layer == Layer::packet;
        const bool accept = c.layer == Layer::accept;
        const bool connect = c.layer == Layer::connect;
        const UINT32 index = accept || connect ? 0u : wifi_index;
        auto check = [&](Permit input, UINT32 network, UINT32 mask) {
            const auto expected = input;
            CHECK(packed.build(input, sublayer, nullptr, index).ok());
            input = {};
            const auto& f = packed.filter();
            UINT32 count = index ? 3u : 2u;
            if (!packet) count += expected.port ? 3u : 2u;
            common(f, c, count);
            const auto& field = connect ? FWPM_CONDITION_IP_NEXTHOP_INTERFACE : FWPM_CONDITION_IP_LOCAL_INTERFACE;
            const auto* id = find(f, field, FWP_UINT64).uint64;
            CHECK(id && *id == wifi);
            if (index) CHECK(find(f, FWPM_CONDITION_INTERFACE_INDEX, FWP_UINT32).uint32 == wifi_index);
            const auto* remote = find(f, FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_V4_ADDR_MASK).v4AddrMask;
            CHECK(remote && remote->addr == network && remote->mask == mask);
            if (!packet) {
                CHECK(find(f, FWPM_CONDITION_IP_PROTOCOL, FWP_UINT8).uint8 ==
                      (expected.transport == Transport::udp ? 17 : 6));
                CHECK(find(f, FWPM_CONDITION_IP_LOCAL_PORT, FWP_UINT16).uint16 == expected.local_port);
                if (expected.port) CHECK(find(f, FWPM_CONDITION_IP_REMOTE_PORT, FWP_UINT16).uint16 == 68);
            }
        };
        Permit p{c.layer, c.family, Match::service, wifi, subnet};
        p.prefix = 24;
        if (!packet) {
            p.local_port = 53;
            check(p, 0xc0a88900u, 0xffffff00u);
            p.transport = Transport::udp;
            check(p, 0xc0a88900u, 0xffffff00u);
            p.local_port = 67;
            p.port = 68;
        }
        check(p, 0xc0a88900u, 0xffffff00u);
        CHECK(!packed.build(p, sublayer, nullptr, index ? 0u : wifi_index).ok());
        p.address = {10};
        p.prefix = 8;
        check(p, 0x0a000000u, 0xff000000u);
        p.address = {172, 16, 2, 4};
        p.prefix = 30;
        check(p, 0xac100204u, 0xfffffffcu);
        p.address = accept ? Address{} : broadcast;
        p.prefix = 32;
        check(p, accept ? 0u : 0xffffffffu, 0xffffffffu);
        auto reject = [&](auto mutate) {
            auto copy = p;
            mutate(copy);
            CHECK(!packed.build(copy, sublayer, &app, index).ok());
            CHECK(!packed.filter().filterCondition);
        };
        reject([&](auto& a) { a.address = accept ? broadcast : Address{}; });
        reject([](auto& a) { a.address = subnet; });
        reject([](auto& a) { a.local_port = 53; a.port = 0; });
        p.address = subnet;
        p.prefix = 24;
        reject([](auto& a) { a.luid = 0; });
        reject([](auto& a) { a.family = Family::ipv6; });
        reject([](auto& a) { a.address[3] = 1; });
        reject([](auto& a) { a.address[15] = 1; });
        reject([](auto& a) { a.address = {203, 0, 113}; });
        reject([](auto& a) { a.address = {192, 168}; a.prefix = 15; });
        reject([](auto& a) { a.address = {172, 16}; a.prefix = 11; });
        reject([](auto& a) { a.prefix = 0; });
        reject([](auto& a) { a.prefix = 31; });
        reject([](auto& a) { a.prefix = 33; });
        reject([](auto& a) { a.source_index = wifi_index; });
        reject([](auto& a) { a.destination_index = tunnel_index; });
        reject([](auto& a) { a.destination_luid = tunnel; });
        reject([](auto& a) { a.local_port = 80; });
        reject([](auto& a) { a.port = 53; });
        reject([](auto& a) { a.transport = static_cast<Transport>(1); });
        if (packet) {
            reject([](auto& a) { a.transport = Transport::udp; });
        } else {
            reject([](auto& a) { a.transport = Transport::tcp; });
            reject([](auto& a) { a.port = 0; });
            reject([](auto& a) { a.local_port = 53; });
            reject([](auto& a) { a.local_port = 0; a.port = 0; });
        }
    }
}

void reject_invalid() {
    PackedFilter packed;
    const Permit valid{Layer::connect, Family::ipv4, Match::peer, uplink, ipv4, 443};
    auto reject = [&](const Permit& p, FWP_BYTE_BLOB* id = &app, const GUID& key = sublayer) {
        CHECK(packed.build(valid, sublayer, &app).ok());
        CHECK(!packed.build(p, key, id).ok());
        CHECK(packed.filter().action.type != FWP_ACTION_PERMIT);
        CHECK(!packed.filter().filterCondition && !packed.filter().numFilterConditions);
    };
    reject(valid, &app, GUID{});
    reject(valid, nullptr);
    CHECK(!packed.build(valid, sublayer, &app, 7).ok());
    reject({Layer::packet, Family::ipv4, Match::tunnel, tunnel});
    reject({Layer::transport, Family::ipv4, Match::peer, uplink, ipv4, 443});
    FWP_BYTE_BLOB empty{0, id_bytes}, missing{4, nullptr};
    reject(valid, &empty);
    reject(valid, &missing);
    reject({static_cast<Layer>(99), Family::ipv4, Match::loopback});
    reject({Layer::connect, static_cast<Family>(99), Match::loopback});
    reject({Layer::connect, Family::ipv4, static_cast<Match>(99)});
    reject({Layer::connect, Family::ipv4, Match::loopback, tunnel});
    reject({Layer::connect, Family::ipv4, Match::loopback, 0, {}, 0, Transport::udp});
    reject({Layer::connect, Family::ipv4, Match::tunnel, tunnel, {}, 0, Transport::udp});
    reject({Layer::connect, Family::ipv4, Match::tunnel, tunnel, ipv4, 443});
    reject({Layer::connect, Family::ipv4, Match::peer, uplink, ipv6, 443});
    auto peer = valid;
    peer.transport = static_cast<Transport>(0);
    reject(peer);
    peer.transport = Transport::udp;
    reject(peer, nullptr);
    peer.local_port = 53;
    reject(peer);
    peer.local_port = 0;
    peer.prefix = 32;
    reject(peer);
    peer.prefix = 0;
    peer.source_index = 20;
    reject(peer);
    for (const auto family : {Family::ipv4, Family::ipv6}) {
        const auto& ip = family == Family::ipv4 ? ipv4 : ipv6;
        reject({Layer::forward, family, Match::loopback});
        reject({Layer::forward, family, Match::tunnel, tunnel});
        reject({Layer::forward, family, Match::peer, uplink, ip, 443});
        for (const auto layer : {Layer::connect, Layer::packet, Layer::transport}) {
            const auto index = layer == Layer::connect ? 0u : 46u;
            auto bad = [&](const Permit& p) { CHECK(!packed.build(p, sublayer, &app, index).ok()); };
            bad({layer, family, Match::tunnel});
            bad({layer, family, Match::peer, 0, ip, 443});
            bad({layer, family, Match::peer, uplink, {}, 443});
            bad({layer, family, Match::peer, uplink, ip, 0});
        }
    }
}
} // namespace

int main() {
    try {
        persistent_rules();
        permits();
        smart_direct();
        control_filters();
        forwarding();
        services();
        reject_invalid();
        std::cout << checks << " offline condition checks passed\n";
        return 0;
    } catch (const Failure& failure) {
        std::cerr << "Condition test failed on line " << failure.line << '\n';
        return 1;
    }
}
