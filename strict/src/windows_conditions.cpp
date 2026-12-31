#include <winsock2.h>
#include "windows_conditions.h"
#include "direct_ports.h"

#include <algorithm>
#include <cstring>

namespace fc::strict::win {
namespace {

static_assert(static_cast<UINT8>(Transport::tcp) == IPPROTO_TCP);
static_assert(static_cast<UINT8>(Transport::udp) == IPPROTO_UDP);

const GUID* layer_key(Layer layer, Family family) {
    if (family != Family::ipv4 && family != Family::ipv6) return nullptr;
    const bool v4 = family == Family::ipv4;
    switch (layer) {
    case Layer::connect: return v4 ? &FWPM_LAYER_ALE_AUTH_CONNECT_V4 : &FWPM_LAYER_ALE_AUTH_CONNECT_V6;
    case Layer::accept: return v4 ? &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4 : &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6;
    case Layer::transport: return v4 ? &FWPM_LAYER_OUTBOUND_TRANSPORT_V4 : &FWPM_LAYER_OUTBOUND_TRANSPORT_V6;
    case Layer::packet: return v4 ? &FWPM_LAYER_OUTBOUND_IPPACKET_V4 : &FWPM_LAYER_OUTBOUND_IPPACKET_V6;
    case Layer::forward: return v4 ? &FWPM_LAYER_IPFORWARD_V4 : nullptr;
    default: return nullptr;
    }
}

UINT32 ipv4_address(const Permit& p) {
    const auto& a = p.address;
    return (UINT32{a[0]} << 24) | (UINT32{a[1]} << 16) | (UINT32{a[2]} << 8) | a[3];
}

bool valid_service(const Permit& p) {
    if (!p.luid || p.family != Family::ipv4) return false;
    const auto address = ipv4_address(p);
    const bool packet = p.layer == Layer::packet;
    if (p.prefix == 32) {
        // DHCP clients can start without an address. Broadcast is only valid
        // in the opposite direction, for a reply to such a client.
        if (address != (p.layer == Layer::accept ? 0u : 0xffffffffu)) return false;
    } else if (!private_subnet(address, p.prefix)) {
        return false;
    }
    if (packet) return p.transport == Transport::tcp && !p.port && !p.local_port;
    if (p.local_port == 53) return p.prefix != 32 && !p.port;
    return p.local_port == 67 && p.transport == Transport::udp && p.port == 68;
}

bool valid_control(const Permit& p) {
    if (p.family != Family::ipv4 || p.luid || p.prefix || p.transport != Transport::tcp ||
        ipv4_address(p) != 0x7f000001u) return false;
    switch (p.layer) {
    case Layer::connect: return p.port && !p.local_port;
    case Layer::accept: return !p.port && p.local_port;
    case Layer::transport: return (p.port != 0) != (p.local_port != 0);
    case Layer::packet: return !p.port && !p.local_port;
    default: return false;
    }
}

// Reject partially filled permits rather than silently ignoring fields that
// only apply to a different match. Endpoint policy is checked by compile().
bool valid_shape(const Permit& p, UINT32 interface_index) {
    const bool tcp = p.transport == Transport::tcp;
    if (!tcp && p.transport != Transport::udp) return false;
    if (p.match != Match::direct && p.last_port) return false;
    if (p.family == Family::ipv4 &&
        std::any_of(p.address.begin() + 4, p.address.end(), [](auto octet) { return octet != 0; }))
        return false;
    const bool needs_index = p.match != Match::loopback && p.match != Match::control &&
                             (p.layer == Layer::transport || p.layer == Layer::packet);
    if (needs_index != (interface_index != 0)) return false;
    const bool has_ip = std::ranges::any_of(p.address, [](auto octet) { return octet != 0; });
    if (p.layer == Layer::forward) {
        return (p.match == Match::forward_out || p.match == Match::forward_return) &&
               p.family == Family::ipv4 && p.luid && p.destination_luid && p.luid != p.destination_luid &&
               p.source_index && p.destination_index && p.source_index != p.destination_index &&
               !has_ip && !p.prefix && !p.port && !p.local_port && tcp;
    }
    if (p.destination_luid || p.source_index || p.destination_index) return false;
    if (p.match == Match::control) return valid_control(p);
    if (p.match == Match::service) return valid_service(p);
    if (p.prefix || p.local_port) return false;
    if (p.layer == Layer::accept && p.match != Match::loopback) return false;
    switch (p.match) {
    case Match::loopback: return !p.luid && !p.port && !has_ip && tcp;
    case Match::tunnel: return p.luid && !p.port && !has_ip && tcp;
    case Match::peer: return p.luid && p.port && has_ip && (p.layer != Layer::packet || tcp);
    case Match::direct:
        if (!p.luid || has_ip || p.family != Family::ipv4) return false;
        if (p.layer == Layer::packet) return tcp && !p.port && !p.last_port;
        return std::ranges::any_of(detail::direct_ports, [&](auto range) {
            return p.port == range.first && p.last_port == range.last;
        });
    default: return false;
    }
}

bool same_value(const FWP_CONDITION_VALUE0& a, const FWP_CONDITION_VALUE0& b) {
    if (a.type != b.type) return false;
    switch (a.type) {
    case FWP_UINT8: return a.uint8 == b.uint8;
    case FWP_UINT16: return a.uint16 == b.uint16;
    case FWP_UINT32: return a.uint32 == b.uint32;
    case FWP_UINT64: return a.uint64 && b.uint64 && *a.uint64 == *b.uint64;
    case FWP_RANGE_TYPE: {
        const auto port = [](const FWP_VALUE0& x, const FWP_VALUE0& y) {
            return x.type == FWP_UINT16 && y.type == FWP_UINT16 && x.uint16 == y.uint16;
        };
        return a.rangeValue && b.rangeValue &&
               port(a.rangeValue->valueLow, b.rangeValue->valueLow) &&
               port(a.rangeValue->valueHigh, b.rangeValue->valueHigh);
    }
    case FWP_V4_ADDR_MASK:
        return a.v4AddrMask && b.v4AddrMask && a.v4AddrMask->addr == b.v4AddrMask->addr &&
               a.v4AddrMask->mask == b.v4AddrMask->mask;
    case FWP_BYTE_ARRAY16_TYPE:
        return a.byteArray16 && b.byteArray16 && !std::memcmp(a.byteArray16, b.byteArray16, 16);
    case FWP_BYTE_BLOB_TYPE:
        return a.byteBlob && b.byteBlob && a.byteBlob->size == b.byteBlob->size &&
               a.byteBlob->data && b.byteBlob->data &&
               !std::memcmp(a.byteBlob->data, b.byteBlob->data, a.byteBlob->size);
    default: return false;
    }
}
} // namespace

bool PackedFilter::matches(const FWPM_FILTER0& got) const noexcept {
    const auto& expected = filter_;
    if (!expected.filterCondition || !expected.weight.uint64) return false;
    if (got.flags != 0 || got.providerKey || got.action.type != FWP_ACTION_PERMIT ||
        got.subLayerKey != expected.subLayerKey || got.layerKey != expected.layerKey ||
        got.effectiveWeight.type != FWP_UINT64 || !got.effectiveWeight.uint64 ||
        *got.effectiveWeight.uint64 != *expected.weight.uint64 ||
        got.numFilterConditions != expected.numFilterConditions || !got.filterCondition) return false;
    // The packer never repeats a field key. The engine may reorder conditions.
    for (UINT32 i = 0; i < expected.numFilterConditions; ++i) {
        const auto& c = expected.filterCondition[i];
        const auto* first = got.filterCondition;
        if (!std::any_of(first, first + got.numFilterConditions, [&](const auto& candidate) {
            return candidate.fieldKey == c.fieldKey && candidate.matchType == c.matchType &&
                   same_value(candidate.conditionValue, c.conditionValue);
        })) return false;
    }
    return true;
}

Status PackedFilter::build(const Permit& p, const GUID& sublayer, FWP_BYTE_BLOB* app_id,
                           UINT32 interface_index) {
    filter_ = {};
    conditions_ = {};
    const auto* layer = layer_key(p.layer, p.family);
    if (!layer || sublayer == GUID{} || !valid_shape(p, interface_index)) return {Error::invalid_policy};
    const bool connect = p.layer == Layer::connect;
    const bool core_listener = p.match == Match::control && p.layer == Layer::accept;
    const bool core_dialer = connect && (p.match == Match::peer || p.match == Match::direct);
    if ((core_dialer || core_listener) && (!app_id || !app_id->data || !app_id->size))
        return {Error::app_identity};

    filter_.displayData.name = name_;
    filter_.layerKey = *layer;
    filter_.subLayerKey = sublayer;
    filter_.weight.type = FWP_UINT64;
    filter_.weight.uint64 = &weight_;
    filter_.action.type = FWP_ACTION_PERMIT; // Soft permit: do not set CLEAR_ACTION_RIGHT.
    filter_.filterCondition = conditions_.data();
    auto add = [&](const GUID& field, FWP_DATA_TYPE type, FWP_MATCH_TYPE match = FWP_MATCH_EQUAL)
            -> FWP_CONDITION_VALUE0& {
        auto& c = conditions_[filter_.numFilterConditions++];
        c.fieldKey = field;
        c.matchType = match;
        c.conditionValue.type = type;
        return c.conditionValue;
    };
    if (p.match == Match::loopback || p.match == Match::control) {
        add(FWPM_CONDITION_FLAGS, FWP_UINT32, FWP_MATCH_FLAGS_ALL_SET).uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK;
        if (p.match == Match::loopback) return {};
        add(FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_UINT32).uint32 = ipv4_address(p);
        if (p.layer == Layer::packet) return {};
        add(FWPM_CONDITION_IP_LOCAL_ADDRESS, FWP_UINT32).uint32 = ipv4_address(p);
        add(FWPM_CONDITION_IP_PROTOCOL, FWP_UINT8).uint8 = IPPROTO_TCP;
        if (p.local_port) add(FWPM_CONDITION_IP_LOCAL_PORT, FWP_UINT16).uint16 = p.local_port;
        else add(FWPM_CONDITION_IP_REMOTE_PORT, FWP_UINT16).uint16 = p.port;
        // The manager initiates the connection. Only the trusted core may accept.
        if (core_listener) add(FWPM_CONDITION_ALE_APP_ID, FWP_BYTE_BLOB_TYPE).byteBlob = app_id;
        return {};
    }

    luid_ = p.luid;
    if (p.layer == Layer::forward) {
        // The plan supplies the source and destination in packet order, even
        // for return traffic. Also check the explicit ingress and egress indices.
        destination_luid_ = p.destination_luid;
        add(FWPM_CONDITION_IP_LOCAL_INTERFACE, FWP_UINT64).uint64 = &luid_;
        add(FWPM_CONDITION_IP_FORWARD_INTERFACE, FWP_UINT64).uint64 = &destination_luid_;
        add(FWPM_CONDITION_SOURCE_INTERFACE_INDEX, FWP_UINT32).uint32 = p.source_index;
        add(FWPM_CONDITION_DESTINATION_INTERFACE_INDEX, FWP_UINT32).uint32 = p.destination_index;
        return {};
    }
    // ALE_AUTH_CONNECT uses the next hop. Other local paths match the LUID
    // associated with the local address and additionally the index on egress.
    add(connect ? FWPM_CONDITION_IP_NEXTHOP_INTERFACE : FWPM_CONDITION_IP_LOCAL_INTERFACE,
        FWP_UINT64).uint64 = &luid_;
    if (interface_index) add(FWPM_CONDITION_INTERFACE_INDEX, FWP_UINT32).uint32 = interface_index;
    if (p.match == Match::tunnel) return {};
    if (p.match == Match::direct) {
        // IPPACKET provides neither ports nor application identity. Protection
        // of pre-existing flows relies on WFP reauthorizing them at ALE. The
        // image match is a path check and cannot distinguish same-path PIDs.
        if (p.layer == Layer::packet) return {};
        add(FWPM_CONDITION_IP_PROTOCOL, FWP_UINT8).uint8 = static_cast<UINT8>(p.transport);
        ports_.valueLow.type = ports_.valueHigh.type = FWP_UINT16;
        ports_.valueLow.uint16 = p.port;
        ports_.valueHigh.uint16 = p.last_port;
        add(FWPM_CONDITION_IP_REMOTE_PORT, FWP_RANGE_TYPE, FWP_MATCH_RANGE).rangeValue = &ports_;
        if (connect) {
            add(FWPM_CONDITION_ALE_APP_ID, FWP_BYTE_BLOB_TYPE).byteBlob = app_id;
            add(FWPM_CONDITION_FLAGS, FWP_UINT32, FWP_MATCH_FLAGS_NONE_SET).uint32 =
                FWP_CONDITION_FLAG_IS_RAW_ENDPOINT;
        }
        return {};
    }

    if (p.match == Match::service) {
        // WFP expects both the IPv4 address and mask in host order.
        subnet_ = {ipv4_address(p), 0xffffffffu << (32u - p.prefix)};
        add(FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_V4_ADDR_MASK).v4AddrMask = &subnet_;
    } else if (p.family == Family::ipv4) {
        add(FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_UINT32).uint32 = ipv4_address(p);
    } else {
        std::copy(p.address.begin(), p.address.end(), v6_.byteArray16);
        add(FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_BYTE_ARRAY16_TYPE).byteArray16 = &v6_;
    }
    // IPPACKET has no protocol, port or app ID. TRANSPORT lacks the app ID.
    if (p.layer != Layer::packet) {
        add(FWPM_CONDITION_IP_PROTOCOL, FWP_UINT8).uint8 = static_cast<UINT8>(p.transport);
        if (p.local_port) add(FWPM_CONDITION_IP_LOCAL_PORT, FWP_UINT16).uint16 = p.local_port;
        if (p.port) add(FWPM_CONDITION_IP_REMOTE_PORT, FWP_UINT16).uint16 = p.port;
    }
    if (connect && p.match == Match::peer)
        add(FWPM_CONDITION_ALE_APP_ID, FWP_BYTE_BLOB_TYPE).byteBlob = app_id;
    return {};
}

} // namespace fc::strict::win
