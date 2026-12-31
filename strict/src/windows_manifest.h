#pragma once

#include <winsock2.h>
#include <windows.h>
#include <fwpmu.h>

#include <iterator>
#include <string_view>

namespace fc::strict::win::manifest {

// These identifiers and names are also the recovery manifest. Keep them
// stable across upgrades so a fresh process can safely unlock offline.
inline constexpr GUID layer_id = {0x23344afc, 0x46cc, 0x4bdf, {0xa5, 0x4b, 0x5c, 0xfb, 0x16, 0xee, 0x2b, 0xfb}};
inline constexpr UINT16 layer_weight = 0xffff;
inline constexpr UINT64 block_weight = 1;
inline wchar_t layer_name[] = L"FuckingClash Strict - Network lock v1";
inline wchar_t block_name[] = L"FuckingClash Strict - Default deny v1";

struct Block {
    GUID key;
    const GUID* layer;
};

inline constexpr Block blocks[] = {
    {{0x5aded5dd, 0x2715, 0x4663, {0x93, 0x47, 0x84, 0xfc, 0x85, 0x74, 0xe4, 0xf6}},
     &FWPM_LAYER_ALE_AUTH_CONNECT_V4},
    {{0xc74873ff, 0xc23c, 0x4833, {0x81, 0xbf, 0x50, 0x95, 0x46, 0x47, 0xb3, 0xdf}},
     &FWPM_LAYER_ALE_AUTH_CONNECT_V6},
    {{0xbca0f2eb, 0xad13, 0x4c63, {0xac, 0x30, 0x78, 0xd4, 0x9c, 0x1f, 0x08, 0x2a}},
     &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4},
    {{0x3fe975d0, 0x3a28, 0x4da4, {0xaf, 0x10, 0x6d, 0x48, 0xfa, 0x30, 0x72, 0x64}},
     &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6},
    {{0x8c252ca3, 0x954a, 0x4c44, {0xa1, 0x5f, 0x22, 0x1d, 0x79, 0xac, 0xe3, 0xdd}},
     &FWPM_LAYER_OUTBOUND_TRANSPORT_V4},
    {{0x75c1c899, 0x1ac8, 0x4426, {0xa6, 0xfb, 0x46, 0xd0, 0x92, 0x31, 0x03, 0xdd}},
     &FWPM_LAYER_OUTBOUND_TRANSPORT_V6},
    {{0xa9c6663e, 0xcfe9, 0x4678, {0x85, 0xe3, 0x72, 0x0a, 0x41, 0x13, 0xa6, 0x24}},
     &FWPM_LAYER_OUTBOUND_IPPACKET_V4},
    {{0xead56f5d, 0x4d6d, 0x4533, {0x92, 0x06, 0x09, 0x41, 0x8e, 0x91, 0x87, 0x4e}},
     &FWPM_LAYER_OUTBOUND_IPPACKET_V6},
    {{0x8867382b, 0x81a7, 0x425b, {0x8e, 0x40, 0xb0, 0xd3, 0x41, 0xb7, 0xd0, 0x56}},
     &FWPM_LAYER_IPFORWARD_V4},
    {{0x1ee8bd67, 0x4aad, 0x475b, {0x86, 0x6a, 0x45, 0x44, 0x94, 0x0e, 0xe3, 0xf3}},
     &FWPM_LAYER_IPFORWARD_V6},
};
static_assert(std::size(blocks) == 10);

inline FWPM_SUBLAYER0 sublayer() noexcept {
    FWPM_SUBLAYER0 layer{};
    layer.subLayerKey = layer_id;
    layer.displayData.name = layer_name;
    layer.flags = FWPM_SUBLAYER_FLAG_PERSISTENT;
    layer.weight = layer_weight;
    return layer;
}

// The caller owns the weight storage through submission.
inline FWPM_FILTER0 deny(const Block& block, UINT64& weight) noexcept {
    weight = block_weight;
    FWPM_FILTER0 filter{};
    filter.filterKey = block.key;
    filter.displayData.name = block_name;
    filter.flags = FWPM_FILTER_FLAG_PERSISTENT;
    filter.layerKey = *block.layer;
    filter.subLayerKey = layer_id;
    filter.weight.type = FWP_UINT64;
    filter.weight.uint64 = &weight;
    filter.action.type = FWP_ACTION_BLOCK;
    // No exceptions, including loopback. All permits are session-scoped.
    return filter;
}

inline bool matches(const FWPM_SUBLAYER0& obj) noexcept {
    return obj.subLayerKey == layer_id && obj.flags == FWPM_SUBLAYER_FLAG_PERSISTENT &&
           !obj.providerKey && obj.providerData.size == 0 && obj.weight == layer_weight &&
           obj.displayData.name && std::wstring_view(obj.displayData.name) == layer_name;
}

inline bool is_block_weight(const FWP_VALUE0& value) noexcept {
    return value.type == FWP_UINT64 && value.uint64 && *value.uint64 == block_weight;
}

inline bool matches(const FWPM_FILTER0& obj, const Block& block) noexcept {
    return obj.filterKey == block.key && obj.layerKey == *block.layer &&
           obj.subLayerKey == layer_id && obj.flags == FWPM_FILTER_FLAG_PERSISTENT &&
           !obj.providerKey && obj.providerData.size == 0 && obj.rawContext == 0 &&
           obj.action.type == FWP_ACTION_BLOCK && obj.numFilterConditions == 0 &&
           is_block_weight(obj.weight) && is_block_weight(obj.effectiveWeight) &&
           obj.displayData.name && std::wstring_view(obj.displayData.name) == block_name;
}

} // namespace fc::strict::win::manifest
