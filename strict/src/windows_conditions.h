#pragma once

#include <fc/strict_policy.h>
#include <windows.h>
#include <fwpmu.h>

namespace fc::strict::win {

// An in-memory WFP view. Do not move it: the SDK structs contain pointers into
// this object. The caller owns app_id and its bytes through filter submission.
class PackedFilter final {
public:
    PackedFilter() = default;
    PackedFilter(const PackedFilter&) = delete;
    PackedFilter& operator=(const PackedFilter&) = delete;
    PackedFilter(PackedFilter&&) = delete;
    PackedFilter& operator=(PackedFilter&&) = delete;

    Status build(const Permit& p, const GUID& sublayer, FWP_BYTE_BLOB* app_id,
                 UINT32 interface_index = 0);
    const FWPM_FILTER0& filter() const noexcept { return filter_; }
    bool matches(const FWPM_FILTER0& observed) const noexcept;

private:
    FWPM_FILTER0 filter_{};
    // The largest rule (outbound DHCP) requires both interface identifiers,
    // a remote address mask, a protocol and both ports.
    std::array<FWPM_FILTER_CONDITION0, 6> conditions_{};
    UINT64 weight_ = 100;
    UINT64 luid_ = 0;
    UINT64 destination_luid_ = 0;
    FWP_V4_ADDR_AND_MASK subnet_{};
    FWP_BYTE_ARRAY16 v6_{};
    FWP_RANGE0 ports_{};
    wchar_t name_[32] = L"FuckingClash strict permit";
};

} // namespace fc::strict::win
