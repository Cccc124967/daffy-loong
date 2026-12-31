#pragma once

#include <fc/strict.h>
#include <guiddef.h>

namespace fc::strict::win {

const GUID& sublayer_key() noexcept;

// Only the fixed persistent objects are checked. The owner of the dynamic
// session must independently validate its temporary permissions.
Result<bool> check_base() noexcept;
// Non-transactional lookup is sufficient only for the absence of every key.
Result<bool> desktop_empty() noexcept;
Status ensure_base() noexcept;
Status remove_base() noexcept;

} // namespace fc::strict::win
