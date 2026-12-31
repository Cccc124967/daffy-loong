#pragma once
#include <fc/hotspot_platform.h>
#include <memory>

namespace fc::hotspot::detail {

// Created, used and destroyed on the same MTA worker thread.
std::unique_ptr<Radio> make_windows_radio();
std::unique_ptr<Sharing> make_windows_sharing();

} // namespace fc::hotspot::detail
