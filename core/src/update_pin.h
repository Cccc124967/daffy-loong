#pragma once
#include <fc/core_update.h>
#include <windows.h>

namespace fc::core::update {
// Called after opening the image for read with no sharing for writes or deletes.
Status verify_file(HANDLE pinned, std::string_view expected);
} // namespace fc::core::update
