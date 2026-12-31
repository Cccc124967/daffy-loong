#pragma once

#include <fc/core_platform.h>
#include <fc/core_update.h>
#include "../service/tun_service_identity.h"

#include <memory>
#include <string>

namespace fc::tun_service {

// Diagnostics only. Pipe presence is not proof of a matching installation.
bool available();

// Install (or refresh) and start the privileged helper through UAC. The helper
// is copied next to the desktop executable and installed into ProgramData.
EnsureResult ensure_service(const core::update::Installed& image);

// Only TUN uses the verified service. Non-TUN launches always stay local.
std::shared_ptr<core::ProcessBackend> make_backend();

} // namespace fc::tun_service
