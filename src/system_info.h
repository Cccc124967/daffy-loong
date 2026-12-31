#pragma once
#include "i18n.h"
#include <string>

namespace fc {

struct SystemInfo {
    std::string os_version, os_build, memory, physical_cores, logical_cores, proxy_address;
};

// Pass the dashboard tick for the proxy field. OS and hardware are static.
const SystemInfo& system_info(Language lang, int tick = -1);
std::string app_version();

} // namespace fc
