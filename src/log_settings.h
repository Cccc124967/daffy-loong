#pragma once

#include "logbook.h"
#include <optional>

namespace fc {

struct LogOptions {
    std::string folder;
    int levels = 15; // One bit per LogLevel in declaration order.
    bool write = false;
    bool operator==(const LogOptions&) const = default;
    bool includes(int index) const { return (levels & (1 << index)) != 0; }
};

Logbook make_desktop_logbook();
std::optional<LogOptions> load_log_options();
LogOptions log_options();
std::string log_settings_warning();

// Mutating operations return an empty string on success. A cancelled folder
// picker leaves the original draft untouched.
std::string save_log_options(const LogOptions& options);
std::string pick_log_folder(std::string& folder);
std::string open_log_folder(const std::string& folder);
std::string log_filename();
std::string clear_log_file(std::string_view expected = {});

namespace reload_detail {
void apply_log_options(LogOptions options);
}

} // namespace fc
