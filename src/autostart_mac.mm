#include "autostart.h"
#import <ServiceManagement/ServiceManagement.h>

namespace fc {
AutostartState read_autostart() noexcept {
    if (@available(macOS 13.0, *)) {
        switch (SMAppService.mainAppService.status) {
        case SMAppServiceStatusEnabled: return {true};
        case SMAppServiceStatusNotRegistered: return {};
        case SMAppServiceStatusRequiresApproval: return {false, AutostartError::approval_required};
        case SMAppServiceStatusNotFound: return {false, AutostartError::invalid_path};
        default: return {false, AutostartError::failed};
        }
    }
    return {false, AutostartError::unsupported};
}

AutostartState set_autostart(bool enabled) noexcept {
    if (@available(macOS 13.0, *)) {
        return autostart_detail::apply_login_item(enabled, read_autostart, [](bool requested) {
            auto* service = SMAppService.mainAppService;
            NSError* error = nil;
            return requested ? [service registerAndReturnError:&error] : [service unregisterAndReturnError:&error];
        });
    }
    return {false, AutostartError::unsupported};
}

void open_login_items() noexcept {
    if (@available(macOS 13.0, *)) [SMAppService openSystemSettingsLoginItems];
}
} // namespace fc
