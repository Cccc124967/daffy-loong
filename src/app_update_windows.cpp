#include "app_update.h"

#ifndef FC_RELEASE_REPOSITORY
#define FC_RELEASE_REPOSITORY ""
#endif

namespace fc {

AppUpdates& app_updates() {
    static AppUpdates service(FC_RELEASE_REPOSITORY, "v" FC_APP_VERSION,
                              core::update::make_windows_app_source(FC_RELEASE_REPOSITORY));
    return service;
}

} // namespace fc
