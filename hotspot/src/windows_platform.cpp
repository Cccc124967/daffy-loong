#include "windows_detail.h"
#include <fc/hotspot_service.h>

#include <windows.h>
#include <roapi.h>
#include <utility>

namespace fc::hotspot {
namespace {
struct Apartment {
    Apartment() {
        const auto result = RoInitialize(RO_INIT_MULTITHREADED);
        if (FAILED(result)) throw Status{Error::unavailable, result};
    }
    ~Apartment() { RoUninitialize(); }
};

struct WindowsPlatform final : Platform {
    Apartment apartment;
    std::unique_ptr<Radio> device = detail::make_windows_radio();
    std::unique_ptr<Sharing> network = detail::make_windows_sharing();
    Radio& radio() override { return *device; }
    Sharing& sharing() override { return *network; }
};
}

std::unique_ptr<Service> make_windows_service(TunGuard guard, std::shared_ptr<ForwardGuard> forward) {
    return std::make_unique<Service>([] { return std::make_unique<WindowsPlatform>(); },
                                     std::move(guard), std::move(forward));
}

} // namespace fc::hotspot
