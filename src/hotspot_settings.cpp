#include "platform_text.h"
#include "hotspot_settings.h"
#include "i18n.h"
#include <fc/hotspot_preview.h>
#include "local_ini.h"
#include "protected_value.h"

namespace fc {
namespace {
constexpr auto settings_file = ini::File::hotspot;
constexpr std::string_view marker = "fc-hotspot-v1\n";

std::string validate_draft(const HotspotDraft& draft) {
    if (draft.ssid.empty() && draft.passphrase.empty()) return {};
    if (draft.ssid.empty()) return tr("settings.hotspot.noName");
    if (draft.passphrase.empty()) return tr("settings.hotspot.noPass");

    // The service owns the UTF-8 and passphrase rules. If the pair fails,
    // replace just the name in this validation request to identify the field.
    hotspot::Request request{hotspot::preview::tunnel, hotspot::AccessPoint{draft.ssid, draft.passphrase}};
    if (hotspot::validate(request).ok()) return {};
    request.access_point->ssid = "X";
    if (hotspot::validate(request).ok()) return tr("settings.hotspot.badName");
    return tr("settings.hotspot.badPass");
}
} // namespace

HotspotDraft load_hotspot() noexcept {
    const HotspotDraft invalid{{}, {}, false};
    try {
        const auto fields = ini::read(settings_file);
        if (!fields) return invalid;
        if (fields->empty()) return {};
        if (fields->size() != 1 || !fields->contains("profile")) return invalid;
        auto data = protected_value::unprotect(fields->at("profile"));
        if (!data.starts_with(marker)) return invalid;
        const auto end = data.find('\n', marker.size());
        if (end == data.npos) return invalid;
        HotspotDraft draft{data.substr(marker.size(), end - marker.size()), data.substr(end + 1)};
        platform_text::wipe(data.data(), data.size());
        if (!validate_draft(draft).empty()) return invalid;
        draft.configured = !draft.ssid.empty();
        return draft;
    } catch (...) { return invalid; }
}

std::string save_hotspot(const HotspotDraft& draft) try {
    if (!draft.readable || !load_hotspot().readable) return tr("settings.hotspot.fileError");
    if (auto error = validate_draft(draft); !error.empty()) return error;
    std::string data(marker);
    data += draft.ssid;
    data += '\n';
    data += draft.passphrase;
    const auto encoded = protected_value::protect(data, L"FuckingClash hotspot");
    platform_text::wipe(data.data(), data.size());
    if (encoded.empty() || !ini::write(settings_file, "[hotspot]\nprofile=" + encoded + "\n"))
        return tr("settings.hotspot.write");
    return {};
} catch (...) { return tr("settings.hotspot.saveFailed"); }

} // namespace fc
