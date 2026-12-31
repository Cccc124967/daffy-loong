#pragma once
#include "tun_service_protocol.h"

namespace fc::tun_service {

// The desktop resolves this before constructing any firewall plan. Even a
// byte-identical executable in another directory has a different WFP AppID.
enum class Match { ready, sync_required, in_use, unverified };

inline Match legacy_match(const PollReply& reply) {
    if (reply.running || reply.status.code == static_cast<std::uint32_t>(Code::busy))
        return Match::in_use;
    if (!reply.status.code || reply.status.code == static_cast<std::uint32_t>(Code::not_running))
        return Match::sync_required;
    return Match::unverified;
}

inline Match compare_image(const IdentityReply& service, const ImageIdentity& selected,
                           std::wstring_view installed, std::uint32_t caller, bool allow_temporary) {
    if (!caller || !valid_sha256(selected.sha256) || selected.executable.empty())
        return Match::unverified;
    if (service.owner_pid && service.owner_pid != caller) return Match::in_use;
    if (service.temporary) {
        if (!allow_temporary || !service.image.sha256.empty() ||
            service.image.executable != selected.executable) return Match::unverified;
    } else {
        if (installed.empty() || service.image.executable != installed ||
            !valid_sha256(service.image.sha256)) return Match::unverified;
        if (service.image.sha256 != selected.sha256)
            return service.owner_pid ? Match::in_use : Match::sync_required;
    }
    return Match::ready;
}

// The helper always uses its own command line path. Its pinned startup
// digest is mandatory for SCM, including after an upgrade or rollback.
inline Code authorize_start(const IdentityReply& service, const StartRequest& req, std::uint32_t caller) {
    if (!caller || caller != req.client_pid) return Code::access_denied;
    if (!req.tun || !req.port || req.yaml.empty() || req.yaml.size() > max_payload ||
        !valid_secret(req.secret) || !valid_tun_name(req.tun_name)) return Code::invalid_request;
    if (service.owner_pid) return Code::busy;
    if (!valid_sha256(req.expected.sha256) || service.image.executable.empty() ||
        service.image.executable != req.expected.executable ||
        (service.temporary ? !service.image.sha256.empty() : service.image.sha256 != req.expected.sha256))
        return Code::image_mismatch;
    return Code::ok;
}

enum class EnsureResult { ok, cancelled, missing, failed, mismatch, busy };

// Sync only an absent or positively identified, idle, outdated service.
// A successful installer exit alone cannot authorize TUN.
template<class Probe, class Install>
EnsureResult ensure_matching_service(Probe probe, Install install) {
    const auto state = probe();
    if (state == Match::ready) return EnsureResult::ok;
    if (state == Match::in_use) return EnsureResult::busy;
    if (state != Match::sync_required) return EnsureResult::mismatch;
    const auto result = install();
    if (result != EnsureResult::ok) return result;
    const auto confirmed = probe();
    if (confirmed == Match::in_use) return EnsureResult::busy;
    return confirmed == Match::ready ? EnsureResult::ok : EnsureResult::mismatch;
}

} // namespace fc::tun_service
