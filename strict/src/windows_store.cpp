#include "windows_store.h"

#include "windows_manifest.h"

#include <array>

namespace fc::strict::win {
namespace {

using namespace manifest;

Status failure(Error step, DWORD code) noexcept {
    if (code == ERROR_ACCESS_DENIED || code == static_cast<DWORD>(E_ACCESSDENIED))
        step = Error::access_denied;
    else if (code == static_cast<DWORD>(FWP_E_ALREADY_EXISTS))
        step = Error::conflict;
    else if (code == static_cast<DWORD>(FWP_E_IN_USE) ||
             code == static_cast<DWORD>(FWP_E_WRONG_SESSION) ||
             code == static_cast<DWORD>(FWP_E_DYNAMIC_SESSION_IN_PROGRESS))
        step = Error::busy;
    return {step, code};
}

class Transaction {
public:
    Transaction() = default;
    Transaction(const Transaction&) = delete;
    Transaction& operator=(const Transaction&) = delete;
    ~Transaction() {
        // An individual failed WFP call does not roll back prior successes.
        if (active_) FwpmTransactionAbort0(engine_);
        if (engine_) FwpmEngineClose0(engine_);
    }

    Status open() noexcept {
        FWPM_SESSION0 session{}; // Non-dynamic, local BFE only.
        session.txnWaitTimeoutInMSec = 5000;
        const auto rc = FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, &session, &engine_);
        return rc == ERROR_SUCCESS ? Status{} : failure(Error::wfp_open, rc);
    }

    Status begin(UINT32 flags) noexcept {
        if (auto s = open(); !s.ok()) return s;
        const auto rc = FwpmTransactionBegin0(engine_, flags);
        if (rc != ERROR_SUCCESS) return failure(Error::wfp_transaction, rc);
        active_ = true;
        return {};
    }

    HANDLE engine() const noexcept { return engine_; }

    Status commit() noexcept {
        const auto rc = FwpmTransactionCommit0(engine_);
        if (rc != ERROR_SUCCESS) return failure(Error::wfp_transaction, rc);
        active_ = false;
        return {};
    }

private:
    HANDLE engine_ = nullptr;
    bool active_ = false;
};

template<class T>
struct WfpObject {
    T* ptr = nullptr;
    WfpObject() = default;
    WfpObject(const WfpObject&) = delete;
    WfpObject& operator=(const WfpObject&) = delete;
    ~WfpObject() {
        void* data = ptr;
        if (data) FwpmFreeMemory0(&data);
    }
};

struct Inventory {
    bool sublayer = false;
    std::array<bool, std::size(blocks)> present{};
    std::size_t count = 0;
    bool empty() const noexcept { return !sublayer && count == 0; }
    bool complete() const noexcept { return sublayer && count == present.size(); }
};

// Use keyed lookups only. Missing members are distinct from inaccessible
// objects, key collisions, disabled rules and other unexpected contents.
Result<Inventory> inspect(HANDLE engine) noexcept {
    Inventory state;
    WfpObject<FWPM_SUBLAYER0> layer;
    auto rc = FwpmSubLayerGetByKey0(engine, &layer_id, &layer.ptr);
    if (rc == ERROR_SUCCESS) {
        if (!layer.ptr || !matches(*layer.ptr)) return {{Error::conflict}};
        state.sublayer = true;
    } else if (rc != static_cast<DWORD>(FWP_E_SUBLAYER_NOT_FOUND)) {
        return {failure(Error::wfp_read, rc)};
    }
    for (std::size_t i = 0; i < std::size(blocks); ++i) {
        WfpObject<FWPM_FILTER0> filter;
        rc = FwpmFilterGetByKey0(engine, &blocks[i].key, &filter.ptr);
        if (rc == static_cast<DWORD>(FWP_E_FILTER_NOT_FOUND)) continue;
        if (rc != ERROR_SUCCESS) return {failure(Error::wfp_read, rc)};
        if (!state.sublayer || !filter.ptr || !matches(*filter.ptr, blocks[i]))
            return {{Error::conflict}};
        state.present[i] = true;
        ++state.count;
    }
    return {{}, state};
}

Status install(HANDLE engine, const Inventory& state) noexcept {
    if (!state.sublayer) {
        auto layer = manifest::sublayer();
        const auto rc = FwpmSubLayerAdd0(engine, &layer, nullptr);
        if (rc != ERROR_SUCCESS) return failure(Error::wfp_write, rc);
    }
    for (std::size_t i = 0; i < std::size(blocks); ++i) {
        if (state.present[i]) continue;
        UINT64 weight{};
        auto filter = manifest::deny(blocks[i], weight);
        const auto rc = FwpmFilterAdd0(engine, &filter, nullptr, nullptr);
        if (rc != ERROR_SUCCESS) return failure(Error::wfp_write, rc);
    }
    return {};
}

Status uninstall(HANDLE engine, const Inventory& state) noexcept {
    for (std::size_t i = 0; i < std::size(blocks); ++i) {
        if (!state.present[i]) continue;
        const auto rc = FwpmFilterDeleteByKey0(engine, &blocks[i].key);
        if (rc != ERROR_SUCCESS) return failure(Error::wfp_remove, rc);
    }
    if (state.sublayer) {
        // Any outstanding reference (including another process's permits)
        // prevents deletion. Roll back all deletes and leave its rules alone.
        const auto rc = FwpmSubLayerDeleteByKey0(engine, &layer_id);
        if (rc != ERROR_SUCCESS) return failure(Error::wfp_remove, rc);
    }
    return {};
}

Status update(bool enable) noexcept {
    Transaction tx;
    if (auto status = tx.begin(0); !status.ok()) return status;
    const auto before = inspect(tx.engine());
    if (!before.ok()) return before.status;
    if (enable ? before.value.complete() : before.value.empty()) return tx.commit();
    const auto result = enable ? install(tx.engine(), before.value)
                               : uninstall(tx.engine(), before.value);
    if (!result.ok()) return result;
    const auto after = inspect(tx.engine());
    if (!after.ok()) return after.status;
    if (!(enable ? after.value.complete() : after.value.empty())) return {Error::verify_failed};
    return tx.commit();
}

} // namespace

const GUID& sublayer_key() noexcept { return manifest::layer_id; }

Result<bool> desktop_empty() noexcept {
    // A standard user may have lookup rights without transaction rights.
    // Only keyed NOT_FOUND results can bypass a full transactional check.
    // In particular, access denied is not evidence of absence or protection.
    Transaction view;
    if (auto status = view.open(); !status.ok()) return {status};
    const auto state = inspect(view.engine());
    if (!state.ok()) return {state.status};
    return {{}, state.value.empty()};
}

Result<bool> check_base() noexcept {
    Transaction tx;
    if (auto status = tx.begin(FWPM_TXN_READ_ONLY); !status.ok()) return {status};
    const auto state = inspect(tx.engine());
    if (!state.ok()) return {state.status};
    if (!state.value.complete() && !state.value.empty()) return {{Error::verify_failed}};
    if (auto status = tx.commit(); !status.ok()) return {status};
    return {{}, state.value.complete()};
}

Status ensure_base() noexcept { return update(true); }
Status remove_base() noexcept { return update(false); }

} // namespace fc::strict::win
