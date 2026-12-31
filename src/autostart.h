#pragma once

#include <optional>
#include <string>
#include <string_view>

namespace fc {

enum class AutostartError { none, conflict, disabled, invalid_path, denied, failed, approval_required, unsupported };

struct AutostartState {
    bool enabled = false;
    AutostartError error = AutostartError::none;
    bool operator==(const AutostartState&) const = default;
};

// Read the current user's actual registration. No local preference or
// automatic repair on startup. Only a user action should call set_autostart.
AutostartState read_autostart() noexcept;
AutostartState set_autostart(bool enabled) noexcept;
#ifdef __APPLE__
void open_login_items() noexcept;
#else
inline void open_login_items() noexcept {}
#endif

namespace autostart_detail {
struct Entry {
    std::optional<std::wstring> command;
    AutostartError error = AutostartError::none;
};

// The offline tests provide an in-memory store and an invented executable.
struct Store {
    virtual ~Store() = default;
    virtual Entry read() = 0;
    virtual AutostartError change(const std::wstring& command, bool enable) = 0;
};
AutostartState apply(Store&, std::wstring_view executable, std::optional<bool> request);

// A Mac login item can be registered but awaiting approval. Re-registering
// it cannot grant approval. Allow the user to withdraw that request.
template<class Read, class Change>
AutostartState apply_login_item(bool enabled, Read read, Change change) {
    using Error = AutostartError;
    const auto before = read();
    if (before.error == Error::none) {
        if (before.enabled == enabled) return before;
    } else if (before.error != Error::approval_required || enabled) return before;

    const bool accepted = change(enabled);
    auto after = read();
    if (after.error == Error::none && (!accepted || after.enabled != enabled))
        after.error = Error::failed;
    return after;
}
} // namespace autostart_detail
} // namespace fc
