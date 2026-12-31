#include "autostart.h"

#include <iostream>
#include <stdexcept>

using namespace fc;
using namespace fc::autostart_detail;
using Error = AutostartError;
#define CHECK(...) do { if (!(__VA_ARGS__)) throw std::runtime_error( \
    "autostart.cpp " + std::to_string(__LINE__) + ": " #__VA_ARGS__); } while (false)

// Never invoke read_autostart or set_autostart. The storage and file names
// used here are synthetic, and no process is started by the test.
struct Fake final : Store {
    Entry entry;
    Error write_error = Error::none;
    bool ignored = false, replaced = false;
    int reads = 0, writes = 0;
    Entry read() override {
        ++reads;
        return entry;
    }
    Error change(const std::wstring& command, bool enable) override {
        ++writes;
        if (replaced) entry.command = L"another program";
        else if (write_error == Error::none && !ignored) {
            if (enable) entry.command = command;
            else entry.command.reset();
        }
        return write_error;
    }
};

void mac_login_items() {
    AutostartState state;
    int writes = 0;
    auto read = [&] { return state; };
    auto request = [&](bool on) {
        ++writes;
        state = on ? AutostartState{false, Error::approval_required} : AutostartState{};
        return true;
    };
    CHECK(apply_login_item(true, read, request).error == Error::approval_required);
    CHECK(apply_login_item(true, read, request).error == Error::approval_required && writes == 1);
    CHECK(apply_login_item(false, read, request) == AutostartState{} && writes == 2);
    state = {true};
    CHECK(apply_login_item(true, read, request).enabled && writes == 2);
    CHECK(apply_login_item(false, read, request) == AutostartState{} && writes == 3);
    CHECK(apply_login_item(true, read, [](bool) { return true; }).error == Error::failed);
    state = {false, Error::invalid_path};
    CHECK(apply_login_item(true, read, request) == state && writes == 3);
}

int main() try {
    mac_login_items();
    constexpr auto exe = LR"(C:\我的应用\Build 1 & 2\daffy-loong.exe)";
    const std::wstring quoted = LR"("C:\我的应用\Build 1 & 2\daffy-loong.exe")";
    Fake store;
    CHECK(apply(store, exe, std::nullopt) == AutostartState{});
    CHECK(apply(store, exe, false) == AutostartState{});
    CHECK(!store.writes && !store.entry.command);
    CHECK(apply(store, exe, true) == AutostartState{true});
    CHECK(store.entry.command == quoted && store.writes == 1);
    CHECK(apply(store, exe, std::nullopt) == AutostartState{true});
    CHECK(apply(store, exe, true) == AutostartState{true} && store.writes == 1);
    store.write_error = Error::denied;
    CHECK(apply(store, exe, false) == AutostartState{true, Error::denied});
    CHECK(store.entry.command == quoted);
    store.write_error = Error::none;
    CHECK(apply(store, exe, false) == AutostartState{} && !store.entry.command);

    for (const auto& foreign : {std::wstring(exe), quoted + L" -extra", quoted + L'\0' + L"suffix",
                                std::wstring(LR"("D:\old\FuckingClash.exe")"), std::wstring{}}) {
        Fake s;
        s.entry.command = foreign;
        CHECK(apply(s, exe, true).error == Error::conflict);
        CHECK(apply(s, exe, false).error == Error::conflict);
        CHECK(!s.writes && s.entry.command == foreign);
    }
    for (auto error : {Error::disabled, Error::denied, Error::failed, Error::conflict}) {
        Fake s;
        s.entry.error = error;
        CHECK(apply(s, exe, true) == AutostartState{false, error});
        s.entry.command = quoted;
        CHECK(apply(s, exe, false) == AutostartState{false, error});
        CHECK(!s.writes && s.entry.command == quoted);
    }
    Fake bad;
    for (const auto& path : {std::wstring{}, std::wstring(L"relative.exe"), std::wstring(L"C:\\test\".exe"),
                             std::wstring(L"C:\\test") + L'\0' + L".exe", L"C:\\" + std::wstring(256, L'x')})
        CHECK(apply(bad, path, true).error == Error::invalid_path);
    CHECK(!bad.reads && !bad.writes);
    bad.ignored = true;
    CHECK(apply(bad, exe, true) == AutostartState{false, Error::failed});
    bad.replaced = true;
    CHECK(apply(bad, exe, true) == AutostartState{false, Error::conflict});
    CHECK(bad.entry.command == L"another program" && bad.writes == 2);
    std::cout << "PASS offline launch-on-login registration, ownership and readback\n";
} catch (const std::exception& error) {
    std::cerr << error.what() << '\n';
    return 1;
}
