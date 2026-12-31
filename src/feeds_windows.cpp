#include "feeds.h"
#include <filesystem>
#include <shobjidl.h>
#include <wrl/client.h>

namespace fc::feed {
Service& service() {
    static Service feeds(fetch);
    return feeds;
}

std::string choose_file() try {
    using Microsoft::WRL::ComPtr;
    if (FAILED(CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED))) return {};
    struct Cleanup { ~Cleanup() { CoUninitialize(); } } cleanup;
    ComPtr<IFileOpenDialog> dialog;
    const auto type = trw("feed.files");
    const COMDLG_FILTERSPEC filter{type.c_str(), L"*.yaml;*.yml;*.txt;*.conf;*.sub;*.json"};
    if (FAILED(CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&dialog))) ||
        FAILED(dialog->SetFileTypes(1, &filter)) ||
        FAILED(dialog->SetOptions(FOS_FILEMUSTEXIST | FOS_PATHMUSTEXIST | FOS_FORCEFILESYSTEM |
                                  FOS_NOCHANGEDIR | FOS_DONTADDTORECENT | FOS_NODEREFERENCELINKS)) ||
        FAILED(dialog->Show(GetActiveWindow()))) return {};
    ComPtr<IShellItem> file;
    PWSTR name = nullptr;
    if (FAILED(dialog->GetResult(&file)) || FAILED(file->GetDisplayName(SIGDN_FILESYSPATH, &name))) return {};
    std::unique_ptr<wchar_t, decltype(&CoTaskMemFree)> release(name, CoTaskMemFree);
    const auto text = std::filesystem::path(name).u8string();
    return std::string(text.begin(), text.end());
} catch (...) { return {}; }
} // namespace fc::feed
