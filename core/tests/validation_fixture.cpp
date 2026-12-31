// Standalone stdin/exit-code fixture. No proxy, controller or network code.
#include <windows.h>
#include <string>
#include <string_view>

int wmain(int argc, wchar_t** argv) {
    if (argc != 5 && argc != 6) return 90;
    const bool test = argc == 6;
    std::wstring_view home(argv[argc - 3]);
    if ((test && std::wstring_view(argv[1]) != L"-t") ||
        std::wstring_view(argv[argc - 4]) != L"-d" ||
        std::wstring_view(argv[argc - 2]) != L"-f" ||
        std::wstring_view(argv[argc - 1]) != L"-") return 91;
    wchar_t buf[3500]{};
    if (!GetCurrentDirectoryW(3500, buf) || home != buf ||
        !GetEnvironmentVariableW(L"USERPROFILE", buf, 3500) || home != buf ||
        GetEnvironmentVariableW(L"CLASH_FIXTURE_SENTINEL", buf, 3500)) return 92;
    HANDLE input = GetStdHandle(STD_INPUT_HANDLE);
    if (GetFileType(input) != FILE_TYPE_PIPE ||
        GetFileType(GetStdHandle(STD_OUTPUT_HANDLE)) != FILE_TYPE_CHAR ||
        GetFileType(GetStdHandle(STD_ERROR_HANDLE)) != FILE_TYPE_CHAR) return 93;

    std::string data;
    char chunk[32768];
    DWORD bytes{};
    for (;;) {
        if (!ReadFile(input, chunk, sizeof(chunk), &bytes, nullptr)) {
            if (GetLastError() != ERROR_BROKEN_PIPE) return 94;
            break;
        }
        if (!bytes) break;
        if (data.empty() && chunk[0] == '!') Sleep(15000); // Block the writer.
        data.append(chunk, bytes);
    }
    if (!test) {
        if (data != "running") return 95;
        Sleep(30000);
        return 0;
    }
    if (data == "reject") return 29;
    if (data == "hang") Sleep(15000); // Hang after EOF.
    if (data == "check" || data == std::string(8 * 1024 * 1024, 'A')) return 0;
    return data == "配置\r\n" + std::string(200000, 'x') + "\nhello 🌙\n" ? 0 : 96;
}
