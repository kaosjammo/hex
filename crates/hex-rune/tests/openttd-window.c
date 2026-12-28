// OpenTTD Win64 shows -h in a dialogue. Read the edit control from a
// separate native process, then dismiss it exactly as the OK button does.
#include <windows.h>
#include <string.h>

int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1], "close")) {
        HWND game = FindWindowW(L"OTTD", NULL);
        return game && PostMessageW(game, WM_CLOSE, 0, 0) ? 0 : 4;
    }
    for (int i = 0; i < 900; ++i) {
        HWND dialog = FindWindowW(L"#32770", L"OpenTTD command line help");
        HWND edit = dialog ? GetDlgItem(dialog, 11) : NULL;
        if (edit) {
            WCHAR text[16384];
            char utf8[sizeof(text) * 2];
            int n = SendMessageW(edit, WM_GETTEXT, ARRAYSIZE(text), (LPARAM)text);
            if (n > 0 && n < ARRAYSIZE(text) - 1) {
                int bytes = WideCharToMultiByte(CP_UTF8, 0, text, n, utf8, sizeof(utf8), NULL, NULL);
                DWORD written;
                if (!bytes || !WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), utf8, bytes, &written, NULL)
                    || written != (DWORD)bytes) return 2;
                return PostMessageW(dialog, WM_COMMAND, 12, 0) ? 0 : 3;
            }
        }
        Sleep(100);
    }
    return 1;
}
