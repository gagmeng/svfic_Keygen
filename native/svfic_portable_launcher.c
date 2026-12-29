/*
 * Svfic portable launcher for Certa standalone deployments.
 *
 * This program does not read or change any key or license, attach to Svfic,
 * or alter the original installation. It only gives the adjacent deployed
 * Svfic.exe a private roaming-data directory inside its own folder, then
 * starts it and exits. The deployed DLL and license stay unchanged.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <wchar.h>

#define APP_NAME L"Svfic Portable"

static void show_error(const wchar_t *message, DWORD detail) {
    wchar_t full[1024];
    _snwprintf(full, 1024, L"%ls\n\n错误代码：%lu", message, (unsigned long)detail);
    full[1023] = L'\0';
    MessageBoxW(NULL, full, APP_NAME, MB_OK | MB_ICONERROR | MB_SETFOREGROUND);
}

static BOOL make_tree(const wchar_t *path) {
    wchar_t copy[32768];
    if (wcslen(path) >= 32768) return FALSE;
    wcscpy(copy, path);
    /* A drive-root prefix ("C:\") is already a real directory. Creating each
       component above the drive letter issues a bogus relative CreateDirectory;
       harmless on a normal drive, but avoid it altogether. */
    wchar_t *component = (copy[0] && copy[1] == L':' && (copy[2] == L'\\' || copy[2] == L'/'))
        ? copy + 3 : copy;
    for (wchar_t *p = component; *p; ++p) {
        if (*p == L'\\' || *p == L'/') {
            wchar_t saved = *p;
            *p = L'\0';
            if (!CreateDirectoryW(copy, NULL) && GetLastError() != ERROR_ALREADY_EXISTS) return FALSE;
            *p = saved;
        }
    }
    return CreateDirectoryW(path, NULL) || GetLastError() == ERROR_ALREADY_EXISTS;
}

static int fail(const wchar_t *message, DWORD detail) {
    show_error(message, detail);
    return 1;
}

int WINAPI wWinMain(HINSTANCE instance, HINSTANCE previous, PWSTR command, int show) {
    (void)instance; (void)previous; (void)command; (void)show;
    wchar_t base[32768];
    DWORD length = GetModuleFileNameW(NULL, base, 32768);
    if (length == 0 || length >= 32767) return fail(L"无法确定独立副本的位置。", GetLastError());
    wchar_t *slash = wcsrchr(base, L'\\');
    if (slash == NULL) return fail(L"无法确定独立副本的目录。", ERROR_INVALID_NAME);
    *slash = L'\0';

    wchar_t exe[32768], roaming[32768], profile[32768], pidfile[32768];
    int used = _snwprintf(exe, 32768, L"%ls\\Svfic.exe", base);
    if (used < 0 || used >= 32768 || GetFileAttributesW(exe) == INVALID_FILE_ATTRIBUTES) {
        return fail(L"找不到同目录下的 Svfic.exe。请保留整个部署文件夹，不要只移动启动器。", ERROR_FILE_NOT_FOUND);
    }
    used = _snwprintf(roaming, 32768, L"%ls\\Svfic Data", base);
    if (used < 0 || used >= 32768 || !make_tree(roaming)) return fail(L"无法创建独立副本的数据目录。", GetLastError());
    used = _snwprintf(profile, 32768, L"%ls\\Roaming", roaming);
    if (used < 0 || used >= 32768 || !make_tree(profile)) return fail(L"无法创建独立副本的配置目录。", GetLastError());
    /* Only this launcher and its child inherit this private APPDATA. Neither
       the original Svfic profile nor the registry is moved or modified. */
    if (!SetEnvironmentVariableW(L"APPDATA", profile)) return fail(L"无法设置独立副本的配置目录。", GetLastError());
    wchar_t command_line[32768];
    used = _snwprintf(command_line, 32768, L"\"%ls\"", exe);
    if (used < 0 || used >= 32768) return fail(L"副本路径过长，无法启动。", ERROR_BUFFER_OVERFLOW);
    STARTUPINFOW startup;
    PROCESS_INFORMATION process;
    ZeroMemory(&startup, sizeof(startup));
    ZeroMemory(&process, sizeof(process));
    startup.cb = sizeof(startup);
    /* stdout/stderr are not inherited: Explorer can close the launcher and
       the standalone target continues without a console or parent process. */
    if (!CreateProcessW(exe, command_line, NULL, NULL, FALSE, DETACHED_PROCESS,
                        NULL, base, &startup, &process)) {
        return fail(L"无法启动副本 Svfic.exe。请确认没有安全软件阻止启动。", GetLastError());
    }
    used = _snwprintf(pidfile, 32768, L"%ls\\launch.pid", profile);
    if (used >= 0 && used < 32768) {
        HANDLE file = CreateFileW(pidfile, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                  NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (file != INVALID_HANDLE_VALUE) {
            char line[64];
            int wrote = snprintf(line, sizeof(line), "%lu\n", (unsigned long)process.dwProcessId);
            DWORD count = 0;
            if (wrote > 0) WriteFile(file, line, (DWORD)wrote, &count, NULL);
            CloseHandle(file);
        }
    }
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
    return 0;
}
