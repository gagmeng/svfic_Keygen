/*
 * Certa resident adapter for Svfic v1.52.
 *
 * The original Svfic.exe and svfrt.dll are never edited on disk.  This file
 * builds an app-local version.dll (the EXE already imports one).  While the
 * original EXE runs, the adapter keeps its license profile inside the
 * installation's .certa directory and installs the matching Certa public key
 * in the private, in-memory copy of the loaded verification DLL.
 *
 * Nothing here changes the system-wide registry, the user's real Svfic roaming
 * profile, Svfic.exe, svfrt.dll or the system version.dll.  Process-local
 * routes and the mapped verification DLL are restored/private to this load.
 */
#define WIN32_LEAN_AND_MEAN
#define UNICODE
#define _UNICODE
#include <windows.h>
#include <winreg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

#define KEY_LENGTH 451u
#define KEY_RVA 0x1B9620u
#define KEY_MASK 0xABu
#define PATH_CHARS 32768u

typedef struct _CERTA_UNICODE_STRING {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
} CERTA_UNICODE_STRING;

typedef struct _CERTA_LOADED_DLL {
    ULONG Flags;
    const CERTA_UNICODE_STRING *FullDllName;
    const CERTA_UNICODE_STRING *BaseDllName;
    PVOID DllBase;
    ULONG SizeOfImage;
} CERTA_LOADED_DLL;

typedef union _CERTA_DLL_NOTIFICATION_DATA {
    ULONG Flags;
    CERTA_LOADED_DLL Loaded;
} CERTA_DLL_NOTIFICATION_DATA;

typedef VOID (NTAPI *CERTA_NOTIFY_CALLBACK)(ULONG, const CERTA_DLL_NOTIFICATION_DATA *, PVOID);
typedef LONG (NTAPI *CERTA_UNREGISTER_NOTIFY)(PVOID);
typedef LONG (NTAPI *CERTA_REGISTER_NOTIFY)(ULONG, CERTA_NOTIFY_CALLBACK, PVOID, PVOID *);

/* ---- System version.dll forwarding -------------------------------------- */
static HMODULE g_real_version = NULL;
static INIT_ONCE g_real_once = INIT_ONCE_STATIC_INIT;

typedef uintptr_t (WINAPI *generic_api8)(uintptr_t, uintptr_t, uintptr_t, uintptr_t,
                                         uintptr_t, uintptr_t, uintptr_t, uintptr_t);

static BOOL CALLBACK load_real_version(PINIT_ONCE once, PVOID parameter, PVOID *context) {
    (void)once; (void)parameter; (void)context;
    WCHAR system_dir[PATH_CHARS];
    UINT length = GetSystemDirectoryW(system_dir, PATH_CHARS - 16);
    if (length == 0 || length >= PATH_CHARS - 16) return FALSE;
    if (wcscat_s(system_dir, PATH_CHARS, L"\\version.dll") != 0) return FALSE;
    g_real_version = LoadLibraryW(system_dir);
    return g_real_version != NULL;
}

static FARPROC resolve_system_export(const char *name) {
    if (!InitOnceExecuteOnce(&g_real_once, load_real_version, NULL, NULL)) return NULL;
    return GetProcAddress(g_real_version, name);
}

#define VERSION_PROXY(name) \
    uintptr_t WINAPI Certa_fwd_##name(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d, \
                                      uintptr_t e, uintptr_t f, uintptr_t g, uintptr_t h) { \
        FARPROC target = resolve_system_export(#name); \
        if (target == NULL) return 0; \
        return ((generic_api8)(uintptr_t)target)(a, b, c, d, e, f, g, h); \
    }

VERSION_PROXY(GetFileVersionInfoA)
VERSION_PROXY(GetFileVersionInfoByHandle)
VERSION_PROXY(GetFileVersionInfoExA)
VERSION_PROXY(GetFileVersionInfoExW)
VERSION_PROXY(GetFileVersionInfoSizeA)
VERSION_PROXY(GetFileVersionInfoSizeExA)
VERSION_PROXY(GetFileVersionInfoSizeExW)
VERSION_PROXY(GetFileVersionInfoSizeW)
VERSION_PROXY(GetFileVersionInfoW)
VERSION_PROXY(VerFindFileA)
VERSION_PROXY(VerFindFileW)
VERSION_PROXY(VerInstallFileA)
VERSION_PROXY(VerInstallFileW)
VERSION_PROXY(VerLanguageNameA)
VERSION_PROXY(VerLanguageNameW)
VERSION_PROXY(VerQueryValueA)
VERSION_PROXY(VerQueryValueW)

/* ---- Per-installation state --------------------------------------------- */
static WCHAR g_root[PATH_CHARS];                 /* original install dir, trailing slash */
static WCHAR g_dll_path[PATH_CHARS];
static WCHAR g_key_path[PATH_CHARS];
static WCHAR g_status_path[PATH_CHARS];
static WCHAR g_profile_path[PATH_CHARS];         /* .certa\Roaming */
static WCHAR g_local_profile[PATH_CHARS];        /* .certa\Local */
static WCHAR g_data_profile[PATH_CHARS];         /* .certa\ProgramData */
static WCHAR g_real_roaming[PATH_CHARS];
static WCHAR g_real_local[PATH_CHARS];
static WCHAR g_real_programdata[PATH_CHARS];
static WCHAR g_real_userprofile[PATH_CHARS];
static WCHAR g_from_roaming[PATH_CHARS], g_to_roaming[PATH_CHARS];
static WCHAR g_from_known_roaming[PATH_CHARS], g_to_known_roaming[PATH_CHARS];
static WCHAR g_from_local[PATH_CHARS], g_to_local[PATH_CHARS];
static WCHAR g_from_known_local[PATH_CHARS], g_to_known_local[PATH_CHARS];
static WCHAR g_from_programdata[PATH_CHARS], g_to_programdata[PATH_CHARS];
static WCHAR g_from_home_trial[PATH_CHARS], g_to_home_trial[PATH_CHARS];
static WCHAR g_registry_private[512];            /* Software\CertaResident\<id> */
static CHAR g_registry_ansi[512];
static DWORD g_self_pid = 0;
static BOOL g_context_ready = FALSE;
static volatile LONG g_patch_serial = 0;
static volatile LONG g_iat_count = 0;
static PVOID g_notify_cookie = NULL;

/* No file logging from inside a file-routing hook: a logger would itself open
   files and could re-enter the hooks on another thread.  Diagnostics use only
   interlocked counters written to .certa\status.json after patching. */
#define TRACE(a, b) ((void)0)

static BOOL join_path(WCHAR *out, const WCHAR *a, const WCHAR *b) {
    return wcscpy_s(out, PATH_CHARS, a) == 0 && wcscat_s(out, PATH_CHARS, b) == 0;
}

static void strip_trailing_slash(WCHAR *path) {
    size_t n = wcslen(path);
    while (n > 3 && (path[n - 1] == L'\\' || path[n - 1] == L'/')) path[--n] = L'\0';
}

static BOOL read_env_path(const WCHAR *name, WCHAR *out) {
    DWORD n = GetEnvironmentVariableW(name, out, PATH_CHARS);
    if (n == 0 || n >= PATH_CHARS) { out[0] = L'\0'; return FALSE; }
    strip_trailing_slash(out);
    return out[0] != L'\0';
}

static void make_mapping(WCHAR *from, const WCHAR *base, const WCHAR *child,
                         WCHAR *to, const WCHAR *private_base, const WCHAR *private_child) {
    if (base[0] == L'\0') { from[0] = L'\0'; to[0] = L'\0'; return; }
    join_path(from, base, child);
    join_path(to, private_base, private_child);
}

/* Returns the mapped path, or the original pointer when not an Svfic profile
   path.  Only complete path prefixes are matched, case-insensitively. */
static const WCHAR *map_profile_path(const WCHAR *input, WCHAR *out) {
    if (!g_context_ready || input == NULL) return input;
    const WCHAR *p = input;
    if (wcsncmp(p, L"\\\\?\\", 4) == 0) p += 4;
    const WCHAR *from[] = { g_from_known_roaming, g_from_known_local,
                            g_from_roaming, g_from_local, g_from_programdata, g_from_home_trial };
    const WCHAR *to[] = { g_to_known_roaming, g_to_known_local,
                          g_to_roaming, g_to_local, g_to_programdata, g_to_home_trial };
    for (int i = 0; i < 6; ++i) {
        size_t n = wcslen(from[i]);
        if (n == 0 || _wcsnicmp(p, from[i], n) != 0) continue;
        WCHAR boundary = p[n];
        if (boundary != L'\0' && boundary != L'\\' && boundary != L'/') continue;
        size_t tail = wcslen(p + n), target = wcslen(to[i]);
        size_t j;
        if (tail + target + 1 > PATH_CHARS) continue;
        for (j = 0; j < target; ++j) out[j] = to[i][j];
        for (j = 0; j <= tail; ++j) out[j + target] = p[n + j];
        for (j = target; j < target + tail; ++j) if (out[j] == L'/') out[j] = L'\\';
        return out;
    }
    return input;
}

static const WCHAR *map_registry_name(const WCHAR *input, WCHAR *out) {
    static const WCHAR prefix[] = L"Software\\svfic";
    if (input == NULL || !g_context_ready || g_registry_private[0] == L'\0') return input;
    size_t n = sizeof(prefix) / sizeof(prefix[0]) - 1;
    if (_wcsnicmp(input, prefix, n) != 0) return input;
    WCHAR boundary = input[n];
    if (boundary != L'\0' && boundary != L'\\') return input;
    if (wcslen(g_registry_private) + wcslen(input + n) + 1 > 512) return input;
    wcscpy_s(out, 512, g_registry_private);
    wcscat_s(out, 512, input + n);
    return out;
}

/* ---- In-process file/registry routing ----------------------------------- */
/* The original function addresses are read from the target module's IAT
   before the slot is redirected here.  g_real_* point to system code, never
   back into these wrappers, so wrapper -> original cannot recurse. */
typedef HANDLE (WINAPI *PFN_CreateFileW)(LPCWSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE);
typedef HANDLE (WINAPI *PFN_CreateFileA)(LPCSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE);
typedef HANDLE (WINAPI *PFN_CreateFile2)(LPCWSTR, DWORD, DWORD, DWORD, LPVOID);
typedef DWORD (WINAPI *PFN_GetFileAttributesW)(LPCWSTR);
typedef DWORD (WINAPI *PFN_GetFileAttributesA)(LPCSTR);
typedef BOOL (WINAPI *PFN_GetFileAttributesExW)(LPCWSTR, GET_FILEEX_INFO_LEVELS, LPVOID);
typedef BOOL (WINAPI *PFN_GetFileAttributesExA)(LPCSTR, GET_FILEEX_INFO_LEVELS, LPVOID);
typedef BOOL (WINAPI *PFN_CreateDirectoryW)(LPCWSTR, LPSECURITY_ATTRIBUTES);
typedef BOOL (WINAPI *PFN_CreateDirectoryA)(LPCSTR, LPSECURITY_ATTRIBUTES);
typedef DWORD (WINAPI *PFN_GetFinalPathNameByHandleW)(HANDLE, LPWSTR, DWORD, DWORD);
typedef LSTATUS (WINAPI *PFN_RegOpenKeyExW)(HKEY, LPCWSTR, DWORD, REGSAM, PHKEY);
typedef LSTATUS (WINAPI *PFN_RegOpenKeyExA)(HKEY, LPCSTR, DWORD, REGSAM, PHKEY);
typedef LSTATUS (WINAPI *PFN_RegCreateKeyExW)(HKEY, LPCWSTR, DWORD, LPWSTR, DWORD, REGSAM, const LPSECURITY_ATTRIBUTES, PHKEY, LPDWORD);
typedef LSTATUS (WINAPI *PFN_RegCreateKeyExA)(HKEY, LPCSTR, DWORD, LPSTR, DWORD, REGSAM, const LPSECURITY_ATTRIBUTES, PHKEY, LPDWORD);

static PFN_CreateFileW real_CreateFileW = NULL;
static PFN_CreateFileA real_CreateFileA = NULL;
static PFN_CreateFile2 real_CreateFile2 = NULL;
static PFN_GetFileAttributesW real_GetFileAttributesW = NULL;
static PFN_GetFileAttributesA real_GetFileAttributesA = NULL;
static PFN_GetFileAttributesExW real_GetFileAttributesExW = NULL;
static PFN_GetFileAttributesExA real_GetFileAttributesExA = NULL;
static PFN_CreateDirectoryW real_CreateDirectoryW = NULL;
static PFN_CreateDirectoryA real_CreateDirectoryA = NULL;
static PFN_GetFinalPathNameByHandleW real_GetFinalPathNameByHandleW = NULL;
static PFN_RegOpenKeyExW real_RegOpenKeyExW = NULL;
static PFN_RegOpenKeyExA real_RegOpenKeyExA = NULL;
static PFN_RegCreateKeyExW real_RegCreateKeyExW = NULL;
static PFN_RegCreateKeyExA real_RegCreateKeyExA = NULL;

static HANDLE WINAPI hooked_CreateFileW(LPCWSTR name, DWORD access, DWORD share, LPSECURITY_ATTRIBUTES sa,
                                       DWORD disposition, DWORD flags, HANDLE template_file) {
    TRACE(50, g_context_ready ? 1 : 2);
    WCHAR mapped[PATH_CHARS];
    const WCHAR *path = map_profile_path(name, mapped);
    if (path != name) TRACE(51, (unsigned long)wcslen(path));
    if (real_CreateFileW == NULL) { SetLastError(ERROR_PROC_NOT_FOUND); return INVALID_HANDLE_VALUE; }
    return real_CreateFileW(path, access, share, sa, disposition, flags, template_file);
}

static const char *map_profile_path_a(const char *name, char *buffer) {
    if (name == NULL || !g_context_ready) return name;
    /* Avoid a conversion on ordinary ASCII project/install paths. */
    if (_strnicmp(name, "C:\\", 3) != 0 && name[0] != '\\' && name[1] != ':') return name;
    WCHAR wide[PATH_CHARS], mapped[PATH_CHARS];
    int n = MultiByteToWideChar(CP_ACP, MB_ERR_INVALID_CHARS, name, -1, wide, PATH_CHARS);
    if (n <= 0) return name;
    const WCHAR *p = map_profile_path(wide, mapped);
    if (p == wide) return name;
    int m = WideCharToMultiByte(CP_ACP, 0, p, -1, buffer, PATH_CHARS, NULL, NULL);
    return m > 0 ? buffer : name;
}

static HANDLE WINAPI hooked_CreateFileA(LPCSTR name, DWORD access, DWORD share, LPSECURITY_ATTRIBUTES sa,
                                       DWORD disposition, DWORD flags, HANDLE template_file) {
    char mapped[PATH_CHARS];
    const char *path = map_profile_path_a(name, mapped);
    if (real_CreateFileA == NULL) { SetLastError(ERROR_PROC_NOT_FOUND); return INVALID_HANDLE_VALUE; }
    return real_CreateFileA(path, access, share, sa, disposition, flags, template_file);
}

static HANDLE WINAPI hooked_CreateFile2(LPCWSTR name, DWORD access, DWORD share, DWORD disposition,
                                       LPVOID extended) {
    WCHAR mapped[PATH_CHARS];
    const WCHAR *path = map_profile_path(name, mapped);
    if (real_CreateFile2 == NULL) { SetLastError(ERROR_PROC_NOT_FOUND); return INVALID_HANDLE_VALUE; }
    return real_CreateFile2(path, access, share, disposition, extended);
}

static DWORD WINAPI hooked_GetFileAttributesW(LPCWSTR name) {
    WCHAR mapped[PATH_CHARS];
    const WCHAR *path = map_profile_path(name, mapped);
    if (real_GetFileAttributesW == NULL) { SetLastError(ERROR_PROC_NOT_FOUND); return INVALID_FILE_ATTRIBUTES; }
    return real_GetFileAttributesW(path);
}

static DWORD WINAPI hooked_GetFileAttributesA(LPCSTR name) {
    char mapped[PATH_CHARS];
    const char *path = map_profile_path_a(name, mapped);
    if (real_GetFileAttributesA == NULL) { SetLastError(ERROR_PROC_NOT_FOUND); return INVALID_FILE_ATTRIBUTES; }
    return real_GetFileAttributesA(path);
}

static BOOL WINAPI hooked_GetFileAttributesExW(LPCWSTR name, GET_FILEEX_INFO_LEVELS level, LPVOID info) {
    TRACE(53, g_context_ready ? 1 : 2);
    WCHAR mapped[PATH_CHARS];
    const WCHAR *path = map_profile_path(name, mapped);
    if (path != name) TRACE(54, (unsigned long)wcslen(path));
    if (real_GetFileAttributesExW == NULL) { SetLastError(ERROR_PROC_NOT_FOUND); return FALSE; }
    return real_GetFileAttributesExW(path, level, info);
}

static BOOL WINAPI hooked_GetFileAttributesExA(LPCSTR name, GET_FILEEX_INFO_LEVELS level, LPVOID info) {
    char mapped[PATH_CHARS];
    const char *path = map_profile_path_a(name, mapped);
    if (real_GetFileAttributesExA == NULL) { SetLastError(ERROR_PROC_NOT_FOUND); return FALSE; }
    return real_GetFileAttributesExA(path, level, info);
}

static BOOL WINAPI hooked_CreateDirectoryW(LPCWSTR name, LPSECURITY_ATTRIBUTES sa) {
    WCHAR mapped[PATH_CHARS];
    const WCHAR *path = map_profile_path(name, mapped);
    if (real_CreateDirectoryW == NULL) { SetLastError(ERROR_PROC_NOT_FOUND); return FALSE; }
    return real_CreateDirectoryW(path, sa);
}

static BOOL WINAPI hooked_CreateDirectoryA(LPCSTR name, LPSECURITY_ATTRIBUTES sa) {
    char mapped[PATH_CHARS];
    const char *path = map_profile_path_a(name, mapped);
    if (real_CreateDirectoryA == NULL) { SetLastError(ERROR_PROC_NOT_FOUND); return FALSE; }
    return real_CreateDirectoryA(path, sa);
}

/* The real path of a private profile handle is still a private path; pass it
   through unchanged.  This is deliberately not rewritten back to the source. */
static DWORD WINAPI hooked_GetFinalPathNameByHandleW(HANDLE file, LPWSTR output, DWORD chars, DWORD flags) {
    if (real_GetFinalPathNameByHandleW == NULL) { SetLastError(ERROR_PROC_NOT_FOUND); return 0; }
    return real_GetFinalPathNameByHandleW(file, output, chars, flags);
}

static LSTATUS WINAPI hooked_RegOpenKeyExW(HKEY root, LPCWSTR subkey, DWORD options, REGSAM access, PHKEY result) {
    WCHAR mapped[512];
    const WCHAR *name = map_registry_name(subkey, mapped);
    if (real_RegOpenKeyExW == NULL) return ERROR_CALL_NOT_IMPLEMENTED;
    return real_RegOpenKeyExW(root, name, options, access, result);
}

static LSTATUS WINAPI hooked_RegOpenKeyExA(HKEY root, LPCSTR subkey, DWORD options, REGSAM access, PHKEY result) {
    if (subkey == NULL || !g_context_ready || g_registry_ansi[0] == '\0' || _strnicmp(subkey, "Software\\svfic", 15) != 0 ||
        (subkey[15] != '\0' && subkey[15] != '\\')) {
        if (real_RegOpenKeyExA == NULL) return ERROR_CALL_NOT_IMPLEMENTED;
        return real_RegOpenKeyExA(root, subkey, options, access, result);
    }
    char mapped[512];
    strcpy_s(mapped, sizeof(mapped), g_registry_ansi);
    strcat_s(mapped, sizeof(mapped), subkey + 15);
    if (real_RegOpenKeyExA == NULL) return ERROR_CALL_NOT_IMPLEMENTED;
    return real_RegOpenKeyExA(root, mapped, options, access, result);
}

static LSTATUS WINAPI hooked_RegCreateKeyExW(HKEY root, LPCWSTR subkey, DWORD reserved, LPWSTR class_name,
                                             DWORD options, REGSAM access, const LPSECURITY_ATTRIBUTES sa,
                                             PHKEY result, LPDWORD disposition) {
    WCHAR mapped[512];
    const WCHAR *name = map_registry_name(subkey, mapped);
    if (real_RegCreateKeyExW == NULL) return ERROR_CALL_NOT_IMPLEMENTED;
    return real_RegCreateKeyExW(root, name, reserved, class_name, options, access, sa, result, disposition);
}

static LSTATUS WINAPI hooked_RegCreateKeyExA(HKEY root, LPCSTR subkey, DWORD reserved, LPSTR class_name,
                                             DWORD options, REGSAM access, const LPSECURITY_ATTRIBUTES sa,
                                             PHKEY result, LPDWORD disposition) {
    if (subkey == NULL || !g_context_ready || g_registry_ansi[0] == '\0' || _strnicmp(subkey, "Software\\svfic", 15) != 0 ||
        (subkey[15] != '\0' && subkey[15] != '\\')) {
        if (real_RegCreateKeyExA == NULL) return ERROR_CALL_NOT_IMPLEMENTED;
        return real_RegCreateKeyExA(root, subkey, reserved, class_name, options, access, sa, result, disposition);
    }
    char mapped[512];
    strcpy_s(mapped, sizeof(mapped), g_registry_ansi);
    strcat_s(mapped, sizeof(mapped), subkey + 15);
    if (real_RegCreateKeyExA == NULL) return ERROR_CALL_NOT_IMPLEMENTED;
    return real_RegCreateKeyExA(root, mapped, reserved, class_name, options, access, sa, result, disposition);
}

extern int CertaInstallNativeHooks(void *map_path);
extern void CertaGetNativeHookCounts(unsigned long *hooks, unsigned long *calls, unsigned long *mapped);

static void *lookup_hook(const char *name, void ***real_out) {
    struct entry { const char *name; void *replacement; void **real; };
    static struct entry entries[] = {
        { "CreateFileW", (void *)hooked_CreateFileW, (void **)&real_CreateFileW },
        { "CreateFileA", (void *)hooked_CreateFileA, (void **)&real_CreateFileA },
        { "CreateFile2", (void *)hooked_CreateFile2, (void **)&real_CreateFile2 },
        { "GetFileAttributesW", (void *)hooked_GetFileAttributesW, (void **)&real_GetFileAttributesW },
        { "GetFileAttributesA", (void *)hooked_GetFileAttributesA, (void **)&real_GetFileAttributesA },
        { "GetFileAttributesExW", (void *)hooked_GetFileAttributesExW, (void **)&real_GetFileAttributesExW },
        { "GetFileAttributesExA", (void *)hooked_GetFileAttributesExA, (void **)&real_GetFileAttributesExA },
        { "CreateDirectoryW", (void *)hooked_CreateDirectoryW, (void **)&real_CreateDirectoryW },
        { "CreateDirectoryA", (void *)hooked_CreateDirectoryA, (void **)&real_CreateDirectoryA },
        { "GetFinalPathNameByHandleW", (void *)hooked_GetFinalPathNameByHandleW, (void **)&real_GetFinalPathNameByHandleW },
        { "RegOpenKeyExW", (void *)hooked_RegOpenKeyExW, (void **)&real_RegOpenKeyExW },
        { "RegOpenKeyExA", (void *)hooked_RegOpenKeyExA, (void **)&real_RegOpenKeyExA },
        { "RegCreateKeyExW", (void *)hooked_RegCreateKeyExW, (void **)&real_RegCreateKeyExW },
        { "RegCreateKeyExA", (void *)hooked_RegCreateKeyExA, (void **)&real_RegCreateKeyExA },
    };
    for (size_t i = 0; i < sizeof(entries) / sizeof(entries[0]); ++i) {
        if (strcmp(entries[i].name, name) == 0) {
            if (real_out) *real_out = entries[i].real;
            return entries[i].replacement;
        }
    }
    return NULL;
}

/* Redirect only imports of the two named original modules.  All other loaded
   DLLs (WebView2, system libraries, this adapter) keep their original IAT. */
static int patch_target_imports(HMODULE module) {
    if (module == NULL) return 0;
    BYTE *base = (BYTE *)module;
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0) return 0;
    IMAGE_NT_HEADERS64 *nt = (IMAGE_NT_HEADERS64 *)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) return 0;
    DWORD rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
    DWORD size = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size;
    if (rva == 0 || size == 0) return 0;
    IMAGE_IMPORT_DESCRIPTOR *desc = (IMAGE_IMPORT_DESCRIPTOR *)(base + rva);
    int changed = 0;
    for (; desc->Name != 0; ++desc) {
        if (desc->FirstThunk == 0) continue;
        IMAGE_THUNK_DATA64 *lookup = (IMAGE_THUNK_DATA64 *)(base + (desc->OriginalFirstThunk ? desc->OriginalFirstThunk : desc->FirstThunk));
        IMAGE_THUNK_DATA64 *iat = (IMAGE_THUNK_DATA64 *)(base + desc->FirstThunk);
        for (; lookup->u1.AddressOfData != 0; ++lookup, ++iat) {
            if (IMAGE_SNAP_BY_ORDINAL64(lookup->u1.Ordinal)) continue;
            IMAGE_IMPORT_BY_NAME *import = (IMAGE_IMPORT_BY_NAME *)(base + (DWORD)lookup->u1.AddressOfData);
            void **real_out = NULL;
            void *replacement = lookup_hook((const char *)import->Name, &real_out);
            if (replacement == NULL || (void *)iat->u1.Function == replacement) continue;
            TRACE(80, (unsigned long)(uintptr_t)module & 0xfffffu);
            DWORD old_protect = 0;
            if (!VirtualProtect(&iat->u1.Function, sizeof(void *), PAGE_READWRITE, &old_protect)) continue;
            void *original = (void *)iat->u1.Function;
            if (real_out && *real_out == NULL) *real_out = original;
            iat->u1.Function = (ULONGLONG)(uintptr_t)replacement;
            DWORD ignored = 0;
            VirtualProtect(&iat->u1.Function, sizeof(void *), old_protect, &ignored);
            if (iat->u1.Function == (ULONGLONG)(uintptr_t)replacement) {
                TRACE(81, (unsigned long)(uintptr_t)original & 0xfffffu);
                ++changed;
                InterlockedIncrement(&g_iat_count);
            }
        }
    }
    return changed;
}

/* ---- Public-key installation in the private mapped DLL ----------------- */
static void status_write(BOOL ok, const char *code, DWORD changed, DWORD before_protect, DWORD detail) {
    if (g_status_path[0] == L'\0') return;
    char json[512];
    DWORD serial = (DWORD)InterlockedIncrement(&g_patch_serial);
    unsigned long native_hooks = 0, native_calls = 0, native_mapped = 0;
    CertaGetNativeHookCounts(&native_hooks, &native_calls, &native_mapped);
    int size = snprintf(json, sizeof(json),
        "{\"ok\":%s,\"code\":\"%s\",\"pid\":%lu,\"keyBytes\":%u,\"keyRva\":%lu,"
        "\"changedBytes\":%lu,\"protectBefore\":%lu,\"detail\":%lu,\"serial\":%lu,\"iatHooks\":%ld,"
        "\"nativeHooks\":%lu,\"nativeCalls\":%lu,\"nativeMapped\":%lu}\n",
        ok ? "true" : "false", code, (unsigned long)g_self_pid, KEY_LENGTH,
        (unsigned long)KEY_RVA, (unsigned long)changed, (unsigned long)before_protect,
        (unsigned long)detail, (unsigned long)serial, (long)InterlockedCompareExchange(&g_iat_count, 0, 0),
        native_hooks, native_calls, native_mapped);
    if (size <= 0 || size >= (int)sizeof(json)) return;
    WCHAR staged_path[PATH_CHARS];
    wcscpy_s(staged_path, PATH_CHARS, g_status_path);
    wcscat_s(staged_path, PATH_CHARS, L".tmp");
    HANDLE output = CreateFileW(staged_path, GENERIC_WRITE, 0,
                                NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (output == INVALID_HANDLE_VALUE) { TRACE(43, GetLastError()); return; }
    DWORD written = 0;
    BOOL wrote = WriteFile(output, json, (DWORD)size, &written, NULL) && written == (DWORD)size;
    FlushFileBuffers(output);
    CloseHandle(output);
    if (wrote) MoveFileExW(staged_path, g_status_path, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
    DeleteFileW(staged_path);
}

static BOOL read_key_file(unsigned char plain[KEY_LENGTH]) {
    HANDLE input = CreateFileW(g_key_path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE,
                               NULL, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, NULL);
    if (input == INVALID_HANDLE_VALUE) return FALSE;
    DWORD total = 0, got = 0, extra = 0;
    unsigned char overflow = 0;
    BOOL ok = TRUE;
    while (total < KEY_LENGTH) {
        if (!ReadFile(input, plain + total, KEY_LENGTH - total, &got, NULL) || got == 0) { ok = FALSE; break; }
        total += got;
    }
    if (ok && ReadFile(input, &overflow, 1, &extra, NULL) && extra != 0) ok = FALSE;
    CloseHandle(input);
    if (!ok || total != KEY_LENGTH) return FALSE;
    static const char header[] = "-----BEGIN PUBLIC KEY-----\n";
    static const char trailer[] = "-----END PUBLIC KEY-----\n";
    if (memcmp(plain, header, sizeof(header) - 1) != 0 ||
        memcmp(plain + KEY_LENGTH - (sizeof(trailer) - 1), trailer, sizeof(trailer) - 1) != 0) return FALSE;
    for (DWORD i = 0; i < KEY_LENGTH; ++i) {
        unsigned char c = plain[i];
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
              c == '+' || c == '/' || c == '=' || c == '-' || c == ' ' || c == '\n')) return FALSE;
    }
    return TRUE;
}

static void patch_loaded_key(PVOID module_base) {
    if (module_base == NULL) { status_write(FALSE, "BASE_INVALID", 0, 0, ERROR_INVALID_PARAMETER); return; }
    unsigned char key[KEY_LENGTH], original[KEY_LENGTH], encoded[KEY_LENGTH], saved[KEY_LENGTH];
    if (!read_key_file(key)) { status_write(FALSE, "KEY_READ_OR_FORMAT", 0, 0, GetLastError()); return; }
    for (DWORD i = 0; i < KEY_LENGTH; ++i) encoded[i] = (unsigned char)(key[i] ^ KEY_MASK);
    unsigned char *slot = (unsigned char *)module_base + KEY_RVA;
    if (!ReadProcessMemory(GetCurrentProcess(), slot, original, KEY_LENGTH, NULL)) {
        status_write(FALSE, "MEMORY_READ", 0, 0, GetLastError()); return;
    }
    if (memcmp(original, encoded, KEY_LENGTH) == 0) {
        status_write(TRUE, "PATCH_ALREADY_PRESENT", 0, 0, 0); return;
    }
    static const char header[] = "-----BEGIN PUBLIC KEY-----\n";
    static const char trailer[] = "-----END PUBLIC KEY-----\n";
    unsigned char decoded[64];
    for (size_t i = 0; i < sizeof(header) - 1; ++i) decoded[i] = (unsigned char)(original[i] ^ KEY_MASK);
    if (memcmp(decoded, header, sizeof(header) - 1) != 0 ||
        memcmp(original + KEY_LENGTH - (sizeof(trailer) - 1), encoded + KEY_LENGTH - (sizeof(trailer) - 1), sizeof(trailer) - 1) != 0) {
        status_write(FALSE, "ORIGINAL_KEY_FORMAT", 0, 0, 0); return;
    }
    DWORD old_protect = 0, ignored = 0, changed = 0;
    if (!VirtualProtect(slot, KEY_LENGTH, PAGE_READWRITE, &old_protect)) {
        status_write(FALSE, "MEMORY_PROTECT", 0, old_protect, GetLastError()); return;
    }
    if (!WriteProcessMemory(GetCurrentProcess(), slot, encoded, KEY_LENGTH, NULL)) {
        DWORD error = GetLastError(); VirtualProtect(slot, KEY_LENGTH, old_protect, &ignored);
        status_write(FALSE, "MEMORY_WRITE", 0, old_protect, error); return;
    }
    if (!VirtualProtect(slot, KEY_LENGTH, old_protect, &ignored)) {
        status_write(FALSE, "MEMORY_RESTORE", 0, old_protect, GetLastError()); return;
    }
    if (!ReadProcessMemory(GetCurrentProcess(), slot, saved, KEY_LENGTH, NULL) || memcmp(saved, encoded, KEY_LENGTH) != 0) {
        status_write(FALSE, "MEMORY_VERIFY", 0, old_protect, GetLastError()); return;
    }
    for (DWORD i = 0; i < KEY_LENGTH; ++i) if (original[i] != encoded[i]) ++changed;
    status_write(TRUE, "PATCH_OK", changed, old_protect, 0);
}

static VOID NTAPI dll_notification(ULONG reason, const CERTA_DLL_NOTIFICATION_DATA *data, PVOID context) {
    (void)context;
    if (reason != 1 || data == NULL || data->Loaded.FullDllName == NULL || data->Loaded.FullDllName->Buffer == NULL) return;
    const WCHAR *path = data->Loaded.FullDllName->Buffer;
    if (wcsncmp(path, L"\\??\\", 4) == 0) path += 4;
    if (_wcsicmp(path, g_dll_path) != 0) return;
    TRACE(20, (unsigned long)(uintptr_t)data->Loaded.DllBase);
    patch_target_imports((HMODULE)data->Loaded.DllBase);
    patch_loaded_key(data->Loaded.DllBase);
}

/* ---- Process-private initialization ------------------------------------- */
static uint64_t fnv1a_path(const WCHAR *text) {
    uint64_t hash = UINT64_C(1469598103934665603);
    while (*text) {
        WCHAR c = *text++;
        if (c >= L'A' && c <= L'Z') c = (WCHAR)(c + (L'a' - L'A'));
        hash ^= (uint16_t)c;
        hash *= UINT64_C(1099511628211);
    }
    return hash;
}

static BOOL prepare_registry_overlay(void) {
    uint64_t hash = fnv1a_path(g_root);
    _snwprintf(g_registry_private, 512, L"Software\\CertaResident\\%016llx", (unsigned long long)hash);
    g_registry_private[511] = L'\0';
    if (WideCharToMultiByte(CP_ACP, 0, g_registry_private, -1, g_registry_ansi, 512, NULL, NULL) <= 0) return FALSE;
    /* Create the parent and this installation's private child.  The original
       HKCU\Software\svfic key is not opened, modified or redirected globally. */
    HKEY parent = NULL, child = NULL;
    DWORD disposition = 0;
    LSTATUS status = RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\CertaResident", 0, NULL,
                                     REG_OPTION_NON_VOLATILE, KEY_READ | KEY_WRITE, NULL, &parent, &disposition);
    if (status != ERROR_SUCCESS) return FALSE;
    status = RegCreateKeyExW(parent, g_registry_private + wcslen(L"Software\\CertaResident\\"), 0, NULL,
                             REG_OPTION_NON_VOLATILE, KEY_READ | KEY_WRITE, NULL, &child, &disposition);
    RegCloseKey(parent);
    if (status == ERROR_SUCCESS) RegCloseKey(child);
    return status == ERROR_SUCCESS;
}

static BOOL prepare_target_context(HINSTANCE self) {
    WCHAR proxy_path[PATH_CHARS], exe_path[PATH_CHARS];
    DWORD n = GetModuleFileNameW(self, proxy_path, PATH_CHARS);
    if (n == 0 || n >= PATH_CHARS) return FALSE;
    DWORD m = GetModuleFileNameW(NULL, exe_path, PATH_CHARS);
    if (m == 0 || m >= PATH_CHARS) return FALSE;
    WCHAR *proxy_name = wcsrchr(proxy_path, L'\\');
    WCHAR *exe_name = wcsrchr(exe_path, L'\\');
    if (proxy_name == NULL || exe_name == NULL) return FALSE;
    if (_wcsicmp(proxy_name + 1, L"version.dll") != 0 || _wcsicmp(exe_name + 1, L"Svfic.exe") != 0) return FALSE;
    size_t dir_chars = (size_t)(exe_name - exe_path);
    if (dir_chars == 0 || dir_chars >= PATH_CHARS - 32 || (size_t)(proxy_name - proxy_path) != dir_chars ||
        _wcsnicmp(proxy_path, exe_path, dir_chars) != 0) return FALSE;
    wcsncpy(g_root, exe_path, dir_chars);
    g_root[dir_chars] = L'\\';
    g_root[dir_chars + 1] = L'\0';
    join_path(g_dll_path, g_root, L"svfrt.dll");
    join_path(g_key_path, g_root, L".certa\\public.key");
    join_path(g_status_path, g_root, L".certa\\status.json");
    join_path(g_profile_path, g_root, L".certa\\Roaming");
    join_path(g_local_profile, g_root, L".certa\\Local");
    join_path(g_data_profile, g_root, L".certa\\ProgramData");
    g_self_pid = GetCurrentProcessId();

    BOOL have_roaming = read_env_path(L"APPDATA", g_real_roaming);
    BOOL have_local = read_env_path(L"LOCALAPPDATA", g_real_local);
    BOOL have_data = read_env_path(L"PROGRAMDATA", g_real_programdata);
    BOOL have_home = read_env_path(L"USERPROFILE", g_real_userprofile);
    if (have_roaming) make_mapping(g_from_roaming, g_real_roaming, L"\\svfic", g_to_roaming, g_profile_path, L"\\svfic");
    if (have_local) make_mapping(g_from_local, g_real_local, L"\\svfic", g_to_local, g_local_profile, L"\\svfic");
    /* Explorer launches normally with APPDATA equal to the Known Folder.
       The application resolves that folder independently of the process
       environment, so include it explicitly.  This also keeps tests with a
       temporary APPDATA from ever falling through to the real profile. */
    HMODULE shell = LoadLibraryW(L"shell32.dll");
    typedef HRESULT (WINAPI *PFN_SHGetFolderPathW)(HWND, int, HANDLE, DWORD, LPWSTR);
    PFN_SHGetFolderPathW get_folder = shell == NULL ? NULL :
        (PFN_SHGetFolderPathW)(void *)GetProcAddress(shell, "SHGetFolderPathW");
    WCHAR known[PATH_CHARS];
    if (get_folder != NULL && SUCCEEDED(get_folder(NULL, 0x001a, NULL, 0, known))) {
        if (!have_roaming || _wcsicmp(known, g_real_roaming) != 0) {
            strip_trailing_slash(known);
            make_mapping(g_from_known_roaming, known, L"\\svfic", g_to_known_roaming, g_profile_path, L"\\svfic");
        }
    }
    if (get_folder != NULL && SUCCEEDED(get_folder(NULL, 0x001c, NULL, 0, known))) {
        if (!have_local || _wcsicmp(known, g_real_local) != 0) {
            strip_trailing_slash(known);
            make_mapping(g_from_known_local, known, L"\\svfic", g_to_known_local, g_local_profile, L"\\svfic");
        }
    }
    if (shell != NULL) FreeLibrary(shell);
    if (have_data) make_mapping(g_from_programdata, g_real_programdata, L"\\svfic", g_to_programdata, g_data_profile, L"\\svfic");
    if (have_home) make_mapping(g_from_home_trial, g_real_userprofile, L"\\.svfic_trial", g_to_home_trial, g_profile_path, L"\\.svfic_trial");
    if (!prepare_registry_overlay()) { TRACE(5, GetLastError()); return FALSE; }
    g_context_ready = TRUE;
    /* Environment readers inside the app use the private roaming profile as
       well.  KnownFolder readers still return the real path; their file calls
       are remapped by the IAT wrappers above. */
    if (have_roaming && !SetEnvironmentVariableW(L"APPDATA", g_profile_path)) return FALSE;
    return TRUE;
}

BOOL APIENTRY DllMain(HINSTANCE self, DWORD reason, LPVOID reserved) {
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(self);
        if (prepare_target_context(self)) {
            HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
            CERTA_REGISTER_NOTIFY reg = ntdll == NULL ? NULL :
                (CERTA_REGISTER_NOTIFY)(void *)GetProcAddress(ntdll, "LdrRegisterDllNotification");
            if (reg == NULL || reg(0, dll_notification, NULL, &g_notify_cookie) < 0) g_notify_cookie = NULL;
            patch_target_imports(GetModuleHandleW(NULL));
#ifndef CERTA_RESIDENT_NO_NATIVE_HOOKS
            CertaInstallNativeHooks((void *)map_profile_path);
#endif
            TRACE(1, (unsigned long)g_iat_count);
        }
    }
    return TRUE;
}

__declspec(dllexport) const unsigned long CertaSvficAdapterApi = 2ul;
