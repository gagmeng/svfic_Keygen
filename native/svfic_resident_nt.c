/*
 * Certa resident adapter: process-private native file routing for the
 * original Svfic process.  Only this process's mapped ntdll entry stubs are
 * redirected; a private clone of each original stub remains available to the
 * rest of the process.  No files, system DLLs, or registry hives are edited.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winternl.h>
#include <stdint.h>
#include <stdio.h>
#include <wchar.h>

#ifndef STATUS_PROCEDURE_NOT_FOUND
#define STATUS_PROCEDURE_NOT_FOUND ((NTSTATUS)0xC000007Au)
#endif

typedef NTSTATUS (NTAPI *PFN_NtCreateFile)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK, PLARGE_INTEGER, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
typedef NTSTATUS (NTAPI *PFN_NtOpenFile)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK, ULONG, ULONG);
typedef NTSTATUS (NTAPI *PFN_NtQueryAttributesFile)(POBJECT_ATTRIBUTES, PVOID);
typedef NTSTATUS (NTAPI *PFN_NtQueryFullAttributesFile)(POBJECT_ATTRIBUTES, PVOID);
typedef const WCHAR *(*PFN_map_nt_path)(const WCHAR *, WCHAR *);

static PFN_NtCreateFile real_NtCreateFile;
static PFN_NtOpenFile real_NtOpenFile;
static PFN_NtQueryAttributesFile real_NtQueryAttributesFile;
static PFN_NtQueryFullAttributesFile real_NtQueryFullAttributesFile;
static PFN_map_nt_path map_nt_path;
static volatile LONG g_native_hooks = 0;
static volatile LONG g_native_calls = 0;
static volatile LONG g_native_mapped = 0;

/* Interlocked counts only; never open a log file from inside these hooks. */
#define NATIVE_TRACE(a, b) ((void)0)
#define NATIVE_PATH_TRACE(p) ((void)0)

static const WCHAR *map_object_name(const OBJECT_ATTRIBUTES *oa, WCHAR *buf) {
    if (oa == NULL || oa->ObjectName == NULL || oa->ObjectName->Buffer == NULL) return NULL;
    const WCHAR *name = oa->ObjectName->Buffer;
    if (wcsncmp(name, L"\\??\\", 4) == 0) name += 4;
    /* Only absolute drive paths can be Svfic's user profile.  Device paths
       and relative handles are left untouched. */
    if (!((name[0] >= L'A' && name[0] <= L'Z') || (name[0] >= L'a' && name[0] <= L'z')) || name[1] != L':') return NULL;
    return map_nt_path(name, buf);
}

/* Map the path once, then rebuild NT's \??\ prefix for the syscall. */
static const WCHAR *prepare_nt_name(const OBJECT_ATTRIBUTES *oa, WCHAR *buf, WCHAR *native, UNICODE_STRING *output) {
    const WCHAR *replacement = map_object_name(oa, buf);
    if (replacement == NULL || wcscpy_s(native, 32768, L"\\??\\") != 0 || wcscat_s(native, 32768, replacement) != 0) return NULL;
    size_t len = wcslen(native);
    if (len >= 32767) return NULL;
    output->Length = (USHORT)(len * sizeof(WCHAR));
    output->MaximumLength = (USHORT)((len + 1) * sizeof(WCHAR));
    output->Buffer = native;
    return replacement;
}

static NTSTATUS NTAPI nt_CreateFile(PHANDLE file, ACCESS_MASK access, POBJECT_ATTRIBUTES oa, PIO_STATUS_BLOCK iosb,
                                    PLARGE_INTEGER allocation, ULONG attrs, ULONG share, ULONG disposition,
                                    ULONG options, PVOID ea, ULONG ealen) {
    if (real_NtCreateFile == NULL) return STATUS_PROCEDURE_NOT_FOUND;
    InterlockedIncrement(&g_native_calls);
    if (oa != NULL && oa->ObjectName != NULL && oa->ObjectName->Buffer != NULL) NATIVE_PATH_TRACE(oa->ObjectName->Buffer);
    WCHAR buf[32768], native[32768];
    UNICODE_STRING name;
    if (prepare_nt_name(oa, buf, native, &name) != NULL) {
        InterlockedIncrement(&g_native_mapped);
        NATIVE_TRACE(120, (unsigned long)wcslen(name.Buffer));
        OBJECT_ATTRIBUTES local = *oa;
        local.ObjectName = &name;
        return real_NtCreateFile(file, access, &local, iosb, allocation, attrs, share, disposition, options, ea, ealen);
    }
    return real_NtCreateFile(file, access, oa, iosb, allocation, attrs, share, disposition, options, ea, ealen);
}

static NTSTATUS NTAPI nt_OpenFile(PHANDLE file, ACCESS_MASK access, POBJECT_ATTRIBUTES oa, PIO_STATUS_BLOCK iosb, ULONG share, ULONG options) {
    if (real_NtOpenFile == NULL) return STATUS_PROCEDURE_NOT_FOUND;
    InterlockedIncrement(&g_native_calls);
    if (oa != NULL && oa->ObjectName != NULL && oa->ObjectName->Buffer != NULL) NATIVE_PATH_TRACE(oa->ObjectName->Buffer);
    WCHAR buf[32768], native[32768];
    UNICODE_STRING name;
    if (prepare_nt_name(oa, buf, native, &name) != NULL) {
        InterlockedIncrement(&g_native_mapped);
        NATIVE_TRACE(121, (unsigned long)wcslen(name.Buffer));
        OBJECT_ATTRIBUTES local = *oa;
        local.ObjectName = &name;
        return real_NtOpenFile(file, access, &local, iosb, share, options);
    }
    return real_NtOpenFile(file, access, oa, iosb, share, options);
}

static NTSTATUS NTAPI nt_QueryAttributesFile(POBJECT_ATTRIBUTES oa, PVOID info) {
    if (real_NtQueryAttributesFile == NULL) return STATUS_PROCEDURE_NOT_FOUND;
    InterlockedIncrement(&g_native_calls);
    if (oa != NULL && oa->ObjectName != NULL && oa->ObjectName->Buffer != NULL) NATIVE_PATH_TRACE(oa->ObjectName->Buffer);
    WCHAR buf[32768], native[32768];
    UNICODE_STRING name;
    if (prepare_nt_name(oa, buf, native, &name) != NULL) {
        InterlockedIncrement(&g_native_mapped);
        NATIVE_TRACE(122, (unsigned long)wcslen(name.Buffer));
        OBJECT_ATTRIBUTES local = *oa;
        local.ObjectName = &name;
        return real_NtQueryAttributesFile(&local, info);
    }
    return real_NtQueryAttributesFile(oa, info);
}

static NTSTATUS NTAPI nt_QueryFullAttributesFile(POBJECT_ATTRIBUTES oa, PVOID info) {
    if (real_NtQueryFullAttributesFile == NULL) return STATUS_PROCEDURE_NOT_FOUND;
    InterlockedIncrement(&g_native_calls);
    if (oa != NULL && oa->ObjectName != NULL && oa->ObjectName->Buffer != NULL) NATIVE_PATH_TRACE(oa->ObjectName->Buffer);
    WCHAR buf[32768], native[32768];
    UNICODE_STRING name;
    if (prepare_nt_name(oa, buf, native, &name) != NULL) {
        InterlockedIncrement(&g_native_mapped);
        NATIVE_TRACE(123, (unsigned long)wcslen(name.Buffer));
        OBJECT_ATTRIBUTES local = *oa;
        local.ObjectName = &name;
        return real_NtQueryFullAttributesFile(&local, info);
    }
    return real_NtQueryFullAttributesFile(oa, info);
}

/* Windows 10/11 x64 entry stubs begin with a short, standard syscall
   prologue.  Copy that prologue to a private executable page and put an
   absolute indirect jump at the original site.  The copied syscall returns
   straight to the original caller.  Unsupported layouts are safely skipped. */
static int patch_nt_stub(const char *name, void *replacement, void **real_out) {
#if defined(_M_X64) || defined(__x86_64__)
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (ntdll == NULL) return 0;
    unsigned char *stub = (unsigned char *)GetProcAddress(ntdll, name);
    if (stub == NULL) return 0;
    static const unsigned char expected[] = { 0x4c, 0x8b, 0xd1, 0xb8, 0, 0, 0, 0, 0xf6, 0x04, 0x25, 0x08, 0x03, 0xfe, 0x7f, 0x01, 0x75, 0x03, 0x0f, 0x05, 0xc3 };
    if (memcmp(stub, expected, 4) != 0 || memcmp(stub + 8, expected + 8, sizeof(expected) - 8) != 0) return 0;
    void *trampoline = VirtualAlloc(NULL, 32, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (trampoline == NULL) return 0;
    memcpy(trampoline, stub, sizeof(expected));
    unsigned char *tail = (unsigned char *)trampoline + sizeof(expected);
    tail[0] = 0xff; tail[1] = 0x25; *(int32_t *)(tail + 2) = 0; *(void **)(tail + 6) = (unsigned char *)stub + sizeof(expected);
    DWORD old = 0;
    if (!VirtualProtect(stub, sizeof(expected), PAGE_EXECUTE_READWRITE, &old)) { VirtualFree(trampoline, 0, MEM_RELEASE); return 0; }
    unsigned char jump[16] = { 0xff, 0x25, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
    *(void **)(jump + 6) = replacement;
    memcpy(stub, jump, sizeof(jump));
    FlushInstructionCache(GetCurrentProcess(), stub, sizeof(jump));
    DWORD ignored = 0;
    VirtualProtect(stub, sizeof(expected), old, &ignored);
    *real_out = trampoline;
    return 1;
#else
    (void)name; (void)replacement; (void)real_out; return 0;
#endif
}

int CertaInstallNativeHooks(PFN_map_nt_path files) {
    map_nt_path = files;
    int ok = 0;
    ok += patch_nt_stub("NtCreateFile", (void *)nt_CreateFile, (void **)&real_NtCreateFile);
    ok += patch_nt_stub("NtOpenFile", (void *)nt_OpenFile, (void **)&real_NtOpenFile);
    ok += patch_nt_stub("NtQueryAttributesFile", (void *)nt_QueryAttributesFile, (void **)&real_NtQueryAttributesFile);
    ok += patch_nt_stub("NtQueryFullAttributesFile", (void *)nt_QueryFullAttributesFile, (void **)&real_NtQueryFullAttributesFile);
    g_native_hooks = ok;
    NATIVE_TRACE(119, (unsigned long)ok);
    return ok;
}

void CertaGetNativeHookCounts(unsigned long *hooks, unsigned long *calls, unsigned long *mapped) {
    if (hooks) *hooks = (unsigned long)g_native_hooks;
    if (calls) *calls = (unsigned long)g_native_calls;
    if (mapped) *mapped = (unsigned long)g_native_mapped;
}
