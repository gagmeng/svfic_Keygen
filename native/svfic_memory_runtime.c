/*
 * Svfic v1.52 in-process public-key loader for Certa.
 *
 * No disk image is patched. An untouched target is started under a temporary
 * debugger, stopped at the LOAD_DLL_DEBUG_EVENT for its own svfrt.dll, and the
 * 451-byte public-key blob is replaced in that process's private pages. The
 * debugger detaches before application code runs. The target then reads the
 * per-launch license.json prepared by Certa in its isolated APPDATA.
 */
#define WIN32_LEAN_AND_MEAN
#define UNICODE
#define _UNICODE
#include <windows.h>
#include <bcrypt.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

#define KEY_LENGTH 451u
#define KEY_RVA 0x1B9620u
#define KEY_FILE_OFFSET 0x1B7C20u
#define KEY_MASK 0xABu
#define DEBUG_TIMEOUT_MS 20000u

static const char *ORIGINAL_EXE_SHA256 =
    "9846daa69521a5a4377419387158390817e01ed3c451a5beb1765103a3b85c5c";
static const char *ORIGINAL_DLL_SHA256 =
    "fcb7ddbb62a292bf8c42ce68d4d4e470ac7e1c2769510d142825046b93237380";
static const char PEM_HEADER[] = "-----BEGIN PUBLIC KEY-----\n";
static const char PEM_TRAILER[] = "-----END PUBLIC KEY-----\n";

static void write_line(const char *text) {
    HANDLE output = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD written = 0;
    if (output != NULL && output != INVALID_HANDLE_VALUE) {
        WriteFile(output, text, (DWORD)strlen(text), &written, NULL);
    }
}

static int fail(const char *code, DWORD detail) {
    char line[256];
    snprintf(line, sizeof(line),
             "{\"ok\":false,\"error\":\"%s\",\"win32\":%lu}\n",
             code, (unsigned long)detail);
    write_line(line);
    return 1;
}

static void hex_encode(const unsigned char digest[32], char out[65]) {
    static const char digits[] = "0123456789abcdef";
    unsigned i;
    for (i = 0; i < 32; ++i) {
        out[2 * i] = digits[digest[i] >> 4];
        out[2 * i + 1] = digits[digest[i] & 0x0Fu];
    }
    out[64] = '\0';
}

/* SHA-256 is computed by the platform CNG provider, not by a local reimplementation. */
static BOOL sha256_file(const wchar_t *path, char hex[65], DWORD *detail) {
    HANDLE file = INVALID_HANDLE_VALUE;
    BCRYPT_ALG_HANDLE alg = NULL;
    BCRYPT_HASH_HANDLE hash = NULL;
    PUCHAR object = NULL;
    PUCHAR chunk = NULL;
    unsigned char digest[32];
    DWORD obj_len = 0, got = 0, cb = 0;
    LONG status = 0;
    BOOL ok = FALSE;

    file = CreateFileW(path, GENERIC_READ,
                       FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                       NULL, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, NULL);
    if (file == INVALID_HANDLE_VALUE) {
        *detail = GetLastError();
        goto cleanup;
    }
    status = BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, NULL, 0);
    if (status < 0) { *detail = (DWORD)status; goto cleanup; }
    status = BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH, (PUCHAR)&obj_len,
                               sizeof(obj_len), &cb, 0);
    if (status < 0 || obj_len == 0) { *detail = status < 0 ? (DWORD)status : ERROR_INVALID_DATA; goto cleanup; }
    object = (PUCHAR)HeapAlloc(GetProcessHeap(), 0, obj_len);
    chunk = (PUCHAR)HeapAlloc(GetProcessHeap(), 0, 65536);
    if (object == NULL || chunk == NULL) { *detail = ERROR_NOT_ENOUGH_MEMORY; goto cleanup; }
    status = BCryptCreateHash(alg, &hash, object, obj_len, NULL, 0, 0);
    if (status < 0) { *detail = (DWORD)status; goto cleanup; }

    for (;;) {
        if (!ReadFile(file, chunk, 65536, &got, NULL)) {
            *detail = GetLastError();
            goto cleanup;
        }
        if (got == 0) break;
        status = BCryptHashData(hash, chunk, got, 0);
        if (status < 0) { *detail = (DWORD)status; goto cleanup; }
    }
    status = BCryptFinishHash(hash, digest, (ULONG)sizeof(digest), 0);
    if (status < 0) { *detail = (DWORD)status; goto cleanup; }
    hex_encode(digest, hex);
    ok = TRUE;

cleanup:
    if (hash != NULL) BCryptDestroyHash(hash);
    if (alg != NULL) BCryptCloseAlgorithmProvider(alg, 0);
    if (object != NULL) HeapFree(GetProcessHeap(), 0, object);
    if (chunk != NULL) HeapFree(GetProcessHeap(), 0, chunk);
    if (file != INVALID_HANDLE_VALUE) CloseHandle(file);
    return ok;
}

static BOOL read_file_range(const wchar_t *path, uint64_t offset,
                            unsigned char *out, DWORD count, DWORD *detail) {
    HANDLE file = INVALID_HANDLE_VALUE;
    LARGE_INTEGER position;
    DWORD total = 0, got = 0;
    BOOL ok = FALSE;
    file = CreateFileW(path, GENERIC_READ,
                       FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                       NULL, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, NULL);
    if (file == INVALID_HANDLE_VALUE) { *detail = GetLastError(); return FALSE; }
    position.QuadPart = (LONGLONG)offset;
    if (!SetFilePointerEx(file, position, NULL, FILE_BEGIN)) {
        *detail = GetLastError();
        goto cleanup;
    }
    while (total < count) {
        if (!ReadFile(file, out + total, count - total, &got, NULL)) {
            *detail = GetLastError();
            goto cleanup;
        }
        if (got == 0) { *detail = ERROR_HANDLE_EOF; goto cleanup; }
        total += got;
    }
    ok = TRUE;

cleanup:
    CloseHandle(file);
    return ok;
}

/* Returns 0 for exactly KEY_LENGTH bytes; rejects larger inputs too.
   Node's child_process pipe signals EOF with ERROR_BROKEN_PIPE rather than a
   successful zero-byte read, so treat that as the end of the key input. */
static int read_replacement_key(unsigned char plain[KEY_LENGTH]) {
    HANDLE input = GetStdHandle(STD_INPUT_HANDLE);
    size_t total = 0;
    DWORD got = 0;
    unsigned char overflow;
    if (input == NULL || input == INVALID_HANDLE_VALUE) return -1;
    for (;;) {
        DWORD want = total < KEY_LENGTH ? (DWORD)(KEY_LENGTH - total) : 1u;
        unsigned char *target = total < KEY_LENGTH ? plain + total : &overflow;
        if (!ReadFile(input, target, want, &got, NULL)) {
            DWORD error = GetLastError();
            if (error == ERROR_BROKEN_PIPE || error == ERROR_HANDLE_EOF) break;
            return -2;
        }
        if (got == 0) break;
        if (total == KEY_LENGTH) return -5;
        total += got;
    }
    return total == KEY_LENGTH ? 0 : -6;
}

static int valid_replacement_key(const unsigned char *plain, DWORD *detail) {
    size_t i, header_len = sizeof(PEM_HEADER) - 1, trailer_len = sizeof(PEM_TRAILER) - 1;
    if (memcmp(plain, PEM_HEADER, header_len) != 0 ||
        memcmp(plain + KEY_LENGTH - trailer_len, PEM_TRAILER, trailer_len) != 0) {
        *detail = ERROR_INVALID_DATA;
        return 0;
    }
    for (i = 0; i < KEY_LENGTH; ++i) {
        unsigned char c = plain[i];
        BOOL allowed = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                       (c >= '0' && c <= '9') || c == '+' || c == '/' ||
                       c == '=' || c == '\n' || c == '-' || c == ' ';
        if (!allowed) { *detail = ERROR_INVALID_DATA; return 0; }
    }
    return 1;
}

/* Remove only the temporary license in the explicitly marked Certa session,
   and only when APPDATA really points to that session's appdata directory.
   This lets an already relaunched target keep running if Certa itself exits,
   while still collecting its staged license when the target eventually ends. */
static void cleanup_staged_license(void) {
    wchar_t session[4096], appdata[4096], expected[4096], svfic[4096], file[4096];
    DWORD sn = GetEnvironmentVariableW(L"CERTA_RUNTIME_SESSION", session, 4096);
    DWORD an = GetEnvironmentVariableW(L"APPDATA", appdata, 4096);
    if (sn == 0 || sn >= 4096 || an == 0 || an >= 4096) return;
    if (swprintf(expected, 4096, L"%ls\\appdata", session) < 0) return;
    if (_wcsicmp(expected, appdata) != 0) return;
    if (swprintf(svfic, 4096, L"%ls\\svfic", expected) < 0) return;
    if (swprintf(file, 4096, L"%ls\\license.json", svfic) < 0) return;
    DeleteFileW(file);
    RemoveDirectoryW(svfic);
    RemoveDirectoryW(expected);
}

int wmain(int argc, wchar_t **argv) {
    int result = 1;
    BOOL created = FALSE, patched = FALSE, detached = FALSE, success = FALSE;
    const char *error = NULL;
    DWORD detail = 0;
    wchar_t exe_path[4096], dll_path[4096], target_dir[4096], cmd_line[8192];
    wchar_t *last_slash;
    unsigned char plain[KEY_LENGTH], encoded[KEY_LENGTH], original_blob[KEY_LENGTH];
    char exe_hash[65], dll_hash[65];
    size_t i;
    int changed = 0;
    DWORD length;
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    ULONGLONG started;

    if (argc != 3 || wcscmp(argv[1], L"--launch") != 0) {
        write_line("{\"ok\":false,\"error\":\"USAGE\",\"win32\":0}\n");
        return 2;
    }
    length = GetFullPathNameW(argv[2], 4096, exe_path, NULL);
    if (length == 0 || length >= 4096) return fail("TARGET_PATH", GetLastError());
    last_slash = wcsrchr(exe_path, L'\\');
    if (last_slash == NULL || last_slash == exe_path) return fail("TARGET_PATH", ERROR_BAD_PATHNAME);
    {
        size_t dir_len = (size_t)(last_slash - exe_path);
        if (dir_len + 1 + wcslen(L"svfrt.dll") + 1 > 4096 || dir_len + 1 >= 4096) return fail("TARGET_PATH", ERROR_BUFFER_OVERFLOW);
        wcsncpy(target_dir, exe_path, dir_len);
        target_dir[dir_len] = L'\0';
        if (swprintf(dll_path, 4096, L"%ls\\svfrt.dll", target_dir) < 0) return fail("TARGET_PATH", ERROR_BAD_PATHNAME);
    }
    if (swprintf(cmd_line, 8192, L"\"%ls\"", exe_path) < 0) return fail("TARGET_PATH", ERROR_BUFFER_OVERFLOW);

    if (read_replacement_key(plain) != 0) return fail("INPUT_SIZE", 0);
    if (!valid_replacement_key(plain, &detail)) return fail("KEY_FORMAT", detail);
    for (i = 0; i < KEY_LENGTH; ++i) encoded[i] = (unsigned char)(plain[i] ^ KEY_MASK);

    if (!sha256_file(exe_path, exe_hash, &detail)) return fail("TARGET_READ", detail);
    if (strcmp(exe_hash, ORIGINAL_EXE_SHA256) != 0) return fail("TARGET_HASH", 0);
    if (!sha256_file(dll_path, dll_hash, &detail)) return fail("DLL_READ", detail);
    if (strcmp(dll_hash, ORIGINAL_DLL_SHA256) != 0) return fail("DLL_HASH", 0);
    if (!read_file_range(dll_path, KEY_FILE_OFFSET, original_blob, KEY_LENGTH, &detail))
        return fail("DLL_KEY_READ", detail);
    if (memcmp(original_blob, encoded, KEY_LENGTH) == 0) return fail("KEY_UNCHANGED", 0);
    {
        /* The blobs are opaque above except for the ASCII armour. Also require a
           different RSA body, not merely different whitespace or tampered text. */
        size_t header_len = sizeof(PEM_HEADER) - 1;
        size_t trailer_len = sizeof(PEM_TRAILER) - 1;
        unsigned char old_plain[KEY_LENGTH];
        int body_changed = 0;
        for (i = 0; i < KEY_LENGTH; ++i) old_plain[i] = (unsigned char)(original_blob[i] ^ KEY_MASK);
        if (memcmp(old_plain, PEM_HEADER, header_len) != 0 ||
            memcmp(old_plain + KEY_LENGTH - trailer_len, PEM_TRAILER, trailer_len) != 0)
            return fail("DLL_KEY_FORMAT", 0);
        for (i = header_len; i < KEY_LENGTH - trailer_len; ++i) {
            if (old_plain[i] != plain[i]) { body_changed = 1; break; }
        }
        if (!body_changed) return fail("KEY_UNCHANGED", 0);
    }

    ZeroMemory(&si, sizeof(si));
    si.cb = (DWORD)sizeof(si);
    ZeroMemory(&pi, sizeof(pi));
    /* A short-lived loader debugger is used only to stop at the deterministic
       loader notification for svfrt.dll. It is detached immediately after the
       private copy is verified, before the target's TLS callbacks / entry point. */
    if (!CreateProcessW(exe_path, cmd_line, NULL, NULL, FALSE, DEBUG_ONLY_THIS_PROCESS,
                        NULL, target_dir, &si, &pi)) {
        detail = GetLastError();
        error = "TARGET_START";
        goto cleanup;
    }
    created = TRUE;
    started = GetTickCount64();
    for (;;) {
        DEBUG_EVENT event;
        DWORD wait_ms, continued = DBG_CONTINUE;
        ULONGLONG elapsed = GetTickCount64() - started;
        BOOL stop = FALSE;
        ZeroMemory(&event, sizeof(event));
        if (elapsed >= DEBUG_TIMEOUT_MS) { error = "WAIT_TIMEOUT"; goto cleanup; }
        wait_ms = (DWORD)(DEBUG_TIMEOUT_MS - elapsed);
        if (!WaitForDebugEvent(&event, wait_ms)) {
            detail = GetLastError();
            error = detail == ERROR_SEM_TIMEOUT ? "WAIT_TIMEOUT" : "DEBUG_WAIT";
            goto cleanup;
        }
        switch (event.dwDebugEventCode) {
            case CREATE_PROCESS_DEBUG_EVENT:
                if (event.u.CreateProcessInfo.hFile != NULL) CloseHandle(event.u.CreateProcessInfo.hFile);
                if (event.u.CreateProcessInfo.hProcess != NULL) CloseHandle(event.u.CreateProcessInfo.hProcess);
                if (event.u.CreateProcessInfo.hThread != NULL) CloseHandle(event.u.CreateProcessInfo.hThread);
                break;
            case LOAD_DLL_DEBUG_EVENT: {
                HANDLE file = event.u.LoadDll.hFile;
                if (file != NULL && file != INVALID_HANDLE_VALUE) {
                    wchar_t final_path[4096];
                    DWORD got_path = GetFinalPathNameByHandleW(file, final_path, 4096,
                                                               FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
                    if (got_path > 0 && got_path < 4096) {
                        const wchar_t *compare = final_path;
                        if (wcsncmp(compare, L"\\\\?\\", 4) == 0) compare += 4;
                        if (_wcsicmp(compare, dll_path) == 0) {
                            LPVOID address;
                            SIZE_T count = 0;
                            unsigned char before[KEY_LENGTH], after[KEY_LENGTH];
                            DWORD old_protect = 0;
                            if (patched) {
                                error = "DUPLICATE_DLL_LOAD";
                                stop = TRUE;
                            } else {
                                address = (LPBYTE)event.u.LoadDll.lpBaseOfDll + KEY_RVA;
                                if (!ReadProcessMemory(pi.hProcess, address, before, KEY_LENGTH, &count) || count != KEY_LENGTH) {
                                    detail = GetLastError();
                                    error = "MEMORY_READ";
                                    stop = TRUE;
                                } else if (memcmp(before, original_blob, KEY_LENGTH) != 0) {
                                    error = "ORIGINAL_KEY_MISMATCH";
                                    stop = TRUE;
                                } else if (!VirtualProtectEx(pi.hProcess, address, KEY_LENGTH, PAGE_READWRITE, &old_protect)) {
                                    detail = GetLastError();
                                    error = "MEMORY_PROTECT";
                                    stop = TRUE;
                                } else if (!WriteProcessMemory(pi.hProcess, address, encoded, KEY_LENGTH, &count) || count != KEY_LENGTH) {
                                    detail = GetLastError();
                                    error = "MEMORY_WRITE";
                                    {
                                        DWORD ignored = 0;
                                        VirtualProtectEx(pi.hProcess, address, KEY_LENGTH, old_protect, &ignored);
                                    }
                                    stop = TRUE;
                                } else if (!VirtualProtectEx(pi.hProcess, address, KEY_LENGTH, old_protect, &old_protect)) {
                                    detail = GetLastError();
                                    error = "MEMORY_RESTORE_PROTECT";
                                    stop = TRUE;
                                } else if (!ReadProcessMemory(pi.hProcess, address, after, KEY_LENGTH, &count) || count != KEY_LENGTH) {
                                    detail = GetLastError();
                                    error = "MEMORY_VERIFY_READ";
                                    stop = TRUE;
                                } else if (memcmp(after, encoded, KEY_LENGTH) != 0) {
                                    error = "MEMORY_VERIFY";
                                    stop = TRUE;
                                } else {
                                    patched = TRUE;
                                    for (i = 0; i < KEY_LENGTH; ++i) if (before[i] != after[i]) ++changed;
                                }
                            }
                        }
                    }
                    CloseHandle(file);
                }
                break;
            }
            case EXIT_PROCESS_DEBUG_EVENT:
                detail = event.u.ExitProcess.dwExitCode;
                error = "TARGET_EXITED";
                stop = TRUE;
                break;
            case EXCEPTION_DEBUG_EVENT:
                continued = DBG_EXCEPTION_NOT_HANDLED;
                break;
            default:
                break;
        }
        if (!ContinueDebugEvent(pi.dwProcessId, event.dwThreadId, continued)) {
            detail = GetLastError();
            if (error == NULL) error = "DEBUG_CONTINUE";
            goto cleanup;
        }
        if (stop) goto cleanup;
        if (patched) {
            DWORD detach_error = ERROR_SUCCESS;
            unsigned attempt;
            /* NtRemoveProcessDebug can transiently refuse while the debug-event
               queue is being retired. ContinueDebugEvent has already released
               the target. Retry only this detach operation for a bounded time;
               do not resume, write, or attach to any second process here. */
            for (attempt = 0; attempt < 128; ++attempt) {
                if (DebugActiveProcessStop(pi.dwProcessId)) {
                    detached = TRUE;
                    break;
                }
                detach_error = GetLastError();
                if (detach_error != ERROR_ACCESS_DENIED) break;
                {
                    DWORD exit_code = 0;
                    if (GetExitCodeProcess(pi.hProcess, &exit_code) && exit_code != STILL_ACTIVE) {
                        detail = exit_code;
                        error = "TARGET_EXITED_AFTER_PATCH";
                        break;
                    }
                }
                Sleep(1);
            }
            if (!detached) {
                if (error == NULL) {
                    detail = detach_error;
                    error = "DETACH";
                }
                goto cleanup;
            }
            break;
        }
    }
    {
        DWORD exit_code = 0;
        if (!GetExitCodeProcess(pi.hProcess, &exit_code)) { detail = GetLastError(); error = "PROCESS_QUERY"; goto cleanup; }
        if (exit_code != STILL_ACTIVE) { detail = exit_code; error = "TARGET_EXITED_AFTER_PATCH"; goto cleanup; }
        if (!patched || changed <= 0) { error = "MEMORY_VERIFY"; goto cleanup; }
        {
            char line[320];
            snprintf(line, sizeof(line),
                     "{\"ok\":true,\"pid\":%lu,\"keyBytes\":%u,\"keyRva\":%lu,\"changedBytes\":%d}\n",
                     (unsigned long)pi.dwProcessId, KEY_LENGTH, (unsigned long)KEY_RVA, changed);
            write_line(line);
            FlushFileBuffers(GetStdHandle(STD_OUTPUT_HANDLE));
        }
        success = TRUE;
        result = 0;
        /* Keep the direct child alive as a process-exit monitor. Certa reads the
           first JSON line immediately; this wait does not keep the target under
           debugging. The target is already standalone after DETACH above. */
        WaitForSingleObject(pi.hProcess, INFINITE);
        cleanup_staged_license();
    }

cleanup:
    if (created) {
        /* Failed launches must never leave an unpatched or still-debugged target. */
        if (!success && !detached) {
            TerminateProcess(pi.hProcess, 1);
            WaitForSingleObject(pi.hProcess, 1500);
        }
        if (pi.hThread != NULL) CloseHandle(pi.hThread);
        if (pi.hProcess != NULL) CloseHandle(pi.hProcess);
    }
    if (!success) {
        result = fail(error != NULL ? error : "INTERNAL", detail);
    }
    return result;
}
