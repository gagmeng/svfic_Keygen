/*
 * Read the three inputs to svfic's local machine fingerprint without CIM,
 * WMI, PowerShell, a service, or administrator privileges.
 *
 * The fingerprint format itself lives in src/core/machine.js. These readers
 * use the corresponding Win32 interfaces and CPUID leaf 0 directly:
 *   - raw SMBIOS table (GetSystemFirmwareTable) Type 2 serial-number string;
 *   - CPUID leaf 0: three 32-bit vendor words, formatted EBX/EDX/ECX;
 *   - GetVolumeInformationA("C:\\") volume serial, formatted %08X.
 *
 * stdout is one ASCII JSON object. Raw hardware values are not written to a
 * log or a temporary file. Missing CPU or volume data is returned as an empty
 * field so the caller can report which input is unavailable; SMBIOS absence
 * is allowed because an empty baseboard serial is a valid fingerprint input.
 */
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SMBIOS_RAW_MAX (16u * 1024u * 1024u)

typedef struct BoardSerial {
    const unsigned char *data;
    size_t length;
} BoardSerial;

/*
 * Locate the first Type 2 structure and its serial string. All offsets and
 * string terminators are checked against the DMI table length. A malformed
 * table yields no serial rather than making the native reader fail: a missing
 * baseboard serial is represented by the empty string in the machine ID.
 */
static BoardSerial find_board_serial(const unsigned char *dmi, size_t length) {
    BoardSerial none = { NULL, 0 };
    size_t position = 0;

    while (position + 4 <= length) {
        size_t formatted_length = dmi[position + 1];
        size_t strings_start;
        size_t strings_end;
        size_t p;
        size_t string_index;
        BoardSerial result = none;

        if (dmi[position] == 127) break;
        if (formatted_length < 4 || formatted_length > length - position) return none;
        strings_start = position + formatted_length;
        if (strings_start >= length) return none;

        p = strings_start;
        while (p + 1 < length && !(dmi[p] == 0 && dmi[p + 1] == 0)) p++;
        if (p + 1 >= length) return none;
        strings_end = p;

        if (dmi[position] == 2) {
            if (formatted_length > 7) {
                string_index = dmi[position + 7];
                p = strings_start;
                while (string_index > 1 && p < strings_end) {
                    while (p < strings_end && dmi[p] != 0) p++;
                    if (p < strings_end) p++;
                    string_index--;
                }
                if (string_index == 1 && p <= strings_end) {
                    size_t bytes = 0;
                    while (p + bytes < strings_end && dmi[p + bytes] != 0) bytes++;
                    if (bytes > 0) {
                        result.data = dmi + p;
                        result.length = bytes;
                    }
                }
            }
            return result;
        }
        if (strings_end - strings_start > 4096 || strings_end + 2 < strings_end) return none;
        position = strings_end + 2;
    }
    return none;
}

static BoardSerial read_board_serial(void) {
    BoardSerial none = { NULL, 0 };
    DWORD provider = 0x52534d42u; /* 'RSMB' */
    DWORD needed;
    unsigned char *raw;
    DWORD received;
    DWORD dmi_length;
    BoardSerial serial;

    SetLastError(0);
    needed = GetSystemFirmwareTable(provider, 0, NULL, 0);
    if (needed < 8 || needed > SMBIOS_RAW_MAX) return none;
    raw = (unsigned char *)malloc(needed);
    if (raw == NULL) return none;
    received = GetSystemFirmwareTable(provider, 0, raw, needed);
    if (received < 8 || received > needed) {
        free(raw);
        return none;
    }
    memcpy(&dmi_length, raw + 4, sizeof(dmi_length));
    if (dmi_length > received - 8) {
        free(raw);
        return none;
    }

    serial = find_board_serial(raw + 8, (size_t)dmi_length);
    if (serial.data != NULL) {
        /*
         * Copy the serial before releasing the firmware table. The small
         * fixed bound also avoids letting malformed firmware force an
         * unbounded child-process response. Real board serials are far
         * shorter; on malformed/oversized strings use the valid empty input.
         */
        if (serial.length > 4096) serial = none;
        else {
            unsigned char *copy = (unsigned char *)malloc(serial.length);
            if (copy == NULL) serial = none;
            else {
                memcpy(copy, serial.data, serial.length);
                free(raw);
                serial.data = copy;
                return serial;
            }
        }
    }
    free(raw);
    return serial;
}

static void cpuid_words_zero(unsigned *eax, unsigned *ebx, unsigned *ecx, unsigned *edx) {
#if defined(_MSC_VER)
    int words[4];
    __cpuid(words, 0);
    *eax = (unsigned)words[0];
    *ebx = (unsigned)words[1];
    *ecx = (unsigned)words[2];
    *edx = (unsigned)words[3];
#else
    __asm__ volatile(
        "cpuid"
        : "=a"(*eax), "=b"(*ebx), "=c"(*ecx), "=d"(*edx)
        : "a"(0u)
    );
#endif
}

static int read_cpu_vendor(char output[25]) {
    unsigned eax = 0, ebx = 0, ecx = 0, edx = 0;
    output[0] = '\0';
    cpuid_words_zero(&eax, &ebx, &ecx, &edx);
    if (eax == 0 || (ebx | edx | ecx) == 0) return 0;
    snprintf(output, 25, "%08X%08X%08X", ebx, edx, ecx);
    return strlen(output) == 24;
}

static int read_volume_serial(char output[9]) {
    DWORD serial = 0;
    output[0] = '\0';
    if (!GetVolumeInformationA("C:\\", NULL, 0, &serial, NULL, NULL, NULL, 0)) return 0;
    snprintf(output, 9, "%08X", (unsigned int)serial);
    return strlen(output) == 8;
}

static void write_json_string(const unsigned char *data, size_t length) {
    size_t i;
    putchar('"');
    for (i = 0; i < length; i++) {
        unsigned value = data[i];
        if (value == '"') fputs("\\\"", stdout);
        else if (value == '\\') fputs("\\\\", stdout);
        else if (value == '\b') fputs("\\b", stdout);
        else if (value == '\f') fputs("\\f", stdout);
        else if (value == '\n') fputs("\\n", stdout);
        else if (value == '\r') fputs("\\r", stdout);
        else if (value == '\t') fputs("\\t", stdout);
        else if (value >= 0x20 && value <= 0x7e) putchar((int)value);
        else printf("\\u%04X", value);
    }
    putchar('"');
}

int main(void) {
    BoardSerial board = read_board_serial();
    char vendor[25];
    char volume[9];

    read_cpu_vendor(vendor);
    read_volume_serial(volume);
    fputs("{\"board\":", stdout);
    write_json_string(board.data, board.length);
    printf(",\"vendor\":\"%s\",\"volume\":\"%s\"}\n", vendor, volume);
    fflush(stdout);
    free((void *)board.data);
    return 0;
}
