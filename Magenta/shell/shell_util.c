#include "shell_internal.h"

/* Stateless helpers resident in Flash (libc versions may live in SRAM, unreachable from User Mode) */

bool shell_streq(const char *a, const char *b) {
    while (*a != '\0' && *b != '\0') {
        if (*a != *b) return false;
        a++;
        b++;
    }
    return (*a == '\0' && *b == '\0');
}

const char *shell_skip_blanks(const char *s) {
    while (*s == ' ' || *s == '\t') {
        s++;
    }
    return s;
}

/* Extract next whitespace-delimited token; returns pointer after token */
const char *shell_next_token(const char *s, char *out, size_t cap) {
    s = shell_skip_blanks(s);
    size_t i = 0U;
    while (*s != '\0' && *s != ' ' && *s != '\t') {
        if (i + 1U < cap) {
            out[i++] = *s;
        }
        s++;
    }
    if (cap > 0U) {
        out[i] = '\0';
    }
    return s;
}

#if defined(MAGENTA_FS_ENABLED)
size_t shell_strlen(const char *s) {
    size_t n = 0U;
    while (s[n] != '\0') {
        n++;
    }
    return n;
}

void shell_strcpy(char *dst, size_t cap, const char *src) {
    if (cap == 0U) {
        return;
    }
    size_t i = 0U;
    while (i + 1U < cap && src[i] != '\0') {
        dst[i] = src[i];
        i++;
    }
    dst[i] = '\0';
}

os_status_t shell_write_all(const char *buf, size_t len) {
    size_t off = 0U;
    while (off < len) {
        size_t rem = len - off;
        uint32_t chunk = (rem > OS_CONSOLE_MAX_WRITE) ? OS_CONSOLE_MAX_WRITE : (uint32_t)rem;
        uint32_t sent = 0U;
        uint32_t stall_ms = 0U;
        while (sent < chunk) {
            int32_t w = OS_ConsoleWrite(&buf[off + sent], chunk - sent, 0U);
            if (w == (int32_t)OS_ERR_DESTROYED) {
                return OS_ERR_DESTROYED;
            }
            if (w == (int32_t)OS_ERR_RESOURCE_BUSY) {
                /* SSH TX ring full: wait up to 6000 ms (> SSH server's 5000 ms net timeout)
                 * resetting stall counter whenever progress resumes! */
                if (stall_ms >= 6000U) {
                    return OS_ERR_TIMEOUT;
                }
                OS_Delay(5U);
                stall_ms += 5U;
                continue;
            }
            if (w == 0) {
                /* USB TX ring full with no host draining: bounded 500 ms stall */
                if (stall_ms >= 500U) {
                    return OS_ERR_TIMEOUT;
                }
                OS_Delay(5U);
                stall_ms += 5U;
                continue;
            }
            if (w < 0) {
                return (os_status_t)w;
            }
            sent += (uint32_t)w;
            stall_ms = 0U; /* Progress made: reset stall timer */
        }
        off += chunk;
    }
    return OS_OK;
}

/* Pure Flash-resident POSIX path resolver (handles relative, absolute, ., .., //) */
bool OS_Shell_ResolvePath(const char *cwd, const char *arg, char *out, size_t out_sz) {
    if (cwd == NULL || arg == NULL || out == NULL || out_sz < 2U) {
        return false;
    }
    char combined[OS_FS_PATH_MAX * 2U];
    size_t clen = 0U;
    if (arg[0] == '/') {
        size_t alen = shell_strlen(arg);
        if (alen >= sizeof(combined)) {
            return false;
        }
        for (size_t i = 0U; i <= alen; i++) {
            combined[i] = arg[i];
        }
    } else {
        size_t wlen = shell_strlen(cwd);
        size_t alen = shell_strlen(arg);
        if (wlen + alen + 2U >= sizeof(combined)) {
            return false;
        }
        for (size_t i = 0U; i < wlen; i++) {
            combined[clen++] = cwd[i];
        }
        if (clen == 0U || combined[clen - 1U] != '/') {
            combined[clen++] = '/';
        }
        for (size_t i = 0U; i <= alen; i++) {
            combined[clen++] = arg[i];
        }
    }

    size_t comp_starts[32];
    size_t depth = 0U;
    size_t pos   = 0U;
    out[pos++]   = '/';

    const char *p = combined;
    while (*p != '\0') {
        while (*p == '/') {
            p++;
        }
        if (*p == '\0') {
            break;
        }
        const char *seg = p;
        size_t slen = 0U;
        while (p[slen] != '\0' && p[slen] != '/') {
            unsigned char c = (unsigned char)p[slen];
            if (c < 0x20U || c == 0x7FU) {
                return false;
            }
            slen++;
            if (slen >= OS_FS_NAME_MAX) {
                return false;
            }
        }
        p += slen;

        if (slen == 1U && seg[0] == '.') {
            continue;
        }
        if (slen == 2U && seg[0] == '.' && seg[1] == '.') {
            if (depth > 0U) {
                depth--;
                pos = comp_starts[depth];
                if (pos == 0U) {
                    out[pos++] = '/';
                }
            }
            continue;
        }
        if (depth >= 32U) {
            return false;
        }
        comp_starts[depth++] = (pos == 1U) ? 0U : pos;
        if (pos > 1U) {
            if (pos + 1U >= out_sz) {
                return false;
            }
            out[pos++] = '/';
        }
        if (pos + slen >= out_sz) {
            return false;
        }
        for (size_t i = 0U; i < slen; i++) {
            out[pos++] = seg[i];
        }
    }
    out[pos] = '\0';
    return true;
}
#endif /* MAGENTA_FS_ENABLED */
