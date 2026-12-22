#include "os_fmt.h"
#include <stdbool.h>

/*
 * 64-bit unsigned division by 32-bit divisor using pure bit-by-bit shift-subtract.
 * Resides entirely in Flash and never invokes libgcc __aeabi_uldivmod (in SRAM on RP2350).
 */
uint64_t os_u64_divmod(uint64_t dividend, uint32_t divisor, uint32_t *remainder_out) {
    if (divisor == 0U) {
        if (remainder_out != NULL) {
            *remainder_out = 0U;
        }
        return 0ULL;
    }

    uint64_t quotient = 0ULL;
    uint64_t rem = 0ULL;

    for (int bit = 63; bit >= 0; bit--) {
        rem = (rem << 1) | ((dividend >> (uint32_t)bit) & 1ULL);
        if (rem >= (uint64_t)divisor) {
            rem -= (uint64_t)divisor;
            quotient |= (1ULL << (uint32_t)bit);
        }
    }

    if (remainder_out != NULL) {
        *remainder_out = (uint32_t)rem;
    }
    return quotient;
}

typedef struct {
    char  *buf;
    size_t size;
    size_t pos;
} fmt_out_t;

static void fmt_putc(fmt_out_t *out, char c) {
    if (out->buf != NULL && out->size > 0U && out->pos + 1U < out->size) {
        out->buf[out->pos] = c;
    }
    out->pos++;
}

static size_t fmt_strlen(const char *s) {
    size_t n = 0U;
    while (s[n] != '\0') {
        n++;
    }
    return n;
}

static void fmt_emit_padded(fmt_out_t *out, const char *prefix, size_t prefix_len,
                            const char *digits, size_t digits_len,
                            uint32_t width, bool left_align, bool zero_pad) {
    size_t total_len = prefix_len + digits_len;
    size_t pad = (width > total_len) ? (size_t)(width - total_len) : 0U;

    if (!left_align && !zero_pad) {
        for (size_t i = 0U; i < pad; i++) {
            fmt_putc(out, ' ');
        }
    }
    for (size_t i = 0U; i < prefix_len; i++) {
        fmt_putc(out, prefix[i]);
    }
    if (!left_align && zero_pad) {
        for (size_t i = 0U; i < pad; i++) {
            fmt_putc(out, '0');
        }
    }
    for (size_t i = 0U; i < digits_len; i++) {
        fmt_putc(out, digits[i]);
    }
    if (left_align) {
        for (size_t i = 0U; i < pad; i++) {
            fmt_putc(out, ' ');
        }
    }
}

static void fmt_uint(fmt_out_t *out, uint64_t val, uint32_t base, bool upper,
                     const char *prefix, size_t prefix_len,
                     uint32_t width, bool left_align, bool zero_pad) {
    char rev[24];
    char num[24];
    size_t len = 0U;

    if (val == 0ULL) {
        rev[len++] = '0';
    } else if (base == 16U) {
        while (val != 0ULL && len < sizeof(rev)) {
            uint32_t d = (uint32_t)(val & 0xFULL);
            rev[len++] = (d < 10U) ? (char)('0' + d) : (char)((upper ? 'A' : 'a') + (d - 10U));
            val >>= 4;
        }
    } else {
        while (val != 0ULL && len < sizeof(rev)) {
            uint32_t rem = 0U;
            val = os_u64_divmod(val, 10U, &rem);
            rev[len++] = (char)('0' + rem);
        }
    }

    for (size_t i = 0U; i < len; i++) {
        num[i] = rev[len - 1U - i];
    }

    fmt_emit_padded(out, prefix, prefix_len, num, len, width, left_align, zero_pad);
}

size_t os_vsnprintf(char *buf, size_t size, const char *fmt, va_list ap) {
    fmt_out_t out;
    out.buf  = buf;
    out.size = size;
    out.pos  = 0U;

    if (fmt == NULL) {
        if (buf != NULL && size > 0U) {
            buf[0] = '\0';
        }
        return 0U;
    }

    while (*fmt != '\0') {
        if (*fmt != '%') {
            fmt_putc(&out, *fmt++);
            continue;
        }
        fmt++; /* skip '%' */
        if (*fmt == '\0') {
            break;
        }

        bool left_align = false;
        bool zero_pad   = false;
        while (*fmt == '-' || *fmt == '0') {
            if (*fmt == '-') left_align = true;
            if (*fmt == '0') zero_pad   = true;
            fmt++;
        }
        if (left_align) {
            zero_pad = false;
        }

        uint32_t width = 0U;
        while (*fmt >= '0' && *fmt <= '9') {
            uint32_t d = (uint32_t)(*fmt - '0');
            if (width < 1000U) {
                width = width * 10U + d;
            }
            fmt++;
        }

        uint8_t long_count = 0U;
        while (*fmt == 'l') {
            if (long_count < 2U) {
                long_count++;
            }
            fmt++;
        }

        char spec = *fmt;
        if (spec == '\0') {
            break;
        }
        fmt++;

        switch (spec) {
            case '%':
                fmt_putc(&out, '%');
                break;

            case 'c': {
                char ch = (char)va_arg(ap, int);
                fmt_emit_padded(&out, NULL, 0U, &ch, 1U, width, left_align, false);
                break;
            }

            case 's': {
                const char *s = va_arg(ap, const char *);
                if (s == NULL) {
                    s = "(null)";
                }
                fmt_emit_padded(&out, NULL, 0U, s, fmt_strlen(s), width, left_align, false);
                break;
            }

            case 'd':
            case 'i': {
                int64_t sv;
                if (long_count >= 2U) {
                    sv = va_arg(ap, long long);
                } else if (long_count == 1U) {
                    sv = va_arg(ap, long);
                } else {
                    sv = va_arg(ap, int);
                }
                /* Safe unsigned magnitude computation (avoids UB on INT64_MIN) */
                uint64_t mag;
                const char *sign = "";
                size_t sign_len = 0U;
                if (sv < 0) {
                    sign = "-";
                    sign_len = 1U;
                    mag = (uint64_t)(-(sv + 1)) + 1ULL;
                } else {
                    mag = (uint64_t)sv;
                }
                fmt_uint(&out, mag, 10U, false, sign, sign_len, width, left_align, zero_pad);
                break;
            }

            case 'u': {
                uint64_t uv;
                if (long_count >= 2U) {
                    uv = va_arg(ap, unsigned long long);
                } else if (long_count == 1U) {
                    uv = va_arg(ap, unsigned long);
                } else {
                    uv = va_arg(ap, unsigned int);
                }
                fmt_uint(&out, uv, 10U, false, NULL, 0U, width, left_align, zero_pad);
                break;
            }

            case 'x':
            case 'X': {
                uint64_t uv;
                if (long_count >= 2U) {
                    uv = va_arg(ap, unsigned long long);
                } else if (long_count == 1U) {
                    uv = va_arg(ap, unsigned long);
                } else {
                    uv = va_arg(ap, unsigned int);
                }
                fmt_uint(&out, uv, 16U, (spec == 'X'), NULL, 0U, width, left_align, zero_pad);
                break;
            }

            case 'p': {
                uintptr_t pv = (uintptr_t)va_arg(ap, void *);
                fmt_uint(&out, (uint64_t)pv, 16U, false, "0x", 2U, width, left_align, zero_pad);
                break;
            }

            default:
                fmt_putc(&out, '%');
                fmt_putc(&out, spec);
                break;
        }
    }

    if (buf != NULL && size > 0U) {
        size_t nul_pos = (out.pos < size - 1U) ? out.pos : (size - 1U);
        buf[nul_pos] = '\0';
    }
    return out.pos;
}

size_t os_snprintf(char *buf, size_t size, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    size_t n = os_vsnprintf(buf, size, fmt, ap);
    va_end(ap);
    return n;
}
