#ifndef OS_FMT_H
#define OS_FMT_H

#include <stddef.h>
#include <stdint.h>
#include <stdarg.h>

/*
 * Pure stateless 64-bit / 32-bit unsigned division (shift-subtract in Flash).
 * Guarantees ZERO calls to libgcc __aeabi_uldivmod (which Pico SDK links in SRAM).
 */
uint64_t os_u64_divmod(uint64_t dividend, uint32_t divisor, uint32_t *remainder_out);

/*
 * Pure stateless micro-vsnprintf for User Mode (zero mutable static/global state,
 * zero libgcc 64-bit division calls).
 * Supported specifiers: %%, %c, %s, %d, %i, %u, %x, %X, %p, length l / ll,
 * flags '-' and '0', and decimal width.
 * Always NUL-terminates if size > 0; returns the number of characters that WOULD
 * have been written (excluding NUL), truncated to size - 1 in buf.
 */
size_t os_vsnprintf(char *buf, size_t size, const char *fmt, va_list ap);
size_t os_snprintf(char *buf, size_t size, const char *fmt, ...);

#endif /* OS_FMT_H */
