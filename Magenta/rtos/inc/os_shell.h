#ifndef OS_SHELL_H
#define OS_SHELL_H

#include "os_types.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#if defined(MAGENTA_FS_ENABLED)
#include "os_nano.h"

#define OS_SHELL_HIST_MAX  8U
#define OS_SHELL_LINE_MAX  128U
#define OS_SHELL_HIST_LINE OS_SHELL_LINE_MAX

/* Domain 0 (4096 B): Shell state (cwd, history, line, I/O scratch, nano metadata) */
typedef struct {
    char            cwd[OS_FS_PATH_MAX];
    char            history[OS_SHELL_HIST_MAX][OS_SHELL_HIST_LINE];
    uint8_t         hist_count;
    uint8_t         hist_write_idx;
    uint8_t         reserved[2];
    char            line[OS_SHELL_LINE_MAX];
    char            path_a[OS_FS_PATH_MAX];
    char            path_b[OS_FS_PATH_MAX];
    uint8_t         io_buf[OS_FS_MAX_RW_CHUNK];
    os_nano_state_t nano;
    os_userapp_job_t    app_job;
    os_userapp_status_t app;
} os_shell_state_fields_t;

typedef union {
    os_shell_state_fields_t f;
    uint8_t                 raw[4096];
} os_shell_state_t;

/* Combined 2 x 4096 B private MPU domain layout for a User-Mode Shell task:
 *   - state [offset    0, 4096 B] -> MPU REG 2 (USER_RW_DATA, private)
 *   - text  [offset 4096, 4096 B] -> MPU REG 3 (USER_RW_DATA, private)
 * No buffer passed to any SVC ever crosses the 4096-byte MPU boundary! */
typedef struct {
    os_shell_state_t state;
    os_nano_text_t   text;
} os_shell_mem_t;

_Static_assert(sizeof(os_shell_state_fields_t) <= 4096U,
               "os_shell_state_fields_t must fit inside one 4096-byte MPU region");
_Static_assert(sizeof(os_shell_state_t) == 4096U,
               "os_shell_state_t must be exactly 4096 bytes");
_Static_assert(offsetof(os_shell_mem_t, text) == 4096U,
               "os_shell_mem_t.text must start on 4096-byte MPU boundary");
_Static_assert(sizeof(os_shell_mem_t) == 8192U,
               "os_shell_mem_t must be exactly 8192 bytes (2 x 4 KB domains)");

/* POSIX-capable User-Mode Shell entry point receiving its 2x4 KB MPU workspace in R0 */
void OS_Shell_RunChannelWithMem(uintptr_t self_stack_base, uint8_t channel, os_shell_mem_t *mem);

/* Pure Flash-resident path resolver (exposed for host unit/fuzz tests) */
bool OS_Shell_ResolvePath(const char *cwd, const char *arg, char *out, size_t out_sz);
#endif /* MAGENTA_FS_ENABLED */

/*
 * MagentaRTOS Interactive User-Mode Shell (runs in Unprivileged Thread Mode).
 * Communicates exclusively via SVC syscalls (zero direct kernel RAM or MMIO access).
 */
void OS_Shell_Run(uintptr_t self_stack_base);

/*
 * Channel-aware User-Mode Shell entry point (L1/L4/legacy L3 without FS workspace).
 */
void OS_Shell_RunChannel(uintptr_t self_stack_base, uint8_t channel);

#endif /* OS_SHELL_H */
