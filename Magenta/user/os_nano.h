#ifndef OS_NANO_H
#define OS_NANO_H

#include "os_types.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#if defined(MAGENTA_FS_ENABLED)

#define OS_NANO_MAX_FILE       4095U  /* Max editable bytes inside dedicated 4 KB MPU domain */
#define OS_NANO_MAX_ROWS       60U
#define OS_NANO_MIN_COLS       40U
#define OS_NANO_MAX_COLS       200U
#define OS_NANO_MIN_ROWS       10U
#define OS_NANO_UNDO_SIZE      840U   /* Undo journal; the oldest steps are dropped first */
#define OS_NANO_SEARCH_MAX     32U

/* Dedicated 4096-byte MPU domain holding the text buffer (never crosses MPU region boundary) */
typedef struct {
    char buf[4096];
} os_nano_text_t;

_Static_assert(sizeof(os_nano_text_t) == 4096U, "os_nano_text_t must be exactly 4096 bytes");

/* Compact editor metadata living in the shell's first 4 KB MPU domain */
typedef struct {
    uint32_t len;
    uint32_t cursor;
    uint16_t cols;
    uint16_t rows;
    uint16_t row_off;
    uint16_t col_off;
    uint8_t  dirty;
    uint8_t  need_full_redraw;
    uint8_t  line_numbers;
    uint8_t  pasting;            /* Inside a bracketed paste */
    uint8_t  prompting;          /* Cursor belongs to the status row */
    uint8_t  cutting;            /* Last key was a line cut: the next one adds to the clipboard */
    uint16_t goal_col;           /* Column kept while moving up and down */
    uint16_t clip_len;           /* Clipboard bytes at the end of os_nano_text_t.buf */
    uint16_t undo_len;
    char     path[OS_FS_PATH_MAX];
    char     status[80];
    uint32_t prev_row_hash[OS_NANO_MAX_ROWS];
    uint32_t prev_hdr_hash;
    uint32_t prev_stat_hash;
    char     search[OS_NANO_SEARCH_MAX];
    char     undo[OS_NANO_UNDO_SIZE];
} os_nano_state_t;

/* Abstract User-Mode I/O table (allows 100% deterministic host testing & RP2350 SVC execution) */
typedef struct {
    void        *ctx;
    int32_t     (*getc)(void *ctx);
    void        (*delay_ms)(void *ctx, uint32_t ms);
    os_status_t (*write_all)(void *ctx, const char *buf, size_t len);
    void        (*get_term_size)(void *ctx, uint16_t *cols, uint16_t *rows);
    int32_t     (*fs_open)(void *ctx, const char *path, uint32_t flags);
    int32_t     (*fs_read)(void *ctx, int32_t fd, void *buf, uint32_t len);
    int32_t     (*fs_write)(void *ctx, int32_t fd, const void *buf, uint32_t len);
    os_status_t (*fs_close)(void *ctx, int32_t fd);
    os_status_t (*fs_stat)(void *ctx, const char *path, os_fs_stat_t *out);
} os_nano_io_t;

/* Run interactive ANSI/VT100 nano editor in 100% Unprivileged User Mode.
 * Returns OS_OK on clean exit, OS_ERR_DESTROYED on console disconnect, or negative FS error
 * if file could not be opened (e.g., OS_ERR_IS_DIR, OS_ERR_NO_SPACE if > 4095 B). */
os_status_t OS_Nano_Run(os_nano_state_t *st, os_nano_text_t *text,
                        const os_nano_io_t *io, const char *abs_path);

#endif /* MAGENTA_FS_ENABLED */
#endif /* OS_NANO_H */
