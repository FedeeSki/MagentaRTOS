#include "os_nano.h"

#if defined(MAGENTA_FS_ENABLED)

#include "os_fmt.h"
#include <stddef.h>
#include <stdint.h>

/* Pure Flash-resident string/memory helpers (zero libc RAM calls in User Mode) */
static size_t nano_strlen(const char *s) {
    size_t n = 0U;
    while (s[n] != '\0') {
        n++;
    }
    return n;
}

static void nano_memmove(char *dst, const char *src, size_t n) {
    if (dst < src) {
        for (size_t i = 0U; i < n; i++) {
            dst[i] = src[i];
        }
    } else if (dst > src) {
        for (size_t i = n; i > 0U; i--) {
            dst[i - 1U] = src[i - 1U];
        }
    }
}

static void nano_memset(void *dst, uint8_t v, size_t n) {
    uint8_t *p = (uint8_t *)dst;
    for (size_t i = 0U; i < n; i++) {
        p[i] = v;
    }
}

static void nano_strcpy_cap(char *dst, size_t cap, const char *src) {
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

static uint32_t nano_fnv1a(const char *data, size_t len) {
    uint32_t h = 2166136261UL;
    for (size_t i = 0U; i < len; i++) {
        h ^= (uint8_t)data[i];
        h *= 16777619UL;
    }
    return (h == 0U) ? 1U : h; /* Reserve 0 for "never drawn" */
}

static os_status_t nano_write_str(const os_nano_io_t *io, const char *s) {
    return io->write_all(io->ctx, s, nano_strlen(s));
}

static void nano_clamp_term(uint16_t *cols, uint16_t *rows) {
    if (*cols < OS_NANO_MIN_COLS) *cols = OS_NANO_MIN_COLS;
    if (*cols > OS_NANO_MAX_COLS) *cols = OS_NANO_MAX_COLS;
    if (*rows < OS_NANO_MIN_ROWS) *rows = OS_NANO_MIN_ROWS;
    if (*rows > OS_NANO_MAX_ROWS) *rows = OS_NANO_MAX_ROWS;
}

#define NANO_TAB          4U
#define NANO_MAX_INDENT   64U
#define NANO_MAX_BRACES   32U
#define NANO_NO_GOAL      0xFFFFU
#define NANO_GUTTER_COLS  60U     /* Line numbers need at least this terminal width */
#define NANO_NOT_FOUND    0xFFFFFFFFUL
#define NANO_PASTE_IDLE   300U    /* 10 ms ticks before an unterminated paste is closed */
#define NANO_ESC_POLLS    10U     /* 5 ms polls that tell a lone ESC from a sequence */
#define NANO_SEQ_POLLS    200U    /* Same, once a sequence has certainly started (network stalls) */
#define NANO_SAVE_SUFFIX  ".save"

/* Decoded keys: values below 0x100 are plain input bytes */
enum {
    NK_NONE = 0x100, NK_ESC, NK_UP, NK_DOWN, NK_LEFT, NK_RIGHT, NK_WORD_LEFT, NK_WORD_RIGHT,
    NK_HOME, NK_END, NK_TOP, NK_BOTTOM, NK_PGUP, NK_PGDN, NK_DELETE, NK_SHIFT_TAB,
    NK_UNDO, NK_GOTO, NK_LINE_NUMBERS, NK_PASTE_BEGIN, NK_PASTE_END
};

/* Undo record kinds: consecutive edits of the same kind merge into one step */
enum { NU_OTHER = 0, NU_TYPE, NU_DELETE, NU_LINES /* ^U */ };
#define NANO_UNDO_TRAILER 9U      /* pos, inserted, deleted, cursor (u16 LE each), kind */

static bool nano_is_blank(char c) {
    return c == ' ' || c == '\t';
}

static bool nano_is_word(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
           c == '_' || ((uint8_t)c & 0x80U) != 0U;
}

static char nano_lower(char c) {
    return (c >= 'A' && c <= 'Z') ? (char)(c + ('a' - 'A')) : c;
}

/* ---- Text geometry: byte offsets <-> lines and screen columns ---- */

static uint32_t nano_line_begin(const os_nano_text_t *text, uint32_t pos) {
    while (pos > 0U && text->buf[pos - 1U] != '\n') {
        pos--;
    }
    return pos;
}

/* Offset of the '\n' (or len) that ends the line containing `pos` */
static uint32_t nano_line_end(const os_nano_text_t *text, uint32_t len, uint32_t pos) {
    while (pos < len && text->buf[pos] != '\n') {
        pos++;
    }
    return pos;
}

static uint16_t nano_line_of(const os_nano_text_t *text, uint32_t pos) {
    uint16_t ln = 0U;
    for (uint32_t i = 0U; i < pos; i++) {
        if (text->buf[i] == '\n') {
            ln++;
        }
    }
    return ln;
}

/* Start of 0-based line `target`, clamped to the last line */
static uint32_t nano_line_start(const os_nano_text_t *text, uint32_t len, uint16_t target) {
    uint32_t ls = 0U;
    while (target > 0U) {
        uint32_t le = nano_line_end(text, len, ls);
        if (le >= len) {
            break;
        }
        ls = le + 1U;
        target--;
    }
    return ls;
}

/* Bytes of the character at `p`: a well-formed UTF-8 sequence, otherwise one byte */
static uint32_t nano_char_len(const os_nano_text_t *text, uint32_t len, uint32_t p) {
    uint8_t  b = (uint8_t)text->buf[p];
    uint32_t n = (b >= 0xC2U && b <= 0xDFU) ? 2U : ((b & 0xF0U) == 0xE0U) ? 3U :
                 (b >= 0xF0U && b <= 0xF4U) ? 4U : 1U;
    if (p + n > len) {
        return 1U;
    }
    for (uint32_t i = 1U; i < n; i++) {
        if (((uint8_t)text->buf[p + i] & 0xC0U) != 0x80U) {
            return 1U;
        }
    }
    return n;
}

static uint32_t nano_prev_char(const os_nano_text_t *text, uint32_t len, uint32_t pos) {
    for (uint32_t n = 4U; n > 1U; n--) {
        if (pos >= n && nano_char_len(text, len, pos - n) == n) {
            return pos - n;
        }
    }
    return (pos > 0U) ? (pos - 1U) : 0U;
}

/* Only characters known to take exactly one terminal cell are sent as they are; others show as '.' */
static bool nano_is_displayable(const char *c, uint32_t n) {
    uint8_t a = (uint8_t)c[0];
    if (n == 1U) {
        return a >= 0x20U && a <= 0x7EU;
    }
    uint8_t b = (uint8_t)c[1];
    if (n == 2U) {
        return !(a == 0xC2U && b < 0xA0U) && a != 0xCCU && a != 0xCDU;
    }
    if (n == 3U && a == 0xE2U) {
        uint8_t d = (uint8_t)c[2];
        return (b == 0x80U) ? (d >= 0x90U && d <= 0xA7U) : (b >= 0x82U && b <= 0x95U);
    }
    return false;
}

static uint32_t nano_cell_width(char c, uint32_t vcol) {
    return (c == '\t') ? (NANO_TAB - (vcol % NANO_TAB)) : 1U;
}

static uint16_t nano_vcol(const os_nano_text_t *text, uint32_t len, uint32_t ls, uint32_t pos) {
    uint32_t v = 0U;
    for (uint32_t p = ls; p < pos; p += nano_char_len(text, len, p)) {
        v += nano_cell_width(text->buf[p], v);
    }
    return (uint16_t)v;
}

static uint32_t nano_pos_at_vcol(const os_nano_text_t *text, uint32_t len, uint32_t ls, uint32_t want) {
    uint32_t v = 0U;
    uint32_t p = ls;
    while (p < len && text->buf[p] != '\n') {
        v += nano_cell_width(text->buf[p], v);
        if (v > want) {
            break;
        }
        p += nano_char_len(text, len, p);
    }
    return p;
}

/* First non-blank byte of the line starting at `ls`, not beyond `limit` */
static uint32_t nano_skip_blanks(const os_nano_text_t *text, uint32_t ls, uint32_t limit) {
    while (ls < limit && nano_is_blank(text->buf[ls])) {
        ls++;
    }
    return ls;
}

static uint16_t nano_gutter(const os_nano_state_t *st, const os_nano_text_t *text) {
    if (!st->line_numbers || st->cols < NANO_GUTTER_COLS) {
        return 0U;
    }
    uint32_t lines = (uint32_t)nano_line_of(text, st->len) + 1U;
    return (lines > 999U) ? 5U : (lines > 99U) ? 4U : 3U;
}

/* ---- Rendering ---- */

static os_status_t nano_render(os_nano_state_t *st, const os_nano_text_t *text, const os_nano_io_t *io) {
    char seq[32];
    char rowbuf[(OS_NANO_MAX_COLS * 3U) + 16U];  /* Up to 3 bytes per cell plus gutter colours */
    os_status_t wst;

    uint16_t text_rows = (uint16_t)(st->rows - 3U);
    uint16_t gutter    = nano_gutter(st, text);
    uint16_t text_cols = (uint16_t)(st->cols - gutter);
    uint16_t cl        = nano_line_of(text, st->cursor);
    uint16_t cc        = nano_vcol(text, st->len, nano_line_begin(text, st->cursor), st->cursor);

    if (cl < st->row_off) {
        st->row_off = cl;
    } else if (cl >= (uint16_t)(st->row_off + text_rows)) {
        st->row_off = (uint16_t)(cl - text_rows + 1U);
    }
    if (cc < st->col_off) {
        st->col_off = cc;
    } else if (cc >= (uint16_t)(st->col_off + text_cols)) {
        st->col_off = (uint16_t)(cc - text_cols + 1U);
    }

    if ((wst = nano_write_str(io, "\x1b[?25l")) != OS_OK) { /* Hide cursor during redraw */
        return wst;
    }
    if (st->need_full_redraw) {
        /* ?2004h: the terminal brackets pasted text, so it is never re-indented */
        if ((wst = nano_write_str(io, "\x1b[?2004h\x1b[2J\x1b[H")) != OS_OK) {
            return wst;
        }
        nano_memset(st->prev_row_hash, 0, sizeof(st->prev_row_hash));
        st->prev_hdr_hash  = 0U;
        st->prev_stat_hash = 0U;
    }

    /* Row 1: Reverse-video header bar */
    size_t hlen = os_snprintf(rowbuf, OS_NANO_MAX_COLS, "  Magenta nano   %s%s",
                              st->path, st->dirty ? "  [Modified]" : "");
    while (hlen < st->cols) {
        rowbuf[hlen++] = ' ';
    }
    hlen = st->cols;
    uint32_t hhash = nano_fnv1a(rowbuf, hlen);
    if (hhash != st->prev_hdr_hash) {
        if ((wst = nano_write_str(io, "\x1b[1;1H\x1b[7m")) != OS_OK ||
            (wst = io->write_all(io->ctx, rowbuf, hlen)) != OS_OK ||
            (wst = nano_write_str(io, "\x1b[0m")) != OS_OK) {
            return wst;
        }
        st->prev_hdr_hash = hhash;
    }

    /* Rows 2 .. rows-2: Editable text area (selective dirty-row redraw; avoid ESC[K on full-width
     * rows so VT100/xterm pending-wrap never erases the last visible column!) */
    uint32_t ls   = nano_line_start(text, st->len, st->row_off);
    bool     more = true;
    for (uint16_t r = 0U; r < text_rows; r++) {
        size_t   n     = 0U;
        uint32_t cells = 0U;
        if (more) {
            if (gutter > 0U) {
                uint32_t num = (uint32_t)st->row_off + r + 1U;
                nano_strcpy_cap(rowbuf, sizeof(rowbuf), "\x1b[90m");
                n = 5U;
                for (uint32_t d = gutter - 1U; d > 0U; d--) {
                    rowbuf[n + d - 1U] = (num > 0U) ? (char)('0' + (num % 10U)) : ' ';
                    num /= 10U;
                }
                n += gutter - 1U;
                nano_strcpy_cap(&rowbuf[n], sizeof(rowbuf) - n, " \x1b[0m");
                n += 5U;
                cells = gutter;
            }
            uint32_t v     = 0U;
            uint32_t right = (uint32_t)st->col_off + text_cols;
            uint32_t p     = ls;
            while (p < st->len && text->buf[p] != '\n' && v < right) {
                uint32_t clen = nano_char_len(text, st->len, p);
                uint32_t w    = nano_cell_width(text->buf[p], v);
                if (text->buf[p] == '\t') {
                    for (uint32_t k = v; k < v + w && k < right; k++) {
                        if (k >= st->col_off) {
                            rowbuf[n++] = ' ';
                            cells++;
                        }
                    }
                } else if (v >= st->col_off) {
                    if (nano_is_displayable(&text->buf[p], clen)) {
                        for (uint32_t k = 0U; k < clen; k++) {
                            rowbuf[n++] = text->buf[p + k];
                        }
                    } else {
                        rowbuf[n++] = '.';
                    }
                    cells++;
                }
                v += w;
                p += clen;
            }
            ls   = nano_line_end(text, st->len, p);
            more = ls < st->len;
            ls++;
        }
        uint32_t rhash = nano_fnv1a(rowbuf, n);
        if (rhash != st->prev_row_hash[r]) {
            (void)os_snprintf(seq, sizeof(seq), "\x1b[%u;1H", (unsigned)(r + 2U));
            if ((wst = nano_write_str(io, seq)) != OS_OK ||
                (n > 0U && (wst = io->write_all(io->ctx, rowbuf, n)) != OS_OK) ||
                (cells < st->cols && (wst = nano_write_str(io, "\x1b[K")) != OS_OK)) {
                return wst;
            }
            st->prev_row_hash[r] = rhash;
        }
    }

    /* Row rows-1: message or prompt on the left, position always on the right when it fits */
    size_t slen = os_snprintf(rowbuf, OS_NANO_MAX_COLS, " %s", st->status);
    if (slen > (size_t)(st->cols - 1U)) {
        slen = (size_t)(st->cols - 1U);
    }
    uint16_t prompt_col = 1U;
    for (size_t k = 0U; k < slen; k++) {
        if (((uint8_t)rowbuf[k] & 0xC0U) != 0x80U) {
            prompt_col++;
        }
    }
    size_t plen = os_snprintf(seq, sizeof(seq), "Ln %u, Col %u  %lu/%u B", (unsigned)(cl + 1U),
                              (unsigned)(cc + 1U), (unsigned long)st->len, (unsigned)OS_NANO_MAX_FILE);
    if (slen + plen + 3U <= st->cols) {
        while (slen + plen + 1U < st->cols) {
            rowbuf[slen++] = ' ';
        }
        for (size_t k = 0U; k < plen; k++) {
            rowbuf[slen++] = seq[k];
        }
    }
    uint32_t shash = nano_fnv1a(rowbuf, slen);
    if (shash != st->prev_stat_hash) {
        (void)os_snprintf(seq, sizeof(seq), "\x1b[%u;1H", (unsigned)(st->rows - 1U));
        if ((wst = nano_write_str(io, seq)) != OS_OK ||
            (wst = io->write_all(io->ctx, rowbuf, slen)) != OS_OK ||
            (wst = nano_write_str(io, "\x1b[K")) != OS_OK) {
            return wst;
        }
        st->prev_stat_hash = shash;
    }

    /* Row rows: Shortcut footer (drawn on full redraw) */
    if (st->need_full_redraw) {
        size_t flen = os_snprintf(rowbuf, OS_NANO_MAX_COLS, "%s",
                                  "^G Help  ^S Save  ^X Exit  ^Z Undo  ^K Cut  ^U Paste  ^W Find  ^_ Line");
        while (flen < st->cols) {
            rowbuf[flen++] = ' ';
        }
        (void)os_snprintf(seq, sizeof(seq), "\x1b[%u;1H\x1b[7m", (unsigned)st->rows);
        if ((wst = nano_write_str(io, seq)) != OS_OK ||
            (wst = io->write_all(io->ctx, rowbuf, st->cols)) != OS_OK ||
            (wst = nano_write_str(io, "\x1b[0m")) != OS_OK) {
            return wst;
        }
        st->need_full_redraw = 0U;
    }

    /* Position cursor & show it */
    uint16_t scr_r = (uint16_t)((cl - st->row_off) + 2U);
    uint16_t scr_c = (uint16_t)((cc - st->col_off) + gutter + 1U);
    if (st->prompting) {
        scr_r = (uint16_t)(st->rows - 1U);
        scr_c = prompt_col;
    }
    (void)os_snprintf(seq, sizeof(seq), "\x1b[%u;%uH\x1b[?25h", (unsigned)scr_r, (unsigned)scr_c);
    return nano_write_str(io, seq);
}

/* Render, tolerating a stalled terminal: the text stays intact and a clean redraw is scheduled.
 * Returns false only when the console is gone. */
static bool nano_refresh(os_nano_state_t *st, const os_nano_text_t *text, const os_nano_io_t *io) {
    os_status_t rst = nano_render(st, text, io);
    if (rst != OS_OK) {
        st->need_full_redraw = 1U;
    }
    return rst != OS_ERR_DESTROYED;
}

static os_status_t nano_save_file(os_nano_state_t *st, const os_nano_text_t *text,
                                  const os_nano_io_t *io) {
    int32_t fd = io->fs_open(io->ctx, st->path,
                             OS_FS_O_WRONLY | OS_FS_O_CREAT | OS_FS_O_TRUNC);
    if (fd < 0) {
        (void)os_snprintf(st->status, sizeof(st->status),
                          "[ Error saving (open err=%d) ]", (int)fd);
        return (os_status_t)fd;
    }

    uint32_t off = 0U;
    os_status_t werr = OS_OK;
    while (off < st->len) {
        uint32_t chunk = st->len - off;
        if (chunk > OS_FS_MAX_RW_CHUNK) {
            chunk = OS_FS_MAX_RW_CHUNK;
        }
        int32_t n = io->fs_write(io->ctx, fd, &text->buf[off], chunk);
        if (n < 0) {
            werr = (os_status_t)n;
            break;
        }
        if (n == 0) {
            werr = OS_ERR_IO;
            break;
        }
        off += (uint32_t)n;
    }

    os_status_t cst = io->fs_close(io->ctx, fd);
    os_status_t final_err = (werr != OS_OK) ? werr : cst;
    if (final_err != OS_OK) {
        /* Preserve dirty buffer & stay open so user never loses edits */
        (void)os_snprintf(st->status, sizeof(st->status),
                          "[ Error saving (err=%d) - buffer kept ]", (int)final_err);
        return final_err;
    }

    st->dirty = 0U;
    (void)os_snprintf(st->status, sizeof(st->status),
                      "[ Wrote %lu bytes ]", (unsigned long)st->len);
    return OS_OK;
}

static int32_t nano_getc_wait(const os_nano_io_t *io, uint32_t max_polls) {
    for (uint32_t p = 0U; p < max_polls; p++) {
        int32_t c = io->getc(io->ctx);
        if (c != -1) {
            return c;
        }
        io->delay_ms(io->ctx, 5U);
    }
    return -1;
}

/* ---- Keyboard ---- */

/* Decode the rest of an escape sequence (the ESC byte has already been read) */
static int32_t nano_read_escape(const os_nano_io_t *io, bool pasting) {
    int32_t c = nano_getc_wait(io, pasting ? NANO_SEQ_POLLS : NANO_ESC_POLLS);
    if (c < 0) {
        return (c == (int32_t)OS_ERR_DESTROYED) ? c : NK_ESC;
    }
    if (c != '[' && c != 'O') { /* Alt + key */
        switch (c) {
            case 'u': case 'U': return NK_UNDO;
            case 'g': case 'G': return NK_GOTO;
            case 'n': case 'N': return NK_LINE_NUMBERS;
            default:            return NK_NONE;
        }
    }
    uint32_t arg[2] = { 0U, 0U };
    uint32_t idx = 0U;
    for (uint32_t i = 0U; i < 16U; i++) {
        c = nano_getc_wait(io, NANO_SEQ_POLLS);
        if (c < 0) {
            return (c == (int32_t)OS_ERR_DESTROYED) ? c : NK_NONE;
        }
        if (c >= '0' && c <= '9') {
            arg[idx] = ((arg[idx] * 10U) + (uint32_t)(c - '0')) % 10000U;
        } else if (c == ';') {
            idx = 1U;
        } else if (c >= 0x40 && c <= 0x7E) {
            break;
        }
    }
    bool jump = arg[1] == 3U || arg[1] == 5U; /* Alt or Ctrl held */
    switch (c) {
        case 'A': return NK_UP;
        case 'B': return NK_DOWN;
        case 'C': return jump ? NK_WORD_RIGHT : NK_RIGHT;
        case 'D': return jump ? NK_WORD_LEFT : NK_LEFT;
        case 'H': return jump ? NK_TOP : NK_HOME;
        case 'F': return jump ? NK_BOTTOM : NK_END;
        case 'Z': return NK_SHIFT_TAB;
        case '~': break;
        default:  return NK_NONE;
    }
    switch (arg[0]) {
        case 1U: case 7U: return NK_HOME;
        case 4U: case 8U: return NK_END;
        case 3U:          return NK_DELETE;
        case 5U:          return NK_PGUP;
        case 6U:          return NK_PGDN;
        case 200U:        return NK_PASTE_BEGIN;
        case 201U:        return NK_PASTE_END;
        default:          return NK_NONE;
    }
}

/* Block until a key arrives, following terminal resizes meanwhile */
static int32_t nano_wait_key(os_nano_state_t *st, const os_nano_text_t *text, const os_nano_io_t *io) {
    uint32_t idle = 0U;
    for (;;) {
        int32_t c = io->getc(io->ctx);
        if (c == (int32_t)OS_ERR_DESTROYED) {
            return c;
        }
        if (c >= 0) {
            return (c == 0x1B) ? nano_read_escape(io, st->pasting != 0U) : c;
        }
        io->delay_ms(io->ctx, 10U);
        idle++;
        if (st->pasting && idle >= NANO_PASTE_IDLE) {
            return NK_PASTE_END; /* End marker lost */
        }
        if ((idle & 0x0FU) == 0U) {
            uint16_t nc = 80U, nr = 24U;
            io->get_term_size(io->ctx, &nc, &nr);
            nano_clamp_term(&nc, &nr);
            if (nc != st->cols || nr != st->rows || st->need_full_redraw) {
                st->cols = nc;
                st->rows = nr;
                st->need_full_redraw = 1U;
                if (!nano_refresh(st, text, io)) {
                    return (int32_t)OS_ERR_DESTROYED;
                }
            }
        }
    }
}

/* One-line prompt on the status row. Returns 1 on Enter, 0 on cancel, OS_ERR_DESTROYED if gone */
static int32_t nano_prompt(os_nano_state_t *st, const os_nano_text_t *text, const os_nano_io_t *io,
                           const char *label, char *out, size_t cap) {
    size_t  n  = 0U;
    int32_t rc = -1;
    out[0] = '\0';
    st->prompting = 1U;
    while (rc == -1) {
        (void)os_snprintf(st->status, sizeof(st->status), "%s%s", label, out);
        int32_t c = nano_refresh(st, text, io) ? nano_wait_key(st, text, io) : (int32_t)OS_ERR_DESTROYED;
        if (c == (int32_t)OS_ERR_DESTROYED) {
            rc = c;
        } else if (c == '\r' || c == '\n') {
            rc = 1;
        } else if (c == NK_ESC || c == 0x03 || c == 0x18) {
            rc = 0;
        } else if ((c == '\b' || c == 0x7F) && n > 0U) {
            do {
                n--;
            } while (n > 0U && ((uint8_t)out[n] & 0xC0U) == 0x80U);
            out[n] = '\0';
        } else if (c >= 0x20 && c <= 0xFF && c != 0x7F && n + 1U < cap) {
            out[n++] = (char)c;
            out[n] = '\0';
        }
    }
    st->prompting = 0U;
    nano_strcpy_cap(st->status, sizeof(st->status), (rc == 0) ? "[ Cancelled ]" : "");
    return rc;
}

/* ---- Editing core: every change goes through nano_replace() and can be undone ---- */

static uint32_t nano_undo_get(const os_nano_state_t *st, uint32_t at) {
    return (uint32_t)(uint8_t)st->undo[at] | ((uint32_t)(uint8_t)st->undo[at + 1U] << 8);
}

static void nano_undo_put(os_nano_state_t *st, uint32_t at, uint32_t v) {
    st->undo[at]      = (char)(v & 0xFFU);
    st->undo[at + 1U] = (char)(v >> 8);
}

/* Drop the oldest records until `need` bytes are free. Records are [deleted bytes][trailer]. */
static bool nano_undo_reserve(os_nano_state_t *st, uint32_t need) {
    if (need > OS_NANO_UNDO_SIZE) {
        st->undo_len = 0U;
        return false;
    }
    uint32_t start = st->undo_len;
    while (start > 0U) {
        uint32_t rec = NANO_UNDO_TRAILER + nano_undo_get(st, start - 5U);
        if ((st->undo_len - start) + rec + need > OS_NANO_UNDO_SIZE) {
            break;
        }
        start -= rec;
    }
    nano_memmove(st->undo, &st->undo[start], (size_t)(st->undo_len - start));
    st->undo_len = (uint16_t)(st->undo_len - start);
    return true;
}

static void nano_undo_record(os_nano_state_t *st, const os_nano_text_t *text, uint32_t pos,
                             uint32_t del, const char *ins, uint32_t n, uint8_t kind) {
    if (st->undo_len > 0U && kind != NU_OTHER && (uint8_t)st->undo[st->undo_len - 1U] == kind) {
        uint32_t t    = st->undo_len - NANO_UNDO_TRAILER;
        uint32_t lpos = nano_undo_get(st, t);
        uint32_t lins = nano_undo_get(st, t + 2U);
        uint32_t ldel = nano_undo_get(st, t + 4U);
        if (kind == NU_TYPE && del == 0U && pos == lpos + lins) {
            /* One step per word while typing, one step for a whole paste */
            bool new_word = pos > 0U && text->buf[pos - 1U] == ' ' && ins[0] != ' ';
            if (st->pasting || (!new_word && ins[0] != '\n')) {
                nano_undo_put(st, t + 2U, lins + n);
                return;
            }
        } else if (kind == NU_DELETE && (pos + del == lpos || pos == lpos) &&
                   st->undo_len + del <= OS_NANO_UNDO_SIZE) {
            uint32_t data = t - ldel;
            uint32_t at   = (pos == lpos) ? t : data; /* Delete appends, Backspace prepends */
            nano_memmove(&st->undo[at + del], &st->undo[at], (size_t)(st->undo_len - at));
            nano_memmove(&st->undo[at], &text->buf[pos], del);
            t += del;
            nano_undo_put(st, t, pos);
            nano_undo_put(st, t + 4U, ldel + del);
            st->undo_len = (uint16_t)(st->undo_len + del);
            return;
        }
    }
    if (!nano_undo_reserve(st, del + NANO_UNDO_TRAILER)) {
        return;
    }
    nano_memmove(&st->undo[st->undo_len], &text->buf[pos], del);
    uint32_t t = st->undo_len + del;
    nano_undo_put(st, t, pos);
    nano_undo_put(st, t + 2U, n);
    nano_undo_put(st, t + 4U, del);
    nano_undo_put(st, t + 6U, st->cursor);
    st->undo[t + 8U] = (char)kind;
    st->undo_len = (uint16_t)(t + NANO_UNDO_TRAILER);
}

/* The clipboard occupies the unused end of the text buffer: len + 1 + clip_len <= 4096 */
static void nano_splice(os_nano_state_t *st, os_nano_text_t *text, uint32_t pos, uint32_t del,
                        const char *ins, uint32_t n) {
    uint32_t new_len = st->len - del + n;
    if (new_len + st->clip_len > OS_NANO_MAX_FILE) {
        st->clip_len = 0U; /* Text always wins over the clipboard */
        nano_strcpy_cap(st->status, sizeof(st->status), "[ File almost full: cut lines discarded ]");
    }
    nano_memmove(&text->buf[pos + n], &text->buf[pos + del], (size_t)(st->len - pos - del));
    nano_memmove(&text->buf[pos], ins, n);
    st->len = new_len;
    text->buf[new_len] = '\0';
    st->dirty = 1U;
}

/* Replace `del` bytes at `pos` with ins[0..n-1] and leave the cursor after them */
static bool nano_replace(os_nano_state_t *st, os_nano_text_t *text, uint32_t pos, uint32_t del,
                         const char *ins, uint32_t n, uint8_t kind) {
    if (st->len - del + n > OS_NANO_MAX_FILE) {
        nano_strcpy_cap(st->status, sizeof(st->status), "[ Buffer full (4095 B max) ]");
        return false;
    }
    nano_undo_record(st, text, pos, del, ins, n, kind);
    nano_splice(st, text, pos, del, ins, n);
    st->cursor = pos + n;
    return true;
}

static void nano_reverse(char *p, uint32_t n) {
    for (uint32_t i = 0U; i < n / 2U; i++) {
        char t = p[i];
        p[i] = p[n - 1U - i];
        p[n - 1U - i] = t;
    }
}

/* Move `n` bytes at `pos` to the clipboard. Rotating [lines][rest][free][clipboard] left by `n`
 * appends them in place, so the move always fits. */
static void nano_to_clipboard(os_nano_state_t *st, os_nano_text_t *text, uint32_t pos, uint32_t n, bool append) {
    uint32_t total = (uint32_t)sizeof(text->buf) - pos;
    nano_reverse(&text->buf[pos], n);
    nano_reverse(&text->buf[pos + n], total - n);
    nano_reverse(&text->buf[pos], total);
    st->clip_len = (uint16_t)(append ? (st->clip_len + n) : n);
    st->len -= n;
    text->buf[st->len] = '\0';
    st->dirty = 1U;
}

static void nano_undo(os_nano_state_t *st, os_nano_text_t *text) {
    if (st->undo_len == 0U) {
        nano_strcpy_cap(st->status, sizeof(st->status), "[ Nothing to undo ]");
        return;
    }
    uint32_t t    = st->undo_len - NANO_UNDO_TRAILER;
    uint32_t del  = nano_undo_get(st, t + 4U);
    uint32_t data = t - del;
    uint32_t pos  = nano_undo_get(st, t);
    uint32_t ins  = nano_undo_get(st, t + 2U);
    if (st->undo[t + 8U] == (char)NU_LINES && st->clip_len == 0U) {
        nano_to_clipboard(st, text, pos, ins, false); /* The only copy: give it back to ^U */
    } else {
        nano_splice(st, text, pos, ins, &st->undo[data], del);
    }
    st->cursor   = nano_undo_get(st, t + 6U);
    st->undo_len = (uint16_t)data;
    nano_strcpy_cap(st->status, sizeof(st->status), "[ Undone ]");
}

/* ---- Indentation ---- */

/* Innermost '{' still open before `upto` (strings, characters and comments are skipped) */
static uint32_t nano_open_brace(const os_nano_text_t *text, uint32_t upto) {
    uint16_t open[NANO_MAX_BRACES];
    uint32_t depth = 0U;
    char     mode  = 0; /* 0 code, '"' or '\'' literal, '/' line comment, '*' block comment */
    for (uint32_t i = 0U; i < upto; i++) {
        char c    = text->buf[i];
        char next = (i + 1U < upto) ? text->buf[i + 1U] : '\0';
        if (mode == '*') {
            if (c == '*' && next == '/') {
                mode = 0;
                i++;
            }
        } else if (c == '\n') {
            mode = 0;
        } else if (mode == '/') {
            continue;
        } else if (mode != 0) {
            if (c == '\\' && next != '\n') {
                i++;
            } else if (c == mode) {
                mode = 0;
            }
        } else if (c == '"' || c == '\'') {
            mode = c;
        } else if (c == '/' && (next == '/' || next == '*')) {
            mode = next;
            i++;
        } else if (c == '{') {
            if (depth < NANO_MAX_BRACES) {
                open[depth] = (uint16_t)i;
            }
            depth++;
        } else if (c == '}' && depth > 0U) {
            depth--;
        }
    }
    return (depth > 0U && depth <= NANO_MAX_BRACES) ? open[depth - 1U] : NANO_NOT_FOUND;
}

static bool nano_word_at(const os_nano_text_t *text, uint32_t p, uint32_t end, const char *w) {
    while (*w != '\0') {
        if (p >= end || text->buf[p] != *w) {
            return false;
        }
        p++;
        w++;
    }
    return p >= end || !nano_is_word(text->buf[p]);
}

/* True for "if (...)", "for (...)", "while (...)", "else", "do" lines still waiting for their body */
static bool nano_wants_body(const os_nano_text_t *text, uint32_t ls, uint32_t end) {
    uint32_t p = nano_skip_blanks(text, ls, end);
    while (end > p && nano_is_blank(text->buf[end - 1U])) {
        end--;
    }
    if (p < end && text->buf[p] == '}') {
        p = nano_skip_blanks(text, p + 1U, end);
    }
    if (p >= end) {
        return false;
    }
    if ((nano_word_at(text, p, end, "else") && end - p == 4U) ||
        (nano_word_at(text, p, end, "do") && end - p == 2U)) {
        return true;
    }
    return text->buf[end - 1U] == ')' &&
           (nano_word_at(text, p, end, "if") || nano_word_at(text, p, end, "for") ||
            nano_word_at(text, p, end, "while") || nano_word_at(text, p, end, "else"));
}

/* Outermost brace-less header whose single-statement body is the line at `ls`, or `ls` itself */
static uint32_t nano_body_owner(const os_nano_text_t *text, uint32_t ls) {
    uint32_t owner = ls;
    while (owner > 0U) {
        uint32_t end  = owner - 1U;
        uint32_t prev = nano_line_begin(text, end);
        if (!nano_wants_body(text, prev, end) ||
            nano_skip_blanks(text, prev, end) - prev >= nano_skip_blanks(text, owner, OS_NANO_MAX_FILE) - owner) {
            break;
        }
        owner = prev;
    }
    return owner;
}

/* Copy the leading blanks of the line at `ls` (up to `limit`) into out; returns the byte count */
static uint32_t nano_copy_indent(const os_nano_text_t *text, uint32_t ls, uint32_t limit, char *out) {
    uint32_t n = nano_skip_blanks(text, ls, limit) - ls;
    if (n > NANO_MAX_INDENT) {
        n = NANO_MAX_INDENT;
    }
    nano_memmove(out, &text->buf[ls], n);
    return n;
}

static void nano_enter(os_nano_state_t *st, os_nano_text_t *text) {
    char     ins[(2U * NANO_MAX_INDENT) + NANO_TAB + 2U];
    uint32_t cur = st->cursor;
    uint32_t ls  = nano_line_begin(text, cur);
    uint32_t n   = 1U;
    ins[0] = '\n';

    if (nano_skip_blanks(text, ls, cur) == cur) {
        /* Only blanks before the cursor: move them down and leave a truly empty line */
        n += nano_copy_indent(text, ls, cur, &ins[n]);
        (void)nano_replace(st, text, ls, cur - ls, ins, n, NU_OTHER);
        return;
    }

    /* Blanks around the split point are replaced by the new indentation */
    uint32_t from = cur;
    while (from > ls && nano_is_blank(text->buf[from - 1U])) {
        from--;
    }
    uint32_t to    = nano_skip_blanks(text, cur, st->len);
    uint32_t brace = nano_open_brace(text, from);
    bool     block = brace != NANO_NOT_FOUND && brace >= ls;
    bool     body  = !block && nano_wants_body(text, ls, from);
    uint32_t ref   = ls;
    if (!block && !body && text->buf[from - 1U] == ';') {
        ref = nano_body_owner(text, ls); /* The single statement of an if/for/while is complete */
    }
    uint32_t base = nano_copy_indent(text, ref, from, &ins[1]);
    n += base;
    if (block || body) {
        if (base > 0U && ins[n - 1U] == '\t') {
            ins[n++] = '\t';
        } else {
            for (uint32_t i = 0U; i < NANO_TAB; i++) {
                ins[n++] = ' ';
            }
        }
    }
    uint32_t cursor = from + n;
    if (block && to < st->len && text->buf[to] == '}') {
        ins[n++] = '\n'; /* Enter between braces opens the block */
        nano_memmove(&ins[n], &ins[1], base);
        n += base;
    }
    if (nano_replace(st, text, from, to - from, ins, n, NU_OTHER)) {
        st->cursor = cursor;
    }
}

/* A brace typed first on its line takes the indentation of the statement it belongs to */
static void nano_type_brace(os_nano_state_t *st, os_nano_text_t *text, char ch) {
    char     ins[NANO_MAX_INDENT + 1U];
    uint32_t cur = st->cursor;
    uint32_t ls  = nano_line_begin(text, cur);
    uint32_t ref = ls;
    if (nano_skip_blanks(text, ls, cur) == cur) {
        if (ch == '}') {
            uint32_t brace = nano_open_brace(text, ls);
            if (brace != NANO_NOT_FOUND) {
                ref = nano_line_begin(text, brace);
            }
        } else if (ls > 0U) {
            uint32_t prev = nano_line_begin(text, ls - 1U);
            if (nano_wants_body(text, prev, ls - 1U)) {
                ref = prev;
            }
        }
    }
    if (ref == ls) {
        (void)nano_replace(st, text, cur, 0U, &ch, 1U, NU_TYPE);
        return;
    }
    uint32_t n = nano_copy_indent(text, ref, st->len, ins);
    ins[n++] = ch;
    (void)nano_replace(st, text, ls, cur - ls, ins, n, NU_OTHER);
}

static void nano_tab(os_nano_state_t *st, os_nano_text_t *text) {
    uint32_t v = nano_vcol(text, st->len, nano_line_begin(text, st->cursor), st->cursor);
    (void)nano_replace(st, text, st->cursor, 0U, "    ", NANO_TAB - (v % NANO_TAB), NU_TYPE);
}

static void nano_unindent(os_nano_state_t *st, os_nano_text_t *text) {
    uint32_t cur = st->cursor;
    uint32_t ls  = nano_line_begin(text, cur);
    uint32_t n   = 0U;
    if (ls < st->len && text->buf[ls] == '\t') {
        n = 1U;
    } else {
        while (ls + n < st->len && text->buf[ls + n] == ' ') {
            n++;
        }
        n = (n == 0U) ? 0U : (((n - 1U) % NANO_TAB) + 1U);
    }
    if (n > 0U && nano_replace(st, text, ls, n, "", 0U, NU_OTHER)) {
        st->cursor = (cur > ls + n) ? (cur - n) : ls;
    }
}

static void nano_backspace(os_nano_state_t *st, os_nano_text_t *text) {
    uint32_t cur = st->cursor;
    if (cur == 0U) {
        return;
    }
    uint32_t from = nano_prev_char(text, st->len, cur);
    uint32_t ls   = nano_line_begin(text, cur);
    if (cur > ls && nano_skip_blanks(text, ls, cur) == cur && text->buf[from] == ' ') {
        /* Inside the indentation: back to the previous tab stop */
        uint32_t stop = ((uint32_t)nano_vcol(text, st->len, ls, cur) - 1U) % NANO_TAB;
        while (stop > 0U && from > ls && text->buf[from - 1U] == ' ') {
            from--;
            stop--;
        }
    }
    (void)nano_replace(st, text, from, cur - from, "", 0U, NU_DELETE);
}

/* ---- Lines, clipboard and search ---- */

/* Cut the current line; repeated cuts add up */
static void nano_cut_line(os_nano_state_t *st, os_nano_text_t *text, bool append) {
    uint32_t ls  = nano_line_begin(text, st->cursor);
    uint32_t end = nano_line_end(text, st->len, ls);
    if (end < st->len) {
        end++;
    }
    uint32_t n = end - ls;
    if (n == 0U) {
        nano_strcpy_cap(st->status, sizeof(st->status), "[ Nothing to cut ]");
        return;
    }
    nano_undo_record(st, text, ls, n, "", 0U, NU_OTHER);
    nano_to_clipboard(st, text, ls, n, append);
    st->cursor = ls;
    nano_strcpy_cap(st->status, sizeof(st->status),
                    (st->undo_len > 0U) ? "[ Cut line - ^U to paste ]"
                                        : "[ Cut line - too long to undo, ^U to paste ]");
}

/* Paste the cut lines above the current one */
static void nano_paste_lines(os_nano_state_t *st, os_nano_text_t *text) {
    uint32_t n = st->clip_len;
    if (n == 0U) {
        nano_strcpy_cap(st->status, sizeof(st->status), "[ Nothing to paste ]");
        return;
    }
    bool     eol  = text->buf[sizeof(text->buf) - 1U] == '\n';
    uint32_t full = n + (eol ? 0U : 1U); /* The last line of a file may lack its newline */
    uint32_t ls   = nano_line_begin(text, st->cursor);
    if (!eol && ls == st->len) {
        full = n;                        /* ...and needs none when it goes back to the end */
    }
    if (st->len + full > OS_NANO_MAX_FILE) {
        nano_strcpy_cap(st->status, sizeof(st->status), "[ Not enough room to paste ]");
        return;
    }
    nano_undo_record(st, text, ls, 0U, "", full, NU_LINES);
    if (st->len + full + n <= OS_NANO_MAX_FILE) {
        nano_splice(st, text, ls, 0U, &text->buf[sizeof(text->buf) - n], n);
    } else {
        /* No room for two copies: rotate the clipboard into place, which empties it */
        uint32_t total = (uint32_t)sizeof(text->buf) - ls;
        nano_reverse(&text->buf[ls], total);
        nano_reverse(&text->buf[ls], n);
        nano_reverse(&text->buf[ls + n], total - n);
        st->clip_len = 0U;
        st->len += n;
        text->buf[st->len] = '\0';
        st->dirty = 1U;
        nano_strcpy_cap(st->status, sizeof(st->status), "[ Pasted - clipboard is now empty ]");
    }
    if (full > n) {
        nano_splice(st, text, ls + n, 0U, "\n", 1U);
    }
    st->cursor = ls + full;
}

/* Move to a distant position, centring it when it is off screen */
static void nano_jump(os_nano_state_t *st, const os_nano_text_t *text, uint32_t pos) {
    uint16_t line = nano_line_of(text, pos);
    uint16_t rows = (uint16_t)(st->rows - 3U);
    st->cursor = pos;
    if (line < st->row_off || line >= (uint16_t)(st->row_off + rows)) {
        st->row_off = (line > rows / 2U) ? (uint16_t)(line - (rows / 2U)) : 0U;
    }
}

static bool nano_find(os_nano_state_t *st, const os_nano_text_t *text, const os_nano_io_t *io) {
    char what[OS_NANO_SEARCH_MAX];
    char label[OS_NANO_SEARCH_MAX + 12U];
    if (st->search[0] != '\0') {
        (void)os_snprintf(label, sizeof(label), "Find [%s]: ", st->search);
    } else {
        nano_strcpy_cap(label, sizeof(label), "Find: ");
    }
    int32_t rc = nano_prompt(st, text, io, label, what, sizeof(what));
    if (rc != 1) {
        return rc == 0;
    }
    if (what[0] != '\0') {
        nano_strcpy_cap(st->search, sizeof(st->search), what);
    }
    uint32_t n = (uint32_t)nano_strlen(st->search);
    if (n == 0U) {
        return true;
    }
    for (uint32_t step = 1U; step <= st->len + 1U; step++) {
        uint32_t at = (st->cursor + step) % (st->len + 1U);
        uint32_t k  = 0U;
        while (k < n && at + k < st->len && nano_lower(text->buf[at + k]) == nano_lower(st->search[k])) {
            k++;
        }
        if (k == n) {
            if (at <= st->cursor) {
                nano_strcpy_cap(st->status, sizeof(st->status), "[ Search wrapped ]");
            }
            nano_jump(st, text, at);
            return true;
        }
    }
    (void)os_snprintf(st->status, sizeof(st->status), "[ \"%s\" not found ]", st->search);
    return true;
}

static bool nano_goto_line(os_nano_state_t *st, const os_nano_text_t *text, const os_nano_io_t *io) {
    char    num[8];
    int32_t rc = nano_prompt(st, text, io, "Go to line: ", num, sizeof(num));
    if (rc != 1) {
        return rc == 0;
    }
    uint32_t line = 0U;
    for (uint32_t i = 0U; num[i] >= '0' && num[i] <= '9'; i++) {
        line = (line * 10U) + (uint32_t)(num[i] - '0');
    }
    if (line == 0U) {
        nano_strcpy_cap(st->status, sizeof(st->status), "[ Not a line number ]");
        return true;
    }
    if (line > OS_NANO_MAX_FILE + 1U) {
        line = OS_NANO_MAX_FILE + 1U;
    }
    nano_jump(st, text, nano_line_start(text, st->len, (uint16_t)(line - 1U)));
    return true;
}

static bool nano_help(os_nano_state_t *st, const os_nano_text_t *text, const os_nano_io_t *io) {
    if (st->rows < 21U || st->cols < 64U) {
        nano_strcpy_cap(st->status, sizeof(st->status), "^S Save ^X Exit ^Z Undo ^K/^U Cut/Paste");
        return true;
    }
    os_status_t wst = nano_write_str(io,
        "\x1b[2J\x1b[H\x1b[7m  Magenta nano - Help  \x1b[0m\r\n\r\n"
        "  ^S or ^O          Save\r\n"
        "  ^X                Exit (asks before losing changes)\r\n"
        "  ^Z or Alt+U       Undo\r\n"
        "  ^K                Cut line (repeat to cut several)\r\n"
        "  ^U                Paste the cut lines\r\n"
        "  ^W or ^F          Find (Enter alone repeats the last search)\r\n"
        "  ^_ or Alt+G       Go to line\r\n"
        "  Alt+N             Show or hide line numbers\r\n"
        "  ^L                Redraw the screen\r\n\r\n"
        "  Tab / Shift+Tab   Indent / unindent by 4 columns\r\n"
        "  Enter             Keeps the indentation, one level deeper after {\r\n"
        "  Ctrl+Left/Right   Previous / next word\r\n"
        "  Home / End        Line start (text, then column 1) / line end\r\n"
        "  Ctrl+Home/End     Start / end of file\r\n\r\n"
        "  Press any key to go back");
    st->need_full_redraw = 1U;
    return wst != OS_ERR_DESTROYED && nano_wait_key(st, text, io) != (int32_t)OS_ERR_DESTROYED;
}

/* ---- Main loop ---- */

static void nano_move_vertical(os_nano_state_t *st, const os_nano_text_t *text, bool down, uint16_t count) {
    uint32_t ls = nano_line_begin(text, st->cursor);
    if (st->goal_col == NANO_NO_GOAL) {
        st->goal_col = nano_vcol(text, st->len, ls, st->cursor);
    }
    uint16_t line   = nano_line_of(text, st->cursor);
    uint16_t target = down ? (uint16_t)(line + count) : (line > count) ? (uint16_t)(line - count) : 0U;
    st->cursor = nano_pos_at_vcol(text, st->len, nano_line_start(text, st->len, target), st->goal_col);
}

static void nano_move(os_nano_state_t *st, const os_nano_text_t *text, int32_t key) {
    uint32_t cur  = st->cursor;
    uint32_t ls   = nano_line_begin(text, cur);
    uint16_t page = (uint16_t)(st->rows - 4U); /* Keep one line of context */
    if (key != NK_UP && key != NK_DOWN && key != NK_PGUP && key != NK_PGDN) {
        st->goal_col = NANO_NO_GOAL;
    }
    switch (key) {
        case NK_UP:     nano_move_vertical(st, text, false, 1U); break;
        case NK_DOWN:   nano_move_vertical(st, text, true, 1U); break;
        case NK_PGUP:   nano_move_vertical(st, text, false, page); break;
        case NK_PGDN:   nano_move_vertical(st, text, true, page); break;
        case NK_TOP:    st->cursor = 0U; break;
        case NK_BOTTOM: st->cursor = st->len; break;
        case NK_END:    st->cursor = nano_line_end(text, st->len, cur); break;
        case NK_LEFT:   st->cursor = nano_prev_char(text, st->len, cur); break;
        case NK_RIGHT:
            if (cur < st->len) {
                st->cursor = cur + nano_char_len(text, st->len, cur);
            }
            break;
        case NK_HOME: { /* First the text, then column 1 */
            uint32_t first = nano_skip_blanks(text, ls, st->len);
            st->cursor = (cur == first) ? ls : first;
            break;
        }
        case NK_WORD_LEFT:
            while (cur > 0U && !nano_is_word(text->buf[cur - 1U])) cur--;
            while (cur > 0U && nano_is_word(text->buf[cur - 1U])) cur--;
            st->cursor = cur;
            break;
        case NK_WORD_RIGHT:
            while (cur < st->len && nano_is_word(text->buf[cur])) cur++;
            while (cur < st->len && !nano_is_word(text->buf[cur])) cur++;
            st->cursor = cur;
            break;
        default:
            break;
    }
}

/* Insert a printable character; UTF-8 sequences are collected and inserted whole */
static void nano_type(os_nano_state_t *st, os_nano_text_t *text, const os_nano_io_t *io, int32_t c) {
    char     seq[4];
    uint32_t n    = 1U;
    uint32_t want = (c >= 0xF0) ? 4U : (c >= 0xE0) ? 3U : (c >= 0xC2) ? 2U : 1U;
    seq[0] = (char)c;
    if (c > 0xF4 || (c >= 0x80 && want == 1U)) {
        return; /* Never starts a UTF-8 character */
    }
    while (n < want) {
        int32_t d = nano_getc_wait(io, NANO_SEQ_POLLS);
        if (d < 0x80 || d > 0xBF) {
            return; /* Broken sequence; a lost console is reported again by the next read */
        }
        seq[n++] = (char)d;
    }
    (void)nano_replace(st, text, st->cursor, 0U, seq, n, NU_TYPE);
}

/* Pasted text is inserted as it is: no automatic indentation and no commands */
static void nano_paste_input(os_nano_state_t *st, os_nano_text_t *text, const os_nano_io_t *io, int32_t c) {
    if (c == '\r' || c == '\n') {
        (void)nano_replace(st, text, st->cursor, 0U, "\n", 1U, NU_TYPE);
    } else if (c == '\t') {
        nano_tab(st, text);
    } else if (c >= 0x20 && c <= 0xFF && c != 0x7F) {
        nano_type(st, text, io, c);
    }
}

/* "<path>.save"; false when it would not fit */
static bool nano_rescue_path(char *out, size_t cap, const char *path) {
    size_t n = nano_strlen(path);
    if (n + sizeof(NANO_SAVE_SUFFIX) > cap) {
        return false;
    }
    nano_strcpy_cap(out, cap, path);
    nano_strcpy_cap(&out[n], cap - n, NANO_SAVE_SUFFIX);
    return true;
}

/* The console is gone (network drop, idle timeout): keep unsaved work in a separate file */
static void nano_rescue(os_nano_state_t *st, const os_nano_text_t *text, const os_nano_io_t *io) {
    if (!st->dirty || st->len == 0U) {
        return;
    }
    char alt[OS_FS_PATH_MAX];
    if (nano_rescue_path(alt, sizeof(alt), st->path)) {
        nano_strcpy_cap(st->path, sizeof(st->path), alt);
        if (nano_save_file(st, text, io) == OS_OK) {
            return;
        }
    }
    nano_strcpy_cap(st->path, sizeof(st->path), "/home/nano" NANO_SAVE_SUFFIX);
    (void)nano_save_file(st, text, io);
}

/* Ask about unsaved changes. Returns 1 to leave, 0 to stay, OS_ERR_DESTROYED if the console is gone */
static int32_t nano_confirm_exit(os_nano_state_t *st, const os_nano_text_t *text, const os_nano_io_t *io) {
    if (!st->dirty) {
        return 1;
    }
    nano_strcpy_cap(st->status, sizeof(st->status), "Save modified buffer? (Y)es / (N)o / (C)ancel");
    if (!nano_refresh(st, text, io)) {
        return (int32_t)OS_ERR_DESTROYED;
    }
    for (;;) {
        int32_t c = nano_wait_key(st, text, io);
        if (c == (int32_t)OS_ERR_DESTROYED) {
            return c;
        }
        if (c == 'Y' || c == 'y') {
            return (nano_save_file(st, text, io) == OS_OK) ? 1 : 0; /* On error stay open */
        }
        if (c == 'N' || c == 'n') {
            return 1;
        }
        if (c == 'C' || c == 'c' || c == NK_ESC || c == 0x03) {
            nano_strcpy_cap(st->status, sizeof(st->status), "[ Cancelled ]");
            return 0;
        }
    }
}

os_status_t OS_Nano_Run(os_nano_state_t *st, os_nano_text_t *text,
                        const os_nano_io_t *io, const char *abs_path) {
    if (st == NULL || text == NULL || io == NULL || abs_path == NULL ||
        io->getc == NULL || io->delay_ms == NULL || io->write_all == NULL ||
        io->get_term_size == NULL || io->fs_open == NULL || io->fs_read == NULL ||
        io->fs_write == NULL || io->fs_close == NULL || io->fs_stat == NULL) {
        return OS_ERR_PARAM;
    }

    nano_memset(st, 0, sizeof(*st));
    nano_strcpy_cap(st->path, sizeof(st->path), abs_path);
    st->line_numbers = 1U;
    st->goal_col     = NANO_NO_GOAL;
    text->buf[0] = '\0';

    /* Load existing file if present (reject directories or files > 4095 B without truncating) */
    os_fs_stat_t fst;
    os_status_t sst = io->fs_stat(io->ctx, abs_path, &fst);
    if (sst == OS_OK) {
        if (fst.type == OS_FS_TYPE_DIR) {
            return OS_ERR_IS_DIR;
        }
        if (fst.size > OS_NANO_MAX_FILE) {
            return OS_ERR_NO_SPACE;
        }
        int32_t fd = io->fs_open(io->ctx, abs_path, OS_FS_O_RDONLY);
        if (fd < 0) {
            return (os_status_t)fd;
        }
        uint32_t total = 0U;
        while (total < fst.size) {
            uint32_t want = fst.size - total;
            if (want > OS_FS_MAX_RW_CHUNK) {
                want = OS_FS_MAX_RW_CHUNK;
            }
            int32_t n = io->fs_read(io->ctx, fd, &text->buf[total], want);
            if (n < 0) {
                (void)io->fs_close(io->ctx, fd);
                return (os_status_t)n;
            }
            if (n == 0) {
                break;
            }
            total += (uint32_t)n;
        }
        (void)io->fs_close(io->ctx, fd);
        st->len = total;
        text->buf[st->len] = '\0';
        (void)os_snprintf(st->status, sizeof(st->status),
                          "[ Read %lu bytes ]", (unsigned long)st->len);
    } else if (sst == OS_ERR_NOT_FOUND) {
        nano_strcpy_cap(st->status, sizeof(st->status), "[ New File ]");
    } else {
        return sst;
    }

    char alt[OS_FS_PATH_MAX];
    if (nano_rescue_path(alt, sizeof(alt), abs_path) && io->fs_stat(io->ctx, alt, &fst) == OS_OK) {
        nano_strcpy_cap(st->status, sizeof(st->status), "[ Unsaved work found in <this file>.save ]");
    }

    uint16_t cols = 80U, rows = 24U;
    io->get_term_size(io->ctx, &cols, &rows);
    nano_clamp_term(&cols, &rows);
    st->cols             = cols;
    st->rows             = rows;
    st->need_full_redraw = 1U;

    bool alive   = nano_refresh(st, text, io);
    bool last_cr = false;
    while (alive) {
        int32_t c = nano_wait_key(st, text, io);
        if (c == (int32_t)OS_ERR_DESTROYED) {
            break;
        }
        bool crlf = last_cr && c == '\n'; /* CR LF counts as one Enter */
        last_cr = c == '\r';
        if (crlf) {
            continue;
        }
        if (st->pasting && c != NK_PASTE_END) {
            nano_paste_input(st, text, io, c);
            continue; /* The screen is refreshed once, at the end */
        }
        if (!st->pasting) {
            st->status[0] = '\0';
        }
        bool cutting = st->cutting != 0U;
        st->cutting  = 0U;
        if (c < NK_UP || c > NK_PGDN) {
            st->goal_col = NANO_NO_GOAL;
        }

        switch (c) {
            case 0x18: { /* Ctrl+X */
                int32_t rc = nano_confirm_exit(st, text, io);
                if (rc == 1) {
                    (void)nano_write_str(io, "\x1b[?2004l\x1b[2J\x1b[H\x1b[?25h");
                    return OS_OK;
                }
                alive = rc == 0;
                break;
            }
            case 0x13: /* Ctrl+S */
            case 0x0F: /* Ctrl+O */
                (void)nano_save_file(st, text, io);
                break;
            case 0x0B: /* Ctrl+K */
                nano_cut_line(st, text, cutting);
                st->cutting = 1U;
                break;
            case 0x15: /* Ctrl+U */
                nano_paste_lines(st, text);
                break;
            case 0x1A: /* Ctrl+Z */
            case NK_UNDO:
                nano_undo(st, text);
                break;
            case 0x17: /* Ctrl+W */
            case 0x06: /* Ctrl+F */
                alive = nano_find(st, text, io);
                break;
            case 0x1F: /* Ctrl+_ */
            case NK_GOTO:
                alive = nano_goto_line(st, text, io);
                break;
            case 0x07: /* Ctrl+G */
                alive = nano_help(st, text, io);
                break;
            case 0x0C: /* Ctrl+L */
                st->need_full_redraw = 1U;
                break;
            case NK_LINE_NUMBERS:
                st->line_numbers ^= 1U;
                break;
            case NK_PASTE_BEGIN:
                st->pasting = 1U;
                nano_undo_record(st, text, st->cursor, 0U, "", 0U, NU_OTHER); /* Own undo step */
                st->undo[st->undo_len - 1U] = (char)NU_TYPE;                  /* ...that grows */
                break;
            case NK_PASTE_END:
                st->pasting = 0U;
                break;
            case '\r':
            case '\n':
                nano_enter(st, text);
                break;
            case '\b':
            case 0x7F:
                nano_backspace(st, text);
                break;
            case NK_DELETE:
                if (st->cursor < st->len) {
                    (void)nano_replace(st, text, st->cursor, nano_char_len(text, st->len, st->cursor),
                                       "", 0U, NU_DELETE);
                }
                break;
            case '\t':
                nano_tab(st, text);
                break;
            case NK_SHIFT_TAB:
                nano_unindent(st, text);
                break;
            case '{':
            case '}':
                nano_type_brace(st, text, (char)c);
                break;
            default:
                if (c >= NK_UP && c <= NK_PGDN) {
                    nano_move(st, text, c);
                } else if (c >= 0x20 && c <= 0xFF) {
                    nano_type(st, text, io, c);
                }
                break;
        }
        alive = alive && nano_refresh(st, text, io);
    }
    nano_rescue(st, text, io);
    return OS_ERR_DESTROYED;
}

#endif /* MAGENTA_FS_ENABLED */
