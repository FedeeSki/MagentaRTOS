#include "shell_internal.h"

/* Line input: echo, Backspace, Ctrl+C, Ctrl+D and, with a workspace, history on the arrow keys */

#if defined(MAGENTA_FS_ENABLED)
static void history_push(os_shell_mem_t *mem, const char *line) {
    if (line[0] == '\0') {
        return;
    }
    uint8_t slot = mem->state.f.hist_write_idx % OS_SHELL_HIST_MAX;
    shell_strcpy(mem->state.f.history[slot], OS_SHELL_HIST_LINE, line);
    mem->state.f.hist_write_idx = (uint8_t)((slot + 1U) % OS_SHELL_HIST_MAX);
    if (mem->state.f.hist_count < OS_SHELL_HIST_MAX) {
        mem->state.f.hist_count++;
    }
}

/* Replace the typed text with history entry `pos` (0 = latest, -1 = empty line); returns its length */
static size_t history_show(shell_ctx_t *sh, size_t len, int32_t pos) {
    const char *text = "";
    if (pos >= 0) {
        uint32_t idx = (sh->mem->state.f.hist_write_idx + (2U * OS_SHELL_HIST_MAX) - 1U - (uint32_t)pos) %
                       OS_SHELL_HIST_MAX;
        text = sh->mem->state.f.history[idx];
    }
    while (len > 0U) {
        OS_SafePrintf("\b \b");
        len--;
    }
    shell_strcpy(sh->line, sh->line_cap, text);
    len = shell_strlen(sh->line);
    if (len > 0U) {
        (void)shell_write_all(sh->line, len);
    }
    return len;
}
#endif

static void print_prompt(const shell_ctx_t *sh) {
#if defined(MAGENTA_FS_ENABLED)
    if (sh->mem != NULL) {
        OS_SafePrintf("magenta:%s> ", sh->mem->state.f.cwd);
        return;
    }
#endif
    (void)sh;
    OS_SafePrintf("magenta> ");
}

/* Next byte of an escape sequence, or a negative value if none follows shortly */
static int32_t read_soon(void) {
    int32_t c = -1;
    for (int p = 0; p < 10 && c == -1; p++) {
        c = OS_ConsoleGetChar();
        if (c == -1) {
            OS_Delay(2U);
        }
    }
    return c;
}

void shell_line_init(shell_ctx_t *sh) {
    sh->line[0] = '\0';
#if defined(MAGENTA_FS_ENABLED)
    if (sh->mem != NULL) {
        sh->mem->state.f.hist_count     = 0U;
        sh->mem->state.f.hist_write_idx = 0U;
    }
#endif
}

shell_line_event_t shell_line_read(shell_ctx_t *sh, bool is_ssh) {
    size_t len = 0U;
#if defined(MAGENTA_FS_ENABLED)
    int32_t hist_pos = -1; /* -1 = fresh input */
#endif
    print_prompt(sh);
    for (;;) {
        int32_t c = OS_ConsoleGetChar();
        if (is_ssh && c == (int32_t)OS_ERR_DESTROYED) {
            return SHELL_LINE_CLOSED;
        }
        if (c < 0) {
            OS_Delay(10U);
        } else if (c == '\r' || c == '\n') {
            OS_SafePrintf("\r\n");
            sh->line[len] = '\0';
#if defined(MAGENTA_FS_ENABLED)
            if (sh->mem != NULL) {
                history_push(sh->mem, sh->line);
            }
#endif
            return SHELL_LINE_READY;
        } else if (c == 0x03) { /* Ctrl+C */
            OS_SafePrintf("^C\r\n");
            len = 0U;
#if defined(MAGENTA_FS_ENABLED)
            hist_pos = -1;
#endif
            print_prompt(sh);
        } else if (c == 0x04) { /* Ctrl+D or end of input: only a remote session can end */
            if (is_ssh) {
                OS_SafePrintf((len > 0U) ? "\r\n" : "logout\r\n");
                sh->line[len] = '\0';
                return SHELL_LINE_EOF;
            }
        } else if (c == 0x1B) {
            int32_t key = (read_soon() == '[') ? read_soon() : -1;
            (void)key;
#if defined(MAGENTA_FS_ENABLED)
            if (sh->mem != NULL && key == 'A' && sh->mem->state.f.hist_count > 0U) {
                if (hist_pos + 1 < (int32_t)sh->mem->state.f.hist_count) {
                    hist_pos++;
                }
                len = history_show(sh, len, hist_pos);
            } else if (sh->mem != NULL && key == 'B' && hist_pos >= 0) {
                hist_pos--;
                len = history_show(sh, len, hist_pos);
            }
#endif
        } else if (c == '\b' || c == 0x7F) {
            if (len > 0U) {
                len--;
                OS_SafePrintf("\b \b");
            }
        } else if (c >= 0x20 && c <= 0x7E && len + 1U < sh->line_cap) {
            char echo = (char)c;
            sh->line[len++] = echo;
            (void)OS_ConsoleWrite(&echo, 1U, 0U);
        }
    }
}
