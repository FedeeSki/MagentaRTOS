#include "shell_internal.h"

#if defined(MAGENTA_FS_ENABLED)

/* File commands. Paths are resolved into the workspace (path_a, path_b), never onto the stack twice. */

/* Resolve the next argument against the current directory; prints the error itself */
static bool take_path(shell_ctx_t *sh, const char *cmd, const char **args, char *out) {
    char tok[OS_FS_PATH_MAX];
    *args = shell_skip_blanks(shell_next_token(*args, tok, sizeof(tok)));
    if (!OS_Shell_ResolvePath(sh->mem->state.f.cwd, tok, out, OS_FS_PATH_MAX)) {
        OS_SafePrintf("%s: invalid path\r\n", cmd);
        return false;
    }
    return true;
}

/* Commands made of one syscall on one path */
static int32_t run_on_path(shell_ctx_t *sh, const char *cmd, const char *args, os_status_t (*op)(const char *path)) {
    char *path = sh->mem->state.f.path_a;
    if (*args == '\0') {
        return SHELL_RC_USAGE;
    }
    if (!take_path(sh, cmd, &args, path)) {
        return 1;
    }
    os_status_t st = op(path);
    if (st != OS_OK) {
        OS_SafePrintf("%s: failed (err=%d)\r\n", cmd, (int)st);
        return 1;
    }
    return 0;
}

SHELL_COMMAND(mkdir) { return run_on_path(sh, "mkdir", args, OS_FsMkdir); }
SHELL_COMMAND(rmdir) { return run_on_path(sh, "rmdir", args, OS_FsRmdir); }
SHELL_COMMAND(rm)    { return run_on_path(sh, "rm", args, OS_FsUnlink); }

SHELL_COMMAND(pwd) {
    (void)args;
    OS_SafePrintf("%s\r\n", sh->mem->state.f.cwd);
    return 0;
}

SHELL_COMMAND(clear) {
    (void)sh;
    (void)args;
    (void)shell_write_all("\x1b[2J\x1b[H", 7U);
    return 0;
}

SHELL_COMMAND(ls) {
    os_shell_mem_t *mem = sh->mem;
    bool long_fmt = false;
    char tok[4];
    const char *rest = shell_next_token(args, tok, sizeof(tok));
    if (shell_streq(tok, "-l")) {
        long_fmt = true;
        args = shell_skip_blanks(rest);
    }
    if (*args == '\0') {
        args = ".";
    }
    if (!take_path(sh, "ls", &args, mem->state.f.path_a)) {
        return 1;
    }

    os_fs_stat_t st;
    os_status_t r = OS_FsStat(mem->state.f.path_a, &st);
    if (r != OS_OK) {
        OS_SafePrintf("ls: cannot access '%s' (err=%d)\r\n", mem->state.f.path_a, (int)r);
        return 1;
    }
    if (st.type == OS_FS_TYPE_FILE) {
        if (long_fmt) {
            OS_SafePrintf("- %6lu %6lus %s\r\n",
                          (unsigned long)st.size, (unsigned long)st.mtime_s, mem->state.f.path_a);
        } else {
            OS_SafePrintf("%s\r\n", mem->state.f.path_a);
        }
        return 0;
    }

    uint32_t idx = 0U;
    os_fs_dirent_t de;
    uint32_t count = 0U;
    while (OS_FsReaddir(mem->state.f.path_a, idx, &de) == OS_OK) {
        if (long_fmt) {
            OS_SafePrintf("%c %6lu %6lus %s%s\r\n",
                          (de.type == OS_FS_TYPE_DIR) ? 'd' : '-',
                          (unsigned long)de.size,
                          (unsigned long)de.mtime_s,
                          de.name,
                          (de.type == OS_FS_TYPE_DIR) ? "/" : "");
        } else {
            OS_SafePrintf("%s%s  ", de.name, (de.type == OS_FS_TYPE_DIR) ? "/" : "");
        }
        idx++;
        count++;
    }
    if (!long_fmt && count > 0U) {
        OS_SafePrintf("\r\n");
    }
    return 0;
}

SHELL_COMMAND(cd) {
    os_shell_mem_t *mem = sh->mem;
    if (*args == '\0') {
        args = "/home";
    }
    if (!take_path(sh, "cd", &args, mem->state.f.path_a)) {
        return 1;
    }
    os_fs_stat_t st;
    os_status_t r = OS_FsStat(mem->state.f.path_a, &st);
    if (r != OS_OK) {
        OS_SafePrintf("cd: '%s' not found (err=%d)\r\n", mem->state.f.path_a, (int)r);
        return 1;
    }
    if (st.type != OS_FS_TYPE_DIR) {
        OS_SafePrintf("cd: '%s' is not a directory\r\n", mem->state.f.path_a);
        return 1;
    }
    shell_strcpy(mem->state.f.cwd, sizeof(mem->state.f.cwd), mem->state.f.path_a);
    return 0;
}

SHELL_COMMAND(touch) {
    os_shell_mem_t *mem = sh->mem;
    if (*args == '\0') {
        return SHELL_RC_USAGE;
    }
    if (!take_path(sh, "touch", &args, mem->state.f.path_a)) {
        return 1;
    }
    os_fs_stat_t st;
    if (OS_FsStat(mem->state.f.path_a, &st) == OS_OK) {
        if (st.type == OS_FS_TYPE_DIR) {
            OS_SafePrintf("touch: '%s' is a directory\r\n", mem->state.f.path_a);
            return 1;
        }
        return 0; /* Existing file preserved without truncation */
    }
    int32_t fd = OS_FsOpen(mem->state.f.path_a, OS_FS_O_WRONLY | OS_FS_O_CREAT | OS_FS_O_TRUNC);
    if (fd < 0) {
        OS_SafePrintf("touch: failed (err=%d)\r\n", (int)fd);
        return 1;
    }
    os_status_t cst = OS_FsClose(fd);
    if (cst != OS_OK) {
        OS_SafePrintf("touch: commit failed (err=%d)\r\n", (int)cst);
        return 1;
    }
    return 0;
}

SHELL_COMMAND(cat) {
    os_shell_mem_t *mem = sh->mem;
    if (*args == '\0') {
        return SHELL_RC_USAGE;
    }
    if (!take_path(sh, "cat", &args, mem->state.f.path_a)) {
        return 1;
    }
    int32_t fd = OS_FsOpen(mem->state.f.path_a, OS_FS_O_RDONLY);
    if (fd < 0) {
        OS_SafePrintf("cat: cannot open '%s' (err=%d)\r\n", mem->state.f.path_a, (int)fd);
        return 1;
    }
    int32_t rc = 0;
    for (;;) {
        int32_t key = OS_ConsoleGetChar();
        if (key == 0x03) {
            OS_SafePrintf("^C\r\n");
            break;
        }
        if (key == (int32_t)OS_ERR_DESTROYED) {
            rc = SHELL_RC_EXIT;
            break;
        }
        int32_t n = OS_FsRead(fd, mem->state.f.io_buf, sizeof(mem->state.f.io_buf));
        if (n < 0) {
            OS_SafePrintf("\r\ncat: read error (err=%d)\r\n", (int)n);
            rc = 1;
            break;
        }
        if (n == 0) {
            break;
        }
        /* Batch contiguous runs between '\n' characters to minimize SVC count */
        int32_t pos = 0;
        while (pos < n) {
            int32_t seg = pos;
            while (seg < n && mem->state.f.io_buf[seg] != (uint8_t)'\n') {
                seg++;
            }
            if (seg > pos) {
                os_status_t wst = shell_write_all((const char *)&mem->state.f.io_buf[pos],
                                                          (size_t)(seg - pos));
                if (wst != OS_OK) {
                    rc = (wst == OS_ERR_DESTROYED) ? SHELL_RC_EXIT : 1;
                    break;
                }
            }
            if (seg < n && mem->state.f.io_buf[seg] == (uint8_t)'\n') {
                os_status_t wst = shell_write_all("\r\n", 2U);
                if (wst != OS_OK) {
                    rc = (wst == OS_ERR_DESTROYED) ? SHELL_RC_EXIT : 1;
                    break;
                }
                seg++;
            }
            pos = seg;
        }
        if (rc != 0) {
            break;
        }
    }
    (void)OS_FsClose(fd);
    return rc;
}

/* Two mandatory paths into path_a and path_b. Returns 0, or the value the command must return */
static int32_t take_two_paths(shell_ctx_t *sh, const char *cmd, const char *args) {
    if (*args == '\0') {
        return SHELL_RC_USAGE;
    }
    if (!take_path(sh, cmd, &args, sh->mem->state.f.path_a)) {
        return 1;
    }
    if (*args == '\0') {
        return SHELL_RC_USAGE;
    }
    return take_path(sh, cmd, &args, sh->mem->state.f.path_b) ? 0 : 1;
}

SHELL_COMMAND(mv) {
    int32_t rc = take_two_paths(sh, "mv", args);
    if (rc != 0) {
        return rc;
    }
    os_status_t st = OS_FsRename(sh->mem->state.f.path_a, sh->mem->state.f.path_b);
    if (st != OS_OK) {
        OS_SafePrintf("mv: failed (err=%d)\r\n", (int)st);
        return 1;
    }
    return 0;
}

SHELL_COMMAND(cp) {
    os_shell_mem_t *mem = sh->mem;
    int32_t rc = take_two_paths(sh, "cp", args);
    if (rc != 0) {
        return rc;
    }
    int32_t rfd = OS_FsOpen(mem->state.f.path_a, OS_FS_O_RDONLY);
    if (rfd < 0) {
        OS_SafePrintf("cp: open src failed (err=%d)\r\n", (int)rfd);
        return 1;
    }
    int32_t wfd = OS_FsOpen(mem->state.f.path_b, OS_FS_O_WRONLY | OS_FS_O_CREAT | OS_FS_O_TRUNC);
    if (wfd < 0) {
        (void)OS_FsClose(rfd);
        OS_SafePrintf("cp: open dst failed (err=%d)\r\n", (int)wfd);
        return 1;
    }
    for (;;) {
        int32_t n = OS_FsRead(rfd, mem->state.f.io_buf, sizeof(mem->state.f.io_buf));
        if (n < 0) {
            OS_SafePrintf("cp: read failed (err=%d)\r\n", (int)n);
            rc = 1;
            break;
        }
        if (n == 0) {
            break;
        }
        int32_t w = OS_FsWrite(wfd, mem->state.f.io_buf, (uint32_t)n);
        if (w != n) {
            OS_SafePrintf("cp: write failed (err=%d)\r\n", (int)w);
            rc = 1;
            break;
        }
    }
    (void)OS_FsClose(rfd);
    if (rc != 0) {
        /* Abort write transaction cleanly so any pre-existing dst file remains untouched! */
        (void)OS_FsAbort(wfd);
        return rc;
    }
    os_status_t cst = OS_FsClose(wfd);
    if (cst != OS_OK) {
        OS_SafePrintf("cp: close failed (err=%d)\r\n", (int)cst);
        rc = 1;
    }
    return rc;
}

SHELL_COMMAND(echo) {
    os_shell_mem_t *mem = sh->mem;
    const char *p = args;
    /* Scan for '>' or '>>' redirection outside quotes */
    const char *redir = NULL;
    bool append = false;
    bool in_q = false;
    for (const char *s = p; *s != '\0'; s++) {
        if (*s == '"') {
            in_q = !in_q;
        } else if (!in_q && *s == '>') {
            redir = s;
            append = (s[1] == '>');
            break;
        }
    }

    size_t text_len = (redir != NULL) ? (size_t)(redir - p) : shell_strlen(p);
    while (text_len > 0U && (p[text_len - 1U] == ' ' || p[text_len - 1U] == '\t')) {
        text_len--;
    }
    /* Strip matching outer double quotes if present */
    if (text_len >= 2U && p[0] == '"' && p[text_len - 1U] == '"') {
        p++;
        text_len -= 2U;
    }

    if (redir == NULL) {
        if (text_len > 0U) {
            (void)shell_write_all(p, text_len);
        }
        OS_SafePrintf("\r\n");
        return 0;
    }

    const char *dst = shell_skip_blanks(redir + (append ? 2 : 1));
    if (*dst == '\0') {
        return SHELL_RC_USAGE;
    }
    if (!take_path(sh, "echo", &dst, mem->state.f.path_a)) {
        return 1;
    }

    uint32_t oflags = OS_FS_O_WRONLY | OS_FS_O_CREAT | (append ? OS_FS_O_APPEND : OS_FS_O_TRUNC);
    int32_t fd = OS_FsOpen(mem->state.f.path_a, oflags);
    if (fd < 0) {
        OS_SafePrintf("echo: open failed (err=%d)\r\n", (int)fd);
        return 1;
    }
    /* Decode "\n" (newline) and "\\" (backslash), so \\n writes a C escape into a source file */
    size_t out_n = 0U;
    for (size_t i = 0U; i < text_len && out_n + 2U < sizeof(mem->state.f.io_buf); i++) {
        if (p[i] == '\\' && (i + 1U) < text_len && p[i + 1U] == 'n') {
            mem->state.f.io_buf[out_n++] = (uint8_t)'\n';
            i++;
        } else if (p[i] == '\\' && (i + 1U) < text_len && p[i + 1U] == '\\') {
            mem->state.f.io_buf[out_n++] = (uint8_t)'\\';
            i++;
        } else {
            mem->state.f.io_buf[out_n++] = (uint8_t)p[i];
        }
    }
    mem->state.f.io_buf[out_n++] = (uint8_t)'\n';

    int32_t wr = OS_FsWrite(fd, mem->state.f.io_buf, (uint32_t)out_n);
    os_status_t cst = (wr == (int32_t)out_n) ? OS_FsClose(fd) : OS_FsAbort(fd);
    if (wr != (int32_t)out_n || cst != OS_OK) {
        OS_SafePrintf("echo: write failed (wr=%d, cl=%d)\r\n", (int)wr, (int)cst);
        return 1;
    }
    return 0;
}

static const char *fs_state_name(uint8_t st) {
    switch (st) {
        case OS_FS_STATE_MOUNTED:  return "MOUNTED";
        case OS_FS_STATE_READONLY: return "READONLY";
        case OS_FS_STATE_CORRUPT:  return "CORRUPT";
        default:                   return "UNMOUNTED";
    }
}

SHELL_COMMAND(df) {
    (void)sh;
    (void)args;
    os_fs_info_t info;
    os_status_t st = OS_FsInfo(&info);
    if (st != OS_OK) {
        OS_SafePrintf("df: unavailable (err=%d)\r\n", (int)st);
        return 1;
    }
    OS_SafePrintf("MagentaFS : %s (seq=%lu, commits=%lu)\r\n",
                  fs_state_name(info.mount_state),
                  (unsigned long)info.seq, (unsigned long)info.commit_count);
    OS_SafePrintf("  Space   : %lu / %lu B used (%lu B free)\r\n",
                  (unsigned long)info.used_bytes,
                  (unsigned long)info.total_bytes,
                  (unsigned long)info.free_bytes);
    OS_SafePrintf("  Inodes  : %lu / %lu | bad_blks=%lu | corrupt_data=%lu\r\n",
                  (unsigned long)info.inodes_used, (unsigned long)info.inodes_total,
                  (unsigned long)info.bad_blocks, (unsigned long)info.corrupt_data_blocks);
    OS_SafePrintf("  Flash   : JEDEC=%02X%02X%02X erases=%lu erase_us=%lu..%lu svc_max=%lu us\r\n",
                  (unsigned)info.jedec_id[0], (unsigned)info.jedec_id[1], (unsigned)info.jedec_id[2],
                  (unsigned long)info.erase_ops,
                  (unsigned long)info.erase_us_min, (unsigned long)info.erase_us_max,
                  (unsigned long)info.svc_us_max);
    if (info.mount_state == OS_FS_STATE_CORRUPT) {
        OS_SafePrintf("  NOTE    : FS corrupt — run 'mkfs --force' to reformat.\r\n");
    }
    return 0;
}

SHELL_COMMAND(mkfs) {
    if (!shell_streq(args, "--force")) {
        return SHELL_RC_USAGE;
    }
    OS_SafePrintf("Formatting MagentaFS...\r\n");
    os_status_t st = OS_FsMkfs();
    if (st != OS_OK) {
        OS_SafePrintf("mkfs: failed (err=%d)\r\n", (int)st);
        return 1;
    }
    shell_strcpy(sh->mem->state.f.cwd, sizeof(sh->mem->state.f.cwd), "/home");
    OS_SafePrintf("MagentaFS formatted OK.\r\n");
    return 0;
}

#endif /* MAGENTA_FS_ENABLED */
