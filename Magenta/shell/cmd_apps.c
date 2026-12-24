#include "shell_internal.h"

#if defined(MAGENTA_FS_ENABLED)
#include "mcc.h"

/* Interactive programs: the nano editor and C programs run by the isolated UserApp task */

/* Resolve a mandatory file argument into path_a */
static bool take_file(shell_ctx_t *sh, const char *args) {
    char tok[OS_FS_PATH_MAX];
    (void)shell_next_token(args, tok, sizeof(tok));
    return tok[0] != '\0' && OS_Shell_ResolvePath(sh->mem->state.f.cwd, tok, sh->mem->state.f.path_a,
                                                  sizeof(sh->mem->state.f.path_a));
}

/* nano I/O callbacks: not static, so the post-build isolation check can start from them */
int32_t os_shell_nano_getc(void *ctx) {
    (void)ctx;
    return OS_ConsoleGetChar();
}

void os_shell_nano_delay(void *ctx, uint32_t ms) {
    (void)ctx;
    OS_Delay(ms);
}

os_status_t os_shell_nano_write_all(void *ctx, const char *buf, size_t len) {
    (void)ctx;
    return shell_write_all(buf, len);
}

void os_shell_nano_term_size(void *ctx, uint16_t *cols, uint16_t *rows) {
    (void)ctx;
    if (OS_ConsoleGetTermSize(cols, rows) != OS_OK) {
        *cols = 80U;
        *rows = 24U;
    }
}

int32_t os_shell_nano_fs_open(void *ctx, const char *path, uint32_t flags) {
    (void)ctx;
    return OS_FsOpen(path, flags);
}

int32_t os_shell_nano_fs_read(void *ctx, int32_t fd, void *buf, uint32_t len) {
    (void)ctx;
    return OS_FsRead(fd, buf, len);
}

int32_t os_shell_nano_fs_write(void *ctx, int32_t fd, const void *buf, uint32_t len) {
    (void)ctx;
    return OS_FsWrite(fd, buf, len);
}

os_status_t os_shell_nano_fs_close(void *ctx, int32_t fd) {
    (void)ctx;
    return OS_FsClose(fd);
}

os_status_t os_shell_nano_fs_stat(void *ctx, const char *path, os_fs_stat_t *out) {
    (void)ctx;
    return OS_FsStat(path, out);
}

SHELL_COMMAND(nano) {
    os_shell_mem_t *mem = sh->mem;
    if (!take_file(sh, args)) {
        return SHELL_RC_USAGE;
    }

    os_nano_io_t nio;
    nio.ctx           = NULL;
    nio.getc          = os_shell_nano_getc;
    nio.delay_ms      = os_shell_nano_delay;
    nio.write_all     = os_shell_nano_write_all;
    nio.get_term_size = os_shell_nano_term_size;
    nio.fs_open       = os_shell_nano_fs_open;
    nio.fs_read       = os_shell_nano_fs_read;
    nio.fs_write      = os_shell_nano_fs_write;
    nio.fs_close      = os_shell_nano_fs_close;
    nio.fs_stat       = os_shell_nano_fs_stat;

    os_status_t st = OS_Nano_Run(&mem->state.f.nano, &mem->text, &nio, mem->state.f.path_a);
    if (st == OS_ERR_DESTROYED) {
        return SHELL_RC_EXIT;
    }
    if (st != OS_OK) {
        OS_SafePrintf("nano: cannot edit '%s' (err=%d)\r\n", mem->state.f.path_a, (int)st);
        return 1;
    }
    return 0;
}

/* Report a finished UserApp job; returns the shell exit code */
static int32_t report_result(const os_userapp_status_t *st) {
    const os_userapp_result_t *r = &st->result;
    if (r->error == MCC_OK) {
        return (int32_t)((uint32_t)r->exit_code & 0xFFU);
    }
    if (r->error == MCC_ERR_STOPPED) {
        OS_SafePrintf("[stopped]\r\n");
        return 130;
    }
    if (r->error == OS_USERAPP_EXIT_FAULT) {
        OS_SafePrintf("%s: %s\r\n", st->path, r->err_msg);
        return 139;
    }
    if (r->err_line == 0U) {
        OS_SafePrintf("%s: %s\r\n", st->path, r->err_msg);
    } else if (r->error >= MCC_ERR_DIV_ZERO) {
        OS_SafePrintf("%s:%lu: runtime error: %s\r\n", st->path, (unsigned long)r->err_line, r->err_msg);
    } else {
        OS_SafePrintf("%s:%lu:%lu: error: %s\r\n", st->path, (unsigned long)r->err_line,
                      (unsigned long)r->err_col, r->err_msg);
    }
    return (r->error >= MCC_ERR_DIV_ZERO) ? 2 : 1;
}

/* Start a job on UserApp and, unless it is a background one, follow it until it ends */
static int32_t start_job(shell_ctx_t *sh, const char *name, const char *args, uint8_t mode) {
    os_shell_mem_t *mem = sh->mem;
    os_userapp_status_t *st = &mem->state.f.app;
    if (!take_file(sh, args)) {
        return SHELL_RC_USAGE;
    }
    shell_strcpy(mem->state.f.app_job.path, sizeof(mem->state.f.app_job.path), mem->state.f.path_a);
    mem->state.f.app_job.mode = mode;
    int32_t id = OS_UserAppStart(&mem->state.f.app_job);
    if (id == (int32_t)OS_ERR_DESTROYED) {
        OS_SafePrintf("%s: UserApp is quarantined after repeated faults (reboot to restore)\r\n", name);
        return 1;
    }
    if (id == (int32_t)OS_ERR_RESOURCE_BUSY) {
        OS_SafePrintf("%s: another job is running (see 'jobs', 'kill')\r\n", name);
        return 1;
    }
    if (id < 0) {
        OS_SafePrintf("%s: cannot start (err=%d)\r\n", name, (int)id);
        return 1;
    }
    if (mode == OS_USERAPP_MODE_RUN_BG) {
        OS_SafePrintf("[%d] started in background\r\n", (int)id);
        return 0;
    }

    for (;;) {
        int32_t c = OS_ConsoleGetChar();
        if (c == (int32_t)OS_ERR_DESTROYED) {
            (void)OS_UserAppStop();
            return SHELL_RC_EXIT;
        }
        if (c == 0x03) {
            (void)OS_UserAppStop();
        } else if (c >= 0) {
            (void)OS_UserAppPushKey((uint8_t)c);
        }
        if (OS_UserAppStatus(st) != OS_OK) {
            return 1;
        }
        if (st->run_count != (uint32_t)id) {
            OS_SafePrintf("%s: result lost (another job started)\r\n", name);
            return 1;
        }
        if (st->running == 0U) {
            break;
        }
        if (c < 0) {
            OS_Delay(10U);
        }
    }
    if (mode == OS_USERAPP_MODE_CHECK && st->result.error == MCC_OK) {
        OS_SafePrintf("%s: OK\r\n", st->path);
    }
    return report_result(st);
}

SHELL_COMMAND(check) {
    return start_job(sh, "check", args, OS_USERAPP_MODE_CHECK);
}

SHELL_COMMAND(run) {
    char opt[5];
    const char *rest = shell_next_token(args, opt, sizeof(opt));
    if (shell_streq(opt, "-bg")) {
        return start_job(sh, "run", shell_skip_blanks(rest), OS_USERAPP_MODE_RUN_BG);
    }
    return start_job(sh, "run", args, OS_USERAPP_MODE_RUN_FG);
}

SHELL_COMMAND(jobs) {
    (void)args;
    os_userapp_status_t *st = &sh->mem->state.f.app;
    os_status_t rc = OS_UserAppStatus(st);
    if (rc != OS_OK) {
        OS_SafePrintf("jobs: unavailable (err=%d)\r\n", (int)rc);
        return 1;
    }
    if (st->quarantined != 0U) {
        OS_SafePrintf("UserApp: QUARANTINED\r\n");
    }
    if (st->run_count == 0U) {
        OS_SafePrintf("No jobs.\r\n");
        return 0;
    }
    OS_SafePrintf("[%lu] %s %s %s\r\n", (unsigned long)st->run_count,
                  (st->running == 0U) ? "done" : (st->stop_req != 0U) ? "stopping" : "running",
                  (st->mode == OS_USERAPP_MODE_RUN_BG) ? "bg" :
                  (st->mode == OS_USERAPP_MODE_CHECK) ? "check" : "fg", st->path);
    if (st->running == 0U) {
        OS_SafePrintf("exit code: %d\r\n", (int)report_result(st));
    }
    if (st->last_log[0] != '\0') {
        OS_SafePrintf("--- last output ---\r\n");
        (void)shell_write_all(st->last_log, shell_strlen(st->last_log));
        OS_SafePrintf("\r\n");
    }
    return 0;
}

SHELL_COMMAND(kill) {
    (void)sh;
    (void)args;
    os_status_t st = OS_UserAppStop();
    if (st != OS_OK) {
        OS_SafePrintf((st == OS_ERR_NOT_FOUND) ? "kill: no running job\r\n" : "kill: denied\r\n");
        return 1;
    }
    OS_SafePrintf("Stop requested.\r\n");
    return 0;
}

#endif /* MAGENTA_FS_ENABLED */
