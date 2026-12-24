#include "os_userapp.h"

#if defined(MAGENTA_FS_ENABLED)

#include "magenta.h"

#define USERAPP_STALL_MAX_MS  6000U  /* Longer than the 5000 ms SSH network timeout */
#define USERAPP_USB_STALL_MS  500U

/* Non-static User-Mode I/O callbacks (verified transitively by check_elf_user_isolation.py) */
os_status_t os_userapp_io_write_all(void *ctx, const char *buf, size_t len) {
    (void)ctx;
    size_t off = 0U;
    uint32_t stall_ms = 0U;
    while (off < len) {
        uint32_t chunk = (len - off > OS_CONSOLE_MAX_WRITE) ? OS_CONSOLE_MAX_WRITE : (uint32_t)(len - off);
        int32_t w = OS_ConsoleWrite(&buf[off], chunk, 0U);
        if (w > 0) {
            off += (uint32_t)w;
            stall_ms = 0U;
            continue;
        }
        if (w < 0 && w != (int32_t)OS_ERR_RESOURCE_BUSY) {
            return (os_status_t)w;
        }
        if (OS_UserAppCheckStop() != 0) {
            return OS_ERR_DESTROYED; /* Ctrl+C must work even when the terminal is stalled */
        }
        if (stall_ms >= ((w == 0) ? USERAPP_USB_STALL_MS : USERAPP_STALL_MAX_MS)) {
            return OS_ERR_TIMEOUT;
        }
        OS_Delay(5U);
        stall_ms += 5U;
    }
    return OS_OK;
}

int32_t os_userapp_io_get_key(void *ctx) {
    (void)ctx;
    return OS_UserAppGetKey();
}

void os_userapp_io_delay(void *ctx, uint32_t ms) {
    (void)ctx;
    OS_Delay(ms);
}

uint32_t os_userapp_io_ticks(void *ctx) {
    (void)ctx;
    return (uint32_t)OS_GetTicks();
}

void os_userapp_io_yield(void *ctx) {
    (void)ctx;
    OS_Yield();
}

bool os_userapp_io_check_stop(void *ctx) {
    (void)ctx;
    return OS_UserAppCheckStop() != 0;
}

os_status_t os_userapp_io_gpio_set(void *ctx, uint32_t pin, uint32_t val) {
    (void)ctx;
    return OS_GpioSet(pin, val);
}

int32_t os_userapp_io_fs_open(void *ctx, const char *path, uint32_t flags) {
    (void)ctx;
    return OS_FsOpen(path, flags);
}

int32_t os_userapp_io_fs_read(void *ctx, int32_t fd, void *buf, uint32_t len) {
    (void)ctx;
    return OS_FsRead(fd, buf, len);
}

int32_t os_userapp_io_fs_write(void *ctx, int32_t fd, const void *buf, uint32_t len) {
    (void)ctx;
    return OS_FsWrite(fd, buf, len);
}

os_status_t os_userapp_io_fs_close(void *ctx, int32_t fd, bool abort) {
    (void)ctx;
    return abort ? OS_FsAbort(fd) : OS_FsClose(fd);
}

void OS_UserApp_RunJob(os_userapp_mem_t *mem, const os_userapp_job_t *job, os_userapp_result_t *res) {
    mcc_host_io_t io;
    io.ctx        = NULL;
    io.write_all  = os_userapp_io_write_all;
    io.get_key    = os_userapp_io_get_key;
    io.delay_ms   = os_userapp_io_delay;
    io.ticks      = os_userapp_io_ticks;
    io.yield      = os_userapp_io_yield;
    io.check_stop = os_userapp_io_check_stop;
    io.gpio_set   = os_userapp_io_gpio_set;
    io.fs_open    = os_userapp_io_fs_open;
    io.fs_read    = os_userapp_io_fs_read;
    io.fs_write   = os_userapp_io_fs_write;
    io.fs_close   = os_userapp_io_fs_close;

    res->exit_code = 0;
    res->err_line  = 0U;
    res->err_col   = 0U;

    int32_t n = MCC_Load(mem, &io, job->path);
    if (n < 0) {
        res->error = -n;
    } else {
        res->error = MCC_Compile(mem, (uint32_t)n);
        if (res->error == MCC_OK && job->mode != OS_USERAPP_MODE_CHECK) {
            res->error     = MCC_Run(mem, &io);
            res->exit_code = mem->vm.f.exit_code;
        }
        if (res->error != MCC_OK) {
            res->err_line = mem->vm.f.err_line;
            res->err_col  = mem->vm.f.err_col;
        }
    }
    (void)os_snprintf(res->err_msg, sizeof(res->err_msg), "%s", MCC_ErrorText(res->error));
}

void OS_UserApp_TaskLoop(os_userapp_mem_t *mem) {
    for (;;) {
        os_userapp_job_t job;
        if (OS_UserAppPollJob(&job) != OS_OK) {
            OS_Delay(20U);
            continue;
        }
        os_userapp_result_t res;
        OS_UserApp_RunJob(mem, &job, &res);
        (void)OS_UserAppFinish(&res);
    }
}

#endif /* MAGENTA_FS_ENABLED */
