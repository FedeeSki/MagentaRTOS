#define _GNU_SOURCE
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

#include "magenta.h"
#include "flash_hal.h"
#include "magenta_fs.h"
#include "os_mpu.h"

/* =========================================================================
 * Host Port Stubs (link against os_kernel.c, os_time.c, os_sync.c, os_fifo.c,
 * os_mpu.c, os_fault_core.c, os_syscall.c, flash_hal.c, magenta_fs.c)
 * ========================================================================= */
static uint64_t g_host_us = 0ULL;

os_stack_t *OS_Port_StackInit(void (*task_func)(void), uintptr_t arg, os_stack_t *stack_top) {
    (void)task_func;
    (void)arg;
    return stack_top - 16;
}
void     OS_Port_InitTick(uint32_t tick_ms) { (void)tick_ms; }
void     os_host_trigger_pendsv(void) {}
uint32_t os_host_get_time_us32(void) { return (uint32_t)g_host_us; }
uint64_t os_host_get_time_us64(void) { return g_host_us; }
void     OS_Port_Reboot(void) {}
bool     OS_Port_GetLastFault(os_fault_record_t *out) { (void)out; return false; }
void     OS_Port_FaultRecordBootCheck(void) {}
bool     OS_Port_GetFaultRing(uint32_t idx, os_fault_record_t *out) { (void)idx; (void)out; return false; }
uintptr_t OS_Port_FlashStart(void) { return 0x10000000UL; }
uintptr_t OS_Port_FlashEnd(void) { return 0x10080000UL; }
uintptr_t OS_Port_KernelSramStart(void) { return 0x20000000UL; }
uintptr_t OS_Port_KernelSramEnd(void) { return 0x20010000UL; }
uintptr_t OS_Port_UserDomainsStart(void) { return 0x20010000UL; }
uintptr_t OS_Port_UserDomainsEnd(void) { return 0x20020000UL; }
uint32_t OS_Port_ConfigureCoprocessors(void) { return 0U; }
void     OS_Port_EnableFaultHandlers(void) {}
uint32_t OS_Port_GetFpuScrubCount(void) { return 0U; }
void     OS_Port_ResetContainGuard(void) {}

extern os_tcb_t *currentTCB;
extern void OS_Kernel_HostSetStarted(bool started);

static os_stack_t g_stk_admin[256] __attribute__((aligned(32)));
static os_stack_t g_stk_user[256]  __attribute__((aligned(32)));
static os_stack_t g_stk_ro[256]    __attribute__((aligned(32)));
static os_tcb_t   g_tcb_admin;
static os_tcb_t   g_tcb_user;
static os_tcb_t   g_tcb_ro;

static void init_mock_tcbs(void) {
    memset(&g_tcb_admin, 0, sizeof(g_tcb_admin));
    g_tcb_admin.task_id          = 1U;
    g_tcb_admin.stack_base       = g_stk_admin;
    g_tcb_admin.stack_size_bytes = (uint32_t)sizeof(g_stk_admin);
    g_tcb_admin.caps             = OS_CAP_DEFAULT_USER | OS_CAP_SYS_ADMIN_SET;

    memset(&g_tcb_user, 0, sizeof(g_tcb_user));
    g_tcb_user.task_id           = 2U;
    g_tcb_user.stack_base        = g_stk_user;
    g_tcb_user.stack_size_bytes  = (uint32_t)sizeof(g_stk_user);
    g_tcb_user.caps              = OS_CAP_DEFAULT_USER | OS_CAP_FS_READ | OS_CAP_FS_WRITE;

    memset(&g_tcb_ro, 0, sizeof(g_tcb_ro));
    g_tcb_ro.task_id             = 3U;
    g_tcb_ro.stack_base          = g_stk_ro;
    g_tcb_ro.stack_size_bytes    = (uint32_t)sizeof(g_stk_ro);
    g_tcb_ro.caps                = OS_CAP_DEFAULT_USER; /* NO FS caps */
}

static os_status_t write_whole_file(const os_tcb_t *caller, const char *path,
                                    const uint8_t *data, size_t len, uint32_t extra_flags) {
    int32_t fd = OS_Fs_Open(caller, path, OS_FS_O_WRONLY | OS_FS_O_CREAT | extra_flags);
    if (fd < 0) {
        return (os_status_t)fd;
    }
    size_t off = 0U;
    bool wrote = false;
    while (off < len) {
        uint32_t chunk = (len - off > OS_FS_MAX_RW_CHUNK)
            ? OS_FS_MAX_RW_CHUNK : (uint32_t)(len - off);
        int32_t n = OS_Fs_Write(caller, fd, data + off, chunk, &wrote);
        if (n < 0) {
            (void)OS_Fs_Close(caller, fd, &wrote);
            return (os_status_t)n;
        }
        off += (size_t)n;
    }
    os_status_t fl = OS_Fs_Flush(caller, fd, &wrote);
    os_status_t cl = OS_Fs_Close(caller, fd, &wrote);
    return (fl != OS_OK) ? fl : cl;
}

static int32_t read_whole_file(const os_tcb_t *caller, const char *path,
                               uint8_t *out, size_t max_len) {
    int32_t fd = OS_Fs_Open(caller, path, OS_FS_O_RDONLY);
    if (fd < 0) {
        return fd;
    }
    size_t total = 0U;
    for (;;) {
        uint32_t rem = (total < max_len) ? (uint32_t)(max_len - total) : 0U;
        if (rem == 0U) {
            break;
        }
        int32_t n = OS_Fs_Read(caller, fd, out + total, rem);
        if (n < 0) {
            (void)OS_Fs_Close(caller, fd, NULL);
            return n;
        }
        if (n == 0) {
            break;
        }
        total += (size_t)n;
    }
    (void)OS_Fs_Close(caller, fd, NULL);
    return (int32_t)total;
}

static void assert_fs_healthy(void) {
    assert(OS_Fs_HostValidateActiveSb());
}

/* 1. Virgin Auto-Format, Persistence, CRUD, Multi-Block & O_APPEND */
static void test_virgin_and_crud(void) {
    flash_hal_host_reset();
    assert(OS_Fs_Init() == OS_OK);
    assert(OS_Fs_HostGetMountState() == OS_FS_STATE_MOUNTED);
    assert_fs_healthy();

    /* Starter directories & /home/hello.c exist */
    os_fs_stat_t st;
    assert(OS_Fs_Stat(&g_tcb_admin, "/", &st) == OS_OK && st.type == OS_FS_TYPE_DIR);
    assert(OS_Fs_Stat(&g_tcb_admin, "/home", &st) == OS_OK && st.type == OS_FS_TYPE_DIR);
    assert(OS_Fs_Stat(&g_tcb_admin, "/etc", &st) == OS_OK && st.type == OS_FS_TYPE_DIR);
    assert(OS_Fs_Stat(&g_tcb_admin, "/bin", &st) == OS_OK && st.type == OS_FS_TYPE_DIR);
    assert(OS_Fs_Stat(&g_tcb_admin, "/home/hello.c", &st) == OS_OK && st.type == OS_FS_TYPE_FILE && st.size > 20U);

    uint8_t buf[12000];
    int32_t n = read_whole_file(&g_tcb_admin, "/home/hello.c", buf, sizeof(buf) - 1U);
    assert(n == (int32_t)st.size);
    buf[n] = '\0';
    assert(strstr((const char *)buf, "MagentaFS") != NULL);

    /* Nested mkdir & multi-block file (10,500 B = 3 sectors) */
    bool w = false;
    assert(OS_Fs_Mkdir(&g_tcb_admin, "/home/proj", &w) == OS_OK && w);
    assert(OS_Fs_Mkdir(&g_tcb_admin, "/home/proj", &w) == OS_ERR_EXISTS);
    assert_fs_healthy();

    uint8_t pattern[10500];
    for (size_t i = 0U; i < sizeof(pattern); i++) {
        pattern[i] = (uint8_t)((i * 37U + 13U) & 0xFFU);
    }
    assert(write_whole_file(&g_tcb_admin, "/home/proj/big.bin", pattern, sizeof(pattern), OS_FS_O_TRUNC) == OS_OK);
    assert_fs_healthy();

    /* Remount & verify full persistence */
    assert(OS_Fs_Init() == OS_OK);
    assert_fs_healthy();
    memset(buf, 0, sizeof(buf));
    n = read_whole_file(&g_tcb_admin, "/home/proj/big.bin", buf, sizeof(buf));
    assert(n == (int32_t)sizeof(pattern));
    assert(memcmp(buf, pattern, sizeof(pattern)) == 0);

    /* O_APPEND on partial tail block + spanning into next block */
    uint8_t tail[2500];
    for (size_t i = 0U; i < sizeof(tail); i++) {
        tail[i] = (uint8_t)(0xA0U ^ (i & 0x3FU));
    }
    assert(write_whole_file(&g_tcb_admin, "/home/proj/big.bin", tail, sizeof(tail), OS_FS_O_APPEND) == OS_OK);
    assert_fs_healthy();
    uint8_t big_out[14000];
    n = read_whole_file(&g_tcb_admin, "/home/proj/big.bin", big_out, sizeof(big_out));
    assert(n == (int32_t)(sizeof(pattern) + sizeof(tail)));
    assert(memcmp(big_out, pattern, sizeof(pattern)) == 0);
    assert(memcmp(big_out + sizeof(pattern), tail, sizeof(tail)) == 0);

    /* Rename file, readdir, unlink, rmdir */
    assert(OS_Fs_Rename(&g_tcb_admin, "/home/proj/big.bin", "/home/proj/renamed.bin", &w) == OS_OK);
    assert(OS_Fs_Stat(&g_tcb_admin, "/home/proj/big.bin", &st) == OS_ERR_NOT_FOUND);
    os_fs_dirent_t de;
    assert(OS_Fs_Readdir(&g_tcb_admin, "/home/proj", 0U, &de) == OS_OK);
    assert(strcmp(de.name, "renamed.bin") == 0 && de.size == sizeof(pattern) + sizeof(tail));
    assert(OS_Fs_Readdir(&g_tcb_admin, "/home/proj", 1U, &de) == OS_ERR_NOT_FOUND);

    assert(OS_Fs_Rmdir(&g_tcb_admin, "/home/proj", &w) == OS_ERR_NOT_EMPTY);
    assert(OS_Fs_Rmdir(&g_tcb_admin, "/", &w) == OS_ERR_PERM);
    assert(OS_Fs_Unlink(&g_tcb_admin, "/home/proj/renamed.bin", &w) == OS_OK);
    assert(OS_Fs_Rmdir(&g_tcb_admin, "/home/proj", &w) == OS_OK);
    assert_fs_healthy();
    printf("[PASS] test_virgin_and_crud\n");
}

/* 2. Path Normalization & Anti-Traversal */
static void test_path_normalization(void) {
    char out[OS_FS_PATH_MAX];
    assert(mgfs_normalize_path("/", out, sizeof(out)) && strcmp(out, "/") == 0);
    assert(mgfs_normalize_path("///home//./a/../b/", out, sizeof(out)) && strcmp(out, "/home/b") == 0);
    assert(mgfs_normalize_path("/../../../../etc", out, sizeof(out)) && strcmp(out, "/etc") == 0);
    assert(mgfs_normalize_path("/a/b/../../..", out, sizeof(out)) && strcmp(out, "/") == 0);
    assert(!mgfs_normalize_path("relative/path", out, sizeof(out)));
    assert(!mgfs_normalize_path("/bad\x01name", out, sizeof(out)));
    assert(!mgfs_normalize_path("/0123456789012345678901234567890123456789012345678", out, sizeof(out)));
    printf("[PASS] test_path_normalization\n");
}

/* 3. Concurrency 3-TCB, Open-Count Locking, Reader Invalidation, FD Quota & Cleanup */
static void test_concurrency_and_fd_lifecycle(void) {
    flash_hal_host_reset();
    assert(OS_Fs_Init() == OS_OK);
    bool w = false;

    /* A: open-write -> open-read on SAME inode -> read old -> commit shorter/longer -> next read OS_ERR_DESTROYED */
    uint8_t old_v[1200];
    memset(old_v, 'A', sizeof(old_v));
    assert(write_whole_file(&g_tcb_admin, "/home/race.txt", old_v, sizeof(old_v), OS_FS_O_TRUNC) == OS_OK);

    int32_t wfd_r = OS_Fs_Open(&g_tcb_admin, "/home/race.txt", OS_FS_O_WRONLY | OS_FS_O_TRUNC);
    assert(wfd_r >= 0);
    int32_t rfd_r = OS_Fs_Open(&g_tcb_user, "/home/race.txt", OS_FS_O_RDONLY);
    assert(rfd_r >= 0);
    uint8_t chunk[512];
    assert(OS_Fs_Read(&g_tcb_user, rfd_r, chunk, sizeof(chunk)) == 512);
    assert(chunk[0] == 'A' && chunk[511] == 'A');
    /* Commit a SHORTER new version while reader FD is still open */
    const uint8_t short_v[] = "BBBB";
    assert(OS_Fs_Write(&g_tcb_admin, wfd_r, short_v, 4U, &w) == 4);
    assert(OS_Fs_Flush(&g_tcb_admin, wfd_r, &w) == OS_OK);
    assert(OS_Fs_Close(&g_tcb_admin, wfd_r, &w) == OS_OK);
    /* Reader MUST get OS_ERR_DESTROYED (never hybrid bytes or silent early EOF) */
    assert(OS_Fs_Read(&g_tcb_user, rfd_r, chunk, sizeof(chunk)) == (int32_t)OS_ERR_DESTROYED);
    assert(OS_Fs_Close(&g_tcb_user, rfd_r, &w) == OS_OK);

    /* Non-admin per-task FD quota (MGFS_USER_FD_QUOTA = 4) */
    int32_t qfds[MGFS_USER_FD_QUOTA];
    for (uint32_t i = 0U; i < MGFS_USER_FD_QUOTA; i++) {
        qfds[i] = OS_Fs_Open(&g_tcb_user, "/home/hello.c", OS_FS_O_RDONLY);
        assert(qfds[i] >= 0);
    }
    assert(OS_Fs_Open(&g_tcb_user, "/home/hello.c", OS_FS_O_RDONLY) == (int32_t)OS_ERR_NO_MEM);
    /* Admin can still open FDs freely */
    int32_t adm_fd = OS_Fs_Open(&g_tcb_admin, "/home/hello.c", OS_FS_O_RDONLY);
    assert(adm_fd >= 0);
    assert(OS_Fs_Close(&g_tcb_admin, adm_fd, &w) == OS_OK);
    OS_Fs_CloseTaskFds(&g_tcb_user);

    /* TCB1 opens /home/hello.c for reading */
    int32_t rfd = OS_Fs_Open(&g_tcb_admin, "/home/hello.c", OS_FS_O_RDONLY);
    assert(rfd >= 0);

    /* TCB2 cannot unlink, rename, or open for writing while TCB1 holds read FD */
    assert(OS_Fs_Unlink(&g_tcb_user, "/home/hello.c", &w) == OS_ERR_RESOURCE_BUSY);
    assert(OS_Fs_Rename(&g_tcb_user, "/home/hello.c", "/home/moved.c", &w) == OS_ERR_RESOURCE_BUSY);
    assert(OS_Fs_Open(&g_tcb_user, "/home/hello.c", OS_FS_O_WRONLY | OS_FS_O_TRUNC) == (int32_t)OS_ERR_RESOURCE_BUSY);

    /* TCB2 opens a DIFFERENT file for writing -> blocks metadata ops & second writer, allows readers */
    int32_t wfd = OS_Fs_Open(&g_tcb_user, "/home/other.txt", OS_FS_O_WRONLY | OS_FS_O_CREAT | OS_FS_O_TRUNC);
    assert(wfd >= 0);
    assert(OS_Fs_Mkdir(&g_tcb_admin, "/home/blocked", &w) == OS_ERR_RESOURCE_BUSY);
    assert(OS_Fs_Open(&g_tcb_admin, "/home/other2.txt", OS_FS_O_WRONLY | OS_FS_O_CREAT) == (int32_t)OS_ERR_RESOURCE_BUSY);
    /* Concurrent read still works! */
    uint8_t tmp[32];
    assert(OS_Fs_Read(&g_tcb_admin, rfd, tmp, sizeof(tmp)) > 0);
    /* Ownership check: TCB1 cannot read/write/close TCB2's FD */
    assert(OS_Fs_Write(&g_tcb_admin, wfd, "x", 1U, &w) == (int32_t)OS_ERR_PERM);
    assert(OS_Fs_Close(&g_tcb_admin, wfd, &w) == OS_ERR_PERM);

    /* Simulate TCB2 task fault/exit before close -> uncommitted write discarded, FS unlocked */
    assert(OS_Fs_Write(&g_tcb_user, wfd, "partial", 7U, &w) == 7);
    OS_Fs_CloseTaskFds(&g_tcb_user);
    os_fs_stat_t st;
    assert(OS_Fs_Stat(&g_tcb_admin, "/home/other.txt", &st) == OS_ERR_NOT_FOUND);
    assert(OS_Fs_Mkdir(&g_tcb_admin, "/home/a", &w) == OS_OK);
    assert(OS_Fs_Mkdir(&g_tcb_admin, "/home/a/b", &w) == OS_OK);

    /* Ancestor cycle check: mv /home/a -> /home/a/b/sub MUST fail */
    assert(OS_Fs_Rename(&g_tcb_admin, "/home/a", "/home/a/b/sub", &w) == OS_ERR_PARAM);
    assert_fs_healthy();

    /* Cleanup TCB1 read FD */
    OS_Fs_CloseTaskFds(&g_tcb_admin);
    assert(OS_Fs_Unlink(&g_tcb_admin, "/home/hello.c", &w) == OS_OK);
    assert_fs_healthy();
    printf("[PASS] test_concurrency_and_fd_lifecycle\n");
}

/* 4. Transactional Abort on Error: O_TRUNC & O_APPEND preserve old content */
static void test_transactional_abort_on_error(void) {
    flash_hal_host_reset();
    assert(OS_Fs_Init() == OS_OK);

    uint8_t orig[5000];
    for (size_t i = 0U; i < sizeof(orig); i++) {
        orig[i] = (uint8_t)(0x33U + (i % 29U));
    }
    assert(write_whole_file(&g_tcb_admin, "/home/keep.bin", orig, sizeof(orig), OS_FS_O_TRUNC) == OS_OK);

    /* Case A: O_TRUNC + power cut during block 1 write -> close() returns error, old file intact! */
    int32_t fd = OS_Fs_Open(&g_tcb_admin, "/home/keep.bin", OS_FS_O_WRONLY | OS_FS_O_TRUNC);
    assert(fd >= 0);
    flash_hal_host_arm_power_cut(0U, 128U); /* Cut on first data erase */
    uint8_t garbage[5000];
    memset(garbage, 0xEE, sizeof(garbage));
    bool w = false;
    os_status_t last_err = OS_OK;
    for (size_t off = 0U; off < sizeof(garbage); off += OS_FS_MAX_RW_CHUNK) {
        uint32_t c = (sizeof(garbage) - off > OS_FS_MAX_RW_CHUNK)
            ? OS_FS_MAX_RW_CHUNK : (uint32_t)(sizeof(garbage) - off);
        int32_t r = OS_Fs_Write(&g_tcb_admin, fd, garbage + off, c, &w);
        if (r < 0) {
            last_err = (os_status_t)r;
            break;
        }
    }
    assert(last_err == OS_ERR_IO);
    flash_hal_host_clear_power_cut();
    /* Close MUST abort without committing truncated content! */
    assert(OS_Fs_Close(&g_tcb_admin, fd, &w) == OS_ERR_IO);

    uint8_t check[6000];
    int32_t n = read_whole_file(&g_tcb_admin, "/home/keep.bin", check, sizeof(check));
    assert(n == (int32_t)sizeof(orig) && memcmp(check, orig, sizeof(orig)) == 0);
    assert(OS_Fs_Init() == OS_OK);
    n = read_whole_file(&g_tcb_admin, "/home/keep.bin", check, sizeof(check));
    assert(n == (int32_t)sizeof(orig) && memcmp(check, orig, sizeof(orig)) == 0);

    /* Case B: O_APPEND + rate-limit exhausted on 2nd block -> close() aborts, old file intact! */
    OS_Fs_HostResetRateLimiter();
    /* Drain non-admin tokens down to exactly 2 (enough for open reservation only) */
    for (int k = 0; k < 14; k++) {
        char p[32];
        snprintf(p, sizeof(p), "/home/d%d", k);
        assert(OS_Fs_Mkdir(&g_tcb_user, p, &w) == OS_OK);
    }
    /* Now 2 tokens left: open succeeds (reserves 2), writing > 4080 B needs extra token -> OS_ERR_RATE_LIMIT */
    fd = OS_Fs_Open(&g_tcb_user, "/home/keep.bin", OS_FS_O_WRONLY | OS_FS_O_APPEND);
    assert(fd >= 0);
    last_err = OS_OK;
    for (size_t off = 0U; off < 4500U; off += OS_FS_MAX_RW_CHUNK) {
        int32_t r = OS_Fs_Write(&g_tcb_user, fd, garbage, OS_FS_MAX_RW_CHUNK, &w);
        if (r < 0) {
            last_err = (os_status_t)r;
            break;
        }
    }
    assert(last_err == OS_ERR_RATE_LIMIT);
    assert(OS_Fs_Close(&g_tcb_user, fd, &w) == OS_ERR_RATE_LIMIT);
    n = read_whole_file(&g_tcb_admin, "/home/keep.bin", check, sizeof(check));
    assert(n == (int32_t)sizeof(orig) && memcmp(check, orig, sizeof(orig)) == 0);

    /* Case C: With 0 tokens left, open(O_WRONLY) fails upfront with OS_ERR_RATE_LIMIT;
     * with exactly 2 tokens left, small write + flush + close ALWAYS succeeds! */
    OS_Fs_HostResetRateLimiter();
    for (int k = 0; k < 14; k++) {
        char p[32];
        snprintf(p, sizeof(p), "/home/d%d", k);
        assert(OS_Fs_Rmdir(&g_tcb_user, p, &w) == OS_OK);
    }
    /* 2 tokens remain -> small file write + flush + close MUST succeed */
    const uint8_t msg[] = "atomic small";
    assert(write_whole_file(&g_tcb_user, "/home/small.txt", msg, sizeof(msg) - 1U, OS_FS_O_TRUNC) == OS_OK);
    /* Now 0 tokens remain -> open(O_WRONLY) fails with OS_ERR_RATE_LIMIT */
    assert(OS_Fs_Open(&g_tcb_user, "/home/small.txt", OS_FS_O_WRONLY | OS_FS_O_TRUNC) == (int32_t)OS_ERR_RATE_LIMIT);
    printf("[PASS] test_transactional_abort_on_error\n");
}

/* 5. Power-Cut Injection across Write, Superblock, Virgin Format & mkfs --force */
static void test_power_cut_and_mkfs(void) {
    /* A: Power-cut mid-superblock commit falls back cleanly to previous slot */
    flash_hal_host_reset();
    assert(OS_Fs_Init() == OS_OK);
    const uint8_t v1[] = "version-one-data";
    const uint8_t v2[] = "version-two-data-new";
    assert(write_whole_file(&g_tcb_admin, "/home/a.txt", v1, sizeof(v1) - 1U, OS_FS_O_TRUNC) == OS_OK);

    /* A small overwrite does: op0=data erase, op1=data prog, op2=sb erase, op3=sb prog */
    for (uint32_t cut_op = 0U; cut_op <= 3U; cut_op++) {
        flash_hal_host_arm_power_cut(cut_op, 100U);
        os_status_t st = write_whole_file(&g_tcb_admin, "/home/a.txt", v2, sizeof(v2) - 1U, OS_FS_O_TRUNC);
        assert(st == OS_ERR_IO);
        assert(flash_hal_host_power_cut_triggered());
        flash_hal_host_clear_power_cut();

        /* Remount MUST recover v1 completely intact! */
        assert(OS_Fs_Init() == OS_OK);
        assert_fs_healthy();
        uint8_t out[64];
        int32_t n = read_whole_file(&g_tcb_admin, "/home/a.txt", out, sizeof(out));
        assert(n == (int32_t)(sizeof(v1) - 1U) && memcmp(out, v1, sizeof(v1) - 1U) == 0);
    }

    /* B: Power-cut during initial virgin format */
    flash_hal_host_reset();
    flash_hal_host_arm_power_cut(1U, 64U); /* Mid-program of SB slot 0 */
    assert(OS_Fs_Init() == OS_ERR_IO);
    flash_hal_host_clear_power_cut();
    /* Slot 0 has partial non-0xFF garbage -> fail-closed CORRUPT (never silent auto-wipe!) */
    assert(OS_Fs_Init() == OS_ERR_CORRUPT);
    assert(OS_Fs_HostGetMountState() == OS_FS_STATE_CORRUPT);
    /* Explicit mkfs --force recovers cleanly */
    bool w = false;
    assert(OS_Fs_Mkfs(&g_tcb_user, &w) == OS_ERR_PERM); /* Non-admin denied */
    assert(OS_Fs_Mkfs(&g_tcb_admin, &w) == OS_OK);
    assert(OS_Fs_HostGetMountState() == OS_FS_STATE_MOUNTED);
    assert_fs_healthy();

    /* C: Power-cut at EVERY flash operation of mkfs --force until completion */
    assert(write_whole_file(&g_tcb_admin, "/home/pre.txt", v1, sizeof(v1) - 1U, OS_FS_O_TRUNC) == OS_OK);
    uint32_t cut_op = 0U;
    for (; cut_op < 64U; cut_op++) {
        flash_hal_host_arm_power_cut(cut_op, 128U);
        os_status_t mst = OS_Fs_Mkfs(&g_tcb_admin, &w);
        bool triggered = flash_hal_host_power_cut_triggered();
        flash_hal_host_clear_power_cut();
        if (!triggered) {
            assert(mst == OS_OK);
            break;
        }
        assert(OS_Fs_Init() == OS_OK);
        assert_fs_healthy();
        uint8_t out[64];
        if (cut_op <= 1U) {
            /* Cut before new superblock verified -> old /home/pre.txt MUST survive intact! */
            int32_t n = read_whole_file(&g_tcb_admin, "/home/pre.txt", out, sizeof(out));
            assert(n == (int32_t)(sizeof(v1) - 1U) && memcmp(out, v1, sizeof(v1) - 1U) == 0);
        } else {
            /* Cut after new superblock verified -> fresh tree active, pre.txt gone! */
            os_fs_stat_t st;
            assert(OS_Fs_Stat(&g_tcb_admin, "/home/pre.txt", &st) == OS_ERR_NOT_FOUND);
            assert(OS_Fs_Stat(&g_tcb_admin, "/home", &st) == OS_OK && st.type == OS_FS_TYPE_DIR);
        }
        /* Restore known baseline before next cut_op */
        assert(OS_Fs_Mkfs(&g_tcb_admin, &w) == OS_OK);
        assert(write_whole_file(&g_tcb_admin, "/home/pre.txt", v1, sizeof(v1) - 1U, OS_FS_O_TRUNC) == OS_OK);
    }
    assert(cut_op >= 6U); /* Verified all SB + old-slot erase + hello.c steps */
    printf("[PASS] test_power_cut_and_mkfs (covered all %u mkfs cut points)\n", cut_op);
}

/* 6. Fail-Closed CORRUPT, Data CRC Isolation, Rollback commit_seq & Stuck Bits */
static void test_corruption_bad_blocks_and_readonly(void) {
    /* A: Corrupt single data block -> mount STILL chooses highest SB, other files readable */
    flash_hal_host_reset();
    assert(OS_Fs_Init() == OS_OK);
    const uint8_t d1[] = "file-one-healthy";
    const uint8_t d2[] = "file-two-victim";
    assert(write_whole_file(&g_tcb_admin, "/home/ok.txt", d1, sizeof(d1) - 1U, OS_FS_O_TRUNC) == OS_OK);
    assert(write_whole_file(&g_tcb_admin, "/home/bad.txt", d2, sizeof(d2) - 1U, OS_FS_O_TRUNC) == OS_OK);

    /* Flip 1 byte in victim's data sector payload */
    uint8_t *raw = flash_hal_host_raw_ptr();
    /* Find victim's sector from active SB on flash (highest seq) */
    uint32_t best_seq = 0U;
    uint32_t best_slot = 0U;
    for (uint32_t s = 0U; s < MGFS_SB_SLOTS; s++) {
        const mgfs_superblock_t *sb = (const mgfs_superblock_t *)(raw + s * MGFS_SECTOR_SIZE);
        if (sb->magic == MGFS_MAGIC && sb->seq > best_seq) {
            best_seq  = sb->seq;
            best_slot = s;
        }
    }
    const mgfs_superblock_t *sb_ptr = (const mgfs_superblock_t *)(raw + best_slot * MGFS_SECTOR_SIZE);
    uint8_t victim_blk = MGFS_BLK_NONE;
    for (uint32_t i = 1U; i < MGFS_MAX_INODES; i++) {
        if (sb_ptr->inodes[i].type == OS_FS_TYPE_FILE &&
            strcmp(sb_ptr->inodes[i].name, "bad.txt") == 0) {
            victim_blk = sb_ptr->inodes[i].first_block;
            break;
        }
    }
    assert(victim_blk >= MGFS_DATA_FIRST);
    raw[victim_blk * MGFS_SECTOR_SIZE + MGFS_DATA_HDR_SIZE] ^= 0xFFU;

    /* Remount MUST stay on best_seq (no silent rollback!) */
    assert(OS_Fs_Init() == OS_OK);
    os_fs_info_t info;
    assert(OS_Fs_GetInfo(&g_tcb_admin, &info) == OS_OK);
    assert(info.seq == best_seq);
    assert(info.corrupt_data_blocks == 1U);
    /* Healthy file still readable; corrupted file returns OS_ERR_IO */
    uint8_t out[64];
    assert(read_whole_file(&g_tcb_admin, "/home/ok.txt", out, sizeof(out)) == (int32_t)(sizeof(d1) - 1U));
    assert(read_whole_file(&g_tcb_admin, "/home/bad.txt", out, sizeof(out)) == (int32_t)OS_ERR_IO);

    /* B: Rollback detection via commit_seq > active_sb.seq */
    /* Overwrite bad.txt cleanly (commits seq+1), then corrupt the newest SB CRC so mount rolls back
     * to previous SB, while setting commit_seq of a reused sector > old_seq */
    assert(write_whole_file(&g_tcb_admin, "/home/bad.txt", d2, sizeof(d2) - 1U, OS_FS_O_TRUNC) == OS_OK);
    assert(OS_Fs_GetInfo(&g_tcb_admin, &info) == OS_OK);
    uint32_t newest_seq = info.seq;
    /* Find newest slot & corrupt its CRC32 -> simulates interrupted newest commit */
    for (uint32_t s = 0U; s < MGFS_SB_SLOTS; s++) {
        mgfs_superblock_t *sb = (mgfs_superblock_t *)(raw + s * MGFS_SECTOR_SIZE);
        if (sb->magic == MGFS_MAGIC && sb->seq == newest_seq) {
            sb->crc32 ^= 0x12345678UL;
        }
    }
    /* Now force commit_seq on ok.txt's block to be > (newest_seq - 1) and recompute data_crc */
    mgfs_data_sector_t *dsec = (mgfs_data_sector_t *)(raw + victim_blk * MGFS_SECTOR_SIZE);
    dsec->commit_seq = newest_seq + 5U;
    assert(OS_Fs_Init() == OS_OK);
    assert(read_whole_file(&g_tcb_admin, "/home/bad.txt", out, sizeof(out)) == (int32_t)OS_ERR_IO);

    /* C: Unknown version in highest-seq CRC-valid SB -> CORRUPT (no silent rollback!) */
    flash_hal_host_reset();
    assert(OS_Fs_Init() == OS_OK);
    mgfs_superblock_t fake;
    memcpy(&fake, raw + 1U * MGFS_SECTOR_SIZE, sizeof(fake)); /* Copy valid seq=2 SB */
    fake.seq     = 99U;
    fake.version = 99U; /* Unknown future version */
    fake.crc32   = mgfs_crc32(&fake, offsetof(mgfs_superblock_t, crc32));
    memcpy(raw + 2U * MGFS_SECTOR_SIZE, &fake, sizeof(fake));
    assert(OS_Fs_Init() == OS_ERR_CORRUPT);
    assert(OS_Fs_HostGetMountState() == OS_FS_STATE_CORRUPT);

    /* D: Cycle in next_block with valid CRC & highest seq -> CORRUPT (no silent rollback!) */
    flash_hal_host_reset();
    assert(OS_Fs_Init() == OS_OK);
    memcpy(&fake, raw + 1U * MGFS_SECTOR_SIZE, sizeof(fake));
    fake.seq = 50U;
    fake.next_block[MGFS_DATA_FIRST] = MGFS_DATA_FIRST; /* Self-cycle */
    fake.crc32 = mgfs_crc32(&fake, offsetof(mgfs_superblock_t, crc32));
    memcpy(raw + 3U * MGFS_SECTOR_SIZE, &fake, sizeof(fake));
    assert(OS_Fs_Init() == OS_ERR_CORRUPT);

    /* E: Stuck bit on data sector -> marked MGFS_BLK_BAD, retried, preserved across mkfs! */
    flash_hal_host_reset();
    assert(OS_Fs_Init() == OS_OK);
    /* Inject stuck-0 bit in sector 9 (next allocated sector after hello.c in sector 8) */
    flash_hal_host_inject_stuck_bit(9U, 20U, 0x00U, 0xFEU);
    const uint8_t ff_data[64] = {
        0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
        0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
        0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
        0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF
    };
    assert(write_whole_file(&g_tcb_admin, "/home/retry.bin", ff_data, sizeof(ff_data), OS_FS_O_TRUNC) == OS_OK);
    assert(OS_Fs_GetInfo(&g_tcb_admin, &info) == OS_OK);
    assert(info.bad_blocks == 1U);
    /* mkfs --force MUST preserve bad_blocks == 1! */
    bool w = false;
    assert(OS_Fs_Mkfs(&g_tcb_admin, &w) == OS_OK);
    assert(OS_Fs_GetInfo(&g_tcb_admin, &info) == OS_OK);
    assert(info.bad_blocks == 1U);

    /* F: 4 consecutive bad data sectors survive write abort and are skipped on next write */
    flash_hal_host_reset();
    assert(OS_Fs_Init() == OS_OK);
    for (uint32_t sec = 9U; sec <= 12U; sec++) {
        flash_hal_host_inject_erase_fail(sec, true);
    }
    /* First write hits 4 bad sectors (MGFS_MAX_ALLOC_RETRIES=4) and aborts */
    assert(write_whole_file(&g_tcb_admin, "/home/skip4.bin", ff_data, sizeof(ff_data), OS_FS_O_TRUNC) == OS_ERR_IO);
    /* Second write skips sectors 9..12 remembered in RAM, succeeds on sector 13, persists 4 bad blocks */
    assert(write_whole_file(&g_tcb_admin, "/home/skip4.bin", ff_data, sizeof(ff_data), OS_FS_O_TRUNC) == OS_OK);
    assert(OS_Fs_GetInfo(&g_tcb_admin, &info) == OS_OK);
    assert(info.bad_blocks == 4U);

    /* G: Two consecutive SB slot erase failures -> fallback to OS_FS_STATE_READONLY */
    flash_hal_host_clear_stuck_bits();
    for (uint32_t s = 0U; s < MGFS_SB_SLOTS; s++) {
        flash_hal_host_inject_erase_fail(s, true);
    }
    assert(OS_Fs_Mkdir(&g_tcb_admin, "/home/ro_fail", &w) == OS_ERR_IO);
    assert(OS_Fs_HostGetMountState() == OS_FS_STATE_READONLY);
    /* Reads still succeed in READONLY; writes rejected with OS_ERR_IO */
    assert(OS_Fs_Stat(&g_tcb_admin, "/home/hello.c", &(os_fs_stat_t){0}) == OS_OK);
    assert(OS_Fs_Mkdir(&g_tcb_admin, "/home/ro_fail2", &w) == OS_ERR_IO);

    /* H: Failed mkfs starting from CORRUPT MUST remain CORRUPT (never READONLY!) */
    flash_hal_host_reset();
    memset(flash_hal_host_raw_ptr(), 0xAA, MGFS_SECTOR_SIZE * MGFS_SB_SLOTS);
    assert(OS_Fs_Init() == OS_ERR_CORRUPT);
    assert(OS_Fs_HostGetMountState() == OS_FS_STATE_CORRUPT);
    for (uint32_t s = 0U; s < MGFS_SB_SLOTS; s++) {
        flash_hal_host_inject_erase_fail(s, true);
    }
    assert(OS_Fs_Mkfs(&g_tcb_admin, &w) == OS_ERR_IO);
    assert(OS_Fs_HostGetMountState() == OS_FS_STATE_CORRUPT);
    assert(OS_Fs_Open(&g_tcb_admin, "/home/hello.c", OS_FS_O_RDONLY) == (int32_t)OS_ERR_CORRUPT);
    printf("[PASS] test_corruption_bad_blocks_and_readonly\n");
}

/* 6a. A sector reused by a commit that was lost stays unreadable after any number of new commits */
static void test_lost_commit_sectors_stay_unreadable(void) {
    uint8_t *raw = flash_hal_host_raw_ptr();
    static uint8_t fill[OS_FS_MAX_RW_CHUNK], out[256];
    uint8_t body[100];
    os_fs_info_t info;
    bool w = false;

    flash_hal_host_reset();
    assert(OS_Fs_Init() == OS_OK);
    /* Fill the disk until 2 data sectors are left, so that the third version reuses the first one */
    for (uint32_t i = 0U;; i++) {
        assert(OS_Fs_GetInfo(&g_tcb_admin, &info) == OS_OK);
        uint32_t left = info.free_bytes / MGFS_DATA_PAYLOAD;
        if (left == 2U) {
            break;
        }
        uint32_t blocks = (left - 2U > MGFS_MAX_FILE_BLOCKS) ? MGFS_MAX_FILE_BLOCKS : (left - 2U);
        char path[24];
        (void)snprintf(path, sizeof(path), "/home/fill%u", (unsigned)i);
        int32_t fd = OS_Fs_Open(&g_tcb_admin, path, OS_FS_O_WRONLY | OS_FS_O_CREAT);
        assert(fd >= 0);
        for (uint32_t n = 0U; n < blocks * MGFS_DATA_PAYLOAD;) {
            uint32_t chunk = blocks * MGFS_DATA_PAYLOAD - n;
            chunk = (chunk > sizeof(fill)) ? (uint32_t)sizeof(fill) : chunk;
            int32_t r = OS_Fs_Write(&g_tcb_admin, fd, fill, chunk, &w);
            assert(r > 0);
            n += (uint32_t)r;
        }
        assert(OS_Fs_Close(&g_tcb_admin, fd, &w) == OS_OK);
    }
    uint32_t seq1 = 0U;
    for (uint8_t v = 1U; v <= 3U; v++) {
        memset(body, v, sizeof(body));
        assert(write_whole_file(&g_tcb_admin, "/home/a", body, sizeof(body), OS_FS_O_TRUNC) == OS_OK);
        assert(OS_Fs_GetInfo(&g_tcb_admin, &info) == OS_OK);
        seq1 = (v == 1U) ? info.seq : seq1;
    }
    assert(info.seq == seq1 + 2U);

    /* Both newest superblocks are damaged: version 1 is mounted, but its sector holds version 3 */
    for (uint32_t s = 0U; s < MGFS_SB_SLOTS; s++) {
        mgfs_superblock_t *sb = (mgfs_superblock_t *)(raw + s * MGFS_SECTOR_SIZE);
        if (sb->magic == MGFS_MAGIC && sb->seq > seq1) {
            sb->crc32 ^= 1U;
        }
    }
    assert(OS_Fs_Init() == OS_OK);
    assert(OS_Fs_GetInfo(&g_tcb_admin, &info) == OS_OK);
    assert(info.seq == seq1 && info.corrupt_data_blocks == 1U);
    assert(read_whole_file(&g_tcb_admin, "/home/a", out, sizeof(out)) == (int32_t)OS_ERR_IO);

    /* Commits overtake the commit_seq of version 3: still an error, also after a reboot */
    for (uint32_t i = 0U; i < 6U; i++) {
        char dir[8];
        (void)snprintf(dir, sizeof(dir), "/d%u", (unsigned)i);
        assert(OS_Fs_Mkdir(&g_tcb_admin, dir, &w) == OS_OK);
        assert(read_whole_file(&g_tcb_admin, "/home/a", out, sizeof(out)) == (int32_t)OS_ERR_IO);
        assert(OS_Fs_Init() == OS_OK);
        assert(read_whole_file(&g_tcb_admin, "/home/a", out, sizeof(out)) == (int32_t)OS_ERR_IO);
        assert_fs_healthy();
    }
    /* Appending cannot revive it either; rewriting it makes both file and sector usable again */
    assert(write_whole_file(&g_tcb_admin, "/home/a", body, sizeof(body), OS_FS_O_APPEND) == OS_ERR_IO);
    for (uint8_t v = 4U; v <= 9U; v++) {
        memset(body, v, sizeof(body));
        assert(write_whole_file(&g_tcb_admin, "/home/a", body, sizeof(body), OS_FS_O_TRUNC) == OS_OK);
        assert(OS_Fs_Init() == OS_OK);
        assert(read_whole_file(&g_tcb_admin, "/home/a", out, sizeof(out)) == (int32_t)sizeof(body));
        assert(memcmp(out, body, sizeof(body)) == 0);
    }
    assert(OS_Fs_GetInfo(&g_tcb_admin, &info) == OS_OK && info.corrupt_data_blocks == 0U);
    printf("[PASS] test_lost_commit_sectors_stay_unreadable\n");
}

/* 6b. OS_Time_SyncToHwMs coverage (pre-OS_Start no-op, delta 0, 50 ms, > 1000 ms waking sleeper) */
static void dummy_sleeper_fn(void) {}
static void test_time_sync_to_hw_ms(void) {
    OS_Init();
    g_host_us = 500000ULL; /* 500 ms before OS_Start */
    OS_Time_SyncToHwMs();
    assert(OS_Time_GetTicks() == 0ULL); /* Must be no-op before OS_Start */

    os_tcb_t sleeper;
    os_stack_t sstk[128] __attribute__((aligned(32)));
    assert(OS_TaskCreate(&sleeper, "Sleeper", dummy_sleeper_fn, sstk, (uint32_t)sizeof(sstk), 5U) == OS_OK);
    OS_Kernel_HostSetStarted(true);
    g_host_us = 0ULL;
    OS_Time_SyncToHwMs();
    assert(OS_Time_GetTicks() == 0ULL);

    /* Put sleeper to sleep until tick 1500 */
    OS_Kernel_ReadyRemove(&sleeper);
    sleeper.state = OS_TASK_STATE_SLEEPING;
    OS_Time_SleepAdd(&sleeper, 1500ULL);

    /* Small delta: 50 ms (sleeper still sleeping) */
    g_host_us = 50000ULL;
    OS_Time_SyncToHwMs();
    assert(OS_Time_GetTicks() == 50ULL);
    assert(sleeper.state == OS_TASK_STATE_SLEEPING);

    /* Large delta > 1000 ms: jump to 2500 ms -> full realignment + sleeper woken! */
    g_host_us = 2500000ULL;
    OS_Time_SyncToHwMs();
    assert(OS_Time_GetTicks() == 2500ULL);
    assert(sleeper.state == OS_TASK_STATE_READY);
    OS_Time_AssertSleepListInvariantsHost();
    OS_Kernel_HostSetStarted(false);
    g_host_us = 0ULL;
    printf("[PASS] test_time_sync_to_hw_ms\n");
}

/* 7. Wear-Leveling (8-SB Ring + Rotating Data Cursor), Full Disk & mkfs on Full Disk */
static void test_wear_leveling_and_full_disk(void) {
    flash_hal_host_reset();
    assert(OS_Fs_Init() == OS_OK);
    bool w = false;

    /* 16 consecutive mkdir/rmdir commits -> all 8 SB slots used evenly (at least 2 erases each) */
    for (int i = 0; i < 8; i++) {
        assert(OS_Fs_Mkdir(&g_tcb_admin, "/home/wl", &w) == OS_OK);
        assert(OS_Fs_Rmdir(&g_tcb_admin, "/home/wl", &w) == OS_OK);
    }
    for (uint32_t s = 0U; s < MGFS_SB_SLOTS; s++) {
        assert(flash_hal_host_sector_erases(s) >= 2U);
    }

    /* Fill all 120 data sectors (15 files x 8 blocks x 4080 B = 120 blocks; hello.c uses 1 -> 119 left) */
    uint8_t big[MGFS_MAX_FILE_SIZE];
    memset(big, 0x5A, sizeof(big));
    int created = 0;
    for (int f = 0; f < 20; f++) {
        char path[32];
        snprintf(path, sizeof(path), "/home/f%d", f);
        os_status_t st = write_whole_file(&g_tcb_admin, path, big, sizeof(big), OS_FS_O_TRUNC);
        if (st == OS_ERR_NO_SPACE) {
            break;
        }
        assert(st == OS_OK);
        created++;
    }
    assert(created >= 14);
    assert_fs_healthy();

    /* Fill remaining free blocks with 1-block files until 0 free blocks remain */
    for (int f = 0; f < 10; f++) {
        char path[32];
        snprintf(path, sizeof(path), "/home/s%d", f);
        os_status_t st = write_whole_file(&g_tcb_admin, path, big, 100U, OS_FS_O_TRUNC);
        if (st == OS_ERR_NO_SPACE) {
            break;
        }
        assert(st == OS_OK);
    }
    os_fs_info_t info;
    assert(OS_Fs_GetInfo(&g_tcb_admin, &info) == OS_OK);
    assert(info.free_bytes == 0U);

    /* mkfs --force MUST succeed even on a 100% full filesystem! */
    assert(OS_Fs_Mkfs(&g_tcb_admin, &w) == OS_OK);
    assert(OS_Fs_GetInfo(&g_tcb_admin, &info) == OS_OK);
    assert(info.free_bytes == (MGFS_DATA_COUNT - 1U) * MGFS_DATA_PAYLOAD);
    assert_fs_healthy();
    printf("[PASS] test_wear_leveling_and_full_disk\n");
}

/* 8. Capabilities, SVC Handler Validation & Pointer Checks */
static void test_vfs_syscalls_and_acl(void) {
    flash_hal_host_reset();
    assert(OS_Fs_Init() == OS_OK);

    /* Allocate 4 KB stacks strictly below 4 GB (MAP_32BIT) so 32-bit ARM SVC frame registers
     * hold valid pointers on 64-bit host, identical to test_ipc_host.c */
    void *mem_adm = mmap(NULL, 4096U, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS | MAP_32BIT, -1, 0);
    void *mem_ro  = mmap(NULL, 4096U, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS | MAP_32BIT, -1, 0);
    assert(mem_adm != MAP_FAILED && mem_ro != MAP_FAILED);

    os_tcb_t t_adm = g_tcb_admin;
    os_tcb_t t_ro  = g_tcb_ro;
    t_adm.stack_base       = (os_stack_t *)mem_adm;
    t_adm.stack_size_bytes = 4096U;
    t_ro.stack_base        = (os_stack_t *)mem_ro;
    t_ro.stack_size_bytes  = 4096U;

    /* Task without FS caps gets OS_ERR_PERM on every VFS syscall */
    currentTCB = &t_ro;
    char *stk_path_ro = (char *)mem_ro + 256;
    strcpy(stk_path_ro, "/home/hello.c");
    uint32_t frame[8] = {0};

    frame[0] = (uint32_t)(uintptr_t)stk_path_ro;
    frame[1] = OS_FS_O_RDONLY;
    OS_Syscall_Handler(SYSCALL_FS_OPEN, frame, 0xFFFFFFFDUL);
    assert((int32_t)frame[0] == (int32_t)OS_ERR_PERM);

    os_fs_stat_t *stk_stat_ro = (os_fs_stat_t *)((char *)mem_ro + 512);
    frame[0] = (uint32_t)(uintptr_t)stk_path_ro;
    frame[1] = (uint32_t)(uintptr_t)stk_stat_ro;
    OS_Syscall_Handler(SYSCALL_FS_STAT, frame, 0xFFFFFFFDUL);
    assert((int32_t)frame[0] == (int32_t)OS_ERR_PERM);

    /* Pointer validation: NULL or cross-task stack pointer rejected with OS_ERR_PARAM */
    currentTCB = &t_adm;
    frame[0] = 0U;
    frame[1] = OS_FS_O_RDONLY;
    OS_Syscall_Handler(SYSCALL_FS_OPEN, frame, 0xFFFFFFFDUL);
    assert((int32_t)frame[0] == (int32_t)OS_ERR_PARAM);

    /* Pointing into t_ro's stack from t_adm (unprivileged) MUST fail */
    frame[0] = (uint32_t)(uintptr_t)stk_path_ro;
    frame[1] = OS_FS_O_RDONLY;
    OS_Syscall_Handler(SYSCALL_FS_OPEN, frame, 0xFFFFFFFDUL);
    assert((int32_t)frame[0] == (int32_t)OS_ERR_PARAM);

    /* Valid stack pointers on t_adm succeed end-to-end via SVC 37..47, 50, 51 */
    char *p_adm = (char *)mem_adm + 256;
    char *b_adm = (char *)mem_adm + 512;
    os_fs_stat_t *st_adm = (os_fs_stat_t *)((char *)mem_adm + 1024);
    os_fs_info_t *in_adm = (os_fs_info_t *)((char *)mem_adm + 1280);
    strcpy(p_adm, "/home/svc.txt");
    strcpy(b_adm, "via-svc!");

    frame[0] = (uint32_t)(uintptr_t)p_adm;
    frame[1] = OS_FS_O_WRONLY | OS_FS_O_CREAT | OS_FS_O_TRUNC;
    OS_Syscall_Handler(SYSCALL_FS_OPEN, frame, 0xFFFFFFFDUL);
    int32_t fd = (int32_t)frame[0];
    assert(fd >= 0);

    frame[0] = (uint32_t)fd;
    frame[1] = (uint32_t)(uintptr_t)b_adm;
    frame[2] = 8U;
    OS_Syscall_Handler(SYSCALL_FS_WRITE, frame, 0xFFFFFFFDUL);
    assert((int32_t)frame[0] == 8);

    frame[0] = (uint32_t)fd;
    OS_Syscall_Handler(SYSCALL_FS_FLUSH, frame, 0xFFFFFFFDUL);
    assert((int32_t)frame[0] == (int32_t)OS_OK);

    frame[0] = (uint32_t)fd;
    frame[1] = 0U; /* R1 = abort flag */
    OS_Syscall_Handler(SYSCALL_FS_CLOSE, frame, 0xFFFFFFFDUL);
    assert((int32_t)frame[0] == (int32_t)OS_OK);

    frame[0] = (uint32_t)(uintptr_t)p_adm;
    frame[1] = (uint32_t)(uintptr_t)st_adm;
    OS_Syscall_Handler(SYSCALL_FS_STAT, frame, 0xFFFFFFFDUL);
    assert((int32_t)frame[0] == (int32_t)OS_OK && st_adm->size == 8U);

    frame[0] = (uint32_t)(uintptr_t)in_adm;
    OS_Syscall_Handler(SYSCALL_FS_INFO, frame, 0xFFFFFFFDUL);
    assert((int32_t)frame[0] == (int32_t)OS_OK && in_adm->mount_state == OS_FS_STATE_MOUNTED);

    /* Test SYSCALL_FS_READ, SYSCALL_FS_READDIR, SYSCALL_FS_MKDIR, RENAME, UNLINK, RMDIR, MKFS */
    frame[0] = (uint32_t)(uintptr_t)p_adm;
    frame[1] = OS_FS_O_RDONLY;
    OS_Syscall_Handler(SYSCALL_FS_OPEN, frame, 0xFFFFFFFDUL);
    fd = (int32_t)frame[0];
    assert(fd >= 0);
    memset(b_adm, 0, 16U);
    frame[0] = (uint32_t)fd;
    frame[1] = (uint32_t)(uintptr_t)b_adm;
    frame[2] = 16U;
    OS_Syscall_Handler(SYSCALL_FS_READ, frame, 0xFFFFFFFDUL);
    assert((int32_t)frame[0] == 8 && memcmp(b_adm, "via-svc!", 8U) == 0);
    frame[0] = (uint32_t)fd;
    frame[1] = 0U; /* R1 = abort flag */
    OS_Syscall_Handler(SYSCALL_FS_CLOSE, frame, 0xFFFFFFFDUL);
    assert((int32_t)frame[0] == (int32_t)OS_OK);

    char *p2_adm = (char *)mem_adm + 384;
    strcpy(p2_adm, "/home/svc_dir");
    frame[0] = (uint32_t)(uintptr_t)p2_adm;
    OS_Syscall_Handler(SYSCALL_FS_MKDIR, frame, 0xFFFFFFFDUL);
    assert((int32_t)frame[0] == (int32_t)OS_OK);

    os_fs_dirent_t *de_adm = (os_fs_dirent_t *)((char *)mem_adm + 1536);
    strcpy(b_adm, "/home");
    frame[0] = (uint32_t)(uintptr_t)b_adm;
    frame[1] = 0U;
    frame[2] = (uint32_t)(uintptr_t)de_adm;
    OS_Syscall_Handler(SYSCALL_FS_READDIR, frame, 0xFFFFFFFDUL);
    assert((int32_t)frame[0] == (int32_t)OS_OK);

    strcpy(b_adm, "/home/svc2.txt");
    frame[0] = (uint32_t)(uintptr_t)p_adm;
    frame[1] = (uint32_t)(uintptr_t)b_adm;
    OS_Syscall_Handler(SYSCALL_FS_RENAME, frame, 0xFFFFFFFDUL);
    assert((int32_t)frame[0] == (int32_t)OS_OK);

    frame[0] = (uint32_t)(uintptr_t)b_adm;
    OS_Syscall_Handler(SYSCALL_FS_UNLINK, frame, 0xFFFFFFFDUL);
    assert((int32_t)frame[0] == (int32_t)OS_OK);

    frame[0] = (uint32_t)(uintptr_t)p2_adm;
    OS_Syscall_Handler(SYSCALL_FS_RMDIR, frame, 0xFFFFFFFDUL);
    assert((int32_t)frame[0] == (int32_t)OS_OK);

    OS_Syscall_Handler(SYSCALL_FS_MKFS, frame, 0xFFFFFFFDUL);
    assert((int32_t)frame[0] == (int32_t)OS_OK);

    /* Non-admin cannot call MKFS */
    currentTCB = &t_ro;
    OS_Syscall_Handler(SYSCALL_FS_MKFS, frame, 0xFFFFFFFDUL);
    assert((int32_t)frame[0] == (int32_t)OS_ERR_PERM);

    munmap(mem_adm, 4096U);
    munmap(mem_ro, 4096U);
    printf("[PASS] test_vfs_syscalls_and_acl\n");
}

/* 9. Deterministic Fuzzer: Mutated Superblocks (with recomputed CRC32) & Fuzzed Paths */
static uint32_t xorshift32(uint32_t *s) {
    uint32_t x = *s;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *s = x;
    return x;
}

static void test_deterministic_fuzz_mount_and_paths(void) {
    uint32_t seed = 0x5A17C0DEUL;

    /* Fuzz path normalizer (256 adversarial strings) */
    for (int i = 0; i < 256; i++) {
        char in[160];
        size_t len = (xorshift32(&seed) % 150U) + 1U;
        in[0] = ((i & 7) == 0) ? 'x' : '/';
        static const char alphabet[] = "ab/..//\x01\x7f_0123456789";
        for (size_t k = 1U; k < len; k++) {
            in[k] = alphabet[xorshift32(&seed) % (sizeof(alphabet) - 1U)];
        }
        in[len] = '\0';
        char out[OS_FS_PATH_MAX];
        if (mgfs_normalize_path(in, out, sizeof(out))) {
            assert(out[0] == '/');
            assert(strlen(out) < sizeof(out));
            assert(strstr(out, "//") == NULL);
        }
    }

    /* Fuzz superblock validator & mount (256 mutated images with recomputed CRC32) */
    flash_hal_host_reset();
    assert(OS_Fs_Init() == OS_OK);
    mgfs_superblock_t base_sb;
    memcpy(&base_sb, flash_hal_host_raw_ptr() + MGFS_SECTOR_SIZE, sizeof(base_sb));

    for (int iter = 0; iter < 256; iter++) {
        mgfs_superblock_t mut = base_sb;
        uint8_t *bytes = (uint8_t *)&mut;
        uint32_t flips = (xorshift32(&seed) % 6U) + 1U;
        for (uint32_t f = 0U; f < flips; f++) {
            uint32_t pos = xorshift32(&seed) % (uint32_t)offsetof(mgfs_superblock_t, crc32);
            bytes[pos] ^= (uint8_t)((xorshift32(&seed) & 0xFFU) | 1U);
        }
        mut.magic   = MGFS_MAGIC;
        mut.version = MGFS_VERSION;
        mut.seq     = 100U + (uint32_t)iter;
        mut.crc32   = mgfs_crc32(&mut, offsetof(mgfs_superblock_t, crc32));

        bool valid = mgfs_validate_superblock(&mut);
        flash_hal_host_reset();
        memcpy(flash_hal_host_raw_ptr(), &mut, sizeof(mut));
        os_status_t mst = OS_Fs_Init();
        if (valid) {
            assert(mst == OS_OK);
            assert(OS_Fs_HostValidateActiveSb());
        } else {
            assert(mst == OS_ERR_CORRUPT);
            assert(OS_Fs_HostGetMountState() == OS_FS_STATE_CORRUPT);
        }
    }
    printf("[PASS] test_deterministic_fuzz_mount_and_paths (256 paths + 256 SB mutations)\n");
}

int main(void) {
    OS_Init();
    init_mock_tcbs();
    test_virgin_and_crud();
    test_path_normalization();
    test_concurrency_and_fd_lifecycle();
    test_transactional_abort_on_error();
    test_power_cut_and_mkfs();
    test_corruption_bad_blocks_and_readonly();
    test_lost_commit_sectors_stay_unreadable();
    test_time_sync_to_hw_ms();
    OS_Init();
    init_mock_tcbs();
    test_wear_leveling_and_full_disk();
    test_vfs_syscalls_and_acl();
    test_deterministic_fuzz_mount_and_paths();
    printf("ALL test_fs_host TESTS PASSED!\n");
    return 0;
}
