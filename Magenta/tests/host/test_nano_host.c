#define _GNU_SOURCE
#include "host_svc_harness.h"
#include "os_nano.h"

/* The editor runs on the main thread with a mock terminal; files go straight to MagentaFS */
#define g_host_user_ws (*(os_shell_mem_t *)(void *)g_h_domains)
static os_tcb_t g_mock_shell_tcb;

/* =========================================================================
 * Mock Terminal & Slow-Draining 64-Byte Ring Harness for OS_Nano_Run
 * ========================================================================= */
typedef struct {
    const int32_t *keys;
    size_t         key_len;
    size_t         key_pos;
    uint16_t       cols;
    uint16_t       rows;
    /* Trigger resize dynamically on idle poll #1 */
    bool           resize_on_idle;
    uint16_t       resize_cols;
    uint16_t       resize_rows;
    /* Output capture + simulated slow 64-byte ring backpressure */
    char           out_log[65536];
    size_t         out_len;
    uint32_t       slow_ring_cap;    /* 0 = unlimited, 64 = slow 64 B ring */
    uint32_t       slow_ring_chunks;
    uint32_t       fail_writes;      /* Next N write_all calls fail with fail_status */
    os_status_t    fail_status;
    uint32_t       failed_writes;
    /* Optional injected save error */
    os_status_t    inject_write_err;
} nano_mock_t;

static int32_t mock_getc(void *v) {
    nano_mock_t *m = (nano_mock_t *)v;
    if (m->key_pos >= m->key_len) {
        return (int32_t)OS_ERR_DESTROYED;
    }
    return m->keys[m->key_pos++];
}

static void mock_delay(void *v, uint32_t ms) {
    nano_mock_t *m = (nano_mock_t *)v;
    g_host_us += (uint64_t)ms * 1000ULL;
    if (m->resize_on_idle) {
        m->cols = m->resize_cols;
        m->rows = m->resize_rows;
        m->resize_on_idle = false;
    }
}

static os_status_t mock_write_all(void *v, const char *buf, size_t len) {
    nano_mock_t *m = (nano_mock_t *)v;
    if (m->fail_writes > 0U) {
        m->fail_writes--;
        m->failed_writes++;
        return m->fail_status;
    }
    /* Simulate slow 64-byte ring backpressure by draining <= 64 B chunks cleanly */
    size_t off = 0U;
    while (off < len) {
        size_t step = len - off;
        if (m->slow_ring_cap > 0U && step > m->slow_ring_cap) {
            step = m->slow_ring_cap;
        }
        if (m->out_len + step < sizeof(m->out_log)) {
            memcpy(m->out_log + m->out_len, buf + off, step);
            m->out_len += step;
            m->out_log[m->out_len] = '\0';
        }
        m->slow_ring_chunks++;
        off += step;
    }
    return OS_OK;
}

static void mock_term_size(void *v, uint16_t *cols, uint16_t *rows) {
    nano_mock_t *m = (nano_mock_t *)v;
    *cols = m->cols;
    *rows = m->rows;
}

static int32_t mock_fs_open(void *v, const char *path, uint32_t flags) {
    (void)v;
    return OS_Fs_Open(&g_mock_shell_tcb, path, flags);
}
static int32_t mock_fs_read(void *v, int32_t fd, void *buf, uint32_t len) {
    (void)v;
    return OS_Fs_Read(&g_mock_shell_tcb, fd, buf, len);
}
static int32_t mock_fs_write(void *v, int32_t fd, const void *buf, uint32_t len) {
    nano_mock_t *m = (nano_mock_t *)v;
    if (m->inject_write_err != OS_OK) {
        return (int32_t)m->inject_write_err;
    }
    return OS_Fs_Write(&g_mock_shell_tcb, fd, buf, len, NULL);
}
static os_status_t mock_fs_close(void *v, int32_t fd) {
    (void)v;
    (void)OS_Fs_Flush(&g_mock_shell_tcb, fd, NULL);
    return OS_Fs_Close(&g_mock_shell_tcb, fd, NULL);
}
static os_status_t mock_fs_stat(void *v, const char *path, os_fs_stat_t *out) {
    (void)v;
    return OS_Fs_Stat(&g_mock_shell_tcb, path, out);
}

static os_nano_io_t make_nano_io(nano_mock_t *m) {
    os_nano_io_t io = {
        .ctx           = m,
        .getc          = mock_getc,
        .delay_ms      = mock_delay,
        .write_all     = mock_write_all,
        .get_term_size = mock_term_size,
        .fs_open       = mock_fs_open,
        .fs_read       = mock_fs_read,
        .fs_write      = mock_fs_write,
        .fs_close      = mock_fs_close,
        .fs_stat       = mock_fs_stat,
    };
    return io;
}

static void read_file_str(const char *path, char *out, size_t cap) {
    int32_t fd = OS_Fs_Open(&g_mock_shell_tcb, path, OS_FS_O_RDONLY);
    assert(fd >= 0);
    size_t tot = 0U;
    for (;;) {
        int32_t n = OS_Fs_Read(&g_mock_shell_tcb, fd, out + tot, (uint32_t)(cap - 1U - tot));
        assert(n >= 0);
        if (n == 0) break;
        tot += (size_t)n;
    }
    out[tot] = '\0';
    assert(OS_Fs_Close(&g_mock_shell_tcb, fd, NULL) == OS_OK);
}

/* 1. Edit, Navigation (Arrows/Home/End/Del/PgUp/PgDn/Cut/Help), Save & Persist */
static void test_nano_edit_save_and_navigation(void) {
    flash_hal_host_reset();
    assert(OS_Fs_Init() == OS_OK);

    static os_shell_mem_t mem;
    /* Create /home/test.c, type 2 lines, test arrows, Home, End, Del, ^K, ^G, ^O, ^X */
    static const int32_t keys[] = {
        'a', 'b', 'c', '\r',
        'x', 'y', 'z', '\r',
        'd', 'e', 'l',
        0x0B,                          /* ^K cut line 3 ("del") */
        0x1B, '[', 'A',                /* Up -> line 2 */
        0x1B, '[', 'H',                /* Home -> col 0 of line 2 */
        0x1B, '[', '3', '~',           /* Delete 'x' -> "yz" */
        0x1B, '[', 'F',                /* End -> after 'z' */
        '!',
        0x1B, '[', '5', '~',           /* PgUp -> line 1 */
        0x1B, '[', '6', '~',           /* PgDn -> bottom */
        0x1B, '[', 'D',                /* Left */
        0x1B, '[', 'C',                /* Right */
        0x07, ' ',                     /* ^G Help, any key closes it */
        0x0F,                          /* ^O Save */
        0x18                           /* ^X Exit (clean) */
    };
    nano_mock_t m;
    memset(&m, 0, sizeof(m));
    m.keys    = keys;
    m.key_len = sizeof(keys) / sizeof(keys[0]);
    m.cols    = 80U;
    m.rows    = 24U;

    os_nano_io_t io = make_nano_io(&m);
    assert(OS_Nano_Run(&mem.state.f.nano, &mem.text, &io, "/home/test.c") == OS_OK);
    assert(strstr(m.out_log, "Magenta nano") != NULL);
    assert(strstr(m.out_log, "Wrote") != NULL);

    /* Remount & verify exact saved file persisted on Flash */
    assert(OS_Fs_Init() == OS_OK);
    char content[256];
    read_file_str("/home/test.c", content, sizeof(content));
    assert(strcmp(content, "abc\nyz!\n") == 0);
    printf("[PASS] test_nano_edit_save_and_navigation\n");
}

/* 2. Dirty Exit Prompts (Cancel, Yes, No) + Save Error Preserves Buffer! */
static void test_nano_dirty_prompts_and_save_error(void) {
    flash_hal_host_reset();
    assert(OS_Fs_Init() == OS_OK);
    static os_shell_mem_t mem;

    /* Inject real Flash erase failure on all data sectors: ^O Save fails with OS_ERR_IO,
     * MagentaFS aborts transaction cleanly (no /home/err.c created!), nano keeps buffer & stays open! */
    for (uint32_t s = MGFS_DATA_FIRST; s < MGFS_SECTOR_COUNT; s++) {
        flash_hal_host_inject_erase_fail(s, true);
    }
    static const int32_t keys1[] = {
        'H', 'i',
        0x0F,        /* ^O Save fails with real OS_ERR_IO -> stays open! */
        0x18, 'C',   /* ^X -> Cancel */
        0x18, 'N'    /* ^X -> Discard & Exit */
    };
    nano_mock_t m;
    memset(&m, 0, sizeof(m));
    m.keys             = keys1;
    m.key_len          = sizeof(keys1) / sizeof(keys1[0]);
    m.cols             = 80U;
    m.rows             = 24U;

    os_nano_io_t io = make_nano_io(&m);
    assert(OS_Nano_Run(&mem.state.f.nano, &mem.text, &io, "/home/err.c") == OS_OK);
    assert(mem.state.f.nano.dirty == 1U);
    assert(strcmp(mem.text.buf, "Hi") == 0); /* Buffer strictly preserved! */
    assert(strstr(m.out_log, "Error saving") != NULL);
    assert(strstr(m.out_log, "Cancelled") != NULL);
    os_fs_stat_t st;
    assert(OS_Fs_Stat(&g_mock_shell_tcb, "/home/err.c", &st) == OS_ERR_NOT_FOUND);

    /* Restore healthy Flash & verify ^X -> Y saves and exits cleanly */
    flash_hal_host_reset();
    assert(OS_Fs_Init() == OS_OK);
    static const int32_t keys2[] = { 'O', 'K', '\t', '\b', '!', 0x18, 'Y' };
    memset(&m, 0, sizeof(m));
    m.keys    = keys2;
    m.key_len = sizeof(keys2) / sizeof(keys2[0]);
    m.cols    = 80U;
    m.rows    = 24U;
    io = make_nano_io(&m);
    assert(OS_Nano_Run(&mem.state.f.nano, &mem.text, &io, "/home/ok.c") == OS_OK);
    char content[64];
    read_file_str("/home/ok.c", content, sizeof(content));
    assert(strcmp(content, "OK !") == 0);
    printf("[PASS] test_nano_dirty_prompts_and_save_error\n");
}

/* 3. Slow 64-Byte Ring at 200x60 + Dynamic Resize + Disconnect + Reject >4095 B & Dir */
static void test_nano_200x60_slow_ring_resize_and_errors(void) {
    flash_hal_host_reset();
    assert(OS_Fs_Init() == OS_OK);
    static os_shell_mem_t mem;

    /* Reject directory cleanly */
    nano_mock_t m;
    memset(&m, 0, sizeof(m));
    m.cols = 80U; m.rows = 24U;
    os_nano_io_t io = make_nano_io(&m);
    assert(OS_Nano_Run(&mem.state.f.nano, &mem.text, &io, "/home") == OS_ERR_IS_DIR);

    /* Reject file > 4095 B without truncating */
    int32_t fd = OS_Fs_Open(&g_mock_shell_tcb, "/home/huge.txt",
                            OS_FS_O_WRONLY | OS_FS_O_CREAT | OS_FS_O_TRUNC);
    assert(fd >= 0);
    char block[512];
    memset(block, 'Z', sizeof(block));
    for (int i = 0; i < 9; i++) {
        assert(OS_Fs_Write(&g_mock_shell_tcb, fd, block, sizeof(block), NULL) == 512);
    }
    assert(OS_Fs_Flush(&g_mock_shell_tcb, fd, NULL) == OS_OK);
    assert(OS_Fs_Close(&g_mock_shell_tcb, fd, NULL) == OS_OK);
    assert(OS_Nano_Run(&mem.state.f.nano, &mem.text, &io, "/home/huge.txt") == OS_ERR_NO_SPACE);

    /* Slow 64-byte TX ring at 200x60 + idle resize (200x60 -> 100x30) + SSH disconnect */
    static int32_t idle_then_disc[20];
    for (int i = 0; i < 18; i++) idle_then_disc[i] = -1;
    idle_then_disc[18] = 'A';
    idle_then_disc[19] = (int32_t)OS_ERR_DESTROYED;

    memset(&m, 0, sizeof(m));
    m.keys           = idle_then_disc;
    m.key_len        = 20U;
    m.cols           = 200U;
    m.rows           = 60U;
    m.resize_on_idle = true;
    m.resize_cols    = 100U;
    m.resize_rows    = 30U;
    m.slow_ring_cap  = 64U;

    io = make_nano_io(&m);
    assert(OS_Nano_Run(&mem.state.f.nano, &mem.text, &io, "/home/hello.c") == OS_ERR_DESTROYED);
    assert(m.slow_ring_chunks >= 20U);
    assert(mem.state.f.nano.cols == 100U && mem.state.f.nano.rows == 30U);

    /* Horizontal scroll + ESC O H/F + ESC [ 1~/4~ + write_all failure path */
    static int32_t hscroll_keys[70];
    size_t kp = 0U;
    for (int i = 0; i < 45; i++) hscroll_keys[kp++] = 'a' + (i % 26);
    hscroll_keys[kp++] = 0x1B; hscroll_keys[kp++] = 'O'; hscroll_keys[kp++] = 'H';
    hscroll_keys[kp++] = 0x1B; hscroll_keys[kp++] = 'O'; hscroll_keys[kp++] = 'F';
    hscroll_keys[kp++] = 0x1B; hscroll_keys[kp++] = '['; hscroll_keys[kp++] = '1'; hscroll_keys[kp++] = '~';
    hscroll_keys[kp++] = 0x1B; hscroll_keys[kp++] = '['; hscroll_keys[kp++] = '4'; hscroll_keys[kp++] = '~';
    hscroll_keys[kp++] = 0x1B; hscroll_keys[kp++] = 'x'; /* Standalone ESC ignored */
    hscroll_keys[kp++] = 0x18; hscroll_keys[kp++] = 'N';
    memset(&m, 0, sizeof(m));
    m.keys    = hscroll_keys;
    m.key_len = kp;
    m.cols    = 40U;
    m.rows    = 10U;
    io = make_nano_io(&m);
    assert(OS_Nano_Run(&mem.state.f.nano, &mem.text, &io, "/home/hscroll.txt") == OS_OK);

    /* Only a lost console ends the editor */
    memset(&m, 0, sizeof(m));
    m.cols = 80U; m.rows = 24U; m.fail_writes = 1U; m.fail_status = OS_ERR_DESTROYED;
    io = make_nano_io(&m);
    assert(OS_Nano_Run(&mem.state.f.nano, &mem.text, &io, "/home/hello.c") == OS_ERR_DESTROYED);

    /* Invalid NULL params rejected */
    assert(OS_Nano_Run(NULL, &mem.text, &io, "/home/hello.c") == OS_ERR_PARAM);
    printf("[PASS] test_nano_200x60_slow_ring_resize_and_errors (chunks=%u, out=%zu B)\n",
           m.slow_ring_chunks, m.out_len);
}

/* A stalled terminal must neither close the editor nor lose text; the screen is redrawn afterwards */
static void test_nano_survives_output_stall(void) {
    flash_hal_host_reset();
    assert(OS_Fs_Init() == OS_OK);
    static os_shell_mem_t mem;
    static const int32_t keys[] = { 'k', 'e', 'e', 'p', -1, -1, -1, 0x18, 'Y' };
    nano_mock_t m;
    memset(&m, 0, sizeof(m));
    m.keys = keys; m.key_len = sizeof(keys) / sizeof(keys[0]);
    m.cols = 80U; m.rows = 24U;
    m.fail_writes = 3U; m.fail_status = OS_ERR_TIMEOUT;
    os_nano_io_t io = make_nano_io(&m);
    assert(OS_Nano_Run(&mem.state.f.nano, &mem.text, &io, "/home/stall.txt") == OS_OK);
    assert(m.failed_writes == 3U);
    assert(strstr(m.out_log, "Magenta nano") != NULL && strstr(m.out_log, "keep") != NULL);
    char content[32];
    read_file_str("/home/stall.txt", content, sizeof(content));
    assert(strcmp(content, "keep") == 0);
    printf("[PASS] test_nano_survives_output_stall\n");
}

/* ESC[K after a full-width row would erase its last column (pending-wrap state) */
static void test_nano_full_width_row_keeps_last_column(void) {
    flash_hal_host_reset();
    assert(OS_Fs_Init() == OS_OK);
    static os_shell_mem_t mem;
    char row[41];
    for (int i = 0; i < 39; i++) row[i] = 'x';
    row[39] = 'Q';
    row[40] = '\0';
    int32_t fd = OS_Fs_Open(&g_mock_shell_tcb, "/home/w.txt", OS_FS_O_WRONLY | OS_FS_O_CREAT | OS_FS_O_TRUNC);
    assert(fd >= 0 && OS_Fs_Write(&g_mock_shell_tcb, fd, row, 40U, NULL) == 40);
    assert(OS_Fs_Flush(&g_mock_shell_tcb, fd, NULL) == OS_OK && OS_Fs_Close(&g_mock_shell_tcb, fd, NULL) == OS_OK);
    static const int32_t keys[] = { 0x18 };
    nano_mock_t m;
    memset(&m, 0, sizeof(m));
    m.keys = keys; m.key_len = 1U; m.cols = 40U; m.rows = 10U;
    os_nano_io_t io = make_nano_io(&m);
    assert(OS_Nano_Run(&mem.state.f.nano, &mem.text, &io, "/home/w.txt") == OS_OK);
    const char *p = strstr(m.out_log, row);
    assert(p != NULL && strncmp(p + 40, "\x1b[K", 3U) != 0);
    printf("[PASS] test_nano_full_width_row_keeps_last_column\n");
}

/* 4. OS_Shell_ResolvePath Unit + 256 Deterministic Fuzzed Paths */
static uint32_t xorshift32(uint32_t *s) {
    uint32_t x = *s; x ^= x << 13; x ^= x >> 17; x ^= x << 5; *s = x; return x;
}

static void test_shell_resolve_path_and_fuzz(void) {
    char out[OS_FS_PATH_MAX];
    assert(OS_Shell_ResolvePath("/home", "test.c", out, sizeof(out)) && strcmp(out, "/home/test.c") == 0);
    assert(OS_Shell_ResolvePath("/home", "../etc/cfg", out, sizeof(out)) && strcmp(out, "/etc/cfg") == 0);
    assert(OS_Shell_ResolvePath("/home/a/b", "../../../../..", out, sizeof(out)) && strcmp(out, "/") == 0);
    assert(OS_Shell_ResolvePath("/", "./home//./x", out, sizeof(out)) && strcmp(out, "/home/x") == 0);
    assert(!OS_Shell_ResolvePath("/home", "bad\x02name", out, sizeof(out)));

    uint32_t seed = 0xC0FFEE42UL;
    static const char alph[] = "ab/..//\x01\x7f_012345";
    for (int i = 0; i < 256; i++) {
        char arg[140];
        size_t l = (xorshift32(&seed) % 120U) + 1U;
        for (size_t k = 0U; k < l; k++) {
            arg[k] = alph[xorshift32(&seed) % (sizeof(alph) - 1U)];
        }
        arg[l] = '\0';
        if (OS_Shell_ResolvePath("/home/sub", arg, out, sizeof(out))) {
            assert(out[0] == '/');
            assert(strlen(out) < sizeof(out));
            assert(strstr(out, "//") == NULL);
        }
    }
    printf("[PASS] test_shell_resolve_path_and_fuzz (256 fuzzed paths)\n");
}

/* 5. Real os_shell_mem_t 2x4 KB MPU Domain & OS_Syscall_ValidateUserBuffer Audit */
static void test_shell_workspace_mpu_validation(void) {
    OS_Init();
    os_tcb_t sh_tcb;
    os_stack_t sh_stk[256] __attribute__((aligned(32)));

    assert(OS_TaskCreateWithFlags(&sh_tcb, "ShellTest", OS_TaskExit, sh_stk,
                                  (uint32_t)sizeof(sh_stk), 3U, OS_TASK_FLAG_SYS_ADMIN) == OS_OK);
    assert(OS_MPU_AddTaskRegion(&sh_tcb, (uintptr_t)&g_host_user_ws.state, 4096U,
                                OS_MPU_ATTR_USER_RW_DATA, false) == OS_OK);
    assert(OS_MPU_AddTaskRegion(&sh_tcb, (uintptr_t)&g_host_user_ws.text, 4096U,
                                OS_MPU_ATTR_USER_RW_DATA, false) == OS_OK);

    /* Every single SVC-passed buffer in Domain 0 and Domain 1 MUST pass! */
    assert(OS_Syscall_ValidateUserBuffer(&sh_tcb, (uintptr_t)g_host_user_ws.state.f.cwd, sizeof(g_host_user_ws.state.f.cwd), true));
    assert(OS_Syscall_ValidateUserBuffer(&sh_tcb, (uintptr_t)g_host_user_ws.state.f.line, sizeof(g_host_user_ws.state.f.line), true));
    assert(OS_Syscall_ValidateUserBuffer(&sh_tcb, (uintptr_t)g_host_user_ws.state.f.path_a, sizeof(g_host_user_ws.state.f.path_a), true));
    assert(OS_Syscall_ValidateUserBuffer(&sh_tcb, (uintptr_t)g_host_user_ws.state.f.path_b, sizeof(g_host_user_ws.state.f.path_b), true));
    assert(OS_Syscall_ValidateUserBuffer(&sh_tcb, (uintptr_t)g_host_user_ws.state.f.io_buf, sizeof(g_host_user_ws.state.f.io_buf), true));
    assert(OS_Syscall_ValidateUserBuffer(&sh_tcb, (uintptr_t)g_host_user_ws.state.f.nano.path, sizeof(g_host_user_ws.state.f.nano.path), true));
    assert(OS_Syscall_ValidateUserBuffer(&sh_tcb, (uintptr_t)g_host_user_ws.text.buf, sizeof(g_host_user_ws.text.buf), true));

    /* A buffer straddling the 4096-byte MPU boundary MUST be REJECTED! */
    uintptr_t boundary = (uintptr_t)&g_host_user_ws.text;
    assert(!OS_Syscall_ValidateUserBuffer(&sh_tcb, boundary - 8U, 16U, true));
    assert(!OS_Syscall_ValidateUserBuffer(&sh_tcb, boundary - 8U, 16U, false));
    printf("[PASS] test_shell_workspace_mpu_validation (2x4 KB MPU boundary verified)\n");
}

/* Runs the editor on `keys` (saved and closed by the caller's keys) and compares the saved file */
static os_shell_mem_t g_ed_mem;
static nano_mock_t    g_ed;
static void ed_run(const char *initial, const char *keys, size_t nkeys, uint16_t cols) {
    static int32_t k[8192];
    flash_hal_host_reset();
    assert(OS_Fs_Init() == OS_OK);
    if (initial != NULL) {
        int32_t fd = OS_Fs_Open(&g_mock_shell_tcb, "/home/e.c", OS_FS_O_WRONLY | OS_FS_O_CREAT | OS_FS_O_TRUNC);
        assert(fd >= 0);
        for (size_t off = 0U, len = strlen(initial); off < len; ) {
            uint32_t step = (len - off > 512U) ? 512U : (uint32_t)(len - off);
            assert(OS_Fs_Write(&g_mock_shell_tcb, fd, initial + off, step, NULL) == (int32_t)step);
            off += step;
        }
        assert(OS_Fs_Flush(&g_mock_shell_tcb, fd, NULL) == OS_OK && OS_Fs_Close(&g_mock_shell_tcb, fd, NULL) == OS_OK);
    }
    assert(nkeys + 2U <= sizeof(k) / sizeof(k[0]));
    for (size_t i = 0U; i < nkeys; i++) k[i] = (uint8_t)keys[i];
    k[nkeys] = 0x13;      /* ^S */
    k[nkeys + 1U] = 0x18; /* ^X */
    memset(&g_ed, 0, sizeof(g_ed));
    g_ed.keys = k; g_ed.key_len = nkeys + 2U; g_ed.cols = cols; g_ed.rows = 24U;
    os_nano_io_t io = make_nano_io(&g_ed);
    assert(OS_Nano_Run(&g_ed_mem.state.f.nano, &g_ed_mem.text, &io, "/home/e.c") == OS_OK);
}
static void ed_expect(int line, const char *initial, const char *keys, size_t nkeys, const char *want) {
    char got[4200];
    ed_run(initial, keys, nkeys, 80U);
    read_file_str("/home/e.c", got, sizeof(got));
    if (strcmp(got, want) != 0) {
        printf("line %d\n--- got ---\n%s\n--- want ---\n%s\n", line, got, want);
        abort();
    }
}
#define ED(initial, keys, want) ed_expect(__LINE__, initial, keys, sizeof(keys) - 1U, want)
#define UP    "\x1b[A"
#define DOWN  "\x1b[B"
#define RIGHT "\x1b[C"
#define LEFT  "\x1b[D"
#define HOME  "\x1b[H"
#define END   "\x1b[F"
#define EOFK  "\x1b[1;5F"
#define TOPK  "\x1b[1;5H"

static void test_nano_indentation(void) {
    /* Typed with no manual indentation at all */
    ED(NULL, "int main() {\rint i;\rfor (i = 0; i < 3; i++) {\rputs(\"{\");\r}\rreturn 0;\r}\r",
       "int main() {\n    int i;\n    for (i = 0; i < 3; i++) {\n        puts(\"{\");\n    }\n    return 0;\n}\n");
    /* Brace-less bodies: one level in, back out after the statement, nested ones too */
    ED(NULL, "f() {\rif (a)\rb();\relse\rc();\rfor (;;)\rwhile (x)\ry();\rz();\r}",
       "f() {\n    if (a)\n        b();\n    else\n        c();\n    for (;;)\n        while (x)\n            y();\n    z();\n}");
    ED(NULL, "f()\r{\rif (a)\r{\rb();\r} else {\rc();\r}\r}", /* Brace on its own line */
       "f()\n{\n    if (a)\n    {\n        b();\n    } else {\n        c();\n    }\n}");
    ED(NULL, "f() {}" LEFT "\rx;", "f() {\n    x;\n}");                 /* Enter between braces */
    ED(NULL, "f() { // {\rx; /* { */\ry = '{';\r}", "f() { // {\n    x; /* { */\n    y = '{';\n}");
    ED(NULL, "f() {\r\r\rx", "f() {\n\n\n    x");                         /* No trailing blanks */
    ED("    a b", EOFK LEFT LEFT "\r", "    a\n    b");                   /* Split keeps alignment */
    ED("    ab", HOME "\r", "\n    ab");
    ED("\tif (a) {", EOFK "\rb", "\tif (a) {\n\t\tb");                    /* Tab-indented files stay so */
    ED(NULL, "a\tb\t\tc", "a   b       c");                               /* Tab goes to the next stop */
    ED(NULL, "\t\t\x7f" "x", "    x");                                    /* Backspace undoes one level */
    ED(NULL, "\t  \x7f" "x", "    x");
    ED("      ab\n\tc", EOFK "\x1b[Z" UP "\x1b[Z" "\x1b[Z" "\x1b[Z", "ab\nc");
    ED(NULL, "a\r\nb", "a\nb");                                           /* CR LF is one Enter */
    ED(NULL, "}", "}");
    printf("[PASS] test_nano_indentation\n");
}

static void test_nano_bracketed_paste(void) {
    ED(NULL, "f() {\r\x1b[200~if (a) {\r\n\tb();\r    }\x18\x0b\x1b[201~", "f() {\n    if (a) {\n    b();\n    }");
    ED(NULL, "x \x1b[200~one two\rthree\x1b[201~\x1a", "x ");             /* One undo step */
    ED(NULL, "x\x1b[200~\x1b[201~y", "xy");
    /* A lost end marker must not leave the keyboard dead */
    static int32_t k[400];
    size_t n = 0U;
    for (const char *p = "\x1b[200~ab"; *p != '\0'; p++) k[n++] = *p;
    for (int i = 0; i < 320; i++) k[n++] = -1;
    k[n++] = 0x18; k[n++] = 'N';
    memset(&g_ed, 0, sizeof(g_ed));
    g_ed.keys = k; g_ed.key_len = n; g_ed.cols = 80U; g_ed.rows = 24U;
    os_nano_io_t io = make_nano_io(&g_ed);
    assert(OS_Nano_Run(&g_ed_mem.state.f.nano, &g_ed_mem.text, &io, "/home/p.c") == OS_OK);
    assert(strcmp(g_ed_mem.text.buf, "ab") == 0);
    assert(strstr(g_ed.out_log, "\x1b[?2004h") != NULL && strstr(g_ed.out_log, "\x1b[?2004l") != NULL);
    printf("[PASS] test_nano_bracketed_paste\n");
}

static void test_nano_undo_cut_paste(void) {
    ED(NULL, "one two\x1a", "one ");                                      /* Word by word */
    ED(NULL, "one two\x1a\x1bu\x1a", "");
    ED("abc", EOFK "\x7f\x7f\x1a", "abc");
    ED("abc", "\x1b[3~\x1b[3~\x1a", "abc");
    ED(NULL, "f() {\rx\x1a\x1a", "f() {");
    ED("    x", EOFK LEFT "}\x1a", "    x");
    ED("a\nb\nc\nd\n", DOWN "\x0b\x0b" DOWN "\x15", "a\nd\nb\nc\n");      /* Two cuts, one paste */
    ED("a\nb\nc\n", "\x0b" DOWN "\x0b\x15\x15", "b\nc\nc\n");             /* Separate cuts replace */
    ED("a\nb\nc\n", "\x0b\x0b\x1a", "b\nc\n");
    ED("a\nlast", DOWN "\x0b" UP "\x15", "last\na\n");                    /* No joined lines */
    ED("a\nlast", DOWN "\x0b" UP "\x15\x1a", "a\n");
    ED("", "\x0b\x15", "");
    /* Lines longer than the undo journal: still recoverable from the clipboard, at any fill level */
    char big[4096];
    memset(big, 'q', sizeof(big));
    big[1500] = '\n';
    big[4095] = '\0';
    ED(big, "\x0b\x1a\x15", big);
    ED(big, "\x0b\x0b\x15", big);
    ED("a\nlast", DOWN "\x0b\x15", "a\nlast");
    ED(big, "z\x0b\x15", big);                                            /* Full buffer rejects 'z' */
    ED(big, "\x0b\x15\x1a\x15", big);                                    /* Undoing the paste must not lose it */
    /* Journal overflow drops the oldest steps only */
    static char many[4000];
    size_t n = 0U;
    for (int i = 0; i < 300; i++) { many[n++] = 'w'; many[n++] = ' '; }
    for (int i = 0; i < 20; i++) many[n++] = 0x1A;
    char want[600];
    for (int i = 0; i < 280; i++) { want[2 * i] = 'w'; want[2 * i + 1] = ' '; }
    want[560] = '\0';
    ed_expect(__LINE__, NULL, many, n, want);
    printf("[PASS] test_nano_undo_cut_paste\n");
}

static void test_nano_movement_search_utf8(void) {
    ED("long line\nab\nlong line", RIGHT RIGHT RIGHT RIGHT RIGHT DOWN DOWN "X", "long line\nab\nlong Xline");
    ED("\tab\n123456", RIGHT DOWN "X", "\tab\n1234X56");                  /* Tabs count as 4 columns */
    ED("foo bar(baz)", "\x1b[1;5C\x1b[1;5CX\x1b[1;5D\x1b[1;5DY", "foo Ybar(Xbaz)");
    ED("    ab", EOFK HOME "X" HOME HOME "Y", "Y    Xab");
    ED("a\nb\nc", EOFK "1" TOPK "2", "2a\nb\nc1");
    ED("one\nTwo\ntwo", "\x17two\rX\x17\rY", "one\nXTwo\nYtwo");          /* Case-insensitive, repeat */
    ED("one\ntwo", DOWN "\x06ONE\rX", "Xone\ntwo");                       /* Wraps around */
    assert(strstr(g_ed.out_log, "Search wrapped") != NULL);
    ED("one", "\x17zz\rX\x17q\x7f\x1b[Aone\x03Y\x17\x18", "XYone");
    assert(strstr(g_ed.out_log, "not found") != NULL && strstr(g_ed.out_log, "Cancelled") != NULL);
    ED("1\n2\n3\n4", "\x1f" "3\rX\x1bg99\rY\x1fzz\r\x1bg\x03", "1\n2\nX3\nY4");
    /* Accented letters are typed, shown, crossed and erased as one character */
    ED(NULL, "perch\xc3\xa9 \xe2\x82\xac!" LEFT LEFT "\x7f" LEFT "X" "\x80", "perchX\xc3\xa9\xe2\x82\xac!");
    assert(strstr(g_ed.out_log, "perch\xc3\xa9") != NULL);
    ED("\xc3\xa8 \xff \xcc\x81 \xf0\x9f\x98\x80z", "\x1b[3~" EOFK LEFT "\x7f\x0c", " \xff \xcc\x81 z");
    assert(strstr(g_ed.out_log, " . . ") != NULL);
    ED("a", "\x1bn\x1bn\x07q", "a");                                      /* Line numbers, help */
    assert(strstr(g_ed.out_log, " 1 \x1b[0ma") != NULL && strstr(g_ed.out_log, "Shift+Tab") != NULL);
    /* Arrows at the exit prompt must not leak into the text */
    ED("a", "b\x18" UP "c", "ba");
    printf("[PASS] test_nano_movement_search_utf8\n");
}

/* Losing the console with unsaved text leaves <file>.save, and the original untouched */
static void test_nano_rescue_on_disconnect(void) {
    char got[64];
    ed_run("old", "", 0U, 80U);
    static const int32_t k[] = { 'n', 'e', 'w', ' ' };
    memset(&g_ed, 0, sizeof(g_ed));
    g_ed.keys = k; g_ed.key_len = 4U; g_ed.cols = 80U; g_ed.rows = 24U; /* Out of keys = disconnected */
    os_nano_io_t io = make_nano_io(&g_ed);
    assert(OS_Nano_Run(&g_ed_mem.state.f.nano, &g_ed_mem.text, &io, "/home/e.c") == OS_ERR_DESTROYED);
    read_file_str("/home/e.c", got, sizeof(got));
    assert(strcmp(got, "old") == 0);
    read_file_str("/home/e.c.save", got, sizeof(got));
    assert(strcmp(got, "new old") == 0);
    g_ed.key_pos = 4U; g_ed.out_len = 0U;       /* Reopened: told about it; unchanged text writes nothing */
    uint32_t fd_seq = 0U;
    os_fs_info_t info;
    assert(OS_Fs_GetInfo(&g_mock_shell_tcb, &info) == OS_OK);
    fd_seq = info.seq;
    assert(OS_Nano_Run(&g_ed_mem.state.f.nano, &g_ed_mem.text, &io, "/home/e.c") == OS_ERR_DESTROYED);
    assert(strstr(g_ed.out_log, "Unsaved work found") != NULL);
    assert(OS_Fs_GetInfo(&g_mock_shell_tcb, &info) == OS_OK && info.seq == fd_seq);
    /* Name too long for the suffix: the fallback file is used */
    static const char longn[] = "/home/abcdefghijklmnopqrstuvwxyz0123456789abcdefghi";
    g_ed.key_pos = 0U;
    assert(OS_Nano_Run(&g_ed_mem.state.f.nano, &g_ed_mem.text, &io, longn) == OS_ERR_DESTROYED);
    read_file_str("/home/nano.save", got, sizeof(got));
    assert(strcmp(got, "new ") == 0);
    printf("[PASS] test_nano_rescue_on_disconnect\n");
}

/* Random keys: limits hold, the clipboard never overlaps the text, and undoing it all restores the file */
static void test_nano_fuzz(void) {
    static const char *const tok[] = {
        "\r", "\t", "\x7f", "{", "}", "if (a)", "x;", " ", "\xc3\xa8", "\xff", "\x0b", "\x15", "\x1a", "\x1b[3~",
        "\x1b[Z", UP, DOWN, LEFT, RIGHT, HOME, END, TOPK, EOFK, "\x1b[5~", "\x1b[6~", "\x1b[1;5C", "\x1b[1;5D",
        "\x1b[200~a\r\tb\x1b[201~", "\x17x\r", "\x1f" "3\r", "\x1bn", "\"", "/*", "word "
    };
    uint32_t seed = 0x5EED1234UL;
    static char keys[8000];
    static char start[4096];
    for (int run = 0; run < 1500; run++) {
        size_t ilen = (run % 3 == 0) ? 0U : (run % 3 == 1) ? xorshift32(&seed) % 200U : 3900U + xorshift32(&seed) % 196U;
        for (size_t i = 0U; i < ilen; i++) start[i] = "ab {}\t\n;\xc3\xa8"[xorshift32(&seed) % 10U];
        start[ilen] = '\0';
        size_t n = 0U;
        bool   short_run = run % 2 == 0;
        for (uint32_t i = 0U, cnt = short_run ? 12U : 250U; i < cnt; i++) {
            const char *t = tok[xorshift32(&seed) % (sizeof(tok) / sizeof(tok[0]))];
            if (short_run && (*t == 0x0B || *t == 0x15)) continue;       /* Big cuts may exceed the journal */
            memcpy(keys + n, t, strlen(t));
            n += strlen(t);
        }
        if (short_run) { memset(keys + n, 0x1A, 60U); n += 60U; }
        ed_run(start, keys, n, (uint16_t)(40U + xorshift32(&seed) % 60U));
        const os_nano_state_t *st = &g_ed_mem.state.f.nano;
        assert(st->len + 1U + st->clip_len <= 4096U && st->cursor <= st->len);
        assert(st->undo_len <= OS_NANO_UNDO_SIZE && strlen(g_ed_mem.text.buf) == st->len);
        if (short_run) assert(strcmp(g_ed_mem.text.buf, start) == 0);
    }
    printf("[PASS] test_nano_fuzz (1500 sessions)\n");
}

int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 0); /* Keep progress visible if a check aborts */
    OS_Init();
    memset(&g_mock_shell_tcb, 0, sizeof(g_mock_shell_tcb));
    g_mock_shell_tcb.task_id = 1U;
    g_mock_shell_tcb.caps    = OS_CAP_DEFAULT_USER | OS_CAP_SYS_ADMIN_SET;

    test_nano_edit_save_and_navigation();
    test_nano_dirty_prompts_and_save_error();
    test_nano_200x60_slow_ring_resize_and_errors();
    test_nano_survives_output_stall();
    test_nano_full_width_row_keeps_last_column();
    test_nano_indentation();
    test_nano_bracketed_paste();
    test_nano_undo_cut_paste();
    test_nano_movement_search_utf8();
    test_nano_rescue_on_disconnect();
    test_nano_fuzz();
    test_shell_resolve_path_and_fuzz();
    test_shell_workspace_mpu_validation();
    printf("ALL test_nano_host TESTS PASSED!\n");
    return 0;
}
