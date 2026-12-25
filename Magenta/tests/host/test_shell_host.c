/*
 * Integration tests: the real shell and the real UserApp task talking to the real syscall handler,
 * console rings, SSH session state and MagentaFS (see host_svc_harness.h).
 */
#define _GNU_SOURCE
#include "host_svc_harness.h"
#include "os_userapp.h"

static h_task_t *g_sh;
static h_task_t *g_app;
static char      g_out[256U * 1024U];
static size_t    g_out_len;
static bool      g_stall_tx;

/* Probe hook: replaces the UserApp body to simulate a buggy or hostile program */
static void (*g_app_probe)(void) = NULL;
static os_userapp_job_t g_probe_job; /* Job as delivered by the kernel to the probe */

static void shell_entry(uintptr_t arg) {
    OS_Shell_RunChannelWithMem(0U, OS_CONSOLE_CH_SSH, (os_shell_mem_t *)arg);
}

static void app_entry(uintptr_t arg) {
    if (g_app_probe != NULL) {
        os_userapp_job_t job;
        while (OS_UserAppPollJob(&job) != OS_OK) {
            OS_Delay(20U);
        }
        g_probe_job = job;
        if (g_app_probe != NULL) {
            g_app_probe();
        }
        os_userapp_result_t res;
        memset(&res, 0, sizeof(res));
        (void)OS_UserAppFinish(&res);
    }
    OS_UserApp_TaskLoop((os_userapp_mem_t *)arg);
}

static void drain(void) {
    if (g_stall_tx) {
        return;
    }
    uint8_t b[256];
    uint32_t n;
    while ((n = OS_Console_SshTxPop(b, sizeof(b))) > 0U) {
        assert(g_out_len + n < sizeof(g_out));
        memcpy(&g_out[g_out_len], b, n);
        g_out_len += n;
    }
    g_out[g_out_len] = '\0';
}

static void out_clear(void) {
    drain();
    g_out_len = 0U;
    g_out[0]  = '\0';
}

static void run_ms(uint32_t ms) {
    uint64_t end = g_host_us + (uint64_t)ms * 1000ULL;
    while (h_step(end)) {
        drain();
    }
    if (g_host_us < end) {
        g_host_us = end;
        OS_Time_SyncToHwMs();
    }
    drain();
}

static bool wait_out(const char *needle, uint32_t ms) {
    uint64_t end = g_host_us + (uint64_t)ms * 1000ULL;
    drain();
    while (strstr(g_out, needle) == NULL) {
        if (g_host_us >= end || !h_step(end)) {
            return false;
        }
        drain();
    }
    return true;
}

/* `ssh host "cmd"`: returns the exit status, output is in g_out */
static int32_t ssh_exec(const char *cmd) {
    OS_Fs_HostResetRateLimiter();
    out_clear();
    uint32_t gen = OS_Console_SshStartSession(OS_SSH_MODE_EXEC, cmd);
    assert(gen != 0U);
    int32_t rc = -1;
    uint64_t end = g_host_us + 60000000ULL;
    while (!OS_Console_SshIsDone(gen, &rc)) {
        if (!h_step(end)) {
            fprintf(stderr, "TIMEOUT: %s\n%s\n", cmd, g_out);
            abort();
        }
        drain();
    }
    drain();
    OS_Console_SshEndSession();
    return rc;
}

#define EXPECT_EXEC(cmd, want) do { \
    int32_t rc_ = ssh_exec(cmd); \
    if (rc_ != (want)) { fprintf(stderr, "'%s' -> %d (expected %d)\n%s\n", cmd, (int)rc_, (int)(want), g_out); abort(); } \
} while (0)
#define EXPECT_OUT(s) do { \
    if (strstr(g_out, (s)) == NULL) { fprintf(stderr, "line %d: missing '%s' in:\n%s\n", __LINE__, s, g_out); abort(); } \
} while (0)

static void type(const char *keys) {
    size_t n = strlen(keys);
    OS_Fs_HostResetRateLimiter();
    while (n > 0U) {
        uint32_t took = OS_Console_SshRxPush((const uint8_t *)keys, (uint32_t)n);
        keys += took;
        n    -= took;
        run_ms(5U);
    }
}

static uint32_t open_pty(void) {
    out_clear();
    uint32_t gen = OS_Console_SshStartSession(OS_SSH_MODE_SHELL, NULL);
    assert(gen != 0U && wait_out("magenta:/home> ", 1000U));
    return gen;
}

/* Kernel-side access used to prepare and inspect files */
static void put_file(const char *path, const char *text) {
    static os_tcb_t adm;
    adm.task_id = 200U;
    adm.caps    = OS_CAP_DEFAULT_USER | OS_CAP_SYS_ADMIN_SET;
    OS_Fs_HostResetRateLimiter();
    int32_t fd = OS_Fs_Open(&adm, path, OS_FS_O_WRONLY | OS_FS_O_CREAT | OS_FS_O_TRUNC);
    assert(fd >= 0);
    size_t len = strlen(text), off = 0U;
    while (off < len) {
        uint32_t c = (len - off > OS_FS_MAX_RW_CHUNK) ? OS_FS_MAX_RW_CHUNK : (uint32_t)(len - off);
        assert(OS_Fs_Write(&adm, fd, text + off, c, NULL) == (int32_t)c);
        off += c;
    }
    assert(OS_Fs_Flush(&adm, fd, NULL) == OS_OK && OS_Fs_Close(&adm, fd, NULL) == OS_OK);
}

static uint32_t open_fds(const os_tcb_t *tcb) {
    /* Every descriptor of `tcb` must be gone: a non-admin quota of 4 would otherwise be reduced */
    uint32_t n = 0U;
    for (int32_t fd = 0; fd < 16; fd++) {
        uint8_t b;
        if (OS_Fs_Read(tcb, fd, &b, 0U) >= 0) {
            n++;
        }
    }
    return n;
}

static void setup(bool with_probe) {
    flash_hal_host_reset();
    h_init();
    assert(OS_Fs_Init() == OS_OK);
    g_stall_tx = false;
    g_out_len  = 0U;
    if (!with_probe) {
        g_app_probe = NULL;
    }
    g_sh = h_add_task("Task_SshShell", shell_entry, (uintptr_t)g_h_domains[0], 3U,
                      OS_TASK_FLAG_SYS_ADMIN | OS_TASK_FLAG_RESTARTABLE);
    assert(OS_MPU_AddTaskRegion(&g_sh->tcb, (uintptr_t)g_h_domains[0], 4096U, OS_MPU_ATTR_USER_RW_DATA, false) == OS_OK);
    assert(OS_MPU_AddTaskRegion(&g_sh->tcb, (uintptr_t)g_h_domains[1], 4096U, OS_MPU_ATTR_USER_RW_DATA, false) == OS_OK);
    OS_Kernel_SetTaskConsoleChannel(&g_sh->tcb, OS_CONSOLE_CH_SSH);

    g_app = h_add_task("Task_UserApp", app_entry, (uintptr_t)g_h_domains[2], 2U, OS_TASK_FLAG_RESTARTABLE);
    for (uint32_t i = 2U; i < 5U; i++) {
        assert(OS_MPU_AddTaskRegion(&g_app->tcb, (uintptr_t)g_h_domains[i], 4096U, OS_MPU_ATTR_USER_RW_DATA, false) == OS_OK);
    }
    /* Registration is fail-closed: wrong channel, extra capabilities, second task */
    assert(OS_UserApp_RegisterTask(NULL) == OS_ERR_PARAM);
    assert(OS_UserApp_RegisterTask(&g_app->tcb) == OS_ERR_PARAM);
    OS_Kernel_SetTaskConsoleChannel(&g_app->tcb, OS_CONSOLE_CH_USERAPP);
    assert(OS_Kernel_SetTaskCaps(&g_app->tcb, OS_CAP_DEFAULT_USER | OS_CAP_APP_EXEC,
                                 g_app->tcb.allowed_gpio_mask, g_app->tcb.ipc_quota) == OS_OK);
    assert(OS_UserApp_RegisterTask(&g_app->tcb) == OS_ERR_PERM);
    assert(OS_Kernel_SetTaskCaps(&g_app->tcb, OS_CAP_DEFAULT_USER | OS_CAP_FS_READ | OS_CAP_FS_WRITE,
                                 g_app->tcb.allowed_gpio_mask, g_app->tcb.ipc_quota) == OS_OK);
    assert(OS_UserApp_RegisterTask(&g_app->tcb) == OS_OK);
    assert(OS_UserApp_RegisterTask(&g_app->tcb) == OS_ERR_PERM);
    h_start();
    run_ms(50U);
}

/* 1. POSIX file commands through one-shot exec sessions */
static void test_posix_commands(void) {
    setup(false);
    EXPECT_EXEC("pwd", 0);                               EXPECT_OUT("/home");
    EXPECT_EXEC("mkdir /home/d", 0);
    EXPECT_EXEC("mkdir /home/d", 1);
    EXPECT_EXEC("echo \"one\" > /home/d/a.txt", 0);
    EXPECT_EXEC("echo two >> d/a.txt", 0);
    EXPECT_EXEC("cat d/a.txt", 0);
    assert(strcmp(g_out, "one\r\ntwo\r\n") == 0);
    EXPECT_EXEC("echo \"a\\nb\\\\n\" > d/e.txt", 0);
    EXPECT_EXEC("cat d/e.txt", 0);
    assert(strcmp(g_out, "a\r\nb\\n\r\n") == 0);
    EXPECT_EXEC("rm d/e.txt", 0);
    EXPECT_EXEC("cp d/a.txt d/b.txt", 0);
    EXPECT_EXEC("mv d/b.txt d/c.txt", 0);
    EXPECT_EXEC("cat d/b.txt", 1);
    EXPECT_EXEC("cat d/c.txt", 0);
    assert(strcmp(g_out, "one\r\ntwo\r\n") == 0);
    EXPECT_EXEC("touch d/t", 0);
    EXPECT_EXEC("ls -l d", 0);                           EXPECT_OUT("a.txt"); EXPECT_OUT("c.txt");
    EXPECT_EXEC("rmdir d", 1);
    EXPECT_EXEC("rm d/a.txt", 0);
    EXPECT_EXEC("rm d/c.txt", 0);
    EXPECT_EXEC("rm d/t", 0);
    EXPECT_EXEC("rmdir d", 0);
    EXPECT_EXEC("cd /nowhere", 1);
    EXPECT_EXEC("df", 0);                                EXPECT_OUT("MOUNTED");
    EXPECT_EXEC("help", 0);                              EXPECT_OUT("check <file.c>");
    EXPECT_OUT("villain <test>");                        EXPECT_OUT("mkfs --force");
    /* Dispatcher: arguments are checked against the command table */
    EXPECT_EXEC("  pwd  ", 0);                           EXPECT_OUT("/home\r\n");
    EXPECT_EXEC("pwd x", 1);                             EXPECT_OUT("Usage: pwd");
    EXPECT_EXEC("mkdir", 1);                             EXPECT_OUT("Usage: mkdir <dir>");
    EXPECT_EXEC("mv a", 1);                              EXPECT_OUT("Usage: mv <src> <dst>");
    EXPECT_EXEC("cp", 1);                                EXPECT_OUT("Usage: cp <src> <dst>");
    EXPECT_EXEC("echo hi >", 1);                         EXPECT_OUT("Usage: echo");
    EXPECT_EXEC("echo", 0);                              EXPECT_OUT("\r\n");
    EXPECT_EXEC("mkfs", 1);                              EXPECT_OUT("Usage: mkfs --force");
    EXPECT_EXEC("run -bg", 1);                           EXPECT_OUT("Usage: run");
    EXPECT_EXEC("helpx", 127);                           EXPECT_OUT("Unknown command: 'helpx'");
    EXPECT_EXEC("pwdpwdpwdpwdpwd", 127);
    EXPECT_EXEC("", 0);
    EXPECT_EXEC("nosuchcmd", 127);
    assert(open_fds(&g_sh->tcb) == 0U);
    assert(OS_Fs_HostValidateActiveSb());
    printf("[PASS] test_posix_commands\n");
}

/* 2. A failed copy must leave the destination untouched */
static void test_cp_failure_keeps_destination(void) {
    setup(false);
    static char big[3001];
    memset(big, 'S', 3000U);
    put_file("/home/src", big);
    put_file("/home/dst", "precious");
    /* Corrupt the source payload in flash: reads then fail their CRC */
    uint8_t *raw = flash_hal_host_raw_ptr();
    uint32_t hits = 0U;
    for (uint32_t s = 0U; s < MGFS_SECTOR_COUNT; s++) {
        uint8_t *sec = raw + (size_t)s * MGFS_SECTOR_SIZE;
        if (sec[100] == 'S' && sec[101] == 'S') {
            sec[100] = 0U;
            hits++;
        }
    }
    assert(hits == 1U);
    EXPECT_EXEC("cp src dst", 1);
    EXPECT_EXEC("cat dst", 0);
    assert(strcmp(g_out, "precious") == 0);
    EXPECT_EXEC("cat src", 1);
    assert(open_fds(&g_sh->tcb) == 0U);
    printf("[PASS] test_cp_failure_keeps_destination\n");
}

/* 3. Interactive session: history, Ctrl+C, cwd, exit; PTY size reaches the user task */
static void test_interactive_session(void) {
    setup(false);
    uint32_t gen = open_pty();
    type("cd /\r");
    assert(wait_out("magenta:/> ", 500U));
    out_clear();
    type("echo first\r");
    assert(wait_out("first\r\nmagenta:/> ", 500U));
    out_clear();
    type("\x1b[A\r"); /* Up arrow recalls the last line */
    assert(wait_out("echo first\r\nfirst\r\n", 500U));
    out_clear();
    type("garbage\x03" "pwd\r");
    assert(wait_out("^C\r\n", 500U) && wait_out("\r\n/\r\n", 500U));
    out_clear();
    type("exit\r");
    run_ms(100U);
    int32_t rc = -1;
    assert(OS_Console_SshIsDone(gen, &rc) && rc == 0);
    OS_Console_SshEndSession();

    /* nano sees 100x30, then a live resize */
    OS_Console_SshSetTermSize(100U, 30U);
    (void)open_pty();
    type("nano /home/n.txt\r");
    assert(wait_out("Magenta nano", 1000U));
    os_shell_mem_t *mem = (os_shell_mem_t *)(void *)g_h_domains[0];
    assert(mem->state.f.nano.cols == 100U && mem->state.f.nano.rows == 30U);
    OS_Console_SshSetTermSize(60U, 20U);
    run_ms(1000U);
    assert(mem->state.f.nano.cols == 60U && mem->state.f.nano.rows == 20U);
    type("hello\x18Y");
    run_ms(500U);
    OS_Console_SshEndSession();
    run_ms(100U);
    EXPECT_EXEC("cat n.txt", 0);
    assert(strcmp(g_out, "hello") == 0);

    /* The next session starts again from 80x24 */
    (void)open_pty();
    type("nano /home/n.txt\r");
    assert(wait_out("Magenta nano", 1000U));
    assert(mem->state.f.nano.cols == 80U && mem->state.f.nano.rows == 24U);
    OS_Console_SshEndSession();
    run_ms(100U);
    printf("[PASS] test_interactive_session\n");
}

/* 4. Output stalled for 3 s (slow network) must resume without losing a byte */
static void test_output_backpressure(void) {
    setup(false);
    static char big[3601];
    for (size_t i = 0U; i < 3600U; i++) {
        big[i] = (char)('a' + (i % 26U));
    }
    put_file("/home/big", big);
    (void)open_pty();
    out_clear();
    g_stall_tx = true;
    type("cat big\r");
    run_ms(3000U);
    g_stall_tx = false;
    assert(wait_out("magenta:/home> ", 3000U));
    EXPECT_OUT(big);
    OS_Console_SshEndSession();
    run_ms(100U);
    printf("[PASS] test_output_backpressure\n");
}

/* 5. check / run / exit codes / diagnostics */
static void test_check_and_run(void) {
    setup(false);
    EXPECT_EXEC("check hello.c", 0);                     EXPECT_OUT("/home/hello.c: OK");
    EXPECT_EXEC("run hello.c", 0);
    EXPECT_EXEC("run nothere.c", 1);                     EXPECT_OUT("cannot read source file");
    EXPECT_EXEC("run", 1);                               EXPECT_OUT("Usage: run");
    put_file("/home/e.c", "int main() {\n  int x = 1\n  return x;\n}\n");
    EXPECT_EXEC("check e.c", 1);                         EXPECT_OUT("/home/e.c:3:3: error:");
    put_file("/home/r.c", "int main() {\n  int z = 0;\n  print(\"before\\n\");\n  return 1 / z;\n}\n");
    EXPECT_EXEC("run r.c", 2);                           EXPECT_OUT("before\r\n"); EXPECT_OUT("/home/r.c:4: runtime error: division by zero");
    put_file("/home/x.c", "int main() { return 300; }");
    EXPECT_EXEC("run x.c", 300 & 0xFF);
    put_file("/home/f.c",
             "char b[64];\nint main() {\n  write_file(\"/home/o.txt\", \"abc\");\n"
             "  append_file(\"/home/o.txt\", \"def\");\n  int n = read_file(\"/home/o.txt\", b);\n"
             "  print(\"%d %s gpio=%d,%d\\n\", n, b, gpio(15, 1), gpio(23, 1));\n  return 0;\n}\n");
    EXPECT_EXEC("run f.c", 0);                           EXPECT_OUT("6 abcdef gpio=0,-");
    assert(open_fds(&g_app->tcb) == 0U);
    printf("[PASS] test_check_and_run\n");
}

/* 6. Ctrl+C, keyboard input, background jobs, kill */
static void test_job_control(void) {
    setup(false);
    put_file("/home/loop.c", "int main() { while (1) { } return 0; }");
    put_file("/home/bg.c", "int main() { int i; for (i = 0; ; i++) { print(\"tick %d\\n\", i); delay(100); } }");
    put_file("/home/key.c", "int main() { int k; while ((k = getchar()) != 'q') { if (k > 0) putchar(k); delay(5); } return 7; }");

    (void)open_pty();
    type("run loop.c\r");
    run_ms(200U);
    out_clear();
    type("\x03");
    assert(wait_out("[stopped]", 1000U) && wait_out("magenta:/home> ", 500U));
    out_clear();
    type("run key.c\r");
    run_ms(100U);
    type("xyz");
    run_ms(200U);
    type("q");
    assert(wait_out("xyz", 1000U) && wait_out("magenta:/home> ", 1000U));
    out_clear();
    type("run -bg bg.c\r");
    assert(wait_out("started in background", 1000U));
    run_ms(1000U);
    type("run loop.c\r");
    assert(wait_out("another job is running", 500U));
    out_clear();
    type("jobs\r");
    assert(wait_out("running bg /home/bg.c", 500U) && wait_out("tick 9", 500U));
    OS_Console_SshEndSession();
    run_ms(500U);

    /* The background job outlives its session and never writes into the next one */
    uint32_t gen = open_pty();
    (void)gen;
    out_clear();
    run_ms(500U);
    assert(g_out_len == 0U);
    type("kill\r");
    assert(wait_out("Stop requested", 500U));
    run_ms(200U);
    out_clear();
    type("jobs\r");
    assert(wait_out("exit code: 130", 500U));
    out_clear();
    type("kill\r");
    assert(wait_out("no running job", 500U));

    /* A foreground job dies with its session */
    type("run loop.c\r");
    run_ms(100U);
    OS_Console_SshEndSession();
    run_ms(300U);
    EXPECT_EXEC("jobs", 0);                              EXPECT_OUT("exit code: 130");
    printf("[PASS] test_job_control\n");
}

/* 7. Isolation: the UserApp task cannot reach the console session, start jobs or outlive its session */
static int32_t g_p_getc, g_p_poll, g_p_done, g_p_start, g_p_stop, g_p_status, g_p_push, g_p_reboot, g_p_mkfs, g_p_faults, g_p_kernel_ptr;
static int32_t g_p_write_after;
static void probe_perms(void) {
    os_ssh_session_ev_t ev;
    os_userapp_job_t job;
    os_userapp_status_t st;
    os_fault_record_t fr;
    memset(&job, 0, sizeof(job));
    job.mode = OS_USERAPP_MODE_RUN_FG;
    g_p_getc   = OS_ConsoleGetChar();
    g_p_poll   = OS_ConsoleSessionPoll(&ev);
    g_p_done   = OS_ConsoleSessionDone(1U, 0);
    g_p_start  = OS_UserAppStart(&job);
    g_p_stop   = OS_UserAppStop();
    g_p_status = OS_UserAppStatus(&st);
    g_p_push   = OS_UserAppPushKey('x');
    g_p_reboot = OS_Reboot();
    g_p_mkfs   = OS_FsMkfs();
    g_p_faults = OS_GetFaultRing(0U, &fr);
    /* Shell memory is not a valid buffer for this task */
    g_p_kernel_ptr = OS_ConsoleWrite((const char *)g_h_domains[0], 16U, 0U);
    assert(OS_ConsoleWrite("probe-ok\r\n", 10U, 0U) == 10);
}
static void probe_session_change(void) {
    OS_Delay(1000U); /* The launching session ends and a new one starts meanwhile */
    g_p_write_after = OS_ConsoleWrite("LEAK", 4U, 0U);
    assert(OS_UserAppCheckStop() == 1);
}
static void probe_nothing(void) {}
static void probe_fault(void) {
    assert(OS_FsOpen("/home/hello.c", OS_FS_O_RDONLY) >= 0);
    h_fault();
}

static void test_isolation(void) {
    g_app_probe = probe_perms;
    setup(true);
    EXPECT_EXEC("run hello.c", 0);                       EXPECT_OUT("probe-ok");
    assert(g_p_getc == OS_ERR_PERM && g_p_poll == OS_ERR_PERM && g_p_done == OS_ERR_PERM);
    assert(g_p_start == OS_ERR_PERM && g_p_stop == OS_ERR_PERM && g_p_status == OS_ERR_PERM && g_p_push == OS_ERR_PERM);
    assert(g_p_reboot == OS_ERR_PERM && g_p_mkfs == OS_ERR_PERM && g_p_faults == OS_ERR_PERM);
    assert(g_p_kernel_ptr == OS_ERR_PARAM);

    g_app_probe = probe_session_change;
    setup(true);
    (void)open_pty();
    type("run hello.c\r");
    run_ms(200U);
    OS_Console_SshEndSession();
    run_ms(100U);
    (void)open_pty();
    g_p_write_after = 0;
    run_ms(1500U);
    assert(g_p_write_after == OS_ERR_DESTROYED && strstr(g_out, "LEAK") == NULL);
    OS_Console_SshEndSession();
    run_ms(100U);

    /* Three contained faults restart the task, the fourth quarantines it. The SSH session survives. */
    g_app_probe = probe_fault;
    setup(true);
    uint32_t gen = open_pty();
    for (uint32_t i = 1U; i <= (uint32_t)g_app->tcb.max_restarts + 1U; i++) {
        out_clear();
        type("run hello.c\r");
        assert(wait_out("contained fault", 2000U) && wait_out("magenta:/home> ", 500U));
        int32_t rc = 0;
        assert(!OS_Console_SshIsDone(gen, &rc));
        assert(g_app->tcb.fault_total == i && open_fds(&g_app->tcb) == 0U);
        run_ms(400U);
    }
    assert(g_app->tcb.state == OS_TASK_STATE_TERMINATED);
    out_clear();
    type("run hello.c\r");
    assert(wait_out("quarantined", 500U) && wait_out("magenta:/home> ", 500U));
    out_clear();
    type("jobs\r");
    assert(wait_out("QUARANTINED", 500U));
    OS_Console_SshEndSession();
    run_ms(100U);
    EXPECT_EXEC("run hello.c", 1);

    /* After a restart the task accepts new jobs, and exit status 139 is reported */
    g_app_probe = probe_fault;
    setup(true);
    EXPECT_EXEC("run hello.c", 139);
    g_app_probe = NULL;
    run_ms(500U);
    EXPECT_EXEC("run hello.c", 0);
    printf("[PASS] test_isolation\n");
}

/* 8. A program printing into a stalled SSH terminal: resumes without loss, stops on Ctrl+C, or gives up */
/* 8. The path handed to the program must not carry the tail of paths used earlier by other tasks */
static void assert_only_path(const char *buf, size_t size, const char *want) {
    size_t n = strlen(want);
    assert(memcmp(buf, want, n + 1U) == 0);
    for (size_t i = n; i < size; i++) {
        assert(buf[i] == '\0');
    }
}

static void test_run_path_has_no_residue(void) {
    g_app_probe = probe_nothing;
    setup(true);
    put_file("/home/a.c", "int main() { return 0; }");
    put_file("/home/very-private-diary-of-somebody.txt", "x");
    EXPECT_EXEC("cat /home/very-private-diary-of-somebody.txt", 0);
    memset(&g_probe_job, 0xAA, sizeof(g_probe_job));
    EXPECT_EXEC("run /home/a.c", 0);
    assert_only_path(g_probe_job.path, sizeof(g_probe_job.path), "/home/a.c");
    printf("[PASS] test_run_path_has_no_residue\n");
}

static void test_run_backpressure(void) {
    setup(false);
    put_file("/home/p.c", "int main() { int i; for (i = 0; i < 300; i++) print(\"line %03d\\n\", i); return 4; }");
    static char want[300 * 10 + 1];
    for (int i = 0; i < 300; i++) {
        (void)snprintf(&want[i * 10], 11U, "line %03u\r\n", (unsigned)i % 1000U);
    }

    (void)open_pty();
    out_clear();
    g_stall_tx = true;
    type("run p.c\r");
    run_ms(3000U);
    g_stall_tx = false;
    assert(wait_out("line 299\r\n", 5000U));
    EXPECT_OUT(want);
    assert(wait_out("magenta:/home> ", 500U));

    /* Ctrl+C while blocked on output */
    g_stall_tx = true;
    type("run p.c\r");
    run_ms(1000U);
    assert(g_app->tcb.fault_total == 0U);
    type("\x03");
    run_ms(100U);
    g_stall_tx = false;
    out_clear();
    run_ms(500U);
    type("jobs\r");
    assert(wait_out("exit code: 130", 1000U));

    /* Session lost while blocked on output */
    g_stall_tx = true;
    type("run p.c\r");
    run_ms(1000U);
    OS_Console_SshEndSession();
    run_ms(200U);
    g_stall_tx = false;
    EXPECT_EXEC("jobs", 0);                              EXPECT_OUT("exit code: 130");

    /* Terminal dead for longer than the 6 s limit: output is dropped, the program still ends */
    uint32_t gen = OS_Console_SshStartSession(OS_SSH_MODE_EXEC, "run p.c");
    g_stall_tx = true;
    run_ms(7000U);
    g_stall_tx = false;
    run_ms(2000U);
    int32_t rc = -1;
    assert(OS_Console_SshIsDone(gen, &rc) && rc == 4);
    OS_Console_SshEndSession();
    run_ms(100U);
    printf("[PASS] test_run_backpressure\n");
}

int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    test_posix_commands();
    test_cp_failure_keeps_destination();
    test_interactive_session();
    test_output_backpressure();
    test_check_and_run();
    test_job_control();
    test_isolation();
    test_run_backpressure();
    test_run_path_has_no_residue();
    printf("ALL test_shell_host TESTS PASSED!\n");
    return 0;
}
