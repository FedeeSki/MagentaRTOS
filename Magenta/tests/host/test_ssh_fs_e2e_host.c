/*
 * End-to-end: a real OpenSSH client against magenta_sshd, with the real shell, MagentaFS, nano and
 * the isolated C runtime behind the real syscall handler.
 *
 * magenta_sshd runs on the main thread and pumps the cooperative scheduler of host_svc_harness.h
 * from its I/O callbacks, so the virtual clock follows real time. The client runs on a helper thread.
 */
#define _GNU_SOURCE
#include "host_svc_harness.h"
#include "os_userapp.h"
#include "ssh_crypto.h"
#include "ssh_server.h"
#include "mbedtls/base64.h"

#include <signal.h>
#include <arpa/inet.h>
#include <poll.h>
#include <pty.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* Test-only P-256 scalar, not a real secret */
static const char *TEST_HOST_PRIV_HEX = "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721";

static uint64_t real_ms(void) {
    struct timespec ts;
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

static uint64_t g_last_real;
static void pump(void) {
    uint64_t now = real_ms();
    uint32_t d = (now - g_last_real > 20ULL) ? 20U : (uint32_t)(now - g_last_real);
    g_last_real = now;
    if (d > 0U) {
        h_run_ms(d);
    }
}

/* ================= Server I/O ================= */
static uint16_t g_sizes[8][2];
static uint32_t g_nsizes;

static int32_t io_read(void *c, uint8_t *b, size_t max, uint32_t timeout_ms) {
    uint64_t dl = real_ms() + timeout_ms;
    for (;;) {
        pump();
        struct pollfd p = { .fd = *(int *)c, .events = POLLIN };
        int pr = poll(&p, 1, (timeout_ms == 0U) ? 0 : 1);
        if (pr > 0) {
            ssize_t n = recv(*(int *)c, b, max, 0);
            return (n > 0) ? (int32_t)n : -1;
        }
        if (real_ms() >= dl) {
            return 0;
        }
    }
}
static bool io_write(void *c, const uint8_t *b, size_t n, uint32_t timeout_ms) {
    (void)timeout_ms;
    while (n > 0U) {
        ssize_t w = send(*(int *)c, b, n, MSG_NOSIGNAL);
        if (w <= 0) {
            return false;
        }
        b += w;
        n -= (size_t)w;
    }
    return true;
}
static uint64_t io_time(void *c) { (void)c; pump(); return real_ms(); }
static void io_sleep(void *c, uint32_t ms) { (void)c; usleep(ms * 1000U); pump(); }
static uint32_t io_start(void *c, uint8_t mode, const char *cmd) { (void)c; OS_Fs_HostResetRateLimiter(); return OS_Console_SshStartSession(mode, cmd); }
static void io_end(void *c) { (void)c; OS_Console_SshEndSession(); }
static uint32_t io_rx(void *c, const uint8_t *b, uint32_t n) { (void)c; return OS_Console_SshRxPush(b, n); }
static uint32_t io_tx(void *c, uint8_t *b, uint32_t n) { (void)c; return OS_Console_SshTxPop(b, n); }
static uint32_t io_avail(void *c) { (void)c; return OS_Console_SshTxAvailable(); }
static bool io_done(void *c, uint32_t g, int32_t *e) { (void)c; return OS_Console_SshIsDone(g, e); }
static void io_auth(void *c, bool ok) { (void)c; (void)ok; }
static void io_kex(void *c, uint8_t k) { (void)c; assert(k == OS_SSH_KEX_PQ_MLKEM768_X25519); }
static void io_size(void *c, uint16_t cols, uint16_t rows) {
    (void)c;
    if (g_nsizes < 8U) {
        g_sizes[g_nsizes][0] = cols;
        g_sizes[g_nsizes++][1] = rows;
    }
    OS_Console_SshSetTermSize(cols, rows);
}

/* ================= Fixture ================= */
static char                g_dir[] = "/tmp/magenta_ssh_fs_XXXXXX";
static char                g_opts[700];
static int                 g_lfd;
static ssh_server_config_t g_cfg;
static ssh_session_work_t  g_work;

typedef struct {
    const char *cmd;        /* NULL = interactive PTY dialogue */
    char        out[65536];
    int         rc;
} client_t;

static void serve_one(void) {
    struct pollfd p = { .fd = g_lfd, .events = POLLIN };
    assert(poll(&p, 1, 10000) == 1);
    int cfd = accept(g_lfd, NULL, NULL);
    assert(cfd >= 0);
    ssh_io_t io;
    memset(&io, 0, sizeof(io));
    io.ctx = &cfd;               io.read_some = io_read;      io.write_all = io_write;
    io.get_time_ms = io_time;    io.sleep_ms = io_sleep;      io.session_start = io_start;
    io.session_end = io_end;     io.rx_push = io_rx;          io.tx_pop = io_tx;
    io.tx_available = io_avail;  io.is_done = io_done;        io.on_auth_event = io_auth;
    io.on_kex_event = io_kex;    io.set_term_size = io_size;
    g_nsizes = 0U;
    (void)magenta_sshd_handle_connection(&io, &g_cfg, &g_work);
    close(cfd);
    h_run_ms(100U);
}

static void *client_exec(void *v) {
    client_t *c = (client_t *)v;
    char line[1200];
    (void)snprintf(line, sizeof(line), "ssh %s magenta@127.0.0.1 '%s' 2>&1 </dev/null", g_opts, c->cmd);
    FILE *fp = popen(line, "r");
    assert(fp != NULL);
    size_t n = fread(c->out, 1U, sizeof(c->out) - 1U, fp);
    c->out[n] = '\0';
    int st = pclose(fp);
    c->rc = WIFEXITED(st) ? WEXITSTATUS(st) : -1;
    return NULL;
}

static client_t g_cl;
static void ssh_expect(const char *cmd, int rc, const char *needle) {
    memset(&g_cl, 0, sizeof(g_cl));
    g_cl.cmd = cmd;
    pthread_t t;
    assert(pthread_create(&t, NULL, client_exec, &g_cl) == 0);
    serve_one();
    assert(pthread_join(t, NULL) == 0);
    if (g_cl.rc != rc || (needle != NULL && strstr(g_cl.out, needle) == NULL)) {
        fprintf(stderr, "ssh '%s' -> %d (expected %d, '%s')\n%s\n", cmd, g_cl.rc, rc, needle ? needle : "", g_cl.out);
        abort();
    }
}

/* Read the PTY until `needle` shows up after the last match */
static size_t g_seen;
static void pty_wait(int fd, client_t *c, const char *needle) {
    uint64_t dl = real_ms() + 10000ULL;
    size_t len = strlen(c->out);
    for (;;) {
        char *hit = strstr(c->out + g_seen, needle);
        if (hit != NULL) {
            g_seen = (size_t)(hit - c->out) + strlen(needle);
            return;
        }
        struct pollfd p = { .fd = fd, .events = POLLIN };
        if (poll(&p, 1, 100) > 0) {
            ssize_t r = read(fd, c->out + len, sizeof(c->out) - 1U - len);
            if (r > 0) {
                len += (size_t)r;
                c->out[len] = '\0';
            }
        }
        if (real_ms() > dl) {
            fprintf(stderr, "PTY: timeout waiting for '%s'\n%s\n", needle, c->out + g_seen);
            abort();
        }
    }
}
static void pty_send(int fd, const char *s) { assert(write(fd, s, strlen(s)) == (ssize_t)strlen(s)); }

static int g_pty_fd;
static void *client_pty(void *v) {
    client_t *c = (client_t *)v;
    int fd = g_pty_fd;
    g_seen = 0U;
    pty_wait(fd, c, "magenta:/home> ");
    pty_send(fd, "cd /home/test\r");
    pty_wait(fd, c, "magenta:/home/test> ");
    pty_send(fd, "nano sq.c\r");
    pty_wait(fd, c, "Magenta nano");
    pty_wait(fd, c, "\x1b[60;1H");                      /* Footer on the 60th row of a 200x60 terminal */
    struct winsize ws = { .ws_row = 30U, .ws_col = 100U };
    assert(ioctl(fd, TIOCSWINSZ, &ws) == 0);           /* window-change while editing */
    pty_wait(fd, c, "\x1b[30;1H");
    pty_send(fd, "int main() {\rint i;\rfor (i = 1; i < 4; i++) print(\"sq=%d\\n\", i * i);\rreturn 5;\r}\r");
    usleep(300000);
    pty_send(fd, "\x0f");                              /* ^O */
    pty_wait(fd, c, "Wrote");
    pty_send(fd, "\x18");                              /* ^X */
    pty_wait(fd, c, "magenta:/home/test> ");
    pty_send(fd, "run sq.c\r");
    pty_wait(fd, c, "sq=1\r\nsq=4\r\nsq=9\r\n");
    pty_wait(fd, c, "magenta:/home/test> ");
    pty_send(fd, "run s.c\r");
    pty_wait(fd, c, "spinning");
    pty_send(fd, "\x03");
    pty_wait(fd, c, "[stopped]");
    pty_wait(fd, c, "magenta:/home/test> ");
    pty_send(fd, "exit\r");
    return NULL;
}

/* A paste four times larger than the channel window arrives complete and is not re-indented */
static char g_paste[4096];
static void *client_paste(void *v) {
    client_t *c = (client_t *)v;
    g_seen = 0U;
    size_t n = 0U;
    for (int i = 0; i < 68; i++) {
        n += (size_t)snprintf(g_paste + n, sizeof(g_paste) - n,
                              "    line %03d { \"abcdefghijklmnopqrstuvwxyz0123456789\" };\r", i);
    }
    pty_wait(g_pty_fd, c, "magenta:/home> ");
    pty_send(g_pty_fd, "nano p.txt\r");
    pty_wait(g_pty_fd, c, "New File");
    pty_send(g_pty_fd, "\x1b[200~");
    pty_send(g_pty_fd, g_paste);
    pty_send(g_pty_fd, "\x1b[201~");
    pty_wait(g_pty_fd, c, "Ln 69, Col 1 ");
    pty_send(g_pty_fd, "\x13");
    pty_wait(g_pty_fd, c, "Wrote");
    pty_send(g_pty_fd, "\x18");
    pty_wait(g_pty_fd, c, "magenta:/home> ");
    pty_send(g_pty_fd, "exit\r");
    return NULL;
}

/* The connection drops with unsaved text in the editor */
static pid_t g_pty_pid;
static void *client_drop(void *v) {
    client_t *c = (client_t *)v;
    g_seen = 0U;
    pty_wait(g_pty_fd, c, "magenta:/home> ");
    pty_send(g_pty_fd, "nano lost.c\r");
    pty_wait(g_pty_fd, c, "New File");
    pty_send(g_pty_fd, "int main() {\rreturn 7;\r}\r");
    pty_wait(g_pty_fd, c, "Ln 4, Col 1 ");
    assert(kill(g_pty_pid, SIGKILL) == 0);
    return NULL;
}

/* Runs one interactive OpenSSH session on a 200x60 terminal; returns its wait status */
static int pty_session(void *(*client)(void *)) {
    struct winsize ws = { .ws_row = 60U, .ws_col = 200U };
    char cmd[900];
    g_pty_pid = forkpty(&g_pty_fd, NULL, NULL, &ws);
    assert(g_pty_pid >= 0);
    if (g_pty_pid == 0) {
        (void)snprintf(cmd, sizeof(cmd), "exec ssh %s -tt magenta@127.0.0.1", g_opts);
        execl("/bin/sh", "sh", "-c", cmd, (char *)NULL);
        _exit(127);
    }
    memset(&g_cl, 0, sizeof(g_cl));
    pthread_t t;
    assert(pthread_create(&t, NULL, client, &g_cl) == 0);
    serve_one();
    assert(pthread_join(t, NULL) == 0);
    int st = 0;
    assert(waitpid(g_pty_pid, &st, 0) == g_pty_pid);
    close(g_pty_fd);
    return st;
}

static void shell_entry(uintptr_t a) { OS_Shell_RunChannelWithMem(0U, OS_CONSOLE_CH_SSH, (os_shell_mem_t *)a); }
static void app_entry(uintptr_t a) { OS_UserApp_TaskLoop((os_userapp_mem_t *)a); }

static void boot(void) {
    h_init();
    assert(OS_Fs_Init() == OS_OK);
    h_task_t *sh = h_add_task("Task_SshShell", shell_entry, (uintptr_t)g_h_domains[0], 3U, OS_TASK_FLAG_SYS_ADMIN);
    h_task_t *app = h_add_task("Task_UserApp", app_entry, (uintptr_t)g_h_domains[2], 2U, OS_TASK_FLAG_RESTARTABLE);
    for (uint32_t i = 0U; i < 5U; i++) {
        assert(OS_MPU_AddTaskRegion((i < 2U) ? &sh->tcb : &app->tcb, (uintptr_t)g_h_domains[i], 4096U,
                                    OS_MPU_ATTR_USER_RW_DATA, false) == OS_OK);
    }
    OS_Kernel_SetTaskConsoleChannel(&sh->tcb, OS_CONSOLE_CH_SSH);
    OS_Kernel_SetTaskConsoleChannel(&app->tcb, OS_CONSOLE_CH_USERAPP);
    assert(OS_Kernel_SetTaskCaps(&app->tcb, OS_CAP_DEFAULT_USER | OS_CAP_FS_READ | OS_CAP_FS_WRITE,
                                 app->tcb.allowed_gpio_mask, app->tcb.ipc_quota) == OS_OK);
    assert(OS_UserApp_RegisterTask(&app->tcb) == OS_OK);
    h_start();
    g_last_real = real_ms();
    h_run_ms(20U);
}

int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    assert(ssh_crypto_selftest());
    assert(mkdtemp(g_dir) != NULL);
    char cmd[900], line[512];
    (void)snprintf(cmd, sizeof(cmd), "ssh-keygen -q -t ecdsa -b 256 -N '' -f '%s/id'", g_dir);
    assert(system(cmd) == 0);
    (void)snprintf(cmd, sizeof(cmd), "%s/id.pub", g_dir);
    FILE *f = fopen(cmd, "r");
    assert(f != NULL && fgets(line, sizeof(line), f) != NULL);
    fclose(f);

    static uint8_t blob[SSH_HOSTKEY_BLOB_MAX];
    static ssh_p256_keypair_t host;
    size_t blob_len = 0U, b64_len = 0U;
    unsigned char b64[256];
    assert(ssh_crypto_parse_openssh_p256_pubkey(line, blob, sizeof(blob), &blob_len));
    assert(ssh_crypto_p256_load_hex(TEST_HOST_PRIV_HEX, &host));
    assert(mbedtls_base64_encode(b64, sizeof(b64), &b64_len, host.ssh_blob, host.ssh_blob_len) == 0);

    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t sl = sizeof(sin);
    g_lfd = socket(AF_INET, SOCK_STREAM, 0);
    assert(g_lfd >= 0 && bind(g_lfd, (struct sockaddr *)&sin, sl) == 0 && listen(g_lfd, 4) == 0);
    assert(getsockname(g_lfd, (struct sockaddr *)&sin, &sl) == 0);
    unsigned port = ntohs(sin.sin_port);

    (void)snprintf(cmd, sizeof(cmd), "%s/kh", g_dir);
    f = fopen(cmd, "w");
    assert(f != NULL);
    fprintf(f, "[127.0.0.1]:%u ecdsa-sha2-nistp256 %.*s\n", port, (int)b64_len, (char *)b64);
    fclose(f);
    (void)snprintf(g_opts, sizeof(g_opts),
                   "-F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=%s/kh "
                   "-o GlobalKnownHostsFile=/dev/null -o IdentitiesOnly=yes -i %s/id -p %u", g_dir, g_dir, port);

    g_cfg.host_key = &host;
    g_cfg.username = "magenta";
    g_cfg.authorized_pubkey_blob = blob;
    g_cfg.authorized_pubkey_len = blob_len;
    g_cfg.auth_backoff_unit_ms = 50U;

    flash_hal_host_reset();
    boot();

    OS_Console_SshSetTermSize(33U, 11U); /* Left behind by an earlier connection */
    ssh_expect("mkdir /home/test", 0, NULL);
    assert(g_nsizes >= 1U && g_sizes[0][0] == 80U && g_sizes[0][1] == 24U);
    ssh_expect("mkdir /home/test", 1, "err=");
    ssh_expect("echo \"int main(){return 3;}\" > /home/test/a.c", 0, NULL);
    ssh_expect("cat /home/test/a.c", 0, "int main(){return 3;}\r\n");
    ssh_expect("check /home/test/a.c", 0, "/home/test/a.c: OK");
    ssh_expect("run /home/test/a.c", 3, NULL);
    ssh_expect("echo \"int main(){int z=0;return 1/z;}\" > /home/test/z.c", 0, NULL);
    ssh_expect("run /home/test/z.c", 2, "division by zero");
    ssh_expect("echo \"int main(){return }\" > /home/test/b.c", 0, NULL);
    ssh_expect("check /home/test/b.c", 1, "/home/test/b.c:1:19: error:");
    ssh_expect("echo \"int main(){puts(\"spinning\");while(1);}\" >/home/test/s.c", 0, NULL);
    ssh_expect("cp /home/test/a.c /home/c.c", 0, NULL);
    ssh_expect("mv /home/c.c /home/d.c", 0, NULL);
    ssh_expect("rm /home/d.c", 0, NULL);
    ssh_expect("cat /home/d.c", 1, "cannot open");
    ssh_expect("df", 0, "MOUNTED");
    printf("[PASS] OpenSSH exec: files, check, run, exit codes\n");

    /* Interactive 200x60 PTY: write a program in nano, resize, save, run it, stop another one */
    int st = pty_session(client_pty);
    assert(WIFEXITED(st) && WEXITSTATUS(st) == 0);
    assert(g_nsizes == 3U && g_sizes[1][0] == 200U && g_sizes[1][1] == 60U);
    assert(g_sizes[2][0] == 100U && g_sizes[2][1] == 30U);
    printf("[PASS] OpenSSH PTY: 200x60, window-change, nano, run, Ctrl+C\n");

    st = pty_session(client_paste);
    assert(WIFEXITED(st) && WEXITSTATUS(st) == 0);
    ssh_expect("cat /home/p.txt", 0, NULL);
    char *dst = g_cl.out;
    for (const char *q = g_cl.out; *q != '\0'; q++) {
        if (*q != '\n') *dst++ = *q;
    }
    *dst = '\0';
    assert(strncmp(g_cl.out, g_paste, strlen(g_paste)) == 0);
    printf("[PASS] OpenSSH PTY: %zu-byte paste into nano\n", strlen(g_paste));

    (void)pty_session(client_drop);
    ssh_expect("cat /home/lost.c", 1, "cannot open");
    ssh_expect("run /home/lost.c.save", 7, NULL);
    printf("[PASS] Dropped connection: unsaved text kept in lost.c.save\n");

    /* The file written in nano survives a reboot */
    boot();
    ssh_expect("run /home/test/sq.c", 5, "sq=9");
    printf("[PASS] Persistence across reboot\n");

    (void)snprintf(cmd, sizeof(cmd), "rm -rf '%s'", g_dir);
    assert(system(cmd) == 0);
    printf("ALL test_ssh_fs_e2e_host TESTS PASSED!\n");
    return 0;
}
