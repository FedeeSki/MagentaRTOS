#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE

#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <pty.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "magenta.h"
#include "os_shell.h"
#include "ssh_crypto.h"
#include "ssh_server.h"
#include "mbedtls/base64.h"

/*
 * Host Test Harness for MagentaRTOS SSHv2 Server (magenta_sshd)
 *
 * Build & run (alongside test_kernel_host, test_ipc_host -DMAGENTA_TEST_SYS_ARCH, and [NO-PRINTF-NET]):
 *     ./Magenta/scripts/run_host_tests.sh
 *
 * Links the REAL MagentaRTOS ssh_crypto.c, ssh_server.c, os_shell.c, os_syscall.c,
 * os_kernel.c, os_ipc.c, os_fifo.c, os_fmt.c and Mbed TLS 3.6.6 under ASan + UBSan.
 *
 * Includes:
 *   1. Crypto KATs + static 32 KB heap peak verification + zero-leak check
 *   2. 2-thread in-process concurrency test (single-SHA-256 HW lock shim!) + key revocation
 *   3. Protocol negative tests (bad banner, pkt overflow, bad pad, bad MAC, silent peer,
 *      1-byte-at-a-time framing, auth rate-limit & persistent backoff, exec >= 64 reject)
 *   4. Real os_shell.c session contract (exec clean output, exit codes 0/1/127, mid-line
 *      disconnect zero stale leak, rapid reconnect acked_gen, small-window backpressure)
 *   5. Real OpenSSH_10.2p1 E2E loopback tests (StrictHostKeyChecking=yes, persistent hostkey
 *      across server restart, -o SendEnv=LANG, interactive PTY -tt help+exit, unauth key deny)
 */

/* ================= Host RTOS Syscall/Time Bridge for Real os_shell.c ================= */

static pthread_mutex_t g_console_lock = PTHREAD_MUTEX_INITIALIZER;
static uint64_t monotonic_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000ULL);
}

/* Host wrappers for User-Mode syscalls called by real os_shell.c */
os_tick_t OS_GetTicks(void) { return monotonic_ms(); }
void OS_Delay(uint32_t ms) {
    struct timespec ts = { (time_t)(ms / 1000U), (long)((ms % 1000U) * 1000000UL) };
    nanosleep(&ts, NULL);
}
void OS_Yield(void) { sched_yield(); }
os_status_t OS_DelayUntil(os_tick_t *last, uint32_t period_ms) {
    if (!last || period_ms == 0U) return OS_ERR_PARAM;
    *last += period_ms;
    OS_Delay(1U);
    return OS_OK;
}
void OS_TaskExit(void) { pthread_exit(NULL); }

/* Channel-1 (SSH) hooks forwarding directly to REAL os_syscall.c ring/session logic! */
extern int32_t     OS_Syscall_HostSshWrite(const uint8_t *src, uint32_t len, uint32_t flags);
extern int32_t     OS_Syscall_HostSshGetc(void);
extern os_status_t OS_Syscall_HostSshSessionPoll(os_ssh_session_ev_t *out_ev);
extern os_status_t OS_Syscall_HostSshSessionDone(uint32_t gen, int32_t exit_code);

static bool g_shell_thread_stop = false;

int32_t OS_ConsoleWrite(const char *buf, uint32_t len, uint32_t flags) {
    pthread_mutex_lock(&g_console_lock);
    int32_t rc = OS_Syscall_HostSshWrite((const uint8_t *)buf, len, flags);
    pthread_mutex_unlock(&g_console_lock);
    return rc;
}

int32_t OS_ConsoleGetChar(void) {
    if (g_shell_thread_stop) return -1;
    pthread_mutex_lock(&g_console_lock);
    int32_t c = OS_Syscall_HostSshGetc();
    pthread_mutex_unlock(&g_console_lock);
    return c;
}

os_status_t OS_ConsoleSessionPoll(os_ssh_session_ev_t *out_ev) {
    pthread_mutex_lock(&g_console_lock);
    os_status_t st = OS_Syscall_HostSshSessionPoll(out_ev);
    pthread_mutex_unlock(&g_console_lock);
    return st;
}

os_status_t OS_ConsoleSessionDone(uint32_t gen, int32_t exit_code) {
    pthread_mutex_lock(&g_console_lock);
    os_status_t st = OS_Syscall_HostSshSessionDone(gen, exit_code);
    pthread_mutex_unlock(&g_console_lock);
    return st;
}

os_status_t OS_GetTaskInfo(uint32_t index, os_task_info_t *out_info) {
    if (index > 0U || out_info == NULL) return OS_ERR_NOT_FOUND;
    memset(out_info, 0, sizeof(*out_info));
    out_info->task_id = 1U;
    strncpy(out_info->name, "Task_SshShell", OS_TASK_NAME_MAX - 1U);
    out_info->state = OS_TASK_STATE_RUNNING;
    out_info->priority = 3U;
    out_info->base_priority = 3U;
    out_info->stack_size_bytes = 2048U;
    out_info->stack_hwm_bytes = 512U;
    out_info->cpu_time_us = 1234ULL;
    return OS_OK;
}

os_status_t OS_GetMemInfo(os_mem_info_t *out_info) {
    if (!out_info) return OS_ERR_PARAM;
    memset(out_info, 0, sizeof(*out_info));
    out_info->sram_total_bytes = 520U * 1024U;
    out_info->sram_static_used_bytes = 96U * 1024U;
    out_info->flash_used_bytes = 350U * 1024U;
    out_info->hw_time_us = monotonic_ms() * 1000ULL;
    return OS_OK;
}

os_status_t OS_GetIpcInfo(uint32_t index, os_ipc_info_t *out_info) {
    (void)index; (void)out_info;
    return OS_ERR_NOT_FOUND;
}

static uint8_t  g_host_last_kex    = OS_SSH_KEX_NONE;
static uint32_t g_host_kex_pq      = 0U;
static uint32_t g_host_kex_classic = 0U;

os_status_t OS_GetNetInfo(os_net_info_t *out_info) {
    if (!out_info) return OS_ERR_PARAM;
    memset(out_info, 0, sizeof(*out_info));
    out_info->state = OS_NET_UP;
    out_info->crypto_selftest_ok = 1U;
    out_info->loopback_selftest_ok = 1U;
    out_info->ssh_last_kex    = g_host_last_kex;
    out_info->ssh_kex_pq      = g_host_kex_pq;
    out_info->ssh_kex_classic = g_host_kex_classic;
    strncpy(out_info->ssid, "HostTestNet", sizeof(out_info->ssid) - 1U);
    return OS_OK;
}

os_status_t OS_Reboot(void) {
    /* Host stub returns OS_ERR_PERM to exercise non-zero exit-code propagation in test 4a.
       (On RP2350 L3 target, Task_SshShell is created with OS_TASK_FLAG_SYS_ADMIN.) */
    return OS_ERR_PERM;
}

os_status_t OS_GetLastFault(os_fault_record_t *out_record) {
    (void)out_record;
    return OS_ERR_NOT_FOUND;
}

os_status_t OS_GetFaultRing(uint32_t index, os_fault_record_t *out_record) {
    (void)index; (void)out_record;
    return OS_ERR_NOT_FOUND;
}

os_status_t OS_GetTaskCaps(uint32_t index, os_task_caps_info_t *out_info) {
    (void)index; (void)out_info;
    return OS_ERR_NOT_FOUND;
}

os_status_t OS_GpioSet(uint32_t pin, uint32_t value) {
    (void)pin; (void)value;
    return OS_ERR_PERM;
}

os_status_t OS_GetSelfInfo(os_task_info_t *out_info) {
    return OS_GetTaskInfo(0U, out_info);
}

/* Host port stubs required by os_kernel.c / os_syscall.c */
void OS_Port_PendSV_Trigger(void) {}
void OS_Port_MPU_ConfigureTaskStack(const os_tcb_t *tcb) { (void)tcb; }
os_stack_t *OS_Port_StackInit(void (*fn)(void), uintptr_t arg, os_stack_t *top) {
    (void)fn; (void)arg; return top;
}
void OS_Port_StartFirstTask(void) {}
uint64_t OS_Port_GetHwTimeUs(void) { return monotonic_ms() * 1000ULL; }
void OS_Port_Reboot(void) {}
bool OS_Port_GpioSetWhitelisted(uint32_t pin, uint32_t val) { (void)pin; (void)val; return false; }
uintptr_t OS_Port_FlashStart(void) { return 0U; }
uintptr_t OS_Port_FlashEnd(void)   { return 0U; }
bool OS_Port_GetLastFault(os_fault_record_t *out) { (void)out; return false; }
bool OS_Port_GetFaultRing(uint32_t index, os_fault_record_t *out) {
    (void)index; (void)out; return false;
}
void OS_Port_ResetContainGuard(void) {}
uintptr_t OS_Port_UserDomainsStart(void) { return 0U; }
uintptr_t OS_Port_UserDomainsEnd(void)   { return 0U; }
void OS_MPU_Init(void) {}
void os_host_trigger_pendsv(void) {}
uint32_t os_host_get_time_us32(void) { return (uint32_t)(monotonic_ms() * 1000ULL); }
uint64_t os_host_get_time_us64(void) { return monotonic_ms() * 1000ULL; }

/* Exact mirror of OS_SafePrintf retry/backpressure loop over OS_ConsoleWrite */
void OS_SafePrintf(const char *format, ...) {
    char buf[160];
    va_list ap;
    va_start(ap, format);
    size_t n = os_vsnprintf(buf, sizeof(buf), format, ap);
    va_end(ap);
    size_t total = (n < sizeof(buf) - 1U) ? n : (sizeof(buf) - 1U);
    size_t offset = 0U;
    while (offset < total) {
        size_t rem = total - offset;
        uint32_t chunk = (rem > OS_CONSOLE_MAX_WRITE) ? OS_CONSOLE_MAX_WRITE : (uint32_t)rem;
        uint32_t sent_chunk = 0U;
        int max_attempts = 10;
        bool is_ssh_bp = false;
        for (int attempt = 0; attempt < max_attempts && sent_chunk < chunk; attempt++) {
            uint32_t flags = (attempt == (max_attempts - 1)) ? OS_CONSOLE_WRITE_FINAL : 0U;
            int32_t w = OS_ConsoleWrite(&buf[offset + sent_chunk], chunk - sent_chunk, flags);
            if (w == (int32_t)OS_ERR_RESOURCE_BUSY) {
                if (!is_ssh_bp) { is_ssh_bp = true; max_attempts = 210; }
                OS_Delay((attempt < 10) ? 1U : 10U);
                continue;
            }
            if (w == (int32_t)OS_ERR_DESTROYED || w < 0) return;
            sent_chunk += (uint32_t)w;
            if (sent_chunk < chunk) OS_Delay(1U);
        }
        offset += chunk;
    }
}

/* Channel-1 bridge delegating directly to REAL os_syscall.c ring/session state under g_console_lock */
static uint32_t ch1_start(void *ctx, uint8_t mode, const char *exec_cmd) {
    (void)ctx;
    pthread_mutex_lock(&g_console_lock);
    uint32_t gen = OS_Console_SshStartSession(mode, exec_cmd);
    pthread_mutex_unlock(&g_console_lock);
    return gen;
}

static void ch1_end(void *ctx) {
    (void)ctx;
    pthread_mutex_lock(&g_console_lock);
    OS_Console_SshEndSession();
    pthread_mutex_unlock(&g_console_lock);
}

static uint32_t ch1_rx_push(void *ctx, const uint8_t *src, uint32_t len) {
    (void)ctx;
    pthread_mutex_lock(&g_console_lock);
    uint32_t accepted = OS_Console_SshRxPush(src, len);
    pthread_mutex_unlock(&g_console_lock);
    return accepted;
}

static uint32_t ch1_tx_pop(void *ctx, uint8_t *dst, uint32_t max_len) {
    (void)ctx;
    pthread_mutex_lock(&g_console_lock);
    uint32_t popped = OS_Console_SshTxPop(dst, max_len);
    pthread_mutex_unlock(&g_console_lock);
    return popped;
}

static uint32_t ch1_tx_avail(void *ctx) {
    (void)ctx;
    pthread_mutex_lock(&g_console_lock);
    uint32_t avail = OS_Console_SshTxAvailable();
    pthread_mutex_unlock(&g_console_lock);
    return avail;
}

static bool ch1_is_done(void *ctx, uint32_t gen, int32_t *out_exit_code) {
    (void)ctx;
    pthread_mutex_lock(&g_console_lock);
    bool d = OS_Console_SshIsDone(gen, out_exit_code);
    pthread_mutex_unlock(&g_console_lock);
    return d;
}

/* ================= POSIX Socket Transport for ssh_io_t ================= */

typedef struct {
    int      fd;
    bool     one_byte_reads;
    uint32_t auth_ok_cnt;
    uint32_t auth_fail_cnt;
    uint8_t  last_kex;
    /* Fault injection for exact post-NEWKEYS MAC / ciphertext tampering tests */
    uint32_t write_call_idx;
    uint32_t corrupt_on_write;    /* 1-based write_all index to tamper (0 = disabled) */
    int      corrupt_mode;        /* 1 = flip last byte (MAC), 2 = flip byte 16 (ciphertext > block 0) */
} posix_sock_ctx_t;

static int32_t sock_read_some(void *vctx, uint8_t *buf, size_t max_len, uint32_t timeout_ms) {
    posix_sock_ctx_t *c = (posix_sock_ctx_t *)vctx;
    struct pollfd pfd = { .fd = c->fd, .events = POLLIN };
    int pr = poll(&pfd, 1, (int)timeout_ms);
    if (pr == 0) return 0;
    if (pr < 0) return (errno == EINTR) ? 0 : -1;
    size_t want = (c->one_byte_reads && max_len > 1U) ? 1U : max_len;
    ssize_t n = recv(c->fd, buf, want, 0);
    if (n <= 0) return -1;
    return (int32_t)n;
}

static bool sock_write_all(void *vctx, const uint8_t *buf, size_t len, uint32_t timeout_ms) {
    posix_sock_ctx_t *c = (posix_sock_ctx_t *)vctx;
    c->write_call_idx++;

    uint8_t *mut = NULL;
    const uint8_t *src = buf;
    if (c->corrupt_on_write != 0U && c->write_call_idx == c->corrupt_on_write && len > 32U) {
        mut = (uint8_t *)malloc(len);
        assert(mut != NULL);
        memcpy(mut, buf, len);
        if (c->corrupt_mode == 1) {
            mut[len - 1U] ^= 0x01U; /* Flip 1 bit in final MAC byte */
        } else if (c->corrupt_mode == 2 && len > 16U + 32U) {
            mut[16U] ^= 0x01U; /* Flip 1 bit in ciphertext past first AES block (pkt_len intact) */
        }
        src = mut;
    }

    size_t sent = 0U;
    uint64_t deadline = monotonic_ms() + timeout_ms;
    bool ok = true;
    while (sent < len) {
        struct pollfd pfd = { .fd = c->fd, .events = POLLOUT };
        uint64_t now = monotonic_ms();
        if (now >= deadline) { ok = false; break; }
        int pr = poll(&pfd, 1, (int)(deadline - now));
        if (pr <= 0) { ok = false; break; }
        ssize_t n = send(c->fd, src + sent, len - sent, MSG_NOSIGNAL);
        if (n <= 0) { ok = false; break; }
        sent += (size_t)n;
    }
    free(mut);
    return ok;
}

static uint64_t sock_time_ms(void *vctx) { (void)vctx; return monotonic_ms(); }
static void sock_sleep_ms(void *vctx, uint32_t ms) { (void)vctx; OS_Delay(ms); }
static void sock_on_auth(void *vctx, bool ok) {
    posix_sock_ctx_t *c = (posix_sock_ctx_t *)vctx;
    if (ok) c->auth_ok_cnt++; else c->auth_fail_cnt++;
}
static void sock_on_kex(void *vctx, uint8_t kex_alg) {
    posix_sock_ctx_t *c = (posix_sock_ctx_t *)vctx;
    c->last_kex = kex_alg;
    pthread_mutex_lock(&g_console_lock);
    g_host_last_kex = kex_alg;
    if (kex_alg == OS_SSH_KEX_PQ_MLKEM768_X25519) {
        g_host_kex_pq++;
    } else if (kex_alg == OS_SSH_KEX_CLASSIC_X25519) {
        g_host_kex_classic++;
    }
    pthread_mutex_unlock(&g_console_lock);
}

static ssh_io_t make_server_io(posix_sock_ctx_t *ctx) {
    ssh_io_t io;
    memset(&io, 0, sizeof(io));
    io.ctx           = ctx;
    io.read_some     = sock_read_some;
    io.write_all     = sock_write_all;
    io.get_time_ms   = sock_time_ms;
    io.sleep_ms      = sock_sleep_ms;
    io.session_start = ch1_start;
    io.session_end   = ch1_end;
    io.rx_push       = ch1_rx_push;
    io.tx_pop        = ch1_tx_pop;
    io.tx_available  = ch1_tx_avail;
    io.is_done       = ch1_is_done;
    io.on_auth_event = sock_on_auth;
    io.on_kex_event  = sock_on_kex;
    return io;
}

static ssh_io_t make_client_io(posix_sock_ctx_t *ctx) {
    ssh_io_t io;
    memset(&io, 0, sizeof(io));
    io.ctx         = ctx;
    io.read_some   = sock_read_some;
    io.write_all   = sock_write_all;
    io.get_time_ms = sock_time_ms;
    io.sleep_ms    = sock_sleep_ms;
    return io;
}

/* ================= Real os_shell.c Background Thread ================= */

static void *shell_thread_fn(void *arg) {
    (void)arg;
    /* Run the real MagentaRTOS User-Mode Shell channel 1 loop! */
    OS_Shell_RunChannel(0U, OS_CONSOLE_CH_SSH);
    return NULL;
}

/* Helper to spin up a single-accept TCP server thread */
typedef struct {
    int                   listen_fd;
    ssh_server_config_t   cfg;
    bool                  one_byte_reads;
    ssh_server_result_t   result;
    uint32_t              auth_ok;
    uint32_t              auth_fail;
    uint8_t               last_kex;
} srv_thread_arg_t;

static void *srv_thread_fn(void *varg) {
    srv_thread_arg_t *a = (srv_thread_arg_t *)varg;
    int cfd = accept(a->listen_fd, NULL, NULL);
    if (cfd < 0) {
        a->result = SSH_SRV_ERR_IO;
        return NULL;
    }
    posix_sock_ctx_t sctx = { .fd = cfd, .one_byte_reads = a->one_byte_reads };
    ssh_io_t io = make_server_io(&sctx);
    ssh_session_work_t *work = (ssh_session_work_t *)calloc(1U, sizeof(ssh_session_work_t));
    assert(work != NULL);
    a->result = magenta_sshd_handle_connection(&io, &a->cfg, work);
    a->auth_ok = sctx.auth_ok_cnt;
    a->auth_fail = sctx.auth_fail_cnt;
    a->last_kex = sctx.last_kex;
    free(work);
    close(cfd);
    return NULL;
}

static int open_loopback_listener(uint16_t *out_port) {
    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    assert(lfd >= 0);
    int opt = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = 0;
    assert(bind(lfd, (struct sockaddr *)&sin, sizeof(sin)) == 0);
    assert(listen(lfd, 4) == 0);
    socklen_t slen = sizeof(sin);
    assert(getsockname(lfd, (struct sockaddr *)&sin, &slen) == 0);
    *out_port = ntohs(sin.sin_port);
    return lfd;
}

static int connect_loopback(uint16_t port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    assert(fd >= 0);
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = htons(port);
    assert(connect(fd, (struct sockaddr *)&sin, sizeof(sin)) == 0);
    return fd;
}

/* Fixed test P-256 private scalar (valid test-only key, NOT a real secret) */
static const char *TEST_HOST_PRIV_HEX =
    "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721";

/* ================= Test 1: Crypto KATs + Static Heap Bounds ================= */

static void test_crypto_kat_and_heap(void) {
    printf("[1] Testing crypto KATs, deterministic P-256 hex load & 32 KB static heap...\n");
    assert(ssh_crypto_selftest());

    ssh_p256_keypair_t kp1, kp2;
    assert(ssh_crypto_p256_load_hex(TEST_HOST_PRIV_HEX, &kp1));
    assert(ssh_crypto_p256_load_hex(TEST_HOST_PRIV_HEX, &kp2));
    assert(!kp1.ephemeral);
    assert(kp1.ssh_blob_len == kp2.ssh_blob_len);
    assert(memcmp(kp1.ssh_blob, kp2.ssh_blob, kp1.ssh_blob_len) == 0);
    assert(memcmp(kp1.fingerprint, kp2.fingerprint, SSH_SHA256_LEN) == 0);

    /* Reject malformed hex */
    ssh_p256_keypair_t bad;
    assert(!ssh_crypto_p256_load_hex("1234", &bad));
    assert(!ssh_crypto_p256_load_hex("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz", &bad));

    /* Encode kp1.ssh_blob as OpenSSH line and verify parser roundtrip */
    unsigned char b64[256];
    size_t b64_len = 0U;
    assert(mbedtls_base64_encode(b64, sizeof(b64), &b64_len, kp1.ssh_blob, kp1.ssh_blob_len) == 0);
    char line[320];
    snprintf(line, sizeof(line), "ecdsa-sha2-nistp256 %.*s test@magenta", (int)b64_len, (char *)b64);
    uint8_t parsed[SSH_HOSTKEY_BLOB_MAX];
    size_t parsed_len = 0U;
    assert(ssh_crypto_parse_openssh_p256_pubkey(line, parsed, sizeof(parsed), &parsed_len));
    assert(parsed_len == kp1.ssh_blob_len);
    assert(memcmp(parsed, kp1.ssh_blob, parsed_len) == 0);
    assert(!ssh_crypto_parse_openssh_p256_pubkey("ssh-ed25519 AAAA", parsed, sizeof(parsed), &parsed_len));

    size_t max_u = 0U, cur_u = 0U;
    ssh_crypto_get_heap_stats(&max_u, &cur_u);
    printf("    Mbed TLS static heap: peak=%zu B / 32768 B, current=%zu B\n", max_u, cur_u);
    assert(cur_u == 0U);
    assert(max_u > 0U && max_u < 24576U);

    ssh_crypto_zeroize(&kp1, sizeof(kp1));
    ssh_crypto_zeroize(&kp2, sizeof(kp2));
    printf("    PASS\n");
}

/* ================= Test 2: 2-Thread Concurrency + Key Revocation ================= */

static void test_two_thread_concurrency_and_revocation(void) {
    printf("[2] Testing 2-thread crypto concurrency (single-SHA shim) & key revocation...\n");
    ssh_p256_keypair_t host_kp, cli_kp;
    assert(ssh_crypto_p256_load_hex(TEST_HOST_PRIV_HEX, &host_kp));
    assert(ssh_crypto_p256_gen_ephemeral(&cli_kp));

    uint32_t consec_fails = 0U;
    uint16_t port = 0U;
    int lfd = open_loopback_listener(&port);

    /* Case A: Loopback accepted with ephemeral self-test key + real os_shell.c exec "uptime" */
    srv_thread_arg_t sarg;
    memset(&sarg, 0, sizeof(sarg));
    sarg.listen_fd = lfd;
    sarg.cfg.host_key = &host_kp;
    sarg.cfg.username = "magenta";
    sarg.cfg.loopback_pubkey_blob = cli_kp.ssh_blob;
    sarg.cfg.loopback_pubkey_len = cli_kp.ssh_blob_len;
    sarg.cfg.peer_is_loopback = true;
    sarg.cfg.auth_backoff_unit_ms = 20U;
    sarg.cfg.consec_auth_fails = &consec_fails;

    pthread_t st;
    assert(pthread_create(&st, NULL, srv_thread_fn, &sarg) == 0);

    int cfd = connect_loopback(port);
    posix_sock_ctx_t cctx = { .fd = cfd };
    ssh_io_t cio = make_client_io(&cctx);
    ssh_session_work_t *cwork = (ssh_session_work_t *)calloc(1U, sizeof(ssh_session_work_t));
    char out[512];
    size_t out_len = 0U;
    int32_t ec = -1;
    ssh_client_result_t cr = ssh_loopback_client_exec(&cio, host_kp.ssh_blob, host_kp.ssh_blob_len,
                                                      "magenta", &cli_kp, "uptime",
                                                      out, sizeof(out), &out_len, &ec, cwork);
    close(cfd);
    pthread_join(st, NULL);
    assert(cr == SSH_CLI_OK);
    assert(ec == 0);
    assert(strstr(out, "Uptime:") != NULL);
    assert(strstr(out, "magenta>") == NULL); /* exec must NOT emit interactive prompt */
    assert(sarg.auth_ok == 1U && consec_fails == 0U);

    /* Case B: Revoke ephemeral key -> same client key MUST be rejected! */
    sarg.cfg.loopback_pubkey_blob = NULL;
    sarg.cfg.loopback_pubkey_len = 0U;
    assert(pthread_create(&st, NULL, srv_thread_fn, &sarg) == 0);
    cfd = connect_loopback(port);
    cctx.fd = cfd;
    cr = ssh_loopback_client_exec(&cio, host_kp.ssh_blob, host_kp.ssh_blob_len,
                                  "magenta", &cli_kp, "uptime",
                                  out, sizeof(out), &out_len, &ec, cwork);
    close(cfd);
    pthread_join(st, NULL);
    assert(cr == SSH_CLI_ERR_AUTH_DENIED);
    assert(consec_fails == 1U);

    /* Case C: Ephemeral key set, but peer_is_loopback == false -> MUST be rejected! */
    sarg.cfg.loopback_pubkey_blob = cli_kp.ssh_blob;
    sarg.cfg.loopback_pubkey_len = cli_kp.ssh_blob_len;
    sarg.cfg.peer_is_loopback = false;
    assert(pthread_create(&st, NULL, srv_thread_fn, &sarg) == 0);
    cfd = connect_loopback(port);
    cctx.fd = cfd;
    cr = ssh_loopback_client_exec(&cio, host_kp.ssh_blob, host_kp.ssh_blob_len,
                                  "magenta", &cli_kp, "uptime",
                                  out, sizeof(out), &out_len, &ec, cwork);
    close(cfd);
    pthread_join(st, NULL);
    assert(cr == SSH_CLI_ERR_AUTH_DENIED);
    assert(consec_fails == 2U);

    free(cwork);
    close(lfd);
    ssh_crypto_zeroize(&host_kp, sizeof(host_kp));
    ssh_crypto_zeroize(&cli_kp, sizeof(cli_kp));
    printf("    PASS\n");
}

/* ================= Test 3: Negative Protocol Tests & 1-Byte Framing ================= */

static void test_protocol_negative_and_framing(void) {
    printf("[3] Testing protocol negative cases, bad MAC, silent peer, 1-byte framing & exec>=64...\n");
    ssh_p256_keypair_t host_kp, cli_kp;
    assert(ssh_crypto_p256_load_hex(TEST_HOST_PRIV_HEX, &host_kp));
    assert(ssh_crypto_p256_gen_ephemeral(&cli_kp));

    uint16_t port = 0U;
    int lfd = open_loopback_listener(&port);
    pthread_t st;

    /* 3a: Silent peer hits short login deadline */
    srv_thread_arg_t sarg;
    memset(&sarg, 0, sizeof(sarg));
    sarg.listen_fd = lfd;
    sarg.cfg.host_key = &host_kp;
    sarg.cfg.username = "magenta";
    sarg.cfg.login_deadline_ms = 200U;
    uint64_t t0 = monotonic_ms();
    assert(pthread_create(&st, NULL, srv_thread_fn, &sarg) == 0);
    int cfd = connect_loopback(port);
    pthread_join(st, NULL);
    uint64_t dt = monotonic_ms() - t0;
    close(cfd);
    assert(sarg.result == SSH_SRV_ERR_TIMEOUT);
    assert(dt >= 150ULL && dt < 1500ULL);

    /* 3b: Malformed banner SSH-1.99 */
    sarg.cfg.login_deadline_ms = 2000U;
    assert(pthread_create(&st, NULL, srv_thread_fn, &sarg) == 0);
    cfd = connect_loopback(port);
    const char *bad_banner = "SSH-1.99-Legacy\r\n";
    assert(send(cfd, bad_banner, strlen(bad_banner), MSG_NOSIGNAL) == (ssize_t)strlen(bad_banner));
    pthread_join(st, NULL);
    close(cfd);
    assert(sarg.result == SSH_SRV_ERR_PROTO);

    /* 3c: Packet length overflow (> 4096) */
    assert(pthread_create(&st, NULL, srv_thread_fn, &sarg) == 0);
    cfd = connect_loopback(port);
    const char *ok_banner = "SSH-2.0-Fuzz\r\n";
    assert(send(cfd, ok_banner, strlen(ok_banner), MSG_NOSIGNAL) == (ssize_t)strlen(ok_banner));
    uint8_t ovf_pkt[8] = { 0x00, 0x01, 0x00, 0x00, 0x04, 20, 0, 0 }; /* pkt_len = 65536 */
    assert(send(cfd, ovf_pkt, sizeof(ovf_pkt), MSG_NOSIGNAL) == (ssize_t)sizeof(ovf_pkt));
    pthread_join(st, NULL);
    close(cfd);
    assert(sarg.result == SSH_SRV_ERR_PROTO);

    /* 3d: Padding < 4 */
    assert(pthread_create(&st, NULL, srv_thread_fn, &sarg) == 0);
    cfd = connect_loopback(port);
    assert(send(cfd, ok_banner, strlen(ok_banner), MSG_NOSIGNAL) == (ssize_t)strlen(ok_banner));
    uint8_t bad_pad[16] = { 0, 0, 0, 12, 2 /* pad < 4! */, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
    assert(send(cfd, bad_pad, sizeof(bad_pad), MSG_NOSIGNAL) == (ssize_t)sizeof(bad_pad));
    pthread_join(st, NULL);
    close(cfd);
    assert(sarg.result == SSH_SRV_ERR_PROTO);

    /* 3e: 1-byte-at-a-time server reads over full KEX + Auth + Exec */
    memset(&sarg, 0, sizeof(sarg));
    sarg.listen_fd = lfd;
    sarg.one_byte_reads = true;
    sarg.cfg.host_key = &host_kp;
    sarg.cfg.username = "magenta";
    sarg.cfg.authorized_pubkey_blob = cli_kp.ssh_blob;
    sarg.cfg.authorized_pubkey_len = cli_kp.ssh_blob_len;
    assert(pthread_create(&st, NULL, srv_thread_fn, &sarg) == 0);
    cfd = connect_loopback(port);
    posix_sock_ctx_t cctx = { .fd = cfd };
    ssh_io_t cio = make_client_io(&cctx);
    ssh_session_work_t *cwork = (ssh_session_work_t *)calloc(1U, sizeof(ssh_session_work_t));
    char out[256];
    size_t out_len = 0U;
    int32_t ec = -1;
    assert(ssh_loopback_client_exec(&cio, host_kp.ssh_blob, host_kp.ssh_blob_len,
                                    "magenta", &cli_kp, "uptime",
                                    out, sizeof(out), &out_len, &ec, cwork) == SSH_CLI_OK);
    close(cfd);
    pthread_join(st, NULL);
    assert(ec == 0 && strstr(out, "Uptime:") != NULL);

    /* 3f: exec >= 64 chars rejected cleanly without truncation */
    sarg.one_byte_reads = false;
    assert(pthread_create(&st, NULL, srv_thread_fn, &sarg) == 0);
    cfd = connect_loopback(port);
    cctx.fd = cfd;
    char cmd64[65];
    memset(cmd64, 'a', 64U);
    cmd64[64] = '\0';
    ssh_client_result_t cr = ssh_loopback_client_exec(&cio, host_kp.ssh_blob, host_kp.ssh_blob_len,
                                                      "magenta", &cli_kp, cmd64,
                                                      out, sizeof(out), &out_len, &ec, cwork);
    close(cfd);
    pthread_join(st, NULL);
    assert(cr == SSH_CLI_ERR_EXEC_FAILED);

    /* 3g-1: True 1-bit MAC flip on valid encrypted packet post-NEWKEYS -> MUST be SSH_SRV_ERR_CRYPTO! */
    /* Client writes: 1=banner, 2=KEXINIT, 3=KEX_ECDH_INIT, 4=NEWKEYS, 5=encrypted SERVICE_REQUEST */
    {
        assert(pthread_create(&st, NULL, srv_thread_fn, &sarg) == 0);
        cfd = connect_loopback(port);
        posix_sock_ctx_t tctx = { .fd = cfd, .corrupt_on_write = 5U, .corrupt_mode = 1 };
        ssh_io_t tio = make_client_io(&tctx);
        cr = ssh_loopback_client_exec(&tio, host_kp.ssh_blob, host_kp.ssh_blob_len,
                                      "magenta", &cli_kp, "uptime",
                                      out, sizeof(out), &out_len, &ec, cwork);
        close(cfd);
        pthread_join(st, NULL);
        assert(cr != SSH_CLI_OK);
        assert(sarg.result == SSH_SRV_ERR_CRYPTO);
    }

    /* 3g-2: True 1-bit ciphertext flip past AES block 0 (pkt_len intact) -> MUST be SSH_SRV_ERR_CRYPTO! */
    {
        assert(pthread_create(&st, NULL, srv_thread_fn, &sarg) == 0);
        cfd = connect_loopback(port);
        posix_sock_ctx_t tctx = { .fd = cfd, .corrupt_on_write = 5U, .corrupt_mode = 2 };
        ssh_io_t tio = make_client_io(&tctx);
        cr = ssh_loopback_client_exec(&tio, host_kp.ssh_blob, host_kp.ssh_blob_len,
                                      "magenta", &cli_kp, "uptime",
                                      out, sizeof(out), &out_len, &ec, cwork);
        close(cfd);
        pthread_join(st, NULL);
        assert(cr != SSH_CLI_OK);
        assert(sarg.result == SSH_SRV_ERR_CRYPTO);
    }

    /* 3h: Persistent auth backoff across connections + reset on auth success */
    {
        uint32_t consec = 0U;
        memset(&sarg, 0, sizeof(sarg));
        sarg.listen_fd = lfd;
        sarg.cfg.host_key = &host_kp;
        sarg.cfg.username = "magenta";
        sarg.cfg.allow_password = true;
        sarg.cfg.password = "s3cr3t";
        sarg.cfg.max_auth_attempts = 5U;
        sarg.cfg.auth_backoff_unit_ms = 5U;
        sarg.cfg.consec_auth_fails = &consec;

        for (int conn = 0; conn < 2; conn++) {
            assert(pthread_create(&st, NULL, srv_thread_fn, &sarg) == 0);
            cfd = connect_loopback(port);
            cctx.fd = cfd;
            cr = ssh_loopback_client_exec(&cio, host_kp.ssh_blob, host_kp.ssh_blob_len,
                                          "magenta", &cli_kp, "uptime",
                                          out, sizeof(out), &out_len, &ec, cwork);
            close(cfd);
            pthread_join(st, NULL);
            assert(cr == SSH_CLI_ERR_AUTH_DENIED);
        }
        assert(consec == 2U);

        /* Auth success resets persistent consec_auth_fails to 0 */
        sarg.cfg.authorized_pubkey_blob = cli_kp.ssh_blob;
        sarg.cfg.authorized_pubkey_len = cli_kp.ssh_blob_len;
        assert(pthread_create(&st, NULL, srv_thread_fn, &sarg) == 0);
        cfd = connect_loopback(port);
        cctx.fd = cfd;
        assert(ssh_loopback_client_exec(&cio, host_kp.ssh_blob, host_kp.ssh_blob_len,
                                        "magenta", &cli_kp, "uptime",
                                        out, sizeof(out), &out_len, &ec, cwork) == SSH_CLI_OK);
        close(cfd);
        pthread_join(st, NULL);
        assert(consec == 0U);
    }

    free(cwork);
    close(lfd);
    ssh_crypto_zeroize(&host_kp, sizeof(host_kp));
    ssh_crypto_zeroize(&cli_kp, sizeof(cli_kp));
    printf("    PASS\n");
}

/* ================= Test 4: Real os_shell.c Session Contract ================= */

static void test_real_shell_session_contract(void) {
    printf("[4] Testing real os_shell.c session contract (exit codes, disconnect hygiene, reconnect)...\n");
    ssh_p256_keypair_t host_kp, cli_kp;
    assert(ssh_crypto_p256_load_hex(TEST_HOST_PRIV_HEX, &host_kp));
    assert(ssh_crypto_p256_gen_ephemeral(&cli_kp));

    uint16_t port = 0U;
    int lfd = open_loopback_listener(&port);
    srv_thread_arg_t sarg;
    memset(&sarg, 0, sizeof(sarg));
    sarg.listen_fd = lfd;
    sarg.cfg.host_key = &host_kp;
    sarg.cfg.username = "magenta";
    sarg.cfg.authorized_pubkey_blob = cli_kp.ssh_blob;
    sarg.cfg.authorized_pubkey_len = cli_kp.ssh_blob_len;

    ssh_session_work_t *cwork = (ssh_session_work_t *)calloc(1U, sizeof(ssh_session_work_t));
    char out[1024];
    size_t out_len = 0U;
    int32_t ec = -1;
    pthread_t st;

    /* 4a: exec "reboot" with non-SYS_ADMIN host stub -> verifies shell propagates exit_status == 1 */
    assert(pthread_create(&st, NULL, srv_thread_fn, &sarg) == 0);
    int cfd = connect_loopback(port);
    posix_sock_ctx_t cctx = { .fd = cfd };
    ssh_io_t cio = make_client_io(&cctx);
    assert(ssh_loopback_client_exec(&cio, host_kp.ssh_blob, host_kp.ssh_blob_len,
                                    "magenta", &cli_kp, "reboot",
                                    out, sizeof(out), &out_len, &ec, cwork) == SSH_CLI_OK);
    close(cfd);
    pthread_join(st, NULL);
    assert(ec == 1);
    assert(strstr(out, "Reboot denied") != NULL);

    /* 4b: exec unknown command -> exit_status == 127 */
    assert(pthread_create(&st, NULL, srv_thread_fn, &sarg) == 0);
    cfd = connect_loopback(port);
    cctx.fd = cfd;
    assert(ssh_loopback_client_exec(&cio, host_kp.ssh_blob, host_kp.ssh_blob_len,
                                    "magenta", &cli_kp, "nosuchcmd",
                                    out, sizeof(out), &out_len, &ec, cwork) == SSH_CLI_OK);
    close(cfd);
    pthread_join(st, NULL);
    assert(ec == 127);

    /* 4c: Simulate mid-line input on session N, abrupt session end, then immediate session N+1 */
    uint32_t g1 = ch1_start(NULL, OS_SSH_MODE_SHELL, NULL);
    OS_Delay(30U);
    ch1_rx_push(NULL, (const uint8_t *)"hel", 3U);
    OS_Delay(30U);
    ch1_end(NULL); /* Abrupt disconnect mid-line! */
    OS_Delay(30U);

    /* Next SSH session runs `exec "help"` -> must NOT contain stale "hel" or shell prompt */
    assert(pthread_create(&st, NULL, srv_thread_fn, &sarg) == 0);
    cfd = connect_loopback(port);
    cctx.fd = cfd;
    assert(ssh_loopback_client_exec(&cio, host_kp.ssh_blob, host_kp.ssh_blob_len,
                                    "magenta", &cli_kp, "help",
                                    out, sizeof(out), &out_len, &ec, cwork) == SSH_CLI_OK);
    close(cfd);
    pthread_join(st, NULL);
    (void)g1;
    assert(ec == 0);
    assert(strstr(out, "MagentaRTOS Shell") != NULL);
    assert(strstr(out, "magenta>") == NULL);

    /* 4d: Verify stale-gen DONE rejection (acked_gen contract) */
    {
        uint32_t g_a = ch1_start(NULL, OS_SSH_MODE_SHELL, NULL);
        uint32_t g_b = ch1_start(NULL, OS_SSH_MODE_SHELL, NULL);
        assert(g_b != g_a);
        assert(OS_ConsoleSessionDone(g_a, 0) == OS_ERR_DESTROYED);
        int32_t dummy_ec = 0;
        assert(!ch1_is_done(NULL, g_b, &dummy_ec));
        ch1_end(NULL);
        OS_Delay(30U);
    }

    /* 4e: Small-window TX backpressure (64 B initial window + incremental WINDOW_ADJUST) on `help` */
    {
        char out_small[1024];
        size_t small_len = 0U;
        int32_t small_ec = -1;
        assert(pthread_create(&st, NULL, srv_thread_fn, &sarg) == 0);
        cfd = connect_loopback(port);
        cctx.fd = cfd;
        assert(ssh_loopback_client_exec_window(&cio, host_kp.ssh_blob, host_kp.ssh_blob_len,
                                               "magenta", &cli_kp, "help", 64U,
                                               out_small, sizeof(out_small), &small_len,
                                               &small_ec, cwork) == SSH_CLI_OK);
        close(cfd);
        pthread_join(st, NULL);
        assert(small_ec == 0);
        assert(small_len == out_len);
        assert(memcmp(out_small, out, out_len) == 0);
        assert(sarg.last_kex == OS_SSH_KEX_PQ_MLKEM768_X25519);
        printf("    Small-window (64 B) TX drain matched full `help` output (%zu B) byte-for-byte!\n",
               small_len);
    }

    /* 4f: Loopback client explicit classic curve25519-sha256 fallback + RFC 4253 §7.1 selection matrix */
    {
        uint8_t alg = 0xFFU;
        const char *srv_both    = "mlkem768x25519-sha256,curve25519-sha256";
        const char *srv_classic = "curve25519-sha256";
        const char *srv_pq      = "mlkem768x25519-sha256";

        /* Client preference order MUST always win (symmetric for server & client) */
        assert(ssh_test_select_kex("mlkem768x25519-sha256", srv_both, &alg) && alg == OS_SSH_KEX_PQ_MLKEM768_X25519);
        assert(ssh_test_select_kex("curve25519-sha256", srv_both, &alg) && alg == OS_SSH_KEX_CLASSIC_X25519);
        assert(ssh_test_select_kex("mlkem768x25519-sha256,curve25519-sha256", srv_both, &alg) && alg == OS_SSH_KEX_PQ_MLKEM768_X25519);
        assert(ssh_test_select_kex("curve25519-sha256,mlkem768x25519-sha256", srv_both, &alg) && alg == OS_SSH_KEX_CLASSIC_X25519);
        assert(ssh_test_select_kex("mlkem768x25519-sha256,curve25519-sha256", srv_classic, &alg) && alg == OS_SSH_KEX_CLASSIC_X25519);
        assert(ssh_test_select_kex("curve25519-sha256,mlkem768x25519-sha256", srv_pq, &alg) && alg == OS_SSH_KEX_PQ_MLKEM768_X25519);
        assert(!ssh_test_select_kex("mlkem768x25519-sha256", srv_classic, &alg) && alg == OS_SSH_KEX_NONE);
        assert(!ssh_test_select_kex("diffie-hellman-group14-sha256", srv_both, &alg) && alg == OS_SSH_KEX_NONE);
        assert(!ssh_test_select_kex(NULL, srv_both, &alg));

        /* Live classic loopback client exec against dual-KEX server */
        char cl_out[256];
        size_t cl_len = 0U;
        int32_t cl_ec = -1;
        assert(pthread_create(&st, NULL, srv_thread_fn, &sarg) == 0);
        cfd = connect_loopback(port);
        cctx.fd = cfd;
        assert(ssh_loopback_client_exec_kex(&cio, host_kp.ssh_blob, host_kp.ssh_blob_len,
                                            "magenta", &cli_kp, "uptime",
                                            SSH_LOCAL_WINDOW_SIZE, false,
                                            cl_out, sizeof(cl_out), &cl_len,
                                            &cl_ec, cwork) == SSH_CLI_OK);
        close(cfd);
        pthread_join(st, NULL);
        assert(cl_ec == 0 && strstr(cl_out, "Uptime:") != NULL);
        assert(sarg.last_kex == OS_SSH_KEX_CLASSIC_X25519);
    }

    free(cwork);
    close(lfd);
    ssh_crypto_zeroize(&host_kp, sizeof(host_kp));
    ssh_crypto_zeroize(&cli_kp, sizeof(cli_kp));
    printf("    PASS\n");
}

/* ================= Test 5: Real OpenSSH_10.2p1 End-to-End ================= */

static int run_cmd_capture(const char *cmd, char *out, size_t out_max) {
    FILE *fp = popen(cmd, "r");
    assert(fp != NULL);
    size_t got = 0U;
    if (out != NULL && out_max > 1U) {
        while (got < out_max - 1U) {
            size_t r = fread(out + got, 1U, out_max - 1U - got, fp);
            if (r == 0U) break;
            got += r;
        }
        out[got] = '\0';
    }
    int st = pclose(fp);
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

static void test_real_openssh_e2e(void) {
    printf("[5] Testing real OpenSSH_10.2p1 E2E (StrictHostKeyChecking=yes, restart, SendEnv, PTY)...\n");

    char tmpdir[] = "/tmp/magenta_ssh_test_XXXXXX";
    assert(mkdtemp(tmpdir) != NULL);

    char key_path[256], pub_path[256], bad_key_path[256], kh_path[256], cmd[1024];
    snprintf(key_path, sizeof(key_path), "%s/id_ecdsa", tmpdir);
    snprintf(pub_path, sizeof(pub_path), "%s/id_ecdsa.pub", tmpdir);
    snprintf(bad_key_path, sizeof(bad_key_path), "%s/id_bad", tmpdir);
    snprintf(kh_path, sizeof(kh_path), "%s/known_hosts", tmpdir);

    snprintf(cmd, sizeof(cmd), "ssh-keygen -q -t ecdsa -b 256 -N '' -f '%s'", key_path);
    assert(system(cmd) == 0);
    snprintf(cmd, sizeof(cmd), "ssh-keygen -q -t ecdsa -b 256 -N '' -f '%s'", bad_key_path);
    assert(system(cmd) == 0);

    /* Read authorized client pubkey */
    FILE *pf = fopen(pub_path, "r");
    assert(pf != NULL);
    char pub_line[512];
    assert(fgets(pub_line, sizeof(pub_line), pf) != NULL);
    fclose(pf);

    uint8_t auth_blob[SSH_HOSTKEY_BLOB_MAX];
    size_t auth_blob_len = 0U;
    assert(ssh_crypto_parse_openssh_p256_pubkey(pub_line, auth_blob, sizeof(auth_blob), &auth_blob_len));

    /* Persistent host key */
    ssh_p256_keypair_t host_kp;
    assert(ssh_crypto_p256_load_hex(TEST_HOST_PRIV_HEX, &host_kp));

    unsigned char host_b64[256];
    size_t host_b64_len = 0U;
    assert(mbedtls_base64_encode(host_b64, sizeof(host_b64), &host_b64_len,
                                 host_kp.ssh_blob, host_kp.ssh_blob_len) == 0);

    uint16_t port = 0U;
    int lfd = open_loopback_listener(&port);

    /* Pre-populate known_hosts for StrictHostKeyChecking=yes */
    FILE *khf = fopen(kh_path, "w");
    assert(khf != NULL);
    fprintf(khf, "[127.0.0.1]:%u ecdsa-sha2-nistp256 %.*s\n",
            (unsigned)port, (int)host_b64_len, (char *)host_b64);
    fclose(khf);

    uint32_t consec_fails = 0U;
    srv_thread_arg_t sarg;
    memset(&sarg, 0, sizeof(sarg));
    sarg.listen_fd = lfd;
    sarg.cfg.host_key = &host_kp;
    sarg.cfg.username = "magenta";
    sarg.cfg.authorized_pubkey_blob = auth_blob;
    sarg.cfg.authorized_pubkey_len = auth_blob_len;
    sarg.cfg.auth_backoff_unit_ms = 50U;
    sarg.cfg.consec_auth_fails = &consec_fails;

    char out[2048];
    pthread_t st;

    /* 5a: Connection #1 (default OpenSSH, -F /dev/null) -> MUST negotiate PQ with ZERO PQ warning! */
    assert(pthread_create(&st, NULL, srv_thread_fn, &sarg) == 0);
    snprintf(cmd, sizeof(cmd),
             "LANG=C.UTF-8 ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes "
             "-o UserKnownHostsFile='%s' -o GlobalKnownHostsFile=/dev/null "
             "-o IdentitiesOnly=yes -o SendEnv=LANG -i '%s' -p %u magenta@127.0.0.1 'uptime' 2>&1",
             kh_path, key_path, (unsigned)port);
    int rc = run_cmd_capture(cmd, out, sizeof(out));
    pthread_join(st, NULL);
    if (rc != 0) {
        fprintf(stderr, "OpenSSH #1 FAILED (rc=%d): %s\n", rc, out);
    }
    assert(rc == 0);
    assert(sarg.last_kex == OS_SSH_KEX_PQ_MLKEM768_X25519);
    assert(strstr(out, "Uptime:") != NULL);
    assert(strstr(out, "magenta>") == NULL);
    assert(strstr(out, "not using a post-quantum") == NULL);
    printf("    OpenSSH #1 (default PQ mlkem768x25519-sha256, 0 PQ warning): OK -> %s", out);

    /* 5b: Simulated server restart (reload same persistent hostkey) + Connection #2 (`exec net`) */
    ssh_p256_keypair_t host_kp_reloaded;
    assert(ssh_crypto_p256_load_hex(TEST_HOST_PRIV_HEX, &host_kp_reloaded));
    sarg.cfg.host_key = &host_kp_reloaded;
    assert(pthread_create(&st, NULL, srv_thread_fn, &sarg) == 0);
    snprintf(cmd, sizeof(cmd),
             "ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes "
             "-o UserKnownHostsFile='%s' -o GlobalKnownHostsFile=/dev/null "
             "-o IdentitiesOnly=yes -i '%s' -p %u magenta@127.0.0.1 'net' 2>&1",
             kh_path, key_path, (unsigned)port);
    rc = run_cmd_capture(cmd, out, sizeof(out));
    pthread_join(st, NULL);
    assert(rc == 0);
    assert(sarg.last_kex == OS_SSH_KEX_PQ_MLKEM768_X25519);
    assert(strstr(out, "HostTestNet") != NULL);
    assert(strstr(out, "KEX      : last=mlkem768x25519-sha256") != NULL);
    assert(strstr(out, "not using a post-quantum") == NULL);
    printf("    OpenSSH #2 (post-restart persistent hostkey + exec net KEX telemetry): OK\n");

    /* 5c: Interactive PTY (`ssh -F /dev/null -tt`) sending `help\rexit\r` via openpty() */
    assert(pthread_create(&st, NULL, srv_thread_fn, &sarg) == 0);
    int master_fd = -1, slave_fd = -1;
    assert(openpty(&master_fd, &slave_fd, NULL, NULL, NULL) == 0);
    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        close(master_fd);
        setsid();
        dup2(slave_fd, STDIN_FILENO);
        dup2(slave_fd, STDOUT_FILENO);
        dup2(slave_fd, STDERR_FILENO);
        close(slave_fd);
        char port_str[16], kh_opt[300];
        snprintf(port_str, sizeof(port_str), "%u", (unsigned)port);
        snprintf(kh_opt, sizeof(kh_opt), "UserKnownHostsFile=%s", kh_path);
        execlp("ssh", "ssh", "-F", "/dev/null", "-tt",
               "-o", "BatchMode=yes",
               "-o", "StrictHostKeyChecking=yes",
               "-o", kh_opt,
               "-o", "GlobalKnownHostsFile=/dev/null",
               "-o", "IdentitiesOnly=yes",
               "-i", key_path,
               "-p", port_str,
               "magenta@127.0.0.1", (char *)NULL);
        _exit(127);
    }
    close(slave_fd);
    char pty_out[4096];
    size_t pty_len = 0U;
    bool sent_cmds = false;
    uint64_t pty_dl = monotonic_ms() + 8000ULL;
    while (monotonic_ms() < pty_dl) {
        struct pollfd pfd = { .fd = master_fd, .events = POLLIN };
        int pr = poll(&pfd, 1, 100);
        if (pr > 0 && (pfd.revents & POLLIN)) {
            char tmp[256];
            ssize_t r = read(master_fd, tmp, sizeof(tmp));
            if (r <= 0) break;
            if (pty_len + (size_t)r < sizeof(pty_out) - 1U) {
                memcpy(pty_out + pty_len, tmp, (size_t)r);
                pty_len += (size_t)r;
                pty_out[pty_len] = '\0';
            }
            if (!sent_cmds && strstr(pty_out, "magenta>") != NULL) {
                const char *script = "help\rexit\r";
                assert(write(master_fd, script, strlen(script)) == (ssize_t)strlen(script));
                sent_cmds = true;
            }
        } else if (pr > 0 && (pfd.revents & (POLLHUP | POLLERR))) {
            break;
        }
    }
    int wstatus = 0;
    assert(waitpid(pid, &wstatus, 0) == pid);
    close(master_fd);
    pthread_join(st, NULL);
    assert(WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == 0);
    assert(sarg.last_kex == OS_SSH_KEX_PQ_MLKEM768_X25519);
    assert(strstr(pty_out, "MagentaRTOS Shell") != NULL);
    assert(strstr(pty_out, "magenta>") != NULL);
    assert(strstr(pty_out, "not using a post-quantum") == NULL);
    printf("    OpenSSH #3 (interactive PTY -tt help + exit): OK (exit=0)\n");

    /* 5d: Unauthorized key -> OpenSSH MUST fail (exit != 0) */
    assert(pthread_create(&st, NULL, srv_thread_fn, &sarg) == 0);
    snprintf(cmd, sizeof(cmd),
             "ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes "
             "-o UserKnownHostsFile='%s' -o GlobalKnownHostsFile=/dev/null "
             "-o IdentitiesOnly=yes -i '%s' -p %u magenta@127.0.0.1 'uptime' 2>&1",
             kh_path, bad_key_path, (unsigned)port);
    rc = run_cmd_capture(cmd, out, sizeof(out));
    pthread_join(st, NULL);
    assert(rc != 0);
    printf("    OpenSSH #4 (unauthorized key denied): OK (rc=%d)\n", rc);

    /* 5e: Piped stdin into shell (`echo uptime | ssh -T` AND unterminated `printf uptime | ssh -T`) */
    assert(pthread_create(&st, NULL, srv_thread_fn, &sarg) == 0);
    snprintf(cmd, sizeof(cmd),
             "printf 'uptime\\n' | ssh -F /dev/null -T -o BatchMode=yes -o StrictHostKeyChecking=yes "
             "-o UserKnownHostsFile='%s' -o GlobalKnownHostsFile=/dev/null "
             "-o IdentitiesOnly=yes -i '%s' -p %u magenta@127.0.0.1 2>&1",
             kh_path, key_path, (unsigned)port);
    rc = run_cmd_capture(cmd, out, sizeof(out));
    pthread_join(st, NULL);
    assert(rc == 0);
    assert(strstr(out, "Uptime:") != NULL);

    assert(pthread_create(&st, NULL, srv_thread_fn, &sarg) == 0);
    snprintf(cmd, sizeof(cmd),
             "printf 'uptime' | ssh -F /dev/null -T -o BatchMode=yes -o StrictHostKeyChecking=yes "
             "-o UserKnownHostsFile='%s' -o GlobalKnownHostsFile=/dev/null "
             "-o IdentitiesOnly=yes -i '%s' -p %u magenta@127.0.0.1 2>&1",
             kh_path, key_path, (unsigned)port);
    rc = run_cmd_capture(cmd, out, sizeof(out));
    pthread_join(st, NULL);
    assert(rc == 0);
    assert(strstr(out, "Uptime:") != NULL);
    printf("    OpenSSH #5 (piped stdin with & without trailing newline): OK (rc=0)\n");

    /* 5f: >20 KB lossless shell input stream over OpenSSH (exercises rx_pend & WINDOW_ADJUST!) */
    {
        char bulk_in_path[256];
        snprintf(bulk_in_path, sizeof(bulk_in_path), "%s/bulk20k.txt", tmpdir);
        FILE *bf = fopen(bulk_in_path, "w");
        assert(bf != NULL);
        /* 360 numbered unknown commands of 60 bytes each = 21,600 bytes (> 20 KB, > 20x local window!) */
        const int num_lines = 360;
        for (int i = 0; i < num_lines; i++) {
            fprintf(bf, "chk_%04d_0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLM\n", i);
        }
        fclose(bf);

        assert(pthread_create(&st, NULL, srv_thread_fn, &sarg) == 0);
        snprintf(cmd, sizeof(cmd),
                 "ssh -F /dev/null -T -o BatchMode=yes -o StrictHostKeyChecking=yes "
                 "-o UserKnownHostsFile='%s' -o GlobalKnownHostsFile=/dev/null "
                 "-o IdentitiesOnly=yes -i '%s' -p %u magenta@127.0.0.1 < '%s' 2>/dev/null",
                 kh_path, key_path, (unsigned)port, bulk_in_path);
        FILE *fp = popen(cmd, "r");
        assert(fp != NULL);
        size_t cap = 128U * 1024U, got = 0U;
        char *big_out = (char *)malloc(cap);
        assert(big_out != NULL);
        for (;;) {
            if (got + 4096U >= cap) {
                cap *= 2U;
                big_out = (char *)realloc(big_out, cap);
                assert(big_out != NULL);
            }
            size_t r = fread(big_out + got, 1U, 4096U, fp);
            if (r == 0U) break;
            got += r;
        }
        big_out[got] = '\0';
        int pst = pclose(fp);
        pthread_join(st, NULL);
        assert(WIFEXITED(pst) && WEXITSTATUS(pst) == 0);

        /* Verify every single one of the 360 lines arrived intact and strictly in order! */
        const char *cursor = big_out;
        for (int i = 0; i < num_lines; i++) {
            char needle[128];
            snprintf(needle, sizeof(needle),
                     "Unknown command: 'chk_%04d_0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLM'", i);
            const char *found = strstr(cursor, needle);
            if (found == NULL) {
                fprintf(stderr, "20KB shell stream lost/corrupted line %d!\n", i);
                assert(found != NULL);
            }
            cursor = found + strlen(needle);
        }
        free(big_out);
        printf("    OpenSSH #6 (21.6 KB lossless shell input, 360/360 lines intact & ordered): OK\n");
    }

    /* 5g: Explicit -o KexAlgorithms=mlkem768x25519-sha256 -> MUST succeed with ZERO PQ warning */
    assert(pthread_create(&st, NULL, srv_thread_fn, &sarg) == 0);
    snprintf(cmd, sizeof(cmd),
             "ssh -F /dev/null -o KexAlgorithms=mlkem768x25519-sha256 -o BatchMode=yes "
             "-o StrictHostKeyChecking=yes -o UserKnownHostsFile='%s' -o GlobalKnownHostsFile=/dev/null "
             "-o IdentitiesOnly=yes -i '%s' -p %u magenta@127.0.0.1 'uptime' 2>&1",
             kh_path, key_path, (unsigned)port);
    rc = run_cmd_capture(cmd, out, sizeof(out));
    pthread_join(st, NULL);
    assert(rc == 0);
    assert(sarg.last_kex == OS_SSH_KEX_PQ_MLKEM768_X25519);
    assert(strstr(out, "Uptime:") != NULL);
    assert(strstr(out, "not using a post-quantum") == NULL);
    printf("    OpenSSH #7 (explicit mlkem768x25519-sha256, 0 PQ warning): OK\n");

    /* 5h: Explicit classic fallback -o KexAlgorithms=curve25519-sha256 (-v verifies negotiated alg on client too) */
    assert(pthread_create(&st, NULL, srv_thread_fn, &sarg) == 0);
    snprintf(cmd, sizeof(cmd),
             "ssh -F /dev/null -v -o KexAlgorithms=curve25519-sha256 -o BatchMode=yes "
             "-o StrictHostKeyChecking=yes -o UserKnownHostsFile='%s' -o GlobalKnownHostsFile=/dev/null "
             "-o IdentitiesOnly=yes -i '%s' -p %u magenta@127.0.0.1 'uptime' 2>&1",
             kh_path, key_path, (unsigned)port);
    char vout[8192];
    rc = run_cmd_capture(cmd, vout, sizeof(vout));
    pthread_join(st, NULL);
    assert(rc == 0);
    assert(sarg.last_kex == OS_SSH_KEX_CLASSIC_X25519);
    assert(strstr(vout, "Uptime:") != NULL);
    assert(strstr(vout, "kex: algorithm: curve25519-sha256") != NULL);
    printf("    OpenSSH #8 (classic curve25519-sha256 fallback, verified on both sides): OK\n");

    /* 5i: Positive control for OpenSSH PQ warning: IDENTICAL default ssh -F /dev/null command as #1,
     *     against server with disable_pq_kex=true -> MUST emit OpenSSH's "not using a post-quantum" warning! */
    sarg.cfg.disable_pq_kex = true;
    assert(pthread_create(&st, NULL, srv_thread_fn, &sarg) == 0);
    snprintf(cmd, sizeof(cmd),
             "LANG=C.UTF-8 ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes "
             "-o UserKnownHostsFile='%s' -o GlobalKnownHostsFile=/dev/null "
             "-o IdentitiesOnly=yes -i '%s' -p %u magenta@127.0.0.1 'uptime' 2>&1",
             kh_path, key_path, (unsigned)port);
    rc = run_cmd_capture(cmd, out, sizeof(out));
    pthread_join(st, NULL);
    sarg.cfg.disable_pq_kex = false;
    assert(rc == 0);
    assert(sarg.last_kex == OS_SSH_KEX_CLASSIC_X25519);
    assert(strstr(out, "Uptime:") != NULL);
    assert(strstr(out, "not using a post-quantum") != NULL);
    printf("    OpenSSH #9 (positive control: classic-only server emits OpenSSH PQ warning): OK\n");

    close(lfd);
    ssh_crypto_zeroize(&host_kp, sizeof(host_kp));
    ssh_crypto_zeroize(&host_kp_reloaded, sizeof(host_kp_reloaded));

    /* Cleanup tmpdir */
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", tmpdir);
    int ign = system(cmd);
    (void)ign;
    printf("    PASS\n");
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    OS_Syscall_Init();

    /* Start background User-Mode shell thread running the REAL Magenta/rtos/src/os_shell.c */
    pthread_t shell_thr;
    assert(pthread_create(&shell_thr, NULL, shell_thread_fn, NULL) == 0);

    test_crypto_kat_and_heap();
    test_two_thread_concurrency_and_revocation();
    test_protocol_negative_and_framing();
    test_real_shell_session_contract();
    test_real_openssh_e2e();

    size_t max_u = 0U, cur_u = 0U;
    ssh_crypto_get_heap_stats(&max_u, &cur_u);
    printf("[SUMMARY] Peak Mbed TLS static heap across ALL 5 suites: %zu B / 32768 B (cur=%zu B)\n",
           max_u, cur_u);
    assert(cur_u == 0U && max_u < 24576U);

    g_shell_thread_stop = true;
    pthread_cancel(shell_thr);
    pthread_join(shell_thr, NULL);
    printf("\nALL SSHv2 HOST + REAL OpenSSH_10.2p1 TESTS PASSED!\n");
    return 0;
}
