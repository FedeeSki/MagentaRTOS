#include "pico/stdlib.h"
#include "hardware/gpio.h"
#include "magenta.h"
#include "os_shell.h"
#include "magenta_fs.h"
#include "net_manager.h"
#include "ssh_crypto.h"
#include "ssh_server.h"
#include "os_userapp.h"
#include "lwip/sockets.h"
#include <stdio.h>
#include <string.h>

/* Load local Wi-Fi / SSH secrets if present (excluded from git); fallback to template */
#if defined(__has_include)
#  if __has_include("wifi_secrets.h")
#    include "wifi_secrets.h"
#    define MAGENTA_L3_HAS_SECRETS 1
#  endif
#endif
#ifndef MAGENTA_L3_HAS_SECRETS
#  include "wifi_secrets.h.example"
#endif

/* Place SSH private host key and optional password strictly in Privileged-only Flash partition */
static const char g_ssh_hostkey_priv_secret[] OS_KERNEL_SECRET = SSH_HOST_KEY_P256_PRIV_HEX;
static const char g_ssh_password_secret[]     OS_KERNEL_SECRET = SSH_PASSWORD;

#define BLUE_LED 15U
#define RED_LED  14U

/* ------------------------------------------------------------------
 * User-Mode Tasks (Unprivileged Thread Mode, CONTROL = 3)
 * ------------------------------------------------------------------ */

OS_TASK_STACK_DEFINE(Task_Heart, 256);
OS_TASK_TCB_DEFINE(Task_Heart);
void Task_Heart_Func(void) {
    while (1) {
        (void)OS_GpioSet(BLUE_LED, 1U);
        OS_Delay(250U);
        (void)OS_GpioSet(BLUE_LED, 0U);
        OS_Delay(250U);
    }
}

OS_TASK_STACK_DEFINE(Task_Period, 256);
OS_TASK_TCB_DEFINE(Task_Period);
void Task_Period_Func(void) {
    os_tick_t last_wake = OS_GetTicks();
    volatile uint32_t beats = 0U;
    while (1) {
        beats++;
        (void)OS_DelayUntil(&last_wake, 250U);
    }
}

/* 2 x 4096 B Private MPU Workspaces for USB and SSH User-Mode Shells (.magenta_user_domains) */
static os_shell_mem_t g_shell_usb_mem OS_USER_DOMAIN_ATTR;
static os_shell_mem_t g_shell_ssh_mem OS_USER_DOMAIN_ATTR;

/* USB CDC Interactive Shell (Channel 0, User Mode + SYS_ADMIN, 2 x 4 KB MPU domains) */
OS_TASK_STACK_DEFINE(Task_Shell, 768);
OS_TASK_TCB_DEFINE(Task_Shell);
void Task_Shell_Func(uintptr_t arg) {
    OS_Shell_RunChannelWithMem((uintptr_t)Task_Shell_stack, OS_CONSOLE_CH_USB,
                               (os_shell_mem_t *)arg);
}

/* SSH PTY / Exec Shell (Channel 1, 100% Unprivileged User Mode + SYS_ADMIN, 2 x 4 KB MPU domains) */
OS_TASK_STACK_DEFINE(Task_SshShell, 768);
OS_TASK_TCB_DEFINE(Task_SshShell);
void Task_SshShell_Func(uintptr_t arg) {
    OS_Shell_RunChannelWithMem((uintptr_t)Task_SshShell_stack, OS_CONSOLE_CH_SSH,
                               (os_shell_mem_t *)arg);
}

/* C compiler + VM (User Mode, 3 x 4 KB private MPU domains, no admin capabilities, console channel 2) */
static os_userapp_mem_t g_userapp_mem OS_USER_DOMAIN_ATTR;
OS_TASK_STACK_DEFINE(Task_UserApp, 1024); /* mcc worst case at nesting 12: about 2.9 KB */
OS_TASK_TCB_DEFINE(Task_UserApp);
void Task_UserApp_Func(uintptr_t arg) {
    OS_UserApp_TaskLoop((os_userapp_mem_t *)arg);
}

/* ------------------------------------------------------------------
 * lwIP BSD Socket Transport Adapter for magenta_sshd
 * ------------------------------------------------------------------ */

typedef struct {
    int       fd;
    bool      record_metrics;
    os_tick_t last_wifi_poll_ms;
} lwip_ssh_ctx_t;

static int32_t lwip_io_read_some(void *vctx, uint8_t *buf, size_t max_len, uint32_t timeout_ms) {
    lwip_ssh_ctx_t *c = (lwip_ssh_ctx_t *)vctx;

    /* Keep Wi-Fi link status & reconnect FSM alive during long public SSH sessions (every 500 ms) */
    if (c->record_metrics) {
        os_tick_t now = OS_GetTicks();
        if ((now - c->last_wifi_poll_ms) >= 500ULL) {
            c->last_wifi_poll_ms = now;
            OS_Net_PollWifi();
        }
    }

    fd_set rfds;
    FD_ZERO(&rfds);
    FD_SET(c->fd, &rfds);
    struct timeval tv;
    tv.tv_sec  = (long)(timeout_ms / 1000U);
    tv.tv_usec = (long)((timeout_ms % 1000U) * 1000U);

    int sr = lwip_select(c->fd + 1, &rfds, NULL, NULL, &tv);
    if (sr == 0) {
        return 0; /* Timeout, no data yet */
    }
    if (sr < 0) {
        return -1;
    }

    int n = lwip_recv(c->fd, buf, max_len, 0);
    if (n <= 0) {
        return -1;
    }
    return (int32_t)n;
}

static bool lwip_io_write_all(void *vctx, const uint8_t *buf, size_t len, uint32_t timeout_ms) {
    lwip_ssh_ctx_t *c = (lwip_ssh_ctx_t *)vctx;
    size_t sent = 0U;
    os_tick_t deadline = OS_GetTicks() + (os_tick_t)timeout_ms;

    while (sent < len) {
        os_tick_t now = OS_GetTicks();
        if (now >= deadline) {
            return false;
        }
        uint32_t rem_ms = (uint32_t)(deadline - now);
        fd_set wfds;
        FD_ZERO(&wfds);
        FD_SET(c->fd, &wfds);
        struct timeval tv;
        tv.tv_sec  = (long)(rem_ms / 1000U);
        tv.tv_usec = (long)((rem_ms % 1000U) * 1000U);

        int sr = lwip_select(c->fd + 1, NULL, &wfds, NULL, &tv);
        if (sr <= 0) {
            return false;
        }

        int n = lwip_send(c->fd, buf + sent, len - sent, 0);
        if (n <= 0) {
            return false;
        }
        sent += (size_t)n;
    }
    return true;
}

static uint64_t lwip_io_time_ms(void *vctx) {
    (void)vctx;
    return (uint64_t)OS_GetTicks();
}

static void lwip_io_sleep_ms(void *vctx, uint32_t ms) {
    (void)vctx;
    OS_Delay(ms);
}

static uint32_t lwip_io_session_start(void *vctx, uint8_t mode, const char *exec_cmd) {
    (void)vctx;
    return OS_Console_SshStartSession(mode, exec_cmd);
}

static void lwip_io_session_end(void *vctx) {
    (void)vctx;
    OS_Console_SshEndSession();
}

static uint32_t lwip_io_rx_push(void *vctx, const uint8_t *src, uint32_t len) {
    (void)vctx;
    return OS_Console_SshRxPush(src, len);
}

static uint32_t lwip_io_tx_pop(void *vctx, uint8_t *dst, uint32_t max_len) {
    (void)vctx;
    return OS_Console_SshTxPop(dst, max_len);
}

static uint32_t lwip_io_tx_available(void *vctx) {
    (void)vctx;
    return OS_Console_SshTxAvailable();
}

static bool lwip_io_is_done(void *vctx, uint32_t gen, int32_t *out_exit_code) {
    (void)vctx;
    return OS_Console_SshIsDone(gen, out_exit_code);
}

static void lwip_io_on_auth(void *vctx, bool success) {
    lwip_ssh_ctx_t *c = (lwip_ssh_ctx_t *)vctx;
    if (c->record_metrics) {
        OS_Net_RecordSshEvent(true, false, success, !success);
    }
}

static void lwip_io_on_kex(void *vctx, uint8_t kex_alg) {
    lwip_ssh_ctx_t *c = (lwip_ssh_ctx_t *)vctx;
    if (c->record_metrics) {
        OS_Net_RecordSshKex(kex_alg);
    }
}

static void lwip_io_set_term_size(void *vctx, uint16_t cols, uint16_t rows) {
    (void)vctx;
    OS_Console_SshSetTermSize(cols, rows);
}

static ssh_io_t make_lwip_server_io(lwip_ssh_ctx_t *ctx) {
    ssh_io_t io;
    memset(&io, 0, sizeof(io));
    io.ctx           = ctx;
    io.read_some     = lwip_io_read_some;
    io.write_all     = lwip_io_write_all;
    io.get_time_ms   = lwip_io_time_ms;
    io.sleep_ms      = lwip_io_sleep_ms;
    io.session_start = lwip_io_session_start;
    io.session_end   = lwip_io_session_end;
    io.rx_push       = lwip_io_rx_push;
    io.tx_pop        = lwip_io_tx_pop;
    io.tx_available  = lwip_io_tx_available;
    io.is_done       = lwip_io_is_done;
    io.on_auth_event = lwip_io_on_auth;
    io.on_kex_event  = lwip_io_on_kex;
    io.set_term_size = lwip_io_set_term_size;
    return io;
}

static ssh_io_t make_lwip_client_io(lwip_ssh_ctx_t *ctx) {
    ssh_io_t io;
    memset(&io, 0, sizeof(io));
    io.ctx         = ctx;
    io.read_some   = lwip_io_read_some;
    io.write_all   = lwip_io_write_all;
    io.get_time_ms = lwip_io_time_ms;
    io.sleep_ms    = lwip_io_sleep_ms;
    return io;
}

/* ------------------------------------------------------------------
 * Static SSH Workspaces & Key Material (off task stacks!)
 * ------------------------------------------------------------------ */

static ssh_session_work_t g_srv_work;
static ssh_session_work_t g_selftest_cli_work;
static ssh_p256_keypair_t g_host_kp;
static ssh_p256_keypair_t g_selftest_cli_kp;
static uint8_t            g_auth_pubkey_blob[SSH_HOSTKEY_BLOB_MAX];
static size_t             g_auth_pubkey_len = 0U;
static uint32_t           g_consec_auth_fails = 0U;

/* Mandatory On-Silicon Loopback Self-Test Coordination */
#define ST_BIT_REVOKED (1UL << 0)
#define ST_BIT_DONE    (1UL << 1)

static os_handle_t g_st_event = OS_HANDLE_INVALID;
static bool        g_st_phase1_ok = false;
static bool        g_st_phase2_revoked_ok = false;
static uint32_t    g_st_elapsed_ms = 0U;

static int connect_lwip_loopback(uint16_t port) {
    int fd = lwip_socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family      = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port        = htons(port);
    if (lwip_connect(fd, (struct sockaddr *)&sin, sizeof(sin)) != 0) {
        lwip_close(fd);
        return -1;
    }
    return fd;
}

/* One-shot self-test client task (prio 5, 6 KB stack, Privileged, exits via OS_TaskExit) */
OS_TASK_STACK_DEFINE(Task_SshSelfTest, 1536);
OS_TASK_TCB_DEFINE(Task_SshSelfTest);
static void Task_SshSelfTest_Func(void) {
    os_tick_t t0 = OS_GetTicks();

    /* Phase 1: Full PQ SSHv2 KEX (mlkem768x25519-sha256) + ECDSA host verify + publickey auth + exec "uptime" */
    int fd = connect_lwip_loopback((uint16_t)SSH_PORT);
    if (fd >= 0) {
        lwip_ssh_ctx_t cctx = { .fd = fd, .record_metrics = false };
        ssh_io_t cio = make_lwip_client_io(&cctx);
        char out[256];
        size_t out_len = 0U;
        int32_t exit_rc = -1;
        ssh_client_result_t cr = ssh_loopback_client_exec_kex(
            &cio, g_host_kp.ssh_blob, g_host_kp.ssh_blob_len,
            SSH_USERNAME, &g_selftest_cli_kp, "uptime",
            SSH_LOCAL_WINDOW_SIZE, true,
            out, sizeof(out), &out_len, &exit_rc, &g_selftest_cli_work);
        lwip_close(fd);
        g_st_elapsed_ms = (uint32_t)(OS_GetTicks() - t0);
        if (cr == SSH_CLI_OK && exit_rc == 0 && strstr(out, "Uptime:") != NULL) {
            g_st_phase1_ok = true;
        }
    }

    /* Phase 2: Classic curve25519-sha256 fallback KEX + revoked temporary key MUST be rejected */
    uint32_t bits = 0U;
    if (OS_EventWait(g_st_event, ST_BIT_REVOKED, OS_EVENT_WAIT_ANY, &bits, 10000U) == OS_OK) {
        fd = connect_lwip_loopback((uint16_t)SSH_PORT);
        if (fd >= 0) {
            lwip_ssh_ctx_t cctx = { .fd = fd, .record_metrics = false };
            ssh_io_t cio = make_lwip_client_io(&cctx);
            char out[64];
            size_t out_len = 0U;
            int32_t exit_rc = -1;
            ssh_client_result_t cr = ssh_loopback_client_exec_kex(
                &cio, g_host_kp.ssh_blob, g_host_kp.ssh_blob_len,
                SSH_USERNAME, &g_selftest_cli_kp, "uptime",
                SSH_LOCAL_WINDOW_SIZE, false,
                out, sizeof(out), &out_len, &exit_rc, &g_selftest_cli_work);
            lwip_close(fd);
            if (cr == SSH_CLI_ERR_AUTH_DENIED) {
                g_st_phase2_revoked_ok = true;
            }
        }
    }

    (void)OS_EventSet(g_st_event, ST_BIT_DONE);
    OS_TaskExit();
}

static int open_tcp_listener(uint32_t bind_addr_host_order, uint16_t port) {
    int lfd = lwip_socket(AF_INET, SOCK_STREAM, 0);
    if (lfd < 0) return -1;
    int one = 1;
    (void)lwip_setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family      = AF_INET;
    sin.sin_addr.s_addr = htonl(bind_addr_host_order);
    sin.sin_port        = htons(port);
    if (lwip_bind(lfd, (struct sockaddr *)&sin, sizeof(sin)) != 0 ||
        lwip_listen(lfd, 2) != 0) {
        lwip_close(lfd);
        return -1;
    }
    return lfd;
}

static bool run_loopback_ssh_selftest(void) {
    g_st_phase1_ok = false;
    g_st_phase2_revoked_ok = false;
    g_st_elapsed_ms = 0U;

    if (!ssh_crypto_p256_gen_ephemeral(&g_selftest_cli_kp)) {
        return false;
    }
    g_st_event = OS_EventCreate("ssh_st_ev");
    if (g_st_event <= 0) {
        ssh_crypto_zeroize(&g_selftest_cli_kp, sizeof(g_selftest_cli_kp));
        return false;
    }

    /* Bind strictly to 127.0.0.1:SSH_PORT during self-test */
    int lfd = open_tcp_listener(INADDR_LOOPBACK, (uint16_t)SSH_PORT);
    if (lfd < 0) {
        (void)OS_EventDestroy(g_st_event);
        g_st_event = OS_HANDLE_INVALID;
        ssh_crypto_zeroize(&g_selftest_cli_kp, sizeof(g_selftest_cli_kp));
        return false;
    }

    os_status_t cst = OS_TASK_CREATE_STATIC_PRIVILEGED(Task_SshSelfTest,
                                                       Task_SshSelfTest_Func, 1536, 5);
    if (cst != OS_OK) {
        lwip_close(lfd);
        (void)OS_EventDestroy(g_st_event);
        g_st_event = OS_HANDLE_INVALID;
        ssh_crypto_zeroize(&g_selftest_cli_kp, sizeof(g_selftest_cli_kp));
        return false;
    }

    ssh_server_config_t st_cfg;
    memset(&st_cfg, 0, sizeof(st_cfg));
    st_cfg.host_key             = &g_host_kp;
    st_cfg.username             = SSH_USERNAME;
    st_cfg.loopback_pubkey_blob = g_selftest_cli_kp.ssh_blob;
    st_cfg.loopback_pubkey_len  = g_selftest_cli_kp.ssh_blob_len;
    st_cfg.peer_is_loopback     = true;
    st_cfg.login_deadline_ms    = 15000U;
    st_cfg.idle_timeout_ms      = 15000U;
    st_cfg.auth_backoff_unit_ms = 50U;

    /* Accept #1: authorized temporary loopback key */
    fd_set rfds;
    FD_ZERO(&rfds);
    FD_SET(lfd, &rfds);
    struct timeval tv = { .tv_sec = 10, .tv_usec = 0 };
    if (lwip_select(lfd + 1, &rfds, NULL, NULL, &tv) > 0) {
        struct sockaddr_in peer;
        socklen_t plen = sizeof(peer);
        int cfd = lwip_accept(lfd, (struct sockaddr *)&peer, &plen);
        if (cfd >= 0) {
            st_cfg.peer_is_loopback = (peer.sin_addr.s_addr == htonl(INADDR_LOOPBACK));
            lwip_ssh_ctx_t sctx = { .fd = cfd, .record_metrics = false };
            ssh_io_t sio = make_lwip_server_io(&sctx);
            (void)magenta_sshd_handle_connection(&sio, &st_cfg, &g_srv_work);
            lwip_close(cfd);
        }
    }

    /* Revoke temporary key BEFORE Phase 2 and notify self-test client */
    st_cfg.loopback_pubkey_blob = NULL;
    st_cfg.loopback_pubkey_len  = 0U;
    st_cfg.peer_is_loopback     = false;
    (void)OS_EventSet(g_st_event, ST_BIT_REVOKED);

    /* Accept #2: verify same ephemeral key is now DENIED */
    FD_ZERO(&rfds);
    FD_SET(lfd, &rfds);
    tv.tv_sec = 10;
    tv.tv_usec = 0;
    if (lwip_select(lfd + 1, &rfds, NULL, NULL, &tv) > 0) {
        int cfd = lwip_accept(lfd, NULL, NULL);
        if (cfd >= 0) {
            lwip_ssh_ctx_t sctx = { .fd = cfd, .record_metrics = false };
            ssh_io_t sio = make_lwip_server_io(&sctx);
            (void)magenta_sshd_handle_connection(&sio, &st_cfg, &g_srv_work);
            lwip_close(cfd);
        }
    }

    /* Wait for Task_SshSelfTest completion, close loopback listener, and zeroize ephemeral key */
    uint32_t done_bits = 0U;
    (void)OS_EventWait(g_st_event, ST_BIT_DONE, OS_EVENT_WAIT_ANY, &done_bits, 5000U);
    lwip_close(lfd);
    (void)OS_EventDestroy(g_st_event);
    g_st_event = OS_HANDLE_INVALID;
    ssh_crypto_zeroize(&g_selftest_cli_kp, sizeof(g_selftest_cli_kp));

    return g_st_phase1_ok && g_st_phase2_revoked_ok;
}

/* ------------------------------------------------------------------
 * Privileged Network & SSH Service Task (Task_NetSsh, prio 6, 8 KB stack)
 * ------------------------------------------------------------------ */
OS_TASK_STACK_DEFINE(Task_NetSsh, 2048);
OS_TASK_TCB_DEFINE(Task_NetSsh);
static void Task_NetSsh_Func(void) {
    /* 1. Hardware + PQ Crypto Self-Test (RP2350 SHA-256 HW + pico_rand + X25519 + P-256 + ML-KEM-768 KAT) */
    bool crypto_ok = ssh_crypto_selftest_with_scratch(g_srv_work.kex.c_init_pkt + 5U,
                                                      g_srv_work.kex.role.mlkem_dk,
                                                      g_srv_work.kex.s_reply,
                                                      &g_srv_work.kex.mlkem);
    ssh_crypto_zeroize(&g_srv_work, sizeof(g_srv_work));
    OS_Net_SetSelfTestStatus(crypto_ok ? OS_SELFTEST_PASS : OS_SELFTEST_FAIL, OS_SELFTEST_PENDING);
    OS_LogPrintfNonBlocking("[SSH] Crypto HW+PQ self-test (SHA-256 0x400F8000 + X25519 + P-256 + ML-KEM-768): %s\r\n",
                            crypto_ok ? "PASS" : "FAIL");

    /* 2. Load persistent host key (or generate ephemeral key with explicit warning) */
    bool host_ok = false;
    if (crypto_ok) {
        if (g_ssh_hostkey_priv_secret[0] != '\0') {
            host_ok = ssh_crypto_p256_load_hex(g_ssh_hostkey_priv_secret, &g_host_kp);
            if (!host_ok) {
                OS_LogPrintfNonBlocking("[SSH] WARNING: invalid SSH_HOST_KEY_P256_PRIV_HEX; falling back to ephemeral\r\n");
            }
        }
        if (!host_ok) {
            host_ok = ssh_crypto_p256_gen_ephemeral(&g_host_kp);
            if (host_ok) {
                OS_LogPrintfNonBlocking("[SSH] WARNING: using EPHEMERAL host key (run gen_ssh_secrets.py for persistent key)\r\n");
            }
        }
    }
    if (host_ok) {
        OS_Net_SetHostKeyInfo(g_host_kp.fingerprint, g_host_kp.ephemeral);
    }

    if (SSH_AUTHORIZED_KEY_P256[0] != '\0') {
        if (!ssh_crypto_parse_openssh_p256_pubkey(SSH_AUTHORIZED_KEY_P256,
                                                  g_auth_pubkey_blob, sizeof(g_auth_pubkey_blob),
                                                  &g_auth_pubkey_len)) {
            OS_LogPrintfNonBlocking("[SSH] WARNING: failed to parse SSH_AUTHORIZED_KEY_P256\r\n");
            g_auth_pubkey_len = 0U;
        }
    }

    /* 3. Bring up CYW43439 Wi-Fi + lwIP NO_SYS=0 (IO_IRQ_BANK0 @ 0xA0) */
    bool net_ok = OS_Net_Init();
    if (host_ok) {
        OS_Net_SetHostKeyInfo(g_host_kp.fingerprint, g_host_kp.ephemeral);
    }

    /* 4. Mandatory On-Silicon lwIP Loopback SSHv2 Self-Test (exercises real User-Mode Task_SshShell) */
    bool loopback_ok = false;
    uint8_t loopback_st = OS_SELFTEST_FAIL;
    if (crypto_ok && host_ok && net_ok) {
        loopback_ok = run_loopback_ssh_selftest();
        loopback_st = loopback_ok ? OS_SELFTEST_PASS : OS_SELFTEST_FAIL;
        OS_LogPrintfNonBlocking("[SSH] Loopback 127.0.0.1:%u self-test: %s (pq_exec=%s classic_revoked=%s %lums)\r\n",
                                (unsigned)SSH_PORT,
                                loopback_ok ? "PASS" : "FAIL",
                                g_st_phase1_ok ? "OK" : "FAIL",
                                g_st_phase2_revoked_ok ? "OK" : "FAIL",
                                (unsigned long)g_st_elapsed_ms);
    }
    OS_Net_SetSelfTestStatus(crypto_ok ? OS_SELFTEST_PASS : OS_SELFTEST_FAIL, loopback_st);

    /* 5. Open public SSHv2 listener fail-closed: ONLY when crypto AND loopback self-tests PASS */
    int listen_fd = (crypto_ok && host_ok && net_ok && loopback_ok)
                    ? open_tcp_listener(INADDR_ANY, (uint16_t)SSH_PORT) : -1;
    if (listen_fd >= 0) {
        OS_LogPrintfNonBlocking("[SSH] Listening on 0.0.0.0:%u (user=%s, auth=%s)\r\n",
                                (unsigned)SSH_PORT, SSH_USERNAME,
                                (SSH_ALLOW_PASSWORD && g_ssh_password_secret[0] != '\0')
                                ? "publickey,password" : "publickey");
    } else {
        OS_LogPrintfNonBlocking("[SSH] Public listener DISABLED (fail-closed: self-test or net init failed)\r\n");
    }

    ssh_server_config_t pub_cfg;
    memset(&pub_cfg, 0, sizeof(pub_cfg));
    pub_cfg.host_key               = &g_host_kp;
    pub_cfg.username               = SSH_USERNAME;
    pub_cfg.authorized_pubkey_blob = (g_auth_pubkey_len > 0U) ? g_auth_pubkey_blob : NULL;
    pub_cfg.authorized_pubkey_len  = g_auth_pubkey_len;
    pub_cfg.loopback_pubkey_blob   = NULL;
    pub_cfg.loopback_pubkey_len    = 0U;
    pub_cfg.peer_is_loopback       = false;
    pub_cfg.allow_password         = (SSH_ALLOW_PASSWORD != 0);
    pub_cfg.password               = g_ssh_password_secret;
    pub_cfg.consec_auth_fails      = &g_consec_auth_fails;

    while (1) {
        OS_Net_PollWifi();

        if (listen_fd < 0) {
            OS_Delay(500U);
            continue;
        }

        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(listen_fd, &rfds);
        struct timeval tv = { .tv_sec = 0, .tv_usec = 500000 };

        int sr = lwip_select(listen_fd + 1, &rfds, NULL, NULL, &tv);
        if (sr <= 0) {
            continue;
        }

        int cfd = lwip_accept(listen_fd, NULL, NULL);
        if (cfd < 0) {
            continue;
        }

        int one = 1;
        int keepidle = 30;
        int keepintvl = 10;
        int keepcnt = 3;
        (void)lwip_setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        (void)lwip_setsockopt(cfd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof(one));
        (void)lwip_setsockopt(cfd, IPPROTO_TCP, TCP_KEEPIDLE, &keepidle, sizeof(keepidle));
        (void)lwip_setsockopt(cfd, IPPROTO_TCP, TCP_KEEPINTVL, &keepintvl, sizeof(keepintvl));
        (void)lwip_setsockopt(cfd, IPPROTO_TCP, TCP_KEEPCNT, &keepcnt, sizeof(keepcnt));

        OS_Net_RecordSshEvent(true, true, false, false);
        lwip_ssh_ctx_t sctx = { .fd = cfd, .record_metrics = true, .last_wifi_poll_ms = OS_GetTicks() };
        ssh_io_t sio = make_lwip_server_io(&sctx);
        (void)magenta_sshd_handle_connection(&sio, &pub_cfg, &g_srv_work);
        lwip_close(cfd);
        OS_Net_RecordSshEvent(false, false, false, false);
    }
}

static void boot_check_or_halt(const char *what, os_status_t st) {
    if (st != OS_OK) {
        printf("[BOOT-FATAL] %s failed (err=%d) — halting fail-closed!\n", what, (int)st);
        while (1) {
            sleep_ms(1000);
        }
    }
}

int main(void) {
    stdio_init_all();

    gpio_init(BLUE_LED);
    gpio_set_dir(BLUE_LED, GPIO_OUT);

    gpio_init(RED_LED);
    gpio_set_dir(RED_LED, GPIO_OUT);

    sleep_ms(2000);
    printf("\n--- MagentaRTOS Phase 3: TEST=L3 (CYW43439 + lwIP NO_SYS=0 + SSHv2) ---\n");

    OS_Init();

    os_status_t fs_st = OS_Fs_Init();
    os_fs_info_t fs_inf;
    (void)OS_Fs_GetInfo(NULL, &fs_inf);
    printf("[FS] MagentaFS mount=%u (st=%d) JEDEC=%02X%02X%02X seq=%lu free=%lu/%lu B corrupt_blks=%lu\n",
           (unsigned)fs_inf.mount_state, (int)fs_st,
           (unsigned)fs_inf.jedec_id[0], (unsigned)fs_inf.jedec_id[1], (unsigned)fs_inf.jedec_id[2],
           (unsigned long)fs_inf.seq,
           (unsigned long)fs_inf.free_bytes, (unsigned long)fs_inf.total_bytes,
           (unsigned long)fs_inf.corrupt_data_blocks);

    boot_check_or_halt("Task_Heart", OS_TASK_CREATE_STATIC(Task_Heart, Task_Heart_Func, 256, 10));
    boot_check_or_halt("Task_Period", OS_TASK_CREATE_STATIC(Task_Period, Task_Period_Func, 256, 8));

    boot_check_or_halt("Task_Shell",
        OS_TASK_CREATE_STATIC_ARG(Task_Shell, Task_Shell_Func, &g_shell_usb_mem,
                                  768, 3, OS_TASK_FLAG_SYS_ADMIN));
    boot_check_or_halt("Task_Shell.restart",
        OS_Kernel_SetTaskRestartPolicy(&Task_Shell_tcb, true, OS_TASK_DEFAULT_MAX_RESTARTS));
    boot_check_or_halt("Task_Shell.mpu_state",
        OS_MPU_AddTaskRegion(&Task_Shell_tcb, (uintptr_t)&g_shell_usb_mem.state,
                             4096U, OS_MPU_ATTR_USER_RW_DATA, false));
    boot_check_or_halt("Task_Shell.mpu_text",
        OS_MPU_AddTaskRegion(&Task_Shell_tcb, (uintptr_t)&g_shell_usb_mem.text,
                             4096U, OS_MPU_ATTR_USER_RW_DATA, false));

    boot_check_or_halt("Task_SshShell",
        OS_TASK_CREATE_STATIC_ARG(Task_SshShell, Task_SshShell_Func, &g_shell_ssh_mem,
                                  768, 3, OS_TASK_FLAG_SYS_ADMIN));
    boot_check_or_halt("Task_SshShell.restart",
        OS_Kernel_SetTaskRestartPolicy(&Task_SshShell_tcb, true, OS_TASK_DEFAULT_MAX_RESTARTS));
    boot_check_or_halt("Task_SshShell.mpu_state",
        OS_MPU_AddTaskRegion(&Task_SshShell_tcb, (uintptr_t)&g_shell_ssh_mem.state,
                             4096U, OS_MPU_ATTR_USER_RW_DATA, false));
    boot_check_or_halt("Task_SshShell.mpu_text",
        OS_MPU_AddTaskRegion(&Task_SshShell_tcb, (uintptr_t)&g_shell_ssh_mem.text,
                             4096U, OS_MPU_ATTR_USER_RW_DATA, false));
    OS_Kernel_SetTaskConsoleChannel(&Task_SshShell_tcb, OS_CONSOLE_CH_SSH);

    boot_check_or_halt("Task_UserApp",
        OS_TASK_CREATE_STATIC_ARG(Task_UserApp, Task_UserApp_Func, &g_userapp_mem, 1024, 2, 0U));
    boot_check_or_halt("Task_UserApp.restart",
        OS_Kernel_SetTaskRestartPolicy(&Task_UserApp_tcb, true, OS_TASK_DEFAULT_MAX_RESTARTS));
    boot_check_or_halt("Task_UserApp.caps",
        OS_Kernel_SetTaskCaps(&Task_UserApp_tcb,
                              OS_CAP_DEFAULT_USER | OS_CAP_FS_READ | OS_CAP_FS_WRITE,
                              Task_UserApp_tcb.allowed_gpio_mask, Task_UserApp_tcb.ipc_quota));
    boot_check_or_halt("Task_UserApp.mpu_src",
        OS_MPU_AddTaskRegion(&Task_UserApp_tcb, (uintptr_t)&g_userapp_mem.src,
                             4096U, OS_MPU_ATTR_USER_RW_DATA, false));
    boot_check_or_halt("Task_UserApp.mpu_vm",
        OS_MPU_AddTaskRegion(&Task_UserApp_tcb, (uintptr_t)&g_userapp_mem.vm,
                             4096U, OS_MPU_ATTR_USER_RW_DATA, false));
    boot_check_or_halt("Task_UserApp.mpu_run",
        OS_MPU_AddTaskRegion(&Task_UserApp_tcb, (uintptr_t)&g_userapp_mem.run,
                             4096U, OS_MPU_ATTR_USER_RW_DATA, false));
    OS_Kernel_SetTaskConsoleChannel(&Task_UserApp_tcb, OS_CONSOLE_CH_USERAPP);
    boot_check_or_halt("Task_UserApp.register", OS_UserApp_RegisterTask(&Task_UserApp_tcb));

    boot_check_or_halt("Task_NetSsh",
        OS_TASK_CREATE_STATIC_PRIVILEGED(Task_NetSsh, Task_NetSsh_Func, 2048, 6));

    OS_Start();
    return 0;
}
