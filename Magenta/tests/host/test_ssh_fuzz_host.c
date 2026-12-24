/*
 * Deterministic 2-Level SSHv2 Protocol Fuzzer for magenta_sshd (ASan + UBSan)
 *
 * Level 1 (Pre-NEWKEYS Wire Mutations):
 *   - Malformed banners, invalid packet/padding lengths, truncated streams,
 *     mutated KEXINIT algorithm lists, mutated KEX_ECDH_INIT (incl. low-order X25519 points).
 *
 * Level 2 (Post-NEWKEYS Authenticated Plaintext Mutations):
 *   - Completes a real curve25519-sha256 KEX + NEWKEYS over a local socketpair and injects
 *     properly encrypted (AES-128-CTR) and authenticated (HMAC-SHA2-256) mutated SSH payloads
 *     across SERVICE_REQUEST, USERAUTH_REQUEST, CHANNEL_OPEN, CHANNEL_REQUEST, CHANNEL_DATA,
 *     WINDOW_ADJUST, and unknown message types.
 *
 * Enforces mandatory parser-state coverage (>= 50 mutated frames per category), zero Mbed TLS
 * static heap leaks, and clean workspace zeroization after every connection.
 */
#define _POSIX_C_SOURCE 200809L
#include "magenta.h"
#include "ssh_crypto.h"
#include "ssh_server.h"

#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

/* Deterministic xorshift64* PRNG (overridable via FUZZ_SEED env var) */
static uint64_t             g_rng_state      = 0x4D41473453534832ULL; /* "MAG4SSH2" */
static uint64_t             g_base_seed      = 0x4D41473453534832ULL;
static volatile uint64_t    g_ssh_fz_iter_rng = 0ULL;
static volatile const char *g_ssh_fz_stage   = "init";
static volatile uint32_t    g_ssh_fz_iter    = 0U;

#if defined(__SANITIZE_ADDRESS__)
const char *__asan_default_options(void) {
    return "abort_on_error=1:detect_leaks=1";
}
#endif

static void ssh_fz_fail_handler(int sig) {
    fprintf(stderr, "\n[SSH-FUZZ-FAIL] sig=%d stage=%s iter=%u base_seed=0x%016llX iter_rng=0x%016llX\n",
            sig,
            g_ssh_fz_stage ? g_ssh_fz_stage : "?",
            (unsigned)g_ssh_fz_iter,
            (unsigned long long)g_base_seed,
            (unsigned long long)g_ssh_fz_iter_rng);
    fflush(stderr);
    signal(sig, SIG_DFL);
    raise(sig);
}

static uint64_t rng_next(void) {
    uint64_t x = g_rng_state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    g_rng_state = x;
    return x * 2685821657736338717ULL;
}

static uint32_t rng_u32(void) { return (uint32_t)(rng_next() >> 32); }
static uint8_t  rng_u8(void)  { return (uint8_t)(rng_next() >> 56); }

static uint64_t monotonic_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

/* Host stubs required by ssh_crypto.c / os_kernel */
void OS_LogPrintfNonBlocking(const char *fmt, ...) { (void)fmt; }
void OS_Delay(uint32_t ms) {
    struct timespec ts = { .tv_sec = (time_t)(ms / 1000U), .tv_nsec = (long)((ms % 1000U) * 1000000L) };
    nanosleep(&ts, NULL);
}

/* ================= POSIX SocketPair Transport ================= */

typedef struct {
    int fd;
} sock_ctx_t;

static int32_t io_read_some(void *vctx, uint8_t *buf, size_t max_len, uint32_t timeout_ms) {
    sock_ctx_t *c = (sock_ctx_t *)vctx;
    struct pollfd pfd = { .fd = c->fd, .events = POLLIN };
    int pr = poll(&pfd, 1, (int)timeout_ms);
    if (pr == 0) return 0;
    if (pr < 0) return -1;
    ssize_t n = recv(c->fd, buf, max_len, 0);
    if (n <= 0) return -1;
    return (int32_t)n;
}

static bool io_write_all(void *vctx, const uint8_t *buf, size_t len, uint32_t timeout_ms) {
    sock_ctx_t *c = (sock_ctx_t *)vctx;
    size_t sent = 0U;
    uint64_t deadline = monotonic_ms() + timeout_ms;
    while (sent < len) {
        uint64_t now = monotonic_ms();
        if (now >= deadline) return false;
        struct pollfd pfd = { .fd = c->fd, .events = POLLOUT };
        int pr = poll(&pfd, 1, (int)(deadline - now));
        if (pr <= 0) return false;
        ssize_t n = send(c->fd, buf + sent, len - sent, MSG_NOSIGNAL);
        if (n <= 0) return false;
        sent += (size_t)n;
    }
    return true;
}

static uint64_t io_time_ms(void *vctx) { (void)vctx; return monotonic_ms(); }

/* Lightweight dummy console bridge for post-auth channel fuzzing */
typedef struct {
    uint32_t gen;
    bool     active;
    uint32_t rx_bytes;
    bool     deny_start;
    bool     saw_eof_byte;
    bool     stall_rx_push;
} fuzz_console_t;

static uint32_t fc_start(void *vctx, uint8_t mode, const char *cmd) {
    fuzz_console_t *fc = (fuzz_console_t *)vctx;
    if (fc->deny_start) {
        return 0U;
    }
    if (mode == OS_SSH_MODE_EXEC && (cmd == NULL || strlen(cmd) >= OS_SSH_EXEC_CMD_MAX)) {
        return 0U;
    }
    fc->gen++;
    fc->active = true;
    fc->rx_bytes = 0U;
    return fc->gen;
}
static void     fc_end(void *vctx) { ((fuzz_console_t *)vctx)->active = false; }
static uint32_t fc_rx_push(void *vctx, const uint8_t *s, uint32_t len) {
    fuzz_console_t *fc = (fuzz_console_t *)vctx;
    if (fc->stall_rx_push) {
        return 0U;
    }
    for (uint32_t i = 0U; i < len; i++) {
        if (s[i] == 0x04U) {
            fc->saw_eof_byte = true;
        }
    }
    fc->rx_bytes += len;
    return len;
}
static uint32_t fc_tx_pop(void *vctx, uint8_t *d, uint32_t m) { (void)vctx; (void)d; (void)m; return 0U; }
static uint32_t fc_tx_avail(void *vctx) { (void)vctx; return 0U; }
static bool     fc_is_done(void *vctx, uint32_t g, int32_t *rc) {
    (void)vctx; (void)g; (void)rc; return false;
}

/* ================= Wire Helpers for Level 2 Authenticated Fuzz Client ================= */

static void put_u32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v);
}

static uint32_t get_u32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  | (uint32_t)p[3];
}

static size_t put_str(uint8_t *dst, const void *src, size_t len) {
    put_u32(dst, (uint32_t)len);
    if (len > 0U) memcpy(dst + 4U, src, len);
    return 4U + len;
}

static size_t put_cstr(uint8_t *dst, const char *s) {
    return put_str(dst, s, strlen(s));
}

static size_t encode_mpint(const uint8_t *be, size_t len, uint8_t *out) {
    size_t i = 0U;
    while (i < len && be[i] == 0U) i++;
    if (i == len) {
        put_u32(out, 0U);
        return 4U;
    }
    size_t rem = len - i;
    bool pad = (be[i] & 0x80U) != 0U;
    put_u32(out, (uint32_t)(rem + (pad ? 1U : 0U)));
    size_t o = 4U;
    if (pad) out[o++] = 0x00U;
    memcpy(out + o, be + i, rem);
    return o + rem;
}

typedef struct {
    int                 fd;
    ssh_aes_ctr_state_t aes_tx;
    ssh_aes_ctr_state_t aes_rx;
    uint8_t             mac_tx[32];
    uint8_t             mac_rx[32];
    uint8_t             session_id[32];
    uint32_t            seq_tx;
    uint32_t            seq_rx;
    bool                enc;
} fuzz_cli_t;

static bool cli_send_raw(int fd, const uint8_t *buf, size_t len) {
    sock_ctx_t c = { .fd = fd };
    return io_write_all(&c, buf, len, 500U);
}

static bool cli_recv_exact(int fd, uint8_t *buf, size_t len) {
    sock_ctx_t c = { .fd = fd };
    size_t got = 0U;
    uint64_t dl = monotonic_ms() + 1000U;
    while (got < len) {
        uint64_t now = monotonic_ms();
        if (now >= dl) return false;
        int32_t n = io_read_some(&c, buf + got, len - got, (uint32_t)(dl - now));
        if (n <= 0) return false;
        got += (size_t)n;
    }
    return true;
}

static bool cli_send_pkt(fuzz_cli_t *cli, const uint8_t *payload, size_t plen) {
    if (plen > SSH_MAX_PAYLOAD_SIZE) return false;
    uint8_t pkt[4U + SSH_MAX_PACKET_SIZE + 32U];
    size_t block = cli->enc ? 16U : 8U;
    size_t pad = block - ((5U + plen) % block);
    if (pad < 4U) pad += block;
    uint32_t pkt_len = (uint32_t)(1U + plen + pad);
    put_u32(pkt, pkt_len);
    pkt[4] = (uint8_t)pad;
    if (plen > 0U) memcpy(pkt + 5U, payload, plen);
    for (size_t i = 0U; i < pad; i++) pkt[5U + plen + i] = rng_u8();

    size_t wire_len = 4U + (size_t)pkt_len;
    if (cli->enc) {
        uint8_t seq_be[4];
        put_u32(seq_be, cli->seq_tx);
        ssh_chunk_t chunks[2] = {
            { seq_be, 4U },
            { pkt, wire_len }
        };
        assert(ssh_crypto_hmac_sha256_chunks(cli->mac_tx, 32U, chunks, 2U, pkt + wire_len));
        assert(ssh_aes_ctr_crypt(&cli->aes_tx, pkt, pkt, wire_len));
        wire_len += 32U;
    }
    cli->seq_tx++;
    return cli_send_raw(cli->fd, pkt, wire_len);
}

static bool cli_recv_pkt(fuzz_cli_t *cli, uint8_t *out_pl, size_t max_pl, size_t *out_len) {
    uint8_t hdr[16];
    if (!cli_recv_exact(cli->fd, hdr, cli->enc ? 16U : 4U)) return false;
    uint8_t raw[4U + SSH_MAX_PACKET_SIZE + 32U];
    if (cli->enc) {
        assert(ssh_aes_ctr_crypt(&cli->aes_rx, hdr, raw, 16U));
    } else {
        memcpy(raw, hdr, 4U);
    }
    uint32_t pkt_len = get_u32(raw);
    if (pkt_len < 6U || pkt_len > SSH_MAX_PACKET_SIZE) return false;
    size_t total_body = 4U + (size_t)pkt_len;
    size_t already = cli->enc ? 16U : 4U;
    if (total_body > already) {
        if (!cli_recv_exact(cli->fd, raw + already, total_body - already)) return false;
        if (cli->enc) {
            assert(ssh_aes_ctr_crypt(&cli->aes_rx, raw + already, raw + already, total_body - already));
        }
    }
    if (cli->enc) {
        uint8_t mac[32];
        if (!cli_recv_exact(cli->fd, mac, 32U)) return false;
    }
    cli->seq_rx++;
    uint8_t pad = raw[4];
    if ((size_t)pad + 1U > pkt_len) return false;
    size_t plen = (size_t)pkt_len - 1U - (size_t)pad;
    if (plen > max_pl) return false;
    memcpy(out_pl, raw + 5U, plen);
    *out_len = plen;
    return true;
}

static void derive_key(const uint8_t *k_mpint, size_t k_len, const uint8_t H[32],
                       uint8_t letter, const uint8_t sid[32], uint8_t out[32]) {
    uint8_t buf[256];
    size_t o = 0U;
    memcpy(buf + o, k_mpint, k_len); o += k_len;
    memcpy(buf + o, H, 32U);         o += 32U;
    buf[o++] = letter;
    memcpy(buf + o, sid, 32U);       o += 32U;
    ssh_chunk_t ch = { buf, o };
    assert(ssh_crypto_sha256_chunks(&ch, 1U, out));
}

/* Complete real Curve25519 KEX + NEWKEYS (+ optionally authenticate with client_kp) */
static bool cli_handshake(fuzz_cli_t *cli, const ssh_p256_keypair_t *client_kp, bool do_auth) {
    /* 1. Exchange banners */
    const char *vc = "SSH-2.0-MagentaFuzzer_0.4";
    char banner_line[64];
    int bl = snprintf(banner_line, sizeof(banner_line), "%s\r\n", vc);
    if (!cli_send_raw(cli->fd, (const uint8_t *)banner_line, (size_t)bl)) return false;

    char vs[256];
    size_t vs_len = 0U;
    while (vs_len + 1U < sizeof(vs)) {
        uint8_t ch = 0U;
        if (!cli_recv_exact(cli->fd, &ch, 1U)) return false;
        if (ch == '\n') break;
        if (ch != '\r') vs[vs_len++] = (char)ch;
    }
    vs[vs_len] = '\0';

    /* 2. KEXINIT */
    uint8_t i_c[512], i_s[512];
    size_t ic_len = 0U, is_len = 0U;
    i_c[ic_len++] = 20U; /* SSH_MSG_KEXINIT */
    for (int i = 0; i < 16; i++) i_c[ic_len++] = rng_u8();
    ic_len += put_cstr(i_c + ic_len, "curve25519-sha256");
    ic_len += put_cstr(i_c + ic_len, "ecdsa-sha2-nistp256");
    ic_len += put_cstr(i_c + ic_len, "aes128-ctr");
    ic_len += put_cstr(i_c + ic_len, "aes128-ctr");
    ic_len += put_cstr(i_c + ic_len, "hmac-sha2-256");
    ic_len += put_cstr(i_c + ic_len, "hmac-sha2-256");
    ic_len += put_cstr(i_c + ic_len, "none");
    ic_len += put_cstr(i_c + ic_len, "none");
    ic_len += put_cstr(i_c + ic_len, "");
    ic_len += put_cstr(i_c + ic_len, "");
    i_c[ic_len++] = 0U;
    put_u32(i_c + ic_len, 0U); ic_len += 4U;

    if (!cli_send_pkt(cli, i_c, ic_len)) return false;
    if (!cli_recv_pkt(cli, i_s, sizeof(i_s), &is_len) || is_len < 17U || i_s[0] != 20U) return false;

    /* 3. X25519 ECDH */
    uint8_t priv[32], q_c[32];
    assert(ssh_crypto_x25519_gen_keypair(priv, q_c));
    uint8_t kex_init[64];
    kex_init[0] = 30U; /* SSH_MSG_KEX_ECDH_INIT */
    size_t ki_len = 1U + put_str(kex_init + 1U, q_c, 32U);
    if (!cli_send_pkt(cli, kex_init, ki_len)) return false;

    uint8_t kex_rep[1024];
    size_t kr_len = 0U;
    if (!cli_recv_pkt(cli, kex_rep, sizeof(kex_rep), &kr_len) || kr_len < 16U || kex_rep[0] != 31U) return false;

    size_t off = 1U;
    uint32_t ks_len = get_u32(kex_rep + off); off += 4U;
    const uint8_t *k_s = kex_rep + off; off += ks_len;
    uint32_t qs_len = get_u32(kex_rep + off); off += 4U;
    if (qs_len != 32U || off + 32U > kr_len) return false;
    const uint8_t *q_s = kex_rep + off;

    uint8_t shared[32];
    assert(ssh_crypto_x25519_shared(priv, q_s, shared));
    uint8_t k_mpint[40];
    size_t k_len = encode_mpint(shared, 32U, k_mpint);

    /* Exchange hash H */
    uint8_t h_in[2048];
    size_t ho = 0U;
    ho += put_cstr(h_in + ho, vc);
    ho += put_str(h_in + ho, vs, vs_len);
    ho += put_str(h_in + ho, i_c, ic_len);
    ho += put_str(h_in + ho, i_s, is_len);
    ho += put_str(h_in + ho, k_s, ks_len);
    ho += put_str(h_in + ho, q_c, 32U);
    ho += put_str(h_in + ho, q_s, 32U);
    memcpy(h_in + ho, k_mpint, k_len); ho += k_len;

    uint8_t H[32];
    ssh_chunk_t hch = { h_in, ho };
    assert(ssh_crypto_sha256_chunks(&hch, 1U, H));
    memcpy(cli->session_id, H, 32U);

    uint8_t nk = 21U;
    if (!cli_send_pkt(cli, &nk, 1U)) return false;
    uint8_t s_nk[16];
    size_t snk_len = 0U;
    if (!cli_recv_pkt(cli, s_nk, sizeof(s_nk), &snk_len) || snk_len != 1U || s_nk[0] != 21U) return false;

    uint8_t iv_c2s[32], iv_s2c[32], enc_c2s[32], enc_s2c[32];
    derive_key(k_mpint, k_len, H, 'A', cli->session_id, iv_c2s);
    derive_key(k_mpint, k_len, H, 'B', cli->session_id, iv_s2c);
    derive_key(k_mpint, k_len, H, 'C', cli->session_id, enc_c2s);
    derive_key(k_mpint, k_len, H, 'D', cli->session_id, enc_s2c);
    derive_key(k_mpint, k_len, H, 'E', cli->session_id, cli->mac_tx);
    derive_key(k_mpint, k_len, H, 'F', cli->session_id, cli->mac_rx);

    ssh_aes_ctr_init(&cli->aes_tx, enc_c2s, iv_c2s);
    ssh_aes_ctr_init(&cli->aes_rx, enc_s2c, iv_s2c);
    cli->enc = true;

    if (!do_auth) return true;

    /* 4. SERVICE_REQUEST "ssh-userauth" */
    uint8_t sreq[64];
    sreq[0] = 5U;
    size_t sreq_len = 1U + put_cstr(sreq + 1U, "ssh-userauth");
    if (!cli_send_pkt(cli, sreq, sreq_len)) return false;
    uint8_t srep[64];
    size_t srep_len = 0U;
    if (!cli_recv_pkt(cli, srep, sizeof(srep), &srep_len) || srep_len < 1U || srep[0] != 6U) return false;

    /* 5. USERAUTH publickey */
    uint8_t to_sign[512];
    size_t tso = 0U;
    tso += put_str(to_sign + tso, cli->session_id, 32U);
    to_sign[tso++] = 50U;
    tso += put_cstr(to_sign + tso, "magenta");
    tso += put_cstr(to_sign + tso, "ssh-connection");
    tso += put_cstr(to_sign + tso, "publickey");
    to_sign[tso++] = 1U;
    tso += put_cstr(to_sign + tso, "ecdsa-sha2-nistp256");
    tso += put_str(to_sign + tso, client_kp->ssh_blob, client_kp->ssh_blob_len);

    uint8_t sig_blob[128];
    size_t sig_len = 0U;
    assert(ssh_crypto_p256_sign_ssh(client_kp, to_sign, tso, sig_blob, sizeof(sig_blob), &sig_len));

    uint8_t areq[768];
    size_t ao = 0U;
    areq[ao++] = 50U;
    ao += put_cstr(areq + ao, "magenta");
    ao += put_cstr(areq + ao, "ssh-connection");
    ao += put_cstr(areq + ao, "publickey");
    areq[ao++] = 1U;
    ao += put_cstr(areq + ao, "ecdsa-sha2-nistp256");
    ao += put_str(areq + ao, client_kp->ssh_blob, client_kp->ssh_blob_len);
    ao += put_str(areq + ao, sig_blob, sig_len);

    if (!cli_send_pkt(cli, areq, ao)) return false;
    uint8_t arep[128];
    size_t arep_len = 0U;
    if (!cli_recv_pkt(cli, arep, sizeof(arep), &arep_len) || arep_len < 1U || arep[0] != 52U) return false;

    return true;
}

/* Complete real Post-Quantum mlkem768x25519-sha256 KEX + NEWKEYS (+ optional publickey auth) */
static bool cli_handshake_pq(fuzz_cli_t *cli, const ssh_p256_keypair_t *client_kp, bool do_auth) {
    const char *vc = "SSH-2.0-MagentaPQFuzzer_0.4";
    char banner_line[64];
    int bl = snprintf(banner_line, sizeof(banner_line), "%s\r\n", vc);
    if (!cli_send_raw(cli->fd, (const uint8_t *)banner_line, (size_t)bl)) return false;

    char vs[256];
    size_t vs_len = 0U;
    while (vs_len + 1U < sizeof(vs)) {
        uint8_t ch = 0U;
        if (!cli_recv_exact(cli->fd, &ch, 1U)) return false;
        if (ch == '\n') break;
        if (ch != '\r') vs[vs_len++] = (char)ch;
    }
    vs[vs_len] = '\0';

    uint8_t i_c[512], i_s[512];
    size_t ic_len = 0U, is_len = 0U;
    i_c[ic_len++] = 20U;
    for (int i = 0; i < 16; i++) i_c[ic_len++] = rng_u8();
    ic_len += put_cstr(i_c + ic_len, "mlkem768x25519-sha256");
    ic_len += put_cstr(i_c + ic_len, "ecdsa-sha2-nistp256");
    ic_len += put_cstr(i_c + ic_len, "aes128-ctr");
    ic_len += put_cstr(i_c + ic_len, "aes128-ctr");
    ic_len += put_cstr(i_c + ic_len, "hmac-sha2-256");
    ic_len += put_cstr(i_c + ic_len, "hmac-sha2-256");
    ic_len += put_cstr(i_c + ic_len, "none");
    ic_len += put_cstr(i_c + ic_len, "none");
    ic_len += put_cstr(i_c + ic_len, "");
    ic_len += put_cstr(i_c + ic_len, "");
    i_c[ic_len++] = 0U;
    put_u32(i_c + ic_len, 0U); ic_len += 4U;

    if (!cli_send_pkt(cli, i_c, ic_len)) return false;
    if (!cli_recv_pkt(cli, i_s, sizeof(i_s), &is_len) || is_len < 17U || i_s[0] != 20U) return false;

    mlkem768_work_t *mw = (mlkem768_work_t *)calloc(1U, sizeof(*mw));
    uint8_t *dk = (uint8_t *)calloc(1U, MLKEM768_DK_BYTES);
    uint8_t *kex_init = (uint8_t *)calloc(1U, 5U + SSH_PQ_C_INIT_LEN);
    uint8_t *kex_rep = (uint8_t *)calloc(1U, 2048U);
    uint8_t *h_in = (uint8_t *)calloc(1U, 6144U);
    assert(mw && dk && kex_init && kex_rep && h_in);

    uint8_t priv[32];
    uint8_t *c_init = kex_init + 5U;
    assert(mlkem768_keygen(mw, ssh_crypto_random, c_init, dk));
    assert(ssh_crypto_x25519_gen_keypair(priv, c_init + MLKEM768_EK_BYTES));
    kex_init[0] = 30U;
    put_u32(kex_init + 1U, SSH_PQ_C_INIT_LEN);

    bool ok = false;
    size_t kr_len = 0U;
    if (!cli_send_pkt(cli, kex_init, 5U + SSH_PQ_C_INIT_LEN)) goto pq_out;
    if (!cli_recv_pkt(cli, kex_rep, 2048U, &kr_len) || kr_len < 16U || kex_rep[0] != 31U) goto pq_out;

    size_t off = 1U;
    uint32_t ks_len = get_u32(kex_rep + off); off += 4U;
    const uint8_t *k_s = kex_rep + off; off += ks_len;
    uint32_t sr_len = get_u32(kex_rep + off); off += 4U;
    if (sr_len != SSH_PQ_S_REPLY_LEN || off + sr_len > kr_len) goto pq_out;
    const uint8_t *s_reply = kex_rep + off;

    uint8_t k_pq[32], k_cl[32], k_comb[32], k_str[36];
    assert(mlkem768_decaps(mw, dk, s_reply, k_pq));
    assert(ssh_crypto_x25519_shared(priv, s_reply + MLKEM768_CT_BYTES, k_cl));
    ssh_chunk_t kp[2] = { { k_pq, 32U }, { k_cl, 32U } };
    assert(ssh_crypto_sha256_chunks(kp, 2U, k_comb));
    size_t k_len = put_str(k_str, k_comb, 32U);
    assert(k_len == 36U);

    size_t ho = 0U;
    ho += put_cstr(h_in + ho, vc);
    ho += put_str(h_in + ho, (const uint8_t *)vs, vs_len);
    ho += put_str(h_in + ho, i_c, ic_len);
    ho += put_str(h_in + ho, i_s, is_len);
    ho += put_str(h_in + ho, k_s, ks_len);
    ho += put_str(h_in + ho, c_init, SSH_PQ_C_INIT_LEN);
    ho += put_str(h_in + ho, s_reply, SSH_PQ_S_REPLY_LEN);
    memcpy(h_in + ho, k_str, k_len); ho += k_len;

    uint8_t H[32];
    ssh_chunk_t hch = { h_in, ho };
    assert(ssh_crypto_sha256_chunks(&hch, 1U, H));
    memcpy(cli->session_id, H, 32U);

    uint8_t nk = 21U;
    if (!cli_send_pkt(cli, &nk, 1U)) goto pq_out;
    uint8_t s_nk[16]; size_t snk_len = 0U;
    if (!cli_recv_pkt(cli, s_nk, sizeof(s_nk), &snk_len) || snk_len != 1U || s_nk[0] != 21U) goto pq_out;

    uint8_t iv_c2s[32], iv_s2c[32], enc_c2s[32], enc_s2c[32];
    derive_key(k_str, k_len, H, 'A', cli->session_id, iv_c2s);
    derive_key(k_str, k_len, H, 'B', cli->session_id, iv_s2c);
    derive_key(k_str, k_len, H, 'C', cli->session_id, enc_c2s);
    derive_key(k_str, k_len, H, 'D', cli->session_id, enc_s2c);
    derive_key(k_str, k_len, H, 'E', cli->session_id, cli->mac_tx);
    derive_key(k_str, k_len, H, 'F', cli->session_id, cli->mac_rx);

    ssh_aes_ctr_init(&cli->aes_tx, enc_c2s, iv_c2s);
    ssh_aes_ctr_init(&cli->aes_rx, enc_s2c, iv_s2c);
    cli->enc = true;

    if (!do_auth) { ok = true; goto pq_out; }

    uint8_t sreq[64]; sreq[0] = 5U;
    size_t sreq_len = 1U + put_cstr(sreq + 1U, "ssh-userauth");
    uint8_t srep[64]; size_t srep_len = 0U;
    if (!cli_send_pkt(cli, sreq, sreq_len) ||
        !cli_recv_pkt(cli, srep, sizeof(srep), &srep_len) || srep_len < 1U || srep[0] != 6U) goto pq_out;

    uint8_t to_sign[512]; size_t tso = 0U;
    tso += put_str(to_sign + tso, cli->session_id, 32U);
    to_sign[tso++] = 50U;
    tso += put_cstr(to_sign + tso, "magenta");
    tso += put_cstr(to_sign + tso, "ssh-connection");
    tso += put_cstr(to_sign + tso, "publickey");
    to_sign[tso++] = 1U;
    tso += put_cstr(to_sign + tso, "ecdsa-sha2-nistp256");
    tso += put_str(to_sign + tso, client_kp->ssh_blob, client_kp->ssh_blob_len);
    uint8_t sig_blob[128]; size_t sig_len = 0U;
    assert(ssh_crypto_p256_sign_ssh(client_kp, to_sign, tso, sig_blob, sizeof(sig_blob), &sig_len));
    uint8_t areq[768]; size_t ao = 0U;
    areq[ao++] = 50U;
    ao += put_cstr(areq + ao, "magenta");
    ao += put_cstr(areq + ao, "ssh-connection");
    ao += put_cstr(areq + ao, "publickey");
    areq[ao++] = 1U;
    ao += put_cstr(areq + ao, "ecdsa-sha2-nistp256");
    ao += put_str(areq + ao, client_kp->ssh_blob, client_kp->ssh_blob_len);
    ao += put_str(areq + ao, sig_blob, sig_len);
    uint8_t arep[128]; size_t arep_len = 0U;
    if (!cli_send_pkt(cli, areq, ao) ||
        !cli_recv_pkt(cli, arep, sizeof(arep), &arep_len) || arep_len < 1U || arep[0] != 52U) goto pq_out;
    ok = true;

pq_out:
    free(h_in);
    free(kex_rep);
    free(kex_init);
    free(dk);
    free(mw);
    return ok;
}

/* ================= Server Runner Thread ================= */

typedef struct {
    int                       fd;
    const ssh_server_config_t *cfg;
    ssh_session_work_t        *work;
    ssh_server_result_t        res;
    uint32_t                   console_rx_bytes;
    bool                       deny_session_start;
    bool                       saw_eof_byte;
    bool                       stall_rx_push;
    bool                       record_sleep_fast;
    uint32_t                   sleep_log[16];
    size_t                     sleep_cnt;
} srv_run_t;

typedef struct {
    int             fd;
    fuzz_console_t  fc;
    bool            record_sleep_fast;
    uint32_t        sleep_log[16];
    size_t          sleep_cnt;
} combined_srv_ctx_t;

static uint32_t comb_start(void *v, uint8_t m, const char *c) { return fc_start(&((combined_srv_ctx_t *)v)->fc, m, c); }
static void     comb_end(void *v)                              { fc_end(&((combined_srv_ctx_t *)v)->fc); }
static uint32_t comb_rx(void *v, const uint8_t *s, uint32_t l) { return fc_rx_push(&((combined_srv_ctx_t *)v)->fc, s, l); }
static uint32_t comb_tx(void *v, uint8_t *d, uint32_t m)       { return fc_tx_pop(&((combined_srv_ctx_t *)v)->fc, d, m); }
static uint32_t comb_av(void *v)                               { return fc_tx_avail(&((combined_srv_ctx_t *)v)->fc); }
static bool     comb_dn(void *v, uint32_t g, int32_t *rc)      { return fc_is_done(&((combined_srv_ctx_t *)v)->fc, g, rc); }
static void     comb_sleep(void *v, uint32_t ms) {
    combined_srv_ctx_t *c = (combined_srv_ctx_t *)v;
    if (c->sleep_cnt < 16U) {
        c->sleep_log[c->sleep_cnt++] = ms;
    }
    if (!c->record_sleep_fast) {
        OS_Delay(ms);
    }
}

static int32_t comb_read(void *v, uint8_t *b, size_t m, uint32_t t) {
    sock_ctx_t c = { .fd = ((combined_srv_ctx_t *)v)->fd };
    return io_read_some(&c, b, m, t);
}
static bool comb_write(void *v, const uint8_t *b, size_t l, uint32_t t) {
    sock_ctx_t c = { .fd = ((combined_srv_ctx_t *)v)->fd };
    return io_write_all(&c, b, l, t);
}

static void *srv_run_fn(void *arg) {
    srv_run_t *sr = (srv_run_t *)arg;
    combined_srv_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.fd = sr->fd;
    ctx.fc.deny_start     = sr->deny_session_start;
    ctx.fc.stall_rx_push  = sr->stall_rx_push;
    ctx.record_sleep_fast = sr->record_sleep_fast;

    ssh_io_t io;
    memset(&io, 0, sizeof(io));
    io.ctx           = &ctx;
    io.read_some     = comb_read;
    io.write_all     = comb_write;
    io.get_time_ms   = io_time_ms;
    io.sleep_ms      = comb_sleep;
    io.session_start = comb_start;
    io.session_end   = comb_end;
    io.rx_push       = comb_rx;
    io.tx_pop        = comb_tx;
    io.tx_available  = comb_av;
    io.is_done       = comb_dn;

    sr->res = magenta_sshd_handle_connection(&io, sr->cfg, sr->work);
    sr->console_rx_bytes = ctx.fc.rx_bytes;
    sr->saw_eof_byte     = ctx.fc.saw_eof_byte;
    sr->sleep_cnt        = ctx.sleep_cnt;
    memcpy(sr->sleep_log, ctx.sleep_log, sizeof(sr->sleep_log));
    shutdown(sr->fd, SHUT_RDWR);
    return NULL;
}

/*
 * Build and transmit a custom encrypted post-NEWKEYS SSH binary packet with fine-grained
 * wire mutations (mac flip, body flip, pkt_len bit-flip, invalid pad_len, seq_tx desync,
 * or mid-packet truncation without EOF).
 */
static bool cli_send_mutated_enc_pkt(fuzz_cli_t *cli,
                                     uint32_t pkt_len_override,
                                     int pad_override,
                                     const uint8_t *payload,
                                     size_t plen,
                                     uint32_t pktlen_flip_mask,
                                     int body_flip_byte,
                                     int mac_flip_byte,
                                     uint32_t seq_delta,
                                     size_t truncate_to_bytes) {
    uint8_t pkt[4U + SSH_MAX_PACKET_SIZE + 32U];
    memset(pkt, 0, sizeof(pkt));
    size_t block = 16U;
    size_t pad = (pad_override >= 0) ? (size_t)pad_override : (block - ((5U + plen) % block));
    if (pad_override < 0 && pad < 4U) pad += block;
    uint32_t pkt_len = (pkt_len_override != 0U) ? pkt_len_override : (uint32_t)(1U + plen + pad);
    size_t plain_total = 4U + (size_t)pkt_len;
    if (plain_total > 4U + SSH_MAX_PACKET_SIZE) return false;

    put_u32(pkt, pkt_len);
    pkt[4] = (uint8_t)pad;
    if (plen > 0U && 5U + plen <= plain_total) {
        memcpy(pkt + 5U, payload, plen);
    }
    for (size_t i = 5U + plen; i < plain_total; i++) {
        pkt[i] = rng_u8();
    }

    uint8_t seq_be[4];
    put_u32(seq_be, cli->seq_tx + seq_delta);
    ssh_chunk_t chunks[2] = {
        { seq_be, 4U },
        { pkt, plain_total }
    };
    assert(ssh_crypto_hmac_sha256_chunks(cli->mac_tx, 32U, chunks, 2U, pkt + plain_total));
    assert(ssh_aes_ctr_crypt(&cli->aes_tx, pkt, pkt, plain_total));

    /* Apply ciphertext / MAC mutations AFTER encryption + HMAC */
    if (pktlen_flip_mask != 0U) {
        /* AES-CTR is XOR-malleable: flipping bit B in wire bytes 0..3 flips bit B in decrypted pkt_len */
        uint32_t w0 = get_u32(pkt) ^ pktlen_flip_mask;
        put_u32(pkt, w0);
    }
    if (body_flip_byte >= 4 && (size_t)body_flip_byte < plain_total) {
        pkt[body_flip_byte] ^= 0x01U;
    }
    if (mac_flip_byte >= 0 && mac_flip_byte < 32) {
        pkt[plain_total + (size_t)mac_flip_byte] ^= 0x80U;
    }

    size_t wire_len = plain_total + 32U;
    if (truncate_to_bytes > 0U && truncate_to_bytes < wire_len) {
        wire_len = truncate_to_bytes;
    }
    cli->seq_tx++;
    return cli_send_raw(cli->fd, pkt, wire_len);
}

static void assert_work_zeroized(const ssh_session_work_t *w) {
    const uint8_t *p = (const uint8_t *)w;
    for (size_t i = 0U; i < sizeof(*w); i++) {
        assert(p[i] == 0U);
    }
}

static void mutate_bytes(uint8_t *buf, size_t *len, size_t max_len) {
    uint32_t mode = rng_u32() % 6U;
    if (mode == 0U && *len > 0U) {
        /* Flip 1..4 random bits/bytes */
        uint32_t n = 1U + (rng_u32() % 4U);
        for (uint32_t i = 0U; i < n; i++) {
            buf[rng_u32() % *len] ^= (uint8_t)(1U << (rng_u32() & 7U));
        }
    } else if (mode == 1U && *len > 1U) {
        /* Truncate to random shorter length */
        *len = 1U + (rng_u32() % (*len - 1U));
    } else if (mode == 2U && *len + 8U <= max_len) {
        /* Append random trailing bytes */
        size_t extra = 1U + (rng_u32() % 8U);
        for (size_t i = 0U; i < extra; i++) buf[(*len)++] = rng_u8();
    } else if (mode == 3U && *len >= 5U) {
        /* Corrupt an embedded SSH uint32 string length field to extreme boundary */
        static const uint32_t evil[] = { 0U, 1U, 0x7FFFFFFFUL, 0xFFFFFFFFUL, 4096U, 65536U };
        size_t pos = 1U + (rng_u32() % (*len - 4U));
        put_u32(buf + pos, evil[rng_u32() % 6U]);
    } else if (mode == 4U && *len > 1U) {
        /* Inject NUL bytes */
        buf[1U + (rng_u32() % (*len - 1U))] = 0U;
    } else {
        /* Pure random payload of random length [1..128] keeping message type */
        size_t nl = 1U + (rng_u32() % 128U);
        if (nl > max_len) nl = max_len;
        for (size_t i = 1U; i < nl; i++) buf[i] = rng_u8();
        *len = nl;
    }
}

int main(void) {
    assert(ssh_crypto_selftest());
    ssh_host_cov_reset();

    const char *env_seed = getenv("FUZZ_SEED");
    if (env_seed != NULL && env_seed[0] != '\0') {
        uint64_t parsed = strtoull(env_seed, NULL, 0);
        if (parsed != 0ULL) g_rng_state = parsed;
    }
    g_base_seed = g_rng_state;
    signal(SIGABRT, ssh_fz_fail_handler);
    signal(SIGALRM, ssh_fz_fail_handler);

    ssh_p256_keypair_t host_kp, cli_kp;
    assert(ssh_crypto_p256_gen_ephemeral(&host_kp));
    assert(ssh_crypto_p256_gen_ephemeral(&cli_kp));

    ssh_server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.host_key               = &host_kp;
    cfg.username               = "magenta";
    cfg.authorized_pubkey_blob = cli_kp.ssh_blob;
    cfg.authorized_pubkey_len  = cli_kp.ssh_blob_len;
    cfg.allow_password         = true;
    cfg.password               = "fuzz_pass_123";
    cfg.login_deadline_ms      = 800U;
    cfg.idle_timeout_ms        = 400U;
    cfg.max_auth_attempts      = 4U;
    cfg.auth_backoff_unit_ms   = 1U;

    ssh_session_work_t *work = (ssh_session_work_t *)calloc(1U, sizeof(ssh_session_work_t));
    assert(work != NULL);

    printf("[FUZZ] Seed=0x%016llX | Running 2-Level SSHv2 Fuzzer (ASan+UBSan)...\n",
           (unsigned long long)g_rng_state);

    /* ---------- LEVEL 1: Pre-NEWKEYS Wire & KEX Parser Fuzzing (180 iterations) ---------- */
    g_ssh_fz_stage = "L1_pre_newkeys";
    for (uint32_t iter = 0U; iter < 180U; iter++) {
        g_ssh_fz_iter = iter;
        g_ssh_fz_iter_rng = g_rng_state;
        alarm(15);
        int fds[2];
        assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);

        srv_run_t sr = { .fd = fds[0], .cfg = &cfg, .work = work };
        pthread_t th;
        assert(pthread_create(&th, NULL, srv_run_fn, &sr) == 0);

        uint8_t wire[512];
        if (iter < 60U) {
            uint32_t kind = iter % 5U;
            if (kind == 0U) {
                size_t len = 1U + (rng_u32() % 300U);
                for (size_t i = 0U; i < len; i++) wire[i] = rng_u8();
                if ((iter & 1U) == 0U && len >= 2U) { wire[len - 2U] = '\r'; wire[len - 1U] = '\n'; }
                (void)cli_send_raw(fds[1], wire, len);
            } else if (kind == 1U) {
                const char *b = "SSH-2.0-FuzzL1\r\n";
                (void)cli_send_raw(fds[1], (const uint8_t *)b, strlen(b));
                static const uint32_t bad_lens[] = { 0U, 1U, 5U, 4097U, 0x7FFFFFFFUL, 0xFFFFFFFFUL };
                put_u32(wire, bad_lens[iter % 6U]);
                wire[4] = rng_u8();
                for (size_t i = 5U; i < 64U; i++) wire[i] = rng_u8();
                (void)cli_send_raw(fds[1], wire, 5U + (rng_u32() % 56U));
            } else {
                const char *b = "SSH-2.0-FuzzL1\r\n";
                (void)cli_send_raw(fds[1], (const uint8_t *)b, strlen(b));
                size_t plen = 4U + (rng_u32() % 200U);
                uint32_t pkt_len = (uint32_t)(1U + plen);
                put_u32(wire, pkt_len);
                wire[4] = (iter % 3U == 0U) ? 0xFFU : (uint8_t)(rng_u32() % 16U);
                for (size_t i = 5U; i < 4U + pkt_len; i++) wire[i] = rng_u8();
                (void)cli_send_raw(fds[1], wire, 4U + (rng_u32() % pkt_len));
            }
        } else if (iter < 120U) {
            /* Mutated KEXINIT reaching parse_peer_kexinit() */
            const char *b = "SSH-2.0-FuzzKex\r\n";
            (void)cli_send_raw(fds[1], (const uint8_t *)b, strlen(b));
            fuzz_cli_t cli;
            memset(&cli, 0, sizeof(cli));
            cli.fd = fds[1];
            uint8_t pl[256];
            size_t l = 1U + (rng_u32() % 180U);
            pl[0] = 20U;
            for (size_t i = 1U; i < l; i++) pl[i] = rng_u8();
            mutate_bytes(pl, &l, sizeof(pl));
            pl[0] = 20U;
            (void)cli_send_pkt(&cli, pl, l);
        } else {
            /* Valid KEXINIT followed by mutated KEX_ECDH_INIT (incl. low-order all-zero X25519) */
            const char *b = "SSH-2.0-FuzzEcdh\r\n";
            (void)cli_send_raw(fds[1], (const uint8_t *)b, strlen(b));
            fuzz_cli_t cli;
            memset(&cli, 0, sizeof(cli));
            cli.fd = fds[1];
            uint8_t ic[320];
            size_t ic_len = 0U;
            ic[ic_len++] = 20U;
            for (int i = 0; i < 16; i++) ic[ic_len++] = rng_u8();
            ic_len += put_cstr(ic + ic_len, "curve25519-sha256");
            ic_len += put_cstr(ic + ic_len, "ecdsa-sha2-nistp256");
            ic_len += put_cstr(ic + ic_len, "aes128-ctr");
            ic_len += put_cstr(ic + ic_len, "aes128-ctr");
            ic_len += put_cstr(ic + ic_len, "hmac-sha2-256");
            ic_len += put_cstr(ic + ic_len, "hmac-sha2-256");
            ic_len += put_cstr(ic + ic_len, "none");
            ic_len += put_cstr(ic + ic_len, "none");
            ic_len += put_cstr(ic + ic_len, "");
            ic_len += put_cstr(ic + ic_len, "");
            ic[ic_len++] = 0U;
            put_u32(ic + ic_len, 0U); ic_len += 4U;
            if (cli_send_pkt(&cli, ic, ic_len)) {
                uint8_t kex[96];
                memset(kex, 0, sizeof(kex));
                kex[0] = 30U;
                size_t kl = 1U + put_str(kex + 1U, kex + 40U, 32U);
                if ((iter % 3U) != 0U) {
                    mutate_bytes(kex, &kl, sizeof(kex));
                    kex[0] = 30U;
                }
                (void)cli_send_pkt(&cli, kex, kl);
            }
        }

        /* Signal EOF to server while keeping read side open until server thread exits! */
        shutdown(fds[1], SHUT_WR);
        pthread_join(th, NULL);
        alarm(0);
        close(fds[1]);
        close(fds[0]);
        assert_work_zeroized(work);
    }

    /* Verify Level 1 alone genuinely reached banner, KEXINIT, and KEX_ECDH_INIT parsers! */
    ssh_host_cov_t l1_cov;
    ssh_host_cov_get(&l1_cov);
    printf("[FUZZ] Level 1 Server Coverage: banner=%u kexinit=%u kex_ecdh=%u\n",
           l1_cov.banner_rx, l1_cov.kexinit_rx, l1_cov.kex_ecdh_rx);
    assert(l1_cov.banner_rx   >= 150U);
    assert(l1_cov.kexinit_rx  >= 100U);
    assert(l1_cov.kex_ecdh_rx >= 50U);

    /* ---------- LEVEL 2A: Post-NEWKEYS SERVICE_REQUEST & USERAUTH Fuzzing (120 iterations) ---------- */
    g_ssh_fz_stage = "L2A_svc_auth";
    for (uint32_t iter = 0U; iter < 120U; iter++) {
        g_ssh_fz_iter = iter;
        g_ssh_fz_iter_rng = g_rng_state;
        alarm(15);
        int fds[2];
        assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
        srv_run_t sr = { .fd = fds[0], .cfg = &cfg, .work = work };
        pthread_t th;
        assert(pthread_create(&th, NULL, srv_run_fn, &sr) == 0);

        fuzz_cli_t cli;
        memset(&cli, 0, sizeof(cli));
        cli.fd = fds[1];
        if (cli_handshake(&cli, &cli_kp, false)) {
            uint8_t pl[384];
            if (iter < 60U) {
                size_t o = 0U;
                pl[o++] = 5U; /* SSH_MSG_SERVICE_REQUEST */
                o += put_cstr(pl + o, (iter & 1U) ? "ssh-userauth" : "bogus-svc");
                mutate_bytes(pl, &o, sizeof(pl));
                pl[0] = 5U;
                (void)cli_send_pkt(&cli, pl, o);
            } else {
                uint8_t sreq[32];
                sreq[0] = 5U;
                size_t sl = 1U + put_cstr(sreq + 1U, "ssh-userauth");
                uint8_t srep[64];
                size_t srl = 0U;
                if (cli_send_pkt(&cli, sreq, sl) && cli_recv_pkt(&cli, srep, sizeof(srep), &srl)) {
                    for (int k = 0; k < 2; k++) {
                        size_t o = 0U;
                        pl[o++] = 50U;
                        o += put_cstr(pl + o, "magenta");
                        o += put_cstr(pl + o, "ssh-connection");
                        const char *meth = (k == 0) ? "publickey" : ((iter & 1U) ? "password" : "none");
                        o += put_cstr(pl + o, meth);
                        pl[o++] = (uint8_t)(rng_u32() & 1U);
                        o += put_cstr(pl + o, "ecdsa-sha2-nistp256");
                        o += put_str(pl + o, cli_kp.ssh_blob, cli_kp.ssh_blob_len);
                        mutate_bytes(pl, &o, sizeof(pl));
                        pl[0] = 50U;
                        if (!cli_send_pkt(&cli, pl, o)) break;
                    }
                }
            }
        }

        shutdown(fds[1], SHUT_WR);
        pthread_join(th, NULL);
        alarm(0);
        close(fds[1]);
        close(fds[0]);
        assert_work_zeroized(work);
    }

    /* ---------- LEVEL 2B: Post-AUTH CHANNEL_OPEN / REQUEST / DATA / WINDOW / GLOBAL / REKEY ---------- */
    g_ssh_fz_stage = "L2B_channel";
    for (uint32_t iter = 0U; iter < 300U; iter++) {
        g_ssh_fz_iter = iter;
        g_ssh_fz_iter_rng = g_rng_state;
        alarm(15);
        int fds[2];
        assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
        srv_run_t sr = { .fd = fds[0], .cfg = &cfg, .work = work };
        pthread_t th;
        assert(pthread_create(&th, NULL, srv_run_fn, &sr) == 0);

        fuzz_cli_t cli;
        memset(&cli, 0, sizeof(cli));
        cli.fd = fds[1];
        if (cli_handshake(&cli, &cli_kp, true)) {
            uint8_t pl[1400];
            if (iter < 60U) {
                /* Mutated CHANNEL_OPEN */
                size_t o = 0U;
                pl[o++] = 90U;
                o += put_cstr(pl + o, (iter & 1U) ? "session" : "direct-tcpip");
                put_u32(pl + o, rng_u32()); o += 4U;
                put_u32(pl + o, rng_u32()); o += 4U;
                put_u32(pl + o, rng_u32()); o += 4U;
                mutate_bytes(pl, &o, 256U);
                pl[0] = 90U;
                (void)cli_send_pkt(&cli, pl, o);
            } else if (iter < 120U) {
                /* GLOBAL_REQUEST (80) followed by post-auth KEXINIT rekey (20) */
                size_t o = 0U;
                pl[o++] = 80U;
                o += put_cstr(pl + o, (iter & 1U) ? "keepalive@openssh.com" : "tcpip-forward");
                pl[o++] = (uint8_t)(iter & 1U);
                if ((iter % 3U) == 0U) {
                    mutate_bytes(pl, &o, 128U);
                    pl[0] = 80U;
                }
                (void)cli_send_pkt(&cli, pl, o);

                /* Send post-auth KEXINIT rekey (must disconnect cleanly with Rekey unsupported) */
                o = 0U;
                pl[o++] = 20U;
                for (int i = 0; i < 16; i++) pl[o++] = rng_u8();
                (void)cli_send_pkt(&cli, pl, o);
            } else {
                /* Open a valid session channel first */
                size_t o = 0U;
                pl[o++] = 90U;
                o += put_cstr(pl + o, "session");
                put_u32(pl + o, 0U); o += 4U;
                put_u32(pl + o, 65536U); o += 4U;
                put_u32(pl + o, 1024U); o += 4U;
                uint8_t crep[64];
                size_t crl = 0U;
                if (cli_send_pkt(&cli, pl, o) && cli_recv_pkt(&cli, crep, sizeof(crep), &crl) &&
                    crl >= 1U && crep[0] == 91U) {
                    if (iter < 180U) {
                        /* Mutated CHANNEL_REQUEST (98) */
                        static const char *reqs[] = { "pty-req", "exec", "shell", "env", "window-change", "bogus" };
                        for (int k = 0; k < 2; k++) {
                            o = 0U;
                            pl[o++] = 98U;
                            put_u32(pl + o, (k == 0) ? 0U : rng_u32()); o += 4U;
                            o += put_cstr(pl + o, reqs[(iter + (uint32_t)k) % 6U]);
                            pl[o++] = (uint8_t)(rng_u32() & 1U);
                            o += put_cstr(pl + o, "xterm-256color");
                            put_u32(pl + o, 80U); o += 4U;
                            put_u32(pl + o, 24U); o += 4U;
                            mutate_bytes(pl, &o, 256U);
                            pl[0] = 98U;
                            if (!cli_send_pkt(&cli, pl, o)) break;
                        }
                    } else if (iter < 240U) {
                        /* Activate shell -> send WINDOW_ADJUST (93) + mutated CHANNEL_DATA (94) */
                        o = 0U;
                        pl[o++] = 98U;
                        put_u32(pl + o, 0U); o += 4U;
                        o += put_cstr(pl + o, "shell");
                        pl[o++] = 1U;
                        uint8_t srep[32];
                        size_t srl = 0U;
                        if (cli_send_pkt(&cli, pl, o) && cli_recv_pkt(&cli, srep, sizeof(srep), &srl)) {
                            /* Valid/edge WINDOW_ADJUST (incl. overflow clamp) */
                            o = 0U;
                            pl[o++] = 93U;
                            put_u32(pl + o, 0U); o += 4U;
                            put_u32(pl + o, (iter & 1U) ? 0xFFFFFFFFUL : 1024U); o += 4U;
                            (void)cli_send_pkt(&cli, pl, o);

                            /* Mutated CHANNEL_DATA */
                            o = 0U;
                            pl[o++] = 94U;
                            put_u32(pl + o, 0U); o += 4U;
                            size_t dlen = 1U + (rng_u32() % 180U);
                            put_u32(pl + o, (uint32_t)dlen); o += 4U;
                            for (size_t i = 0U; i < dlen; i++) pl[o++] = rng_u8();
                            if ((iter % 3U) == 0U) {
                                mutate_bytes(pl, &o, 256U);
                                pl[0] = 94U;
                            }
                            (void)cli_send_pkt(&cli, pl, o);
                        }
                    } else {
                        /* CHANNEL_DATA exceeding SSH_LOCAL_WINDOW_SIZE (1024 B -> send 1200 B!) */
                        o = 0U;
                        pl[o++] = 94U;
                        put_u32(pl + o, 0U); o += 4U;
                        size_t over = SSH_LOCAL_WINDOW_SIZE + 176U;
                        put_u32(pl + o, (uint32_t)over); o += 4U;
                        for (size_t i = 0U; i < over; i++) pl[o++] = rng_u8();
                        (void)cli_send_pkt(&cli, pl, o);
                    }
                }
            }
        }

        shutdown(fds[1], SHUT_WR);
        pthread_join(th, NULL);
        alarm(0);
        close(fds[1]);
        close(fds[0]);
        assert_work_zeroized(work);
    }

    /* ---------- LEVEL 2C: Pre-Auth State Violations, Password Auth & Probe Flood ---------- */
    g_ssh_fz_stage = "L2C_preauth";
    for (uint32_t iter = 0U; iter < 84U; iter++) {
        g_ssh_fz_iter = iter;
        g_ssh_fz_iter_rng = g_rng_state;
        alarm(15);
        int fds[2];
        assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
        srv_run_t sr = { .fd = fds[0], .cfg = &cfg, .work = work };
        pthread_t th;
        assert(pthread_create(&th, NULL, srv_run_fn, &sr) == 0);

        fuzz_cli_t cli;
        memset(&cli, 0, sizeof(cli));
        cli.fd = fds[1];
        assert(cli_handshake(&cli, &cli_kp, false));

        uint32_t kind = iter % 7U;
        if (kind == 0U) {
            /* Unexpected message before SERVICE_REQUEST -> Expected SERVICE_REQUEST */
            uint8_t ign[8] = { 2U, 0, 0, 0, 1, 'x' };
            assert(cli_send_pkt(&cli, ign, 6U)); /* SSH_MSG_IGNORE skipped */
            uint8_t bad[8] = { 50U, 0, 0, 0, 0 }; /* USERAUTH before SERVICE_REQUEST */
            assert(cli_send_pkt(&cli, bad, 5U));
            shutdown(fds[1], SHUT_WR);
            pthread_join(th, NULL);
            assert(sr.res == SSH_SRV_ERR_PROTO);
        } else if (kind == 1U) {
            /* Pre-auth KEXINIT rekey right after NEWKEYS (before SERVICE_REQUEST) */
            uint8_t rk[20];
            rk[0] = 20U;
            memset(rk + 1U, 0xAB, 16U);
            assert(cli_send_pkt(&cli, rk, 17U));
            shutdown(fds[1], SHUT_WR);
            pthread_join(th, NULL);
            assert(sr.res == SSH_SRV_ERR_PROTO);
        } else if (kind == 2U) {
            /* Pre-auth KEXINIT rekey after SERVICE_ACCEPT (before USERAUTH_REQUEST) */
            uint8_t sreq[32];
            sreq[0] = 5U;
            size_t sl = 1U + put_cstr(sreq + 1U, "ssh-userauth");
            uint8_t srep[64];
            size_t srl = 0U;
            assert(cli_send_pkt(&cli, sreq, sl) && cli_recv_pkt(&cli, srep, sizeof(srep), &srl));
            uint8_t rk[20];
            rk[0] = 20U;
            memset(rk + 1U, 0xCD, 16U);
            assert(cli_send_pkt(&cli, rk, 17U));
            shutdown(fds[1], SHUT_WR);
            pthread_join(th, NULL);
            assert(sr.res == SSH_SRV_ERR_PROTO);
        } else if (kind == 3U) {
            /* Unexpected message in USERAUTH phase -> Expected USERAUTH_REQUEST */
            uint8_t sreq[32];
            sreq[0] = 5U;
            size_t sl = 1U + put_cstr(sreq + 1U, "ssh-userauth");
            uint8_t srep[64];
            size_t srl = 0U;
            assert(cli_send_pkt(&cli, sreq, sl) && cli_recv_pkt(&cli, srep, sizeof(srep), &srl));
            uint8_t bad[16] = { 90U, 0, 0, 0, 0 }; /* CHANNEL_OPEN before auth! */
            assert(cli_send_pkt(&cli, bad, 5U));
            shutdown(fds[1], SHUT_WR);
            pthread_join(th, NULL);
            assert(sr.res == SSH_SRV_ERR_PROTO);
        } else if (kind == 4U) {
            /* Publickey probe flood (> 16 probes with has_sig=0) -> SSH_SRV_ERR_AUTH */
            uint8_t sreq[32];
            sreq[0] = 5U;
            size_t sl = 1U + put_cstr(sreq + 1U, "ssh-userauth");
            uint8_t srep[64];
            size_t srl = 0U;
            assert(cli_send_pkt(&cli, sreq, sl) && cli_recv_pkt(&cli, srep, sizeof(srep), &srl));
            uint8_t probe[256];
            size_t po = 0U;
            probe[po++] = 50U;
            po += put_cstr(probe + po, "magenta");
            po += put_cstr(probe + po, "ssh-connection");
            po += put_cstr(probe + po, "publickey");
            probe[po++] = 0U; /* has_sig = 0 (probe) */
            po += put_cstr(probe + po, "ecdsa-sha2-nistp256");
            po += put_str(probe + po, cli_kp.ssh_blob, cli_kp.ssh_blob_len);
            for (int p = 0; p < 18; p++) {
                if (!cli_send_pkt(&cli, probe, po)) break;
                uint8_t pr[256];
                size_t prl = 0U;
                if (!cli_recv_pkt(&cli, pr, sizeof(pr), &prl)) break;
                if (prl > 0U && pr[0] == 1U) break; /* DISCONNECT */
            }
            shutdown(fds[1], SHUT_WR);
            pthread_join(th, NULL);
            assert(sr.res == SSH_SRV_ERR_AUTH);
        } else if (kind == 5U) {
            /* Password auth: wrong password then valid password -> SSH_MSG_USERAUTH_SUCCESS -> DISCONNECT */
            uint8_t sreq[32];
            sreq[0] = 5U;
            size_t sl = 1U + put_cstr(sreq + 1U, "ssh-userauth");
            uint8_t srep[64];
            size_t srl = 0U;
            assert(cli_send_pkt(&cli, sreq, sl) && cli_recv_pkt(&cli, srep, sizeof(srep), &srl));
            uint8_t pw[128];
            size_t o = 0U;
            pw[o++] = 50U;
            o += put_cstr(pw + o, "magenta");
            o += put_cstr(pw + o, "ssh-connection");
            o += put_cstr(pw + o, "password");
            pw[o++] = 0U;
            o += put_cstr(pw + o, "wrong_pw");
            assert(cli_send_pkt(&cli, pw, o));
            uint8_t ar[64]; size_t arl = 0U;
            assert(cli_recv_pkt(&cli, ar, sizeof(ar), &arl) && arl >= 1U && ar[0] == 51U);

            o = 0U;
            pw[o++] = 50U;
            o += put_cstr(pw + o, "magenta");
            o += put_cstr(pw + o, "ssh-connection");
            o += put_cstr(pw + o, "password");
            pw[o++] = 0U;
            o += put_cstr(pw + o, "fuzz_pass_123");
            assert(cli_send_pkt(&cli, pw, o));
            assert(cli_recv_pkt(&cli, ar, sizeof(ar), &arl) && arl >= 1U && ar[0] == 52U);

            uint8_t disc[32];
            size_t dl = 0U;
            disc[dl++] = 1U;
            put_u32(disc + dl, 11U); dl += 4U;
            dl += put_cstr(disc + dl, "bye");
            dl += put_cstr(disc + dl, "");
            assert(cli_send_pkt(&cli, disc, dl));
            shutdown(fds[1], SHUT_WR);
            pthread_join(th, NULL);
            assert(sr.res == SSH_SRV_OK);
        } else {
            /* Clean DISCONNECT immediately after NEWKEYS */
            uint8_t disc[32];
            size_t dl = 0U;
            disc[dl++] = 1U;
            put_u32(disc + dl, 11U); dl += 4U;
            dl += put_cstr(disc + dl, "done");
            dl += put_cstr(disc + dl, "");
            assert(cli_send_pkt(&cli, disc, dl));
            shutdown(fds[1], SHUT_WR);
            pthread_join(th, NULL);
            assert(sr.res == SSH_SRV_OK);
        }

        alarm(0);
        close(fds[1]);
        close(fds[0]);
        assert_work_zeroized(work);
    }

    /* ---------- LEVEL 2D: Post-NEWKEYS Encrypted Wire Mutations (Pre-Auth & Post-Auth) ---------- */
    /* Run full encrypted wire mutation matrix BOTH before auth (has_deadline=true) and after auth (false) */
    for (int phase = 0; phase < 2; phase++) {
        bool post_auth = (phase == 1);
        g_ssh_fz_stage = post_auth ? "L2D_postauth" : "L2D_preauth";

        /* A. All 32 bit positions of encrypted pkt_len (bytes 0..3 of first encrypted block!) */
        for (uint32_t bit = 0U; bit < 32U; bit++) {
            g_ssh_fz_iter = bit;
            g_ssh_fz_iter_rng = g_rng_state;
            alarm(15);
            int fds[2];
            assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
            srv_run_t sr = { .fd = fds[0], .cfg = &cfg, .work = work };
            pthread_t th;
            assert(pthread_create(&th, NULL, srv_run_fn, &sr) == 0);

            fuzz_cli_t cli;
            memset(&cli, 0, sizeof(cli));
            cli.fd = fds[1];
            assert(cli_handshake(&cli, &cli_kp, post_auth));

            /* Use a 39-byte payload -> orig plain_total = 4 + 1 + 39 + 4 = 48 (orig_pkt_len = 44) */
            uint8_t pl[39];
            memset(pl, 'A', sizeof(pl));
            pl[0] = post_auth ? 80U : 5U; /* GLOBAL_REQUEST or SERVICE_REQUEST */
            const uint32_t orig_pkt_len = 44U;
            uint32_t flip_mask = 1UL << bit;
            uint32_t mut_len = orig_pkt_len ^ flip_mask;

            ssh_server_result_t expected_res;
            if (mut_len < 12U || mut_len > SSH_MAX_PACKET_SIZE || ((4U + mut_len) % 16U) != 0U) {
                expected_res = SSH_SRV_ERR_PROTO;
            } else if (mut_len < orig_pkt_len) {
                expected_res = SSH_SRV_ERR_CRYPTO; /* shorter valid length -> HMAC fails */
            } else {
                expected_res = SSH_SRV_ERR_IO;     /* longer valid length -> client closes WR -> EOF */
            }

            assert(cli_send_mutated_enc_pkt(&cli, 0U, -1, pl, sizeof(pl),
                                            flip_mask, -1, -1, 0U, 0U));
            shutdown(fds[1], SHUT_WR);
            pthread_join(th, NULL);
            alarm(0);
            close(fds[1]);
            close(fds[0]);
            assert(sr.res == expected_res);
            assert(sr.console_rx_bytes == 0U);
            assert_work_zeroized(work);
        }

        /* B. Corrupted HMAC (16 positions), ciphertext body bit-flip (8 positions), seq desync (4) */
        for (uint32_t c = 0U; c < 28U; c++) {
            g_ssh_fz_iter = 100U + c;
            g_ssh_fz_iter_rng = g_rng_state;
            alarm(15);
            int fds[2];
            assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
            srv_run_t sr = { .fd = fds[0], .cfg = &cfg, .work = work };
            pthread_t th;
            assert(pthread_create(&th, NULL, srv_run_fn, &sr) == 0);

            fuzz_cli_t cli;
            memset(&cli, 0, sizeof(cli));
            cli.fd = fds[1];
            assert(cli_handshake(&cli, &cli_kp, post_auth));

            uint8_t pl[24];
            memset(pl, 'B', sizeof(pl));
            pl[0] = post_auth ? 80U : 5U;

            int body_flip = -1, mac_flip = -1;
            uint32_t seq_delta = 0U;
            if (c < 16U) {
                mac_flip = (int)(c * 2U);
            } else if (c < 24U) {
                body_flip = 4 + (int)(c - 16U) * 3;
            } else {
                seq_delta = (c & 1U) ? 1U : 0xFFFFFFFFUL;
            }

            assert(cli_send_mutated_enc_pkt(&cli, 0U, -1, pl, sizeof(pl),
                                            0U, body_flip, mac_flip, seq_delta, 0U));
            shutdown(fds[1], SHUT_WR);
            pthread_join(th, NULL);
            alarm(0);
            close(fds[1]);
            close(fds[0]);
            assert(sr.res == SSH_SRV_ERR_CRYPTO);
            assert(sr.console_rx_bytes == 0U);
            assert_work_zeroized(work);
        }

        /* C. Invalid pad_len & zero payload_len WITH VALID HMAC -> MUST return SSH_SRV_ERR_PROTO */
        static const struct { uint32_t pkt_len; int pad; size_t plen; } bad_pads[] = {
            { 28U,  0, 27U }, /* pad < 4 */
            { 28U,  1, 26U }, /* pad < 4 */
            { 28U,  3, 24U }, /* pad < 4 */
            { 28U, 28,  0U }, /* pad >= pkt_len */
            { 28U, 40,  0U }, /* pad > pkt_len */
            { 28U, 27,  0U }, /* payload_len == 0 (1 + 27 == 28) */
            { 12U, 11,  0U }, /* min block size, payload_len == 0 */
            { 12U,  2,  9U }, /* min block size, pad < 4 */
        };
        for (size_t bi = 0U; bi < sizeof(bad_pads) / sizeof(bad_pads[0]); bi++) {
            g_ssh_fz_iter = 200U + (uint32_t)bi;
            g_ssh_fz_iter_rng = g_rng_state;
            alarm(15);
            int fds[2];
            assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
            srv_run_t sr = { .fd = fds[0], .cfg = &cfg, .work = work };
            pthread_t th;
            assert(pthread_create(&th, NULL, srv_run_fn, &sr) == 0);

            fuzz_cli_t cli;
            memset(&cli, 0, sizeof(cli));
            cli.fd = fds[1];
            assert(cli_handshake(&cli, &cli_kp, post_auth));

            uint8_t pl[32];
            memset(pl, 5U, sizeof(pl));
            assert(cli_send_mutated_enc_pkt(&cli, bad_pads[bi].pkt_len, bad_pads[bi].pad,
                                            pl, bad_pads[bi].plen, 0U, -1, -1, 0U, 0U));
            shutdown(fds[1], SHUT_WR);
            pthread_join(th, NULL);
            alarm(0);
            close(fds[1]);
            close(fds[0]);
            assert(sr.res == SSH_SRV_ERR_PROTO);
            assert(sr.console_rx_bytes == 0U);
            assert_work_zeroized(work);
        }

        /* D. Truncated encrypted packet WITHOUT closing socket (exercises timeout path!) */
        uint32_t n_to = post_auth ? 1U : 2U; /* 1x 5s post-auth + 2x 250ms pre-auth */
        ssh_server_config_t to_cfg = cfg;
        to_cfg.login_deadline_ms = 250U;
        for (uint32_t ti = 0U; ti < n_to; ti++) {
            g_ssh_fz_iter = 300U + ti;
            g_ssh_fz_iter_rng = g_rng_state;
            alarm(15);
            int fds[2];
            assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
            srv_run_t sr = { .fd = fds[0], .cfg = &to_cfg, .work = work };
            pthread_t th;
            assert(pthread_create(&th, NULL, srv_run_fn, &sr) == 0);

            fuzz_cli_t cli;
            memset(&cli, 0, sizeof(cli));
            cli.fd = fds[1];
            assert(cli_handshake(&cli, &cli_kp, post_auth));

            /* Send valid first 16-byte encrypted block + partial body (20 bytes of 80), keep socket open! */
            uint8_t pl[39];
            memset(pl, 'T', sizeof(pl));
            pl[0] = post_auth ? 80U : 5U;
            assert(cli_send_mutated_enc_pkt(&cli, 0U, -1, pl, sizeof(pl),
                                            0U, -1, -1, 0U, 20U));
            /* Do NOT shutdown(SHUT_WR) yet -> server MUST time out cleanly! */
            pthread_join(th, NULL);
            alarm(0);
            close(fds[1]);
            close(fds[0]);
            assert(sr.res == SSH_SRV_ERR_TIMEOUT);
            assert_work_zeroized(work);
        }
    }

    /* ---------- LEVEL 2F: Deterministic Truncated-Field Parser Boundary Matrix ---------- */
    /* Deterministically hits every rd_u8 / rd_u32 / rd_bytes / rd_str error branch across
     * KEXINIT, KEX_ECDH_INIT, USERAUTH_REQUEST, CHANNEL_OPEN, CHANNEL_REQUEST, CHANNEL_DATA,
     * WINDOW_ADJUST & GLOBAL_REQUEST (eliminating any PRNG branch-coverage variance). */
    g_ssh_fz_stage = "L2F_trunc_matrix";
    for (uint32_t tc = 0U; tc < 24U; tc++) {
        g_ssh_fz_iter = tc;
        g_ssh_fz_iter_rng = g_rng_state;
        alarm(15);
        int fds[2];
        assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
        srv_run_t sr = { .fd = fds[0], .cfg = &cfg, .work = work };
        pthread_t th;
        assert(pthread_create(&th, NULL, srv_run_fn, &sr) == 0);

        fuzz_cli_t cli;
        memset(&cli, 0, sizeof(cli));
        cli.fd = fds[1];

        if (tc < 6U) {
            /* Deterministic KEXINIT truncations & mismatched algorithm lists */
            const char *b = "SSH-2.0-TruncKex\r\n";
            assert(cli_send_raw(fds[1], (const uint8_t *)b, strlen(b)));
            uint8_t kbuf[320]; size_t kl = 0U;
            kbuf[kl++] = 20U;
            if (tc == 0U) {
                /* Truncated cookie (< 16 bytes -> rd_bytes false) */
                kl += 5U;
                memset(kbuf + 1U, 0x11, 5U);
            } else {
                memset(kbuf + 1U, 0x22, 16U); kl += 16U;
                /* Build full 10 name-lists, selectively mismatching or truncating */
                kl += put_cstr(kbuf + kl, (tc == 1U) ? "no-such-kex" : "curve25519-sha256");
                kl += put_cstr(kbuf + kl, (tc == 2U) ? "no-such-hk"  : "ecdsa-sha2-nistp256");
                kl += put_cstr(kbuf + kl, (tc == 3U) ? "no-such-enc" : "aes128-ctr");
                kl += put_cstr(kbuf + kl, "aes128-ctr");
                kl += put_cstr(kbuf + kl, (tc == 4U) ? "no-such-mac" : "hmac-sha2-256");
                kl += put_cstr(kbuf + kl, "hmac-sha2-256");
                kl += put_cstr(kbuf + kl, "none");
                kl += put_cstr(kbuf + kl, "none");
                kl += put_cstr(kbuf + kl, "");
                kl += put_cstr(kbuf + kl, "");
                if (tc != 5U) {
                    /* tc==5 omits first_kex_packet_follows -> rd_u8 returns false! */
                    kbuf[kl++] = 0U;
                    put_u32(kbuf + kl, 0U); kl += 4U;
                }
            }
            (void)cli_send_pkt(&cli, kbuf, kl);
            shutdown(fds[1], SHUT_WR);
            pthread_join(th, NULL);
            assert(sr.res == SSH_SRV_ERR_PROTO);
        } else if (tc < 14U) {
            /* Deterministic USERAUTH_REQUEST truncations & edge fields */
            assert(cli_handshake(&cli, &cli_kp, false));
            uint8_t sreq[32]; sreq[0] = 5U;
            size_t sl = 1U + put_cstr(sreq + 1U, "ssh-userauth");
            uint8_t srep[64]; size_t srl = 0U;
            assert(cli_send_pkt(&cli, sreq, sl) && cli_recv_pkt(&cli, srep, sizeof(srep), &srl));

            uint8_t ua[256]; size_t uo = 0U;
            ua[uo++] = 50U;
            if (tc == 6U) {
                /* Missing user/svc/method */
                uo += put_cstr(ua + uo, "magenta");
            } else if (tc == 7U) {
                /* Unsupported service name in USERAUTH */
                uo += put_cstr(ua + uo, "magenta");
                uo += put_cstr(ua + uo, "wrong-service");
                uo += put_cstr(ua + uo, "none");
            } else if (tc == 8U) {
                /* publickey truncated before has_sig (rd_u8 false) */
                uo += put_cstr(ua + uo, "magenta");
                uo += put_cstr(ua + uo, "ssh-connection");
                uo += put_cstr(ua + uo, "publickey");
            } else if (tc == 9U) {
                /* publickey has_sig=1 truncated before sig blob (rd_str false) */
                uo += put_cstr(ua + uo, "magenta");
                uo += put_cstr(ua + uo, "ssh-connection");
                uo += put_cstr(ua + uo, "publickey");
                ua[uo++] = 1U;
                uo += put_cstr(ua + uo, "ecdsa-sha2-nistp256");
                uo += put_str(ua + uo, cli_kp.ssh_blob, cli_kp.ssh_blob_len);
            } else if (tc == 10U) {
                /* password truncated before change_pw (rd_u8 false) */
                uo += put_cstr(ua + uo, "magenta");
                uo += put_cstr(ua + uo, "ssh-connection");
                uo += put_cstr(ua + uo, "password");
            } else if (tc == 11U) {
                /* password with change_pw=1 (must be rejected) */
                uo += put_cstr(ua + uo, "magenta");
                uo += put_cstr(ua + uo, "ssh-connection");
                uo += put_cstr(ua + uo, "password");
                ua[uo++] = 1U;
                uo += put_cstr(ua + uo, "fuzz_pass_123");
            } else if (tc == 12U) {
                /* unknown auth method */
                uo += put_cstr(ua + uo, "magenta");
                uo += put_cstr(ua + uo, "ssh-connection");
                uo += put_cstr(ua + uo, "keyboard-interactive");
            } else {
                /* valid publickey probe with WRONG key -> USERAUTH_FAILURE */
                uo += put_cstr(ua + uo, "magenta");
                uo += put_cstr(ua + uo, "ssh-connection");
                uo += put_cstr(ua + uo, "publickey");
                ua[uo++] = 0U;
                uo += put_cstr(ua + uo, "ecdsa-sha2-nistp256");
                uo += put_str(ua + uo, host_kp.ssh_blob, host_kp.ssh_blob_len);
            }
            assert(cli_send_pkt(&cli, ua, uo));
            if (tc >= 8U) {
                /* Cases 8..13 MUST receive SSH_MSG_USERAUTH_FAILURE (51) */
                uint8_t urep[64]; size_t url = 0U;
                assert(cli_recv_pkt(&cli, urep, sizeof(urep), &url) && url >= 1U && urep[0] == 51U);
            }
            shutdown(fds[1], SHUT_WR);
            pthread_join(th, NULL);
            if (tc == 6U || tc == 7U) {
                assert(sr.res == SSH_SRV_ERR_PROTO);
            } else {
                assert(sr.res == SSH_SRV_ERR_IO);
            }
        } else {
            /* Deterministic post-auth CHANNEL_OPEN/REQUEST/DATA/WINDOW/GLOBAL truncations */
            assert(cli_handshake(&cli, &cli_kp, true));
            uint8_t pl[128]; size_t o = 0U;
            uint8_t rep[64]; size_t rl = 0U;

            if (tc == 14U) {
                /* Truncated CHANNEL_OPEN (missing max_pkt -> rd_u32 false) */
                pl[o++] = 90U; o += put_cstr(pl + o, "session");
                put_u32(pl + o, 0U); o += 4U;
                put_u32(pl + o, 1024U); o += 4U;
                assert(cli_send_pkt(&cli, pl, o));
                shutdown(fds[1], SHUT_WR);
                pthread_join(th, NULL);
                assert(sr.res == SSH_SRV_ERR_PROTO);
            } else if (tc == 15U) {
                /* Unsupported channel type BEFORE opening session -> CHANNEL_OPEN_FAILURE (UNKNOWN_TYPE) */
                pl[o++] = 90U; o += put_cstr(pl + o, "forwarded-tcpip");
                put_u32(pl + o, 0U); o += 4U; put_u32(pl + o, 1024U); o += 4U; put_u32(pl + o, 512U); o += 4U;
                assert(cli_send_pkt(&cli, pl, o));
                assert(cli_recv_pkt(&cli, rep, sizeof(rep), &rl) && rep[0] == 92U);
                /* Also send truncated GLOBAL_REQUEST (missing want_reply -> rd_u8 false) */
                o = 0U; pl[o++] = 80U; o += put_cstr(pl + o, "keepalive@openssh.com");
                assert(cli_send_pkt(&cli, pl, o));
                shutdown(fds[1], SHUT_WR);
                pthread_join(th, NULL);
            } else {
                /* Open valid session channel, then send targeted truncated / edge channel messages */
                pl[o++] = 90U; o += put_cstr(pl + o, "session");
                put_u32(pl + o, 0U); o += 4U; put_u32(pl + o, 4096U); o += 4U; put_u32(pl + o, 1024U); o += 4U;
                assert(cli_send_pkt(&cli, pl, o) && cli_recv_pkt(&cli, rep, sizeof(rep), &rl) && rep[0] == 91U);

                o = 0U;
                if (tc == 16U) {
                    /* Truncated CHANNEL_REQUEST before want_reply (rd_u8 false) */
                    pl[o++] = 98U; put_u32(pl + o, 0U); o += 4U; o += put_cstr(pl + o, "pty-req");
                } else if (tc == 17U) {
                    /* CHANNEL_REQUEST with want_reply=0 (pty-req + bogus) -> no reply sent */
                    pl[o++] = 98U; put_u32(pl + o, 0U); o += 4U; o += put_cstr(pl + o, "pty-req"); pl[o++] = 0U;
                    assert(cli_send_pkt(&cli, pl, o));
                    o = 0U;
                    pl[o++] = 98U; put_u32(pl + o, 0U); o += 4U; o += put_cstr(pl + o, "bogus-req"); pl[o++] = 0U;
                } else if (tc == 18U) {
                    /* CHANNEL_REQUEST "exec" missing cmd string -> CHANNEL_FAILURE */
                    pl[o++] = 98U; put_u32(pl + o, 0U); o += 4U; o += put_cstr(pl + o, "exec"); pl[o++] = 1U;
                } else if (tc == 19U) {
                    /* CHANNEL_REQUEST "exec" empty cmd string -> CHANNEL_FAILURE */
                    pl[o++] = 98U; put_u32(pl + o, 0U); o += 4U; o += put_cstr(pl + o, "exec"); pl[o++] = 1U;
                    o += put_cstr(pl + o, "");
                } else if (tc == 20U) {
                    /* Truncated CHANNEL_DATA (missing data string -> rd_str false) */
                    pl[o++] = 94U; put_u32(pl + o, 0U); o += 4U;
                } else if (tc == 21U) {
                    /* Truncated WINDOW_ADJUST (missing add -> rd_u32 false) */
                    pl[o++] = 93U; put_u32(pl + o, 0U); o += 4U;
                } else if (tc == 22U) {
                    /* Truncated CHANNEL_CLOSE (missing recip -> rd_u32 false) */
                    pl[o++] = 97U;
                } else {
                    /* Truncated CHANNEL_EOF (missing recip -> rd_u32 false) */
                    pl[o++] = 96U;
                }
                assert(cli_send_pkt(&cli, pl, o));
                shutdown(fds[1], SHUT_WR);
                pthread_join(th, NULL);
                if (tc == 16U || tc == 20U || tc == 22U || tc == 23U) {
                    assert(sr.res == SSH_SRV_ERR_PROTO);
                } else if (tc == 21U) {
                    assert(sr.res == SSH_SRV_ERR_IO);
                }
            }
        }
        alarm(0);
        close(fds[1]);
        close(fds[0]);
        assert_work_zeroized(work);
    }

    /* ---------- LEVEL 2G: Cryptographic & Identity Authentication Bypass Negative Suite ---------- */
    /* Protects ssh_crypto_p256_verify_ssh, session_id binding, user_ok & key match against bypasses */
    g_ssh_fz_stage = "L2G_auth_neg";
    for (uint32_t ac = 0U; ac < 5U; ac++) {
        g_ssh_fz_iter = ac;
        g_ssh_fz_iter_rng = g_rng_state;
        alarm(15);
        int fds[2];
        assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
        srv_run_t sr = { .fd = fds[0], .cfg = &cfg, .work = work };
        pthread_t th;
        assert(pthread_create(&th, NULL, srv_run_fn, &sr) == 0);

        fuzz_cli_t cli;
        memset(&cli, 0, sizeof(cli));
        cli.fd = fds[1];
        assert(cli_handshake(&cli, &cli_kp, false));

        uint8_t sreq[32]; sreq[0] = 5U;
        size_t sl = 1U + put_cstr(sreq + 1U, "ssh-userauth");
        uint8_t srep[64]; size_t srl = 0U;
        assert(cli_send_pkt(&cli, sreq, sl) && cli_recv_pkt(&cli, srep, sizeof(srep), &srl) && srep[0] == 6U);

        uint8_t areq[768]; size_t ao = 0U;
        if (ac == 4U) {
            /* Wrong username with VALID password -> MUST return USERAUTH_FAILURE (51) */
            areq[ao++] = 50U;
            ao += put_cstr(areq + ao, "root");
            ao += put_cstr(areq + ao, "ssh-connection");
            ao += put_cstr(areq + ao, "password");
            areq[ao++] = 0U;
            ao += put_cstr(areq + ao, "fuzz_pass_123");
        } else {
            const char *uname = (ac == 3U) ? "root" : "magenta";
            uint8_t fake_sid[32];
            memcpy(fake_sid, cli.session_id, 32U);
            if (ac == 1U) fake_sid[0] ^= 0x01U; /* wrong session_id binding */

            uint8_t to_sign[512]; size_t tso = 0U;
            tso += put_str(to_sign + tso, fake_sid, 32U);
            to_sign[tso++] = 50U;
            tso += put_cstr(to_sign + tso, uname);
            tso += put_cstr(to_sign + tso, "ssh-connection");
            tso += put_cstr(to_sign + tso, "publickey");
            to_sign[tso++] = 1U;
            tso += put_cstr(to_sign + tso, "ecdsa-sha2-nistp256");
            tso += put_str(to_sign + tso, cli_kp.ssh_blob, cli_kp.ssh_blob_len);

            uint8_t sig_blob[128]; size_t sig_len = 0U;
            const ssh_p256_keypair_t *signer = (ac == 2U) ? &host_kp : &cli_kp;
            assert(ssh_crypto_p256_sign_ssh(signer, to_sign, tso, sig_blob, sizeof(sig_blob), &sig_len));
            if (ac == 0U) {
                /* Flip 1 bit in signature payload (with valid authorized key!) */
                sig_blob[sig_len - 1U] ^= 0x01U;
            }

            areq[ao++] = 50U;
            ao += put_cstr(areq + ao, uname);
            ao += put_cstr(areq + ao, "ssh-connection");
            ao += put_cstr(areq + ao, "publickey");
            areq[ao++] = 1U;
            ao += put_cstr(areq + ao, "ecdsa-sha2-nistp256");
            ao += put_str(areq + ao, cli_kp.ssh_blob, cli_kp.ssh_blob_len);
            ao += put_str(areq + ao, sig_blob, sig_len);
        }

        assert(cli_send_pkt(&cli, areq, ao));
        uint8_t arep[64]; size_t arl = 0U;
        assert(cli_recv_pkt(&cli, arep, sizeof(arep), &arl) && arl >= 1U && arep[0] == 51U);
        shutdown(fds[1], SHUT_WR);
        pthread_join(th, NULL);
        alarm(0);
        close(fds[1]);
        close(fds[0]);
        assert(sr.res == SSH_SRV_ERR_IO);
        assert_work_zeroized(work);
    }

    /* Level 2G extra security defenses:
     *   case 5: max_auth_attempts (4 consecutive wrong passwords -> DISCONNECT reason 14 + SSH_SRV_ERR_AUTH)
     *   case 6: idle timeout (short idle_timeout_ms -> DISCONNECT reason 11 + SSH_SRV_ERR_TIMEOUT)
     *   case 7: RX buffer full defense-in-depth (stalled rx_push + EOF byte + full window -> DISCONNECT reason 2 + SSH_SRV_ERR_PROTO)
     */
    g_ssh_fz_stage = "L2G_defenses";
    for (uint32_t dc = 0U; dc < 3U; dc++) {
        g_ssh_fz_iter = dc;
        g_ssh_fz_iter_rng = g_rng_state;
        alarm(15);
        int fds[2];
        assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
        ssh_server_config_t dcfg = cfg;
        if (dc == 0U) {
            dcfg.max_auth_attempts    = 4U;
            dcfg.auth_backoff_unit_ms = 5U;
            dcfg.login_deadline_ms    = 5000U;
        } else if (dc == 1U) {
            dcfg.idle_timeout_ms      = 80U;
        }
        srv_run_t sr = {
            .fd            = fds[0],
            .cfg           = &dcfg,
            .work          = work,
            .stall_rx_push = (dc == 2U)
        };
        pthread_t th;
        assert(pthread_create(&th, NULL, srv_run_fn, &sr) == 0);

        fuzz_cli_t cli;
        memset(&cli, 0, sizeof(cli));
        cli.fd = fds[1];

        if (dc == 0U) {
            assert(cli_handshake(&cli, &cli_kp, false));
            uint8_t sreq[32]; sreq[0] = 5U;
            size_t sl = 1U + put_cstr(sreq + 1U, "ssh-userauth");
            uint8_t rep[128]; size_t rl = 0U;
            assert(cli_send_pkt(&cli, sreq, sl) && cli_recv_pkt(&cli, rep, sizeof(rep), &rl) && rep[0] == 6U);

            uint8_t areq[128]; size_t ao = 0U;
            areq[ao++] = 50U;
            ao += put_cstr(areq + ao, "magenta");
            ao += put_cstr(areq + ao, "ssh-connection");
            ao += put_cstr(areq + ao, "password");
            areq[ao++] = 0U;
            ao += put_cstr(areq + ao, "wrongpass");

            for (uint32_t att = 0U; att < 4U; att++) {
                assert(cli_send_pkt(&cli, areq, ao));
                assert(cli_recv_pkt(&cli, rep, sizeof(rep), &rl) && rl >= 1U);
                if (att < 3U) {
                    assert(rep[0] == 51U); /* SSH_MSG_USERAUTH_FAILURE */
                } else {
                    /* 4th failure -> SSH_MSG_DISCONNECT reason 14 (NO_MORE_AUTH) */
                    assert(rep[0] == 1U && rl >= 5U && get_u32(rep + 1U) == 14U);
                }
            }
            shutdown(fds[1], SHUT_WR);
            pthread_join(th, NULL);
            assert(sr.res == SSH_SRV_ERR_AUTH);
        } else if (dc == 1U) {
            assert(cli_handshake(&cli, &cli_kp, true));
            uint8_t pl[64]; size_t o = 0U;
            pl[o++] = 90U; o += put_cstr(pl + o, "session");
            put_u32(pl + o, 0U); o += 4U;
            put_u32(pl + o, 4096U); o += 4U;
            put_u32(pl + o, 1024U); o += 4U;
            uint8_t rep[128]; size_t rl = 0U;
            assert(cli_send_pkt(&cli, pl, o) && cli_recv_pkt(&cli, rep, sizeof(rep), &rl) && rep[0] == 91U);

            /* Stay idle past 80 ms -> server MUST send DISCONNECT reason 11 ("Idle timeout") */
            assert(cli_recv_pkt(&cli, rep, sizeof(rep), &rl) && rl >= 5U && rep[0] == 1U && get_u32(rep + 1U) == 11U);
            shutdown(fds[1], SHUT_WR);
            pthread_join(th, NULL);
            assert(sr.res == SSH_SRV_ERR_TIMEOUT);
        } else {
            assert(cli_handshake(&cli, &cli_kp, true));
            uint8_t pl[64]; size_t o = 0U;
            pl[o++] = 90U; o += put_cstr(pl + o, "session");
            put_u32(pl + o, 0U); o += 4U;
            put_u32(pl + o, 4096U); o += 4U;
            put_u32(pl + o, 1024U); o += 4U;
            uint8_t rep[128]; size_t rl = 0U;
            assert(cli_send_pkt(&cli, pl, o) && cli_recv_pkt(&cli, rep, sizeof(rep), &rl) && rep[0] == 91U);

            o = 0U; pl[o++] = 98U; put_u32(pl + o, 0U); o += 4U;
            o += put_cstr(pl + o, "shell"); pl[o++] = 1U;
            assert(cli_send_pkt(&cli, pl, o) && cli_recv_pkt(&cli, rep, sizeof(rep), &rl) && rep[0] == 99U);

            /* Queue 0x04 in rx_pend (rx_pend_len=1, local_window still 1024) while rx_push is stalled */
            uint8_t eof[5] = { 96U, 0, 0, 0, 0 };
            assert(cli_send_pkt(&cli, eof, 5U));

            /* Send 1024 B within local_window -> overflows 1024 B rx_pend -> DISCONNECT reason 2 ("RX buffer full") */
            uint8_t big[1100]; size_t bo = 0U;
            big[bo++] = 94U; put_u32(big + bo, 0U); bo += 4U;
            put_u32(big + bo, SSH_LOCAL_WINDOW_SIZE); bo += 4U;
            memset(big + bo, 'A', SSH_LOCAL_WINDOW_SIZE); bo += SSH_LOCAL_WINDOW_SIZE;
            assert(cli_send_pkt(&cli, big, bo));
            assert(cli_recv_pkt(&cli, rep, sizeof(rep), &rl) && rl >= 5U && rep[0] == 1U && get_u32(rep + 1U) == 2U);
            shutdown(fds[1], SHUT_WR);
            pthread_join(th, NULL);
            assert(sr.res == SSH_SRV_ERR_PROTO);
        }

        alarm(0);
        close(fds[1]);
        close(fds[0]);
        assert_work_zeroized(work);
    }

    /* Level 2G extra: Progressive auth backoff observability & cross-connection consec_auth_fails */
    g_ssh_fz_stage = "L2G_backoff";
    {
        uint32_t shared_fails = 0U;
        for (uint32_t conn = 0U; conn < 3U; conn++) {
            g_ssh_fz_iter = conn;
            alarm(15);
            int fds[2];
            assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
            ssh_server_config_t bcfg = cfg;
            bcfg.consec_auth_fails    = &shared_fails;
            bcfg.login_deadline_ms    = 30000U;
            bcfg.max_auth_attempts    = (conn == 0U) ? 4U : 2U;
            bcfg.auth_backoff_unit_ms = (conn == 0U) ? 2000U : 500U;

            srv_run_t sr = {
                .fd                = fds[0],
                .cfg               = &bcfg,
                .work              = work,
                .record_sleep_fast = true
            };
            pthread_t th;
            assert(pthread_create(&th, NULL, srv_run_fn, &sr) == 0);

            fuzz_cli_t cli;
            memset(&cli, 0, sizeof(cli));
            cli.fd = fds[1];

            if (conn < 2U) {
                assert(cli_handshake(&cli, &cli_kp, false));
                uint8_t sreq[32]; sreq[0] = 5U;
                size_t sl = 1U + put_cstr(sreq + 1U, "ssh-userauth");
                uint8_t rep[128]; size_t rl = 0U;
                assert(cli_send_pkt(&cli, sreq, sl) && cli_recv_pkt(&cli, rep, sizeof(rep), &rl) && rep[0] == 6U);

                uint8_t areq[128]; size_t ao = 0U;
                areq[ao++] = 50U;
                ao += put_cstr(areq + ao, "magenta");
                ao += put_cstr(areq + ao, "ssh-connection");
                ao += put_cstr(areq + ao, "password");
                areq[ao++] = 0U;
                ao += put_cstr(areq + ao, "wrongpass");

                uint32_t max_att = bcfg.max_auth_attempts;
                for (uint32_t att = 0U; att < max_att; att++) {
                    assert(cli_send_pkt(&cli, areq, ao));
                    assert(cli_recv_pkt(&cli, rep, sizeof(rep), &rl) && rl >= 1U);
                    if (att + 1U < max_att) {
                        assert(rep[0] == 51U);
                    } else {
                        assert(rep[0] == 1U && rl >= 5U && get_u32(rep + 1U) == 14U);
                    }
                }
                shutdown(fds[1], SHUT_WR);
                pthread_join(th, NULL);
                assert(sr.res == SSH_SRV_ERR_AUTH);
                if (conn == 0U) {
                    /* Linear growth + exact cap at SSH_MAX_BACKOFF_MS (5000 ms) */
                    assert(shared_fails == 4U);
                    assert(sr.sleep_cnt == 4U);
                    assert(sr.sleep_log[0] == 2000U);
                    assert(sr.sleep_log[1] == 4000U);
                    assert(sr.sleep_log[2] == SSH_MAX_BACKOFF_MS);
                    assert(sr.sleep_log[3] == SSH_MAX_BACKOFF_MS);
                } else {
                    /* Cross-connection persistence: fails 5 & 6 -> 2500 ms, 3000 ms */
                    assert(shared_fails == 6U);
                    assert(sr.sleep_cnt == 2U);
                    assert(sr.sleep_log[0] == 2500U);
                    assert(sr.sleep_log[1] == 3000U);
                }
            } else {
                /* Successful auth resets shared consec_auth_fails back to 0 */
                assert(cli_handshake(&cli, &cli_kp, true));
                uint8_t disc[32]; size_t dl = 0U;
                disc[dl++] = 1U; put_u32(disc + dl, 11U); dl += 4U;
                dl += put_cstr(disc + dl, "done"); dl += put_cstr(disc + dl, "");
                assert(cli_send_pkt(&cli, disc, dl));
                shutdown(fds[1], SHUT_WR);
                pthread_join(th, NULL);
                assert(sr.res == SSH_SRV_OK);
                assert(shared_fails == 0U);
                assert(sr.sleep_cnt == 0U);
            }

            alarm(0);
            close(fds[1]);
            close(fds[0]);
            assert_work_zeroized(work);
        }
    }

    /* ---------- LEVEL 2H: Post-Quantum (mlkem768x25519-sha256) Adversarial & Recovery Suite ---------- */
    /* Covers: malformed C_INIT lengths, non-canonical ML-KEM ek (>=3329), X25519 all-zero in C_INIT,
     * first_kex_packet_follows=1 mismatch with FULL valid recovery, and post-NEWKEYS mutations over PQ */
    g_ssh_fz_stage = "L2H_pq_adv";
    {
        /* 1. Malformed PQ KEX_HYBRID_INIT (cases 0..3: len=0,32,1215,1217; 4..5: ek coeff 3329/4095; 6: X25519 zero) */
        mlkem768_work_t *mw_tmp = (mlkem768_work_t *)calloc(1U, sizeof(*mw_tmp));
        uint8_t *valid_ek = (uint8_t *)calloc(1U, MLKEM768_EK_BYTES);
        uint8_t *valid_dk = (uint8_t *)calloc(1U, MLKEM768_DK_BYTES);
        assert(mw_tmp && valid_ek && valid_dk);
        assert(mlkem768_keygen(mw_tmp, ssh_crypto_random, valid_ek, valid_dk));
        free(valid_dk);
        free(mw_tmp);

        for (uint32_t pc = 0U; pc < 7U; pc++) {
            g_ssh_fz_iter = pc;
            alarm(15);
            int fds[2];
            assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
            srv_run_t sr = { .fd = fds[0], .cfg = &cfg, .work = work };
            pthread_t th;
            assert(pthread_create(&th, NULL, srv_run_fn, &sr) == 0);

            fuzz_cli_t cli;
            memset(&cli, 0, sizeof(cli));
            cli.fd = fds[1];
            const char *b = "SSH-2.0-PQAdv\r\n";
            assert(cli_send_raw(fds[1], (const uint8_t *)b, strlen(b)));
            uint8_t ch = 0U;
            while (cli_recv_exact(fds[1], &ch, 1U) && ch != '\n') {}

            uint8_t ic[384], is[512]; size_t io = 0U, isl = 0U;
            ic[io++] = 20U;
            for (int i = 0; i < 16; i++) ic[io++] = rng_u8();
            io += put_cstr(ic + io, "mlkem768x25519-sha256");
            io += put_cstr(ic + io, "ecdsa-sha2-nistp256");
            io += put_cstr(ic + io, "aes128-ctr");
            io += put_cstr(ic + io, "aes128-ctr");
            io += put_cstr(ic + io, "hmac-sha2-256");
            io += put_cstr(ic + io, "hmac-sha2-256");
            io += put_cstr(ic + io, "none");
            io += put_cstr(ic + io, "none");
            io += put_cstr(ic + io, "");
            io += put_cstr(ic + io, "");
            ic[io++] = 0U; put_u32(ic + io, 0U); io += 4U;
            assert(cli_send_pkt(&cli, ic, io) && cli_recv_pkt(&cli, is, sizeof(is), &isl));

            uint8_t ki[5U + SSH_PQ_C_INIT_LEN + 4U];
            memset(ki, 0, sizeof(ki));
            ki[0] = 30U;
            size_t bad_len = SSH_PQ_C_INIT_LEN;
            if (pc == 0U) bad_len = 0U;
            else if (pc == 1U) bad_len = 32U;
            else if (pc == 2U) bad_len = SSH_PQ_C_INIT_LEN - 1U;
            else if (pc == 3U) bad_len = SSH_PQ_C_INIT_LEN + 1U;
            else {
                memcpy(ki + 5U, valid_ek, MLKEM768_EK_BYTES);
                if (pc == 4U) {
                    /* Non-canonical coeff 0 = 3329 */
                    ki[5] = (uint8_t)(3329U & 0xFFU);
                    ki[6] = (uint8_t)((ki[6] & 0xF0U) | ((3329U >> 8) & 0x0FU));
                    ki[5U + MLKEM768_EK_BYTES] = 0x09U; /* valid X25519 */
                } else if (pc == 5U) {
                    /* Non-canonical coeff 767 = 4095 */
                    ki[5U + 1150U] |= 0xF0U;
                    ki[5U + 1151U]  = 0xFFU;
                    ki[5U + MLKEM768_EK_BYTES] = 0x09U;
                } else {
                    /* Valid ML-KEM ek + all-zero low-order X25519 public key */
                    memset(ki + 5U + MLKEM768_EK_BYTES, 0x00, 32U);
                }
            }
            put_u32(ki + 1U, (uint32_t)bad_len);
            assert(cli_send_pkt(&cli, ki, 5U + bad_len));
            shutdown(fds[1], SHUT_WR);
            pthread_join(th, NULL);
            alarm(0);
            close(fds[1]);
            close(fds[0]);
            if (pc == 6U) {
                assert(sr.res == SSH_SRV_ERR_CRYPTO);
            } else {
                assert(sr.res == SSH_SRV_ERR_PROTO);
            }
            assert_work_zeroized(work);
        }
        free(valid_ek);

        /* 2. first_kex_packet_follows=1 mismatch (client prefers curve25519, server prefers mlkem768)
         *    -> server drops bogus guessed packet and COMPLETES valid curve25519 KEX + auth + channel! */
        {
            g_ssh_fz_iter = 7U;
            alarm(15);
            int fds[2];
            assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
            srv_run_t sr = { .fd = fds[0], .cfg = &cfg, .work = work };
            pthread_t th;
            assert(pthread_create(&th, NULL, srv_run_fn, &sr) == 0);

            fuzz_cli_t cli;
            memset(&cli, 0, sizeof(cli));
            cli.fd = fds[1];
            const char *vc = "SSH-2.0-GuessRecover";
            char bline[64];
            int bl = snprintf(bline, sizeof(bline), "%s\r\n", vc);
            assert(cli_send_raw(fds[1], (const uint8_t *)bline, (size_t)bl));
            char vs[256]; size_t vs_len = 0U;
            while (vs_len + 1U < sizeof(vs)) {
                uint8_t ch = 0U;
                assert(cli_recv_exact(fds[1], &ch, 1U));
                if (ch == '\n') break;
                if (ch != '\r') vs[vs_len++] = (char)ch;
            }
            vs[vs_len] = '\0';

            uint8_t i_c[512], i_s[512]; size_t ic_len = 0U, is_len = 0U;
            i_c[ic_len++] = 20U;
            for (int i = 0; i < 16; i++) i_c[ic_len++] = rng_u8();
            ic_len += put_cstr(i_c + ic_len, "curve25519-sha256,mlkem768x25519-sha256");
            ic_len += put_cstr(i_c + ic_len, "ecdsa-sha2-nistp256");
            ic_len += put_cstr(i_c + ic_len, "aes128-ctr");
            ic_len += put_cstr(i_c + ic_len, "aes128-ctr");
            ic_len += put_cstr(i_c + ic_len, "hmac-sha2-256");
            ic_len += put_cstr(i_c + ic_len, "hmac-sha2-256");
            ic_len += put_cstr(i_c + ic_len, "none");
            ic_len += put_cstr(i_c + ic_len, "none");
            ic_len += put_cstr(i_c + ic_len, "");
            ic_len += put_cstr(i_c + ic_len, "");
            i_c[ic_len++] = 1U; /* first_kex_packet_follows = 1 -> MISMATCH with server's first (mlkem768)! */
            put_u32(i_c + ic_len, 0U); ic_len += 4U;
            assert(cli_send_pkt(&cli, i_c, ic_len) && cli_recv_pkt(&cli, i_s, sizeof(i_s), &is_len));

            /* Bogus guessed KEX packet (MUST be dropped by server!) */
            uint8_t bogus[16] = { 30U, 0, 0, 0, 4, 0xDE, 0xAD, 0xBE, 0xEF };
            assert(cli_send_pkt(&cli, bogus, 9U));

            /* Real valid curve25519 KEX_ECDH_INIT -> MUST complete KEX + NEWKEYS + auth cleanly! */
            uint8_t priv[32], q_c[32];
            assert(ssh_crypto_x25519_gen_keypair(priv, q_c));
            uint8_t ki[64]; ki[0] = 30U;
            size_t kil = 1U + put_str(ki + 1U, q_c, 32U);
            assert(cli_send_pkt(&cli, ki, kil));

            uint8_t kr[1024]; size_t krl = 0U;
            assert(cli_recv_pkt(&cli, kr, sizeof(kr), &krl) && kr[0] == 31U);
            size_t off = 1U;
            uint32_t ks_len = get_u32(kr + off); off += 4U;
            const uint8_t *k_s = kr + off; off += ks_len;
            uint32_t qs_len = get_u32(kr + off); off += 4U;
            assert(qs_len == 32U);
            const uint8_t *q_s = kr + off;

            uint8_t shared[32], k_mpint[40], h_in[2048], H[32];
            assert(ssh_crypto_x25519_shared(priv, q_s, shared));
            size_t k_len = encode_mpint(shared, 32U, k_mpint);
            size_t ho = 0U;
            ho += put_cstr(h_in + ho, vc);
            ho += put_str(h_in + ho, (const uint8_t *)vs, vs_len);
            ho += put_str(h_in + ho, i_c, ic_len);
            ho += put_str(h_in + ho, i_s, is_len);
            ho += put_str(h_in + ho, k_s, ks_len);
            ho += put_str(h_in + ho, q_c, 32U);
            ho += put_str(h_in + ho, q_s, 32U);
            memcpy(h_in + ho, k_mpint, k_len); ho += k_len;
            ssh_chunk_t hch = { h_in, ho };
            assert(ssh_crypto_sha256_chunks(&hch, 1U, H));
            memcpy(cli.session_id, H, 32U);

            uint8_t nk = 21U, snk[16]; size_t snkl = 0U;
            assert(cli_send_pkt(&cli, &nk, 1U) && cli_recv_pkt(&cli, snk, sizeof(snk), &snkl) && snk[0] == 21U);

            uint8_t iv_c2s[32], iv_s2c[32], enc_c2s[32], enc_s2c[32];
            derive_key(k_mpint, k_len, H, 'A', cli.session_id, iv_c2s);
            derive_key(k_mpint, k_len, H, 'B', cli.session_id, iv_s2c);
            derive_key(k_mpint, k_len, H, 'C', cli.session_id, enc_c2s);
            derive_key(k_mpint, k_len, H, 'D', cli.session_id, enc_s2c);
            derive_key(k_mpint, k_len, H, 'E', cli.session_id, cli.mac_tx);
            derive_key(k_mpint, k_len, H, 'F', cli.session_id, cli.mac_rx);
            ssh_aes_ctr_init(&cli.aes_tx, enc_c2s, iv_c2s);
            ssh_aes_ctr_init(&cli.aes_rx, enc_s2c, iv_s2c);
            cli.enc = true;

            /* Authenticate via password & cleanly disconnect -> proves full KEX recovery! */
            uint8_t sreq[64]; sreq[0] = 5U;
            size_t sl = 1U + put_cstr(sreq + 1U, "ssh-userauth");
            uint8_t rep[64]; size_t rl = 0U;
            assert(cli_send_pkt(&cli, sreq, sl) && cli_recv_pkt(&cli, rep, sizeof(rep), &rl) && rep[0] == 6U);
            uint8_t areq[128]; size_t ao = 0U;
            areq[ao++] = 50U;
            ao += put_cstr(areq + ao, "magenta");
            ao += put_cstr(areq + ao, "ssh-connection");
            ao += put_cstr(areq + ao, "password");
            areq[ao++] = 0U;
            ao += put_cstr(areq + ao, "fuzz_pass_123");
            assert(cli_send_pkt(&cli, areq, ao) && cli_recv_pkt(&cli, rep, sizeof(rep), &rl) && rep[0] == 52U);

            uint8_t disc[32]; size_t dl = 0U;
            disc[dl++] = 1U; put_u32(disc + dl, 11U); dl += 4U;
            dl += put_cstr(disc + dl, "recovered"); dl += put_cstr(disc + dl, "");
            assert(cli_send_pkt(&cli, disc, dl));
            shutdown(fds[1], SHUT_WR);
            pthread_join(th, NULL);
            alarm(0);
            close(fds[1]);
            close(fds[0]);
            assert(sr.res == SSH_SRV_OK);
            assert_work_zeroized(work);
        }

        /* 3. Post-NEWKEYS valid + encrypted mutation suite on PQ-negotiated sessions */
        for (uint32_t pm = 0U; pm < 4U; pm++) {
            g_ssh_fz_iter = 8U + pm;
            alarm(15);
            int fds[2];
            assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
            srv_run_t sr = { .fd = fds[0], .cfg = &cfg, .work = work };
            pthread_t th;
            assert(pthread_create(&th, NULL, srv_run_fn, &sr) == 0);

            fuzz_cli_t cli;
            memset(&cli, 0, sizeof(cli));
            cli.fd = fds[1];
            assert(cli_handshake_pq(&cli, &cli_kp, true));

            if (pm == 0U) {
                /* Clean PQ session open + exec + CHANNEL_CLOSE */
                uint8_t pl[64], rep[64]; size_t o = 0U, rl = 0U;
                pl[o++] = 90U; o += put_cstr(pl + o, "session");
                put_u32(pl + o, 0U); o += 4U; put_u32(pl + o, 4096U); o += 4U; put_u32(pl + o, 1024U); o += 4U;
                assert(cli_send_pkt(&cli, pl, o) && cli_recv_pkt(&cli, rep, sizeof(rep), &rl) && rep[0] == 91U);
                uint8_t cl[5] = { 97U, 0, 0, 0, 0 };
                assert(cli_send_pkt(&cli, cl, 5U) && cli_recv_pkt(&cli, rep, sizeof(rep), &rl) && rep[0] == 97U);
            } else if (pm == 1U) {
                /* Bad MAC over PQ-derived keys */
                uint8_t pl[8] = { 80U, 0, 0, 0, 1, 'x', 0, 0 };
                assert(cli_send_mutated_enc_pkt(&cli, 0U, -1, pl, 6U, 0U, -1, 0, 0U, 0U));
            } else if (pm == 2U) {
                /* Invalid pad_len over PQ-derived keys */
                uint8_t pl[12] = { 80U, 0, 0, 0, 1, 'y', 0, 0, 0 };
                assert(cli_send_mutated_enc_pkt(&cli, 12U, 2, pl, 9U, 0U, -1, -1, 0U, 0U));
            } else {
                /* Oversize pkt_len bit-flip over PQ-derived keys */
                uint8_t pl[8] = { 80U, 0, 0, 0, 1, 'z', 0, 0 };
                assert(cli_send_mutated_enc_pkt(&cli, 0U, -1, pl, 6U, 0x00100000U, -1, -1, 0U, 0U));
            }

            shutdown(fds[1], SHUT_WR);
            pthread_join(th, NULL);
            alarm(0);
            close(fds[1]);
            close(fds[0]);
            if (pm == 0U)      assert(sr.res == SSH_SRV_OK);
            else if (pm == 1U) assert(sr.res == SSH_SRV_ERR_CRYPTO);
            else               assert(sr.res == SSH_SRV_ERR_PROTO);
            assert_work_zeroized(work);
        }
    }

    /* ---------- LEVEL 2E: RFC 4253/4254 State-Machine Edge Cases & Rapid Reconnect ---------- */
    g_ssh_fz_stage = "L2E_rfc_edges";
    /* 1. Pre-KEX protocol edges: >8 preamble lines, SSH-1.99 reject, Expected KEXINIT,
     *    first_kex_packet_follows wrong guess, Expected KEX_ECDH_INIT, Expected NEWKEYS */
    for (uint32_t edge = 0U; edge < 6U; edge++) {
        g_ssh_fz_iter = edge;
        g_ssh_fz_iter_rng = g_rng_state;
        alarm(15);
        int fds[2];
        assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
        srv_run_t sr = { .fd = fds[0], .cfg = &cfg, .work = work };
        pthread_t th;
        assert(pthread_create(&th, NULL, srv_run_fn, &sr) == 0);

        fuzz_cli_t cli;
        memset(&cli, 0, sizeof(cli));
        cli.fd = fds[1];
        if (edge == 0U) {
            /* > 8 non-SSH preamble lines -> SSH_SRV_ERR_PROTO */
            for (int l = 0; l < 10; l++) {
                const char *ln = "Hello preamble line\r\n";
                if (!cli_send_raw(fds[1], (const uint8_t *)ln, strlen(ln))) break;
            }
        } else if (edge == 1U) {
            /* SSH-1.5 legacy banner -> SSH_SRV_ERR_PROTO */
            const char *b = "SSH-1.5-Legacy\r\n";
            assert(cli_send_raw(fds[1], (const uint8_t *)b, strlen(b)));
        } else if (edge == 2U) {
            /* Valid banner followed by IGNORE + non-KEXINIT -> Expected KEXINIT */
            const char *b = "SSH-2.0-EdgeKex\r\n";
            assert(cli_send_raw(fds[1], (const uint8_t *)b, strlen(b)));
            uint8_t ign[6] = { 2U, 0, 0, 0, 1, 'a' };
            assert(cli_send_pkt(&cli, ign, 6U));
            uint8_t wrong[6] = { 5U, 0, 0, 0, 1, 'b' };
            assert(cli_send_pkt(&cli, wrong, 6U));
        } else {
            /* Send banner + valid KEXINIT (edge==3 sets first_kex_packet_follows=1 with wrong guess!) */
            const char *b = "SSH-2.0-EdgeKex2\r\n";
            assert(cli_send_raw(fds[1], (const uint8_t *)b, strlen(b)));
            uint8_t vs[256]; size_t vl = 0U;
            while (vl < sizeof(vs)) {
                uint8_t ch = 0U;
                if (!cli_recv_exact(fds[1], &ch, 1U) || ch == '\n') break;
                vs[vl++] = ch;
            }
            uint8_t ic[384]; size_t io = 0U;
            ic[io++] = 20U;
            for (int i = 0; i < 16; i++) ic[io++] = rng_u8();
            io += put_cstr(ic + io, (edge == 3U) ? "diffie-hellman-group14-sha256,curve25519-sha256" : "curve25519-sha256");
            io += put_cstr(ic + io, "ecdsa-sha2-nistp256");
            io += put_cstr(ic + io, "aes128-ctr");
            io += put_cstr(ic + io, "aes128-ctr");
            io += put_cstr(ic + io, "hmac-sha2-256");
            io += put_cstr(ic + io, "hmac-sha2-256");
            io += put_cstr(ic + io, "none");
            io += put_cstr(ic + io, "none");
            io += put_cstr(ic + io, "");
            io += put_cstr(ic + io, "");
            ic[io++] = (edge == 3U) ? 1U : 0U; /* first_kex_packet_follows */
            put_u32(ic + io, 0U); io += 4U;
            assert(cli_send_pkt(&cli, ic, io));
            uint8_t is[512]; size_t isl = 0U;
            assert(cli_recv_pkt(&cli, is, sizeof(is), &isl));

            if (edge == 3U) {
                /* Send dummy guessed KEX packet (skipped by server) then wrong packet -> Expected KEX_ECDH_INIT */
                uint8_t guess[16] = { 30U, 0, 0, 0, 4, 1, 2, 3, 4 };
                assert(cli_send_pkt(&cli, guess, 9U));
                uint8_t wrong[6] = { 5U, 0, 0, 0, 1, 'z' };
                assert(cli_send_pkt(&cli, wrong, 6U));
            } else if (edge == 4U) {
                /* Send IGNORE then wrong packet instead of KEX_ECDH_INIT */
                uint8_t ign[6] = { 2U, 0, 0, 0, 1, 'i' };
                assert(cli_send_pkt(&cli, ign, 6U));
                uint8_t wrong[6] = { 5U, 0, 0, 0, 1, 'w' };
                assert(cli_send_pkt(&cli, wrong, 6U));
            } else {
                /* Complete ECDH_INIT, then send wrong message instead of NEWKEYS! */
                uint8_t priv[32], qc[32];
                assert(ssh_crypto_x25519_gen_keypair(priv, qc));
                uint8_t ki[64]; ki[0] = 30U;
                size_t kil = 1U + put_str(ki + 1U, qc, 32U);
                assert(cli_send_pkt(&cli, ki, kil));
                uint8_t kr[1024]; size_t krl = 0U;
                assert(cli_recv_pkt(&cli, kr, sizeof(kr), &krl));
                uint8_t snk[16]; size_t snkl = 0U;
                assert(cli_recv_pkt(&cli, snk, sizeof(snk), &snkl));
                uint8_t wrong[6] = { 5U, 0, 0, 0, 1, 'n' };
                assert(cli_send_pkt(&cli, wrong, 6U));
            }
        }

        shutdown(fds[1], SHUT_WR);
        pthread_join(th, NULL);
        alarm(0);
        close(fds[1]);
        close(fds[0]);
        assert(sr.res == SSH_SRV_ERR_PROTO);
        assert_work_zeroized(work);
    }

    /* 2. Post-auth channel edges: 2nd channel open (denied), unknown msg (UNIMPLEMENTED),
     *    CHANNEL_EOF, unknown channel request want_reply=1, plus rapid reconnect hygiene */
    g_ssh_fz_stage = "L2E_reconnect";
    for (uint32_t iter = 0U; iter < 20U; iter++) {
        g_ssh_fz_iter = iter;
        g_ssh_fz_iter_rng = g_rng_state;
        alarm(15);
        int fds[2];
        assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
        srv_run_t sr = { .fd = fds[0], .cfg = &cfg, .work = work, .deny_session_start = (iter == 2U) };
        pthread_t th;
        assert(pthread_create(&th, NULL, srv_run_fn, &sr) == 0);

        fuzz_cli_t cli;
        memset(&cli, 0, sizeof(cli));
        cli.fd = fds[1];
        assert(cli_handshake(&cli, &cli_kp, true));

        /* Open session channel (iter==1 uses max_pkt=512 < SSH_LOCAL_MAX_PACKET) */
        uint8_t pl[128];
        size_t o = 0U;
        pl[o++] = 90U;
        o += put_cstr(pl + o, "session");
        put_u32(pl + o, 0U); o += 4U;
        put_u32(pl + o, 4096U); o += 4U;
        put_u32(pl + o, (iter == 1U) ? 512U : 1024U); o += 4U;
        uint8_t rep[64]; size_t rl = 0U;
        assert(cli_send_pkt(&cli, pl, o) && cli_recv_pkt(&cli, rep, sizeof(rep), &rl) && rep[0] == 91U);

        if (iter == 0U) {
            /* Attempt 2nd simultaneous channel open -> MUST get CHANNEL_OPEN_FAILURE (92) */
            assert(cli_send_pkt(&cli, pl, o));
            assert(cli_recv_pkt(&cli, rep, sizeof(rep), &rl) && rep[0] == 92U);
            /* Send SSH_MSG_DEBUG (4) -> ignored; then unknown msg 250 -> SSH_MSG_UNIMPLEMENTED (3) */
            uint8_t dbg[12] = { 4U, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
            assert(cli_send_pkt(&cli, dbg, 10U));
            uint8_t unk[4] = { 250U, 1, 2, 3 };
            assert(cli_send_pkt(&cli, unk, 4U));
            assert(cli_recv_pkt(&cli, rep, sizeof(rep), &rl) && rep[0] == 3U);
            /* CHANNEL_DATA / WINDOW_ADJUST to wrong recipient channel (ignored safely) */
            uint8_t wd[16]; o = 0U;
            wd[o++] = 94U; put_u32(wd + o, 7U); o += 4U; o += put_cstr(wd + o, "ign");
            assert(cli_send_pkt(&cli, wd, o));
            uint8_t ww[9]; ww[0] = 93U; put_u32(ww + 1U, 7U); put_u32(ww + 5U, 64U);
            assert(cli_send_pkt(&cli, ww, 9U));
            /* CHANNEL_EOF (96) + wrong-recipient CHANNEL_CLOSE (ignored -> prove session still alive!) */
            uint8_t eof[5] = { 96U, 0, 0, 0, 0 };
            assert(cli_send_pkt(&cli, eof, 5U));
            uint8_t wcl[5] = { 97U, 0, 0, 0, 7 };
            assert(cli_send_pkt(&cli, wcl, 5U));
            /* Probe liveness via GLOBAL_REQUEST want_reply=1 -> MUST receive REQUEST_FAILURE (82) */
            uint8_t gr[32]; size_t go = 0U;
            gr[go++] = 80U; go += put_cstr(gr + go, "keepalive@openssh.com"); gr[go++] = 1U;
            assert(cli_send_pkt(&cli, gr, go));
            assert(cli_recv_pkt(&cli, rep, sizeof(rep), &rl) && rl >= 1U && rep[0] == 82U);
        } else if (iter == 1U) {
            /* Send pre-exec CHANNEL_DATA, NUL-injected exec (rejected!), valid exec (discards pre-exec),
             * duplicate exec (rejected!), and post-exec CHANNEL_DATA (discarded + window adjust!) */
            o = 0U; pl[o++] = 94U; put_u32(pl + o, 0U); o += 4U; o += put_cstr(pl + o, "pre_exec");
            assert(cli_send_pkt(&cli, pl, o));

            /* NUL-injected exec command MUST be rejected with CHANNEL_FAILURE (100) */
            o = 0U; pl[o++] = 98U; put_u32(pl + o, 0U); o += 4U;
            o += put_cstr(pl + o, "exec"); pl[o++] = 1U;
            const uint8_t nul_cmd[5] = { 'p', 's', '\0', 'x', 'y' };
            o += put_str(pl + o, nul_cmd, sizeof(nul_cmd));
            assert(cli_send_pkt(&cli, pl, o) && cli_recv_pkt(&cli, rep, sizeof(rep), &rl) && rep[0] == 100U);

            /* Valid exec command -> CHANNEL_SUCCESS (99) + WINDOW_ADJUST (93) for pre-exec bytes */
            o = 0U; pl[o++] = 98U; put_u32(pl + o, 0U); o += 4U;
            o += put_cstr(pl + o, "exec"); pl[o++] = 1U;
            o += put_cstr(pl + o, "uptime");
            assert(cli_send_pkt(&cli, pl, o) && cli_recv_pkt(&cli, rep, sizeof(rep), &rl) && rep[0] == 99U);
            assert(cli_recv_pkt(&cli, rep, sizeof(rep), &rl) && rep[0] == 93U);

            /* Duplicate exec on already-started channel -> CHANNEL_FAILURE (100) */
            assert(cli_send_pkt(&cli, pl, o) && cli_recv_pkt(&cli, rep, sizeof(rep), &rl) && rep[0] == 100U);

            /* Post-exec stdin -> discarded + WINDOW_ADJUST (93) */
            o = 0U; pl[o++] = 94U; put_u32(pl + o, 0U); o += 4U; o += put_cstr(pl + o, "post_exec");
            assert(cli_send_pkt(&cli, pl, o) && cli_recv_pkt(&cli, rep, sizeof(rep), &rl) && rep[0] == 93U);
        } else if (iter == 2U) {
            /* Simulated quarantined Task_SshShell (session_start returns 0) -> shell & exec fail fast! */
            o = 0U; pl[o++] = 98U; put_u32(pl + o, 0U); o += 4U;
            o += put_cstr(pl + o, "shell"); pl[o++] = 1U;
            assert(cli_send_pkt(&cli, pl, o) && cli_recv_pkt(&cli, rep, sizeof(rep), &rl) && rep[0] == 100U);

            o = 0U; pl[o++] = 98U; put_u32(pl + o, 0U); o += 4U;
            o += put_cstr(pl + o, "exec"); pl[o++] = 1U; o += put_cstr(pl + o, "ps");
            assert(cli_send_pkt(&cli, pl, o) && cli_recv_pkt(&cli, rep, sizeof(rep), &rl) && rep[0] == 100U);
        } else if (iter == 3U) {
            /* SHELL mode: wrong-recipient CHANNEL_EOF (recip=7) MUST be ignored (no 0x04 queued, data still delivered!) */
            o = 0U; pl[o++] = 98U; put_u32(pl + o, 0U); o += 4U;
            o += put_cstr(pl + o, "shell"); pl[o++] = 1U;
            assert(cli_send_pkt(&cli, pl, o) && cli_recv_pkt(&cli, rep, sizeof(rep), &rl) && rep[0] == 99U);

            uint8_t weof[5] = { 96U, 0, 0, 0, 7 };
            assert(cli_send_pkt(&cli, weof, 5U));

            o = 0U; pl[o++] = 94U; put_u32(pl + o, 0U); o += 4U; o += put_cstr(pl + o, "hi");
            assert(cli_send_pkt(&cli, pl, o));
            /* Sync with server via GLOBAL_REQUEST want_reply=1 (skipping WINDOW_ADJUST 93) */
            uint8_t gr[32]; size_t go = 0U;
            gr[go++] = 80U; go += put_cstr(gr + go, "keepalive@openssh.com"); gr[go++] = 1U;
            assert(cli_send_pkt(&cli, gr, go));
            bool got_rf = false;
            for (int r = 0; r < 4; r++) {
                assert(cli_recv_pkt(&cli, rep, sizeof(rep), &rl) && rl >= 1U);
                if (rep[0] == 82U) { got_rf = true; break; }
                assert(rep[0] == 93U); /* WINDOW_ADJUST for delivered "hi" */
            }
            assert(got_rf);
        }

        if ((iter & 1U) == 0U) {
            /* Path A: RFC 4254 CHANNEL_CLOSE -> server echoes CHANNEL_CLOSE and exits SSH_SRV_OK */
            uint8_t cl[8];
            cl[0] = 97U; put_u32(cl + 1U, 0U);
            assert(cli_send_pkt(&cli, cl, 5U));
            assert(cli_recv_pkt(&cli, rep, sizeof(rep), &rl) && rl >= 1U && rep[0] == 97U);
        } else {
            /* Path B: Direct SSH_MSG_DISCONNECT with open channel -> server cleans up & exits SSH_SRV_OK */
            uint8_t disc[32];
            size_t dl = 0U;
            disc[dl++] = 1U;
            put_u32(disc + dl, 11U); dl += 4U;
            dl += put_cstr(disc + dl, "reconnect");
            dl += put_cstr(disc + dl, "");
            assert(cli_send_pkt(&cli, disc, dl));
        }

        shutdown(fds[1], SHUT_WR);
        pthread_join(th, NULL);
        alarm(0);
        close(fds[1]);
        close(fds[0]);
        assert(sr.res == SSH_SRV_OK);
        if (iter == 3U) {
            assert(sr.console_rx_bytes >= 2U);
            assert(!sr.saw_eof_byte);
        }
        assert_work_zeroized(work);
    }

    ssh_host_cov_t scov;
    ssh_host_cov_get(&scov);
    size_t heap_cur = 0U, heap_peak = 0U;
    ssh_crypto_get_heap_stats(&heap_peak, &heap_cur);

    printf("[FUZZ] Server-Measured Coverage:\n"
           "       banner=%u kexinit=%u kex_ecdh=%u (pq=%u classic=%u) svc=%u auth=%u\n"
           "       ch_open=%u ch_req=%u ch_data=%u win_adj=%u\n"
           "       global_req=%u rekey=%u win_exceeded=%u\n"
           "       preauth_bad_svc=%u preauth_rekey=%u preauth_bad_auth=%u\n"
           "       enc_bad_pktlen=%u enc_bad_mac=%u enc_bad_pad=%u enc_timeout=%u\n",
           scov.banner_rx, scov.kexinit_rx, scov.kex_ecdh_rx, scov.kex_pq_rx, scov.kex_classic_rx,
           scov.service_req_rx, scov.userauth_rx,
           scov.channel_open_rx, scov.channel_req_rx, scov.channel_data_rx, scov.window_adjust_rx,
           scov.global_req_rx, scov.rekey_rx, scov.window_exceeded_rx,
           scov.preauth_bad_svc_rx, scov.preauth_rekey_rx, scov.preauth_bad_userauth_rx,
           scov.enc_bad_pkt_len_rx, scov.enc_bad_mac_rx, scov.enc_bad_pad_rx, scov.enc_timeout_rx);
    printf("[FUZZ] Mbed TLS static heap: peak=%zu B / 32768 B, current=%zu B\n", heap_peak, heap_cur);

    /* Mandatory SERVER-MEASURED coverage & zero-leak assertions */
    assert(scov.banner_rx              >= 50U);
    assert(scov.kexinit_rx             >= 50U);
    assert(scov.kex_ecdh_rx            >= 50U);
    assert(scov.kex_pq_rx              >= 11U);
    assert(scov.kex_classic_rx         >= 50U);
    assert(scov.service_req_rx         >= 50U);
    assert(scov.userauth_rx            >= 50U);
    assert(scov.channel_open_rx        >= 50U);
    assert(scov.channel_req_rx         >= 50U);
    assert(scov.channel_data_rx        >= 50U);
    assert(scov.window_adjust_rx       >= 50U);
    assert(scov.global_req_rx          >= 50U);
    assert(scov.rekey_rx               >= 50U);
    assert(scov.window_exceeded_rx     >= 50U);
    assert(scov.preauth_bad_svc_rx     >= 10U);
    assert(scov.preauth_rekey_rx       >= 20U);
    assert(scov.preauth_bad_userauth_rx >= 10U);
    assert(scov.enc_bad_pkt_len_rx     >= 40U);
    assert(scov.enc_bad_mac_rx         >= 50U);
    assert(scov.enc_bad_pad_rx         >= 16U);
    assert(scov.enc_timeout_rx         >= 3U);
    assert(heap_cur == 0U);

    signal(SIGABRT, SIG_DFL);
    signal(SIGALRM, SIG_DFL);
    free(work);
    ssh_crypto_zeroize(&host_kp, sizeof(host_kp));
    ssh_crypto_zeroize(&cli_kp, sizeof(cli_kp));

    printf("ALL DEEP ADVERSARIAL SSHv2 FUZZER TESTS PASSED (896 iterations, 21/21 server states covered, 0 crashes, 0 leaks)!\n");
    return 0;
}
