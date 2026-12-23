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
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

/* Deterministic xorshift64* PRNG */
static uint64_t g_rng_state = 0x4D41473453534832ULL; /* "MAG4SSH2" */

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
static void     io_sleep_ms(void *vctx, uint32_t ms) { (void)vctx; OS_Delay(ms); }

/* Lightweight dummy console bridge for post-auth channel fuzzing */
typedef struct {
    uint32_t gen;
    bool     active;
    uint32_t rx_bytes;
} fuzz_console_t;

static uint32_t fc_start(void *vctx, uint8_t mode, const char *cmd) {
    fuzz_console_t *fc = (fuzz_console_t *)vctx;
    (void)mode;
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
    (void)s;
    fuzz_console_t *fc = (fuzz_console_t *)vctx;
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

/* ================= Server Runner Thread ================= */

typedef struct {
    int                       fd;
    const ssh_server_config_t *cfg;
    ssh_session_work_t        *work;
    ssh_server_result_t        res;
} srv_run_t;

typedef struct {
    int             fd;
    fuzz_console_t  fc;
} combined_srv_ctx_t;

static uint32_t comb_start(void *v, uint8_t m, const char *c) { return fc_start(&((combined_srv_ctx_t *)v)->fc, m, c); }
static void     comb_end(void *v)                              { fc_end(&((combined_srv_ctx_t *)v)->fc); }
static uint32_t comb_rx(void *v, const uint8_t *s, uint32_t l) { return fc_rx_push(&((combined_srv_ctx_t *)v)->fc, s, l); }
static uint32_t comb_tx(void *v, uint8_t *d, uint32_t m)       { return fc_tx_pop(&((combined_srv_ctx_t *)v)->fc, d, m); }
static uint32_t comb_av(void *v)                               { return fc_tx_avail(&((combined_srv_ctx_t *)v)->fc); }
static bool     comb_dn(void *v, uint32_t g, int32_t *rc)      { return fc_is_done(&((combined_srv_ctx_t *)v)->fc, g, rc); }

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

    ssh_io_t io;
    memset(&io, 0, sizeof(io));
    io.ctx           = &ctx;
    io.read_some     = comb_read;
    io.write_all     = comb_write;
    io.get_time_ms   = io_time_ms;
    io.sleep_ms      = io_sleep_ms;
    io.session_start = comb_start;
    io.session_end   = comb_end;
    io.rx_push       = comb_rx;
    io.tx_pop        = comb_tx;
    io.tx_available  = comb_av;
    io.is_done       = comb_dn;

    sr->res = magenta_sshd_handle_connection(&io, sr->cfg, sr->work);
    shutdown(sr->fd, SHUT_RDWR);
    return NULL;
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
    for (uint32_t iter = 0U; iter < 180U; iter++) {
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
    for (uint32_t iter = 0U; iter < 120U; iter++) {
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
        close(fds[1]);
        close(fds[0]);
        assert_work_zeroized(work);
    }

    /* ---------- LEVEL 2B: Post-AUTH CHANNEL_OPEN / REQUEST / DATA / WINDOW / GLOBAL / REKEY ---------- */
    for (uint32_t iter = 0U; iter < 300U; iter++) {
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
        close(fds[1]);
        close(fds[0]);
        assert_work_zeroized(work);
    }

    ssh_host_cov_t scov;
    ssh_host_cov_get(&scov);
    size_t heap_cur = 0U, heap_peak = 0U;
    ssh_crypto_get_heap_stats(&heap_peak, &heap_cur);

    printf("[FUZZ] Server-Measured Coverage:\n"
           "       banner=%u kexinit=%u kex_ecdh=%u svc=%u auth=%u\n"
           "       ch_open=%u ch_req=%u ch_data=%u win_adj=%u\n"
           "       global_req=%u rekey=%u win_exceeded=%u\n",
           scov.banner_rx, scov.kexinit_rx, scov.kex_ecdh_rx, scov.service_req_rx, scov.userauth_rx,
           scov.channel_open_rx, scov.channel_req_rx, scov.channel_data_rx, scov.window_adjust_rx,
           scov.global_req_rx, scov.rekey_rx, scov.window_exceeded_rx);
    printf("[FUZZ] Mbed TLS static heap: peak=%zu B / 32768 B, current=%zu B\n", heap_peak, heap_cur);

    /* Mandatory SERVER-MEASURED coverage (>= 50 per parser category) & zero-leak assertions */
    assert(scov.banner_rx          >= 50U);
    assert(scov.kexinit_rx         >= 50U);
    assert(scov.kex_ecdh_rx        >= 50U);
    assert(scov.service_req_rx     >= 50U);
    assert(scov.userauth_rx        >= 50U);
    assert(scov.channel_open_rx    >= 50U);
    assert(scov.channel_req_rx     >= 50U);
    assert(scov.channel_data_rx    >= 50U);
    assert(scov.window_adjust_rx   >= 50U);
    assert(scov.global_req_rx      >= 50U);
    assert(scov.rekey_rx           >= 50U);
    assert(scov.window_exceeded_rx >= 50U);
    assert(heap_cur == 0U);

    free(work);
    ssh_crypto_zeroize(&host_kp, sizeof(host_kp));
    ssh_crypto_zeroize(&cli_kp, sizeof(cli_kp));

    printf("ALL 2-LEVEL SSHv2 FUZZER TESTS PASSED (600 iterations, 12/12 server states >= 50, 0 crashes, 0 leaks)!\n");
    return 0;
}
