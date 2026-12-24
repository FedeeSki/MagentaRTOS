#include "ssh_server.h"
#include <string.h>

#ifdef MAGENTA_HOST_TEST
static ssh_host_cov_t g_ssh_host_cov;
#define SSH_COV_INC(field) do { g_ssh_host_cov.field++; } while (0)
void ssh_host_cov_reset(void) { memset(&g_ssh_host_cov, 0, sizeof(g_ssh_host_cov)); }
void ssh_host_cov_get(ssh_host_cov_t *out) { if (out != NULL) *out = g_ssh_host_cov; }
#else
#define SSH_COV_INC(field) do { (void)0; } while (0)
#endif

/* SSHv2 Message Numbers (RFC 4250 - 4254) */
#define SSH_MSG_DISCONNECT                1U
#define SSH_MSG_IGNORE                    2U
#define SSH_MSG_UNIMPLEMENTED             3U
#define SSH_MSG_DEBUG                     4U
#define SSH_MSG_SERVICE_REQUEST           5U
#define SSH_MSG_SERVICE_ACCEPT            6U
#define SSH_MSG_KEXINIT                   20U
#define SSH_MSG_NEWKEYS                   21U
#define SSH_MSG_KEX_ECDH_INIT             30U
#define SSH_MSG_KEX_ECDH_REPLY            31U
#define SSH_MSG_USERAUTH_REQUEST          50U
#define SSH_MSG_USERAUTH_FAILURE          51U
#define SSH_MSG_USERAUTH_SUCCESS          52U
#define SSH_MSG_USERAUTH_PK_OK            60U
#define SSH_MSG_GLOBAL_REQUEST            80U
#define SSH_MSG_REQUEST_FAILURE           82U
#define SSH_MSG_CHANNEL_OPEN              90U
#define SSH_MSG_CHANNEL_OPEN_CONFIRMATION 91U
#define SSH_MSG_CHANNEL_OPEN_FAILURE      92U
#define SSH_MSG_CHANNEL_WINDOW_ADJUST     93U
#define SSH_MSG_CHANNEL_DATA              94U
#define SSH_MSG_CHANNEL_EOF               96U
#define SSH_MSG_CHANNEL_CLOSE             97U
#define SSH_MSG_CHANNEL_REQUEST           98U
#define SSH_MSG_CHANNEL_SUCCESS           99U
#define SSH_MSG_CHANNEL_FAILURE           100U

/* Disconnect reasons (RFC 4253 §11.1) */
#define SSH_DISCONNECT_PROTOCOL_ERROR     2U
#define SSH_DISCONNECT_KEY_EXCHANGE_FAIL  3U
#define SSH_DISCONNECT_MAC_ERROR          5U
#define SSH_DISCONNECT_BY_APPLICATION     11U
#define SSH_DISCONNECT_NO_MORE_AUTH       14U

/* Channel open failure reasons (RFC 4254 §5.1) */
#define SSH_OPEN_ADMINISTRATIVELY_PROHIB  1U
#define SSH_OPEN_UNKNOWN_CHANNEL_TYPE     3U

#define SSH_ALG_KEX_PQ          "mlkem768x25519-sha256"
#define SSH_ALG_KEX_CLASSIC     "curve25519-sha256"
#define SSH_ALG_KEX_SERVER_LIST "mlkem768x25519-sha256,curve25519-sha256"
#define SSH_ALG_HOSTKEY         "ecdsa-sha2-nistp256"
#define SSH_ALG_CIPHER          "aes128-ctr"
#define SSH_ALG_MAC             "hmac-sha2-256"
#define SSH_ALG_COMP            "none"

/* ================= Safe Buffer Reader / Writer ================= */

typedef struct {
    const uint8_t *buf;
    size_t         len;
    size_t         pos;
} ssh_rd_t;

typedef struct {
    uint8_t *buf;
    size_t   cap;
    size_t   pos;
    bool     err;
} ssh_wr_t;

static void rd_init(ssh_rd_t *r, const uint8_t *buf, size_t len) {
    r->buf = buf;
    r->len = len;
    r->pos = 0U;
}

static bool rd_u8(ssh_rd_t *r, uint8_t *out) {
    if (r->pos + 1U > r->len) return false;
    *out = r->buf[r->pos++];
    return true;
}

static bool rd_u32(ssh_rd_t *r, uint32_t *out) {
    if (r->pos + 4U > r->len) return false;
    *out = ssh_get_u32(r->buf + r->pos);
    r->pos += 4U;
    return true;
}

static bool rd_bytes(ssh_rd_t *r, const uint8_t **out, size_t n) {
    if (n > r->len - r->pos) return false;
    *out = r->buf + r->pos;
    r->pos += n;
    return true;
}

static bool rd_str(ssh_rd_t *r, const uint8_t **out, size_t *out_len) {
    uint32_t n = 0U;
    if (!rd_u32(r, &n)) return false;
    if (!rd_bytes(r, out, (size_t)n)) return false;
    *out_len = (size_t)n;
    return true;
}

static void wr_init(ssh_wr_t *w, uint8_t *buf, size_t cap) {
    w->buf = buf;
    w->cap = cap;
    w->pos = 0U;
    w->err = false;
}

static void wr_u8(ssh_wr_t *w, uint8_t v) {
    if (w->err || w->pos + 1U > w->cap) { w->err = true; return; }
    w->buf[w->pos++] = v;
}

static void wr_u32(ssh_wr_t *w, uint32_t v) {
    if (w->err || w->pos + 4U > w->cap) { w->err = true; return; }
    ssh_put_u32(w->buf + w->pos, v);
    w->pos += 4U;
}

static void wr_bytes(ssh_wr_t *w, const uint8_t *p, size_t n) {
    if (w->err || n > w->cap - w->pos) { w->err = true; return; }
    if (n > 0U) {
        memcpy(w->buf + w->pos, p, n);
        w->pos += n;
    }
}

static void wr_str(ssh_wr_t *w, const uint8_t *p, size_t n) {
    wr_u32(w, (uint32_t)n);
    wr_bytes(w, p, n);
}

static void wr_cstr(ssh_wr_t *w, const char *s) {
    wr_str(w, (const uint8_t *)s, strlen(s));
}

static bool str_eq_lit(const uint8_t *s, size_t len, const char *lit) {
    size_t llen = strlen(lit);
    return (len == llen) && (memcmp(s, lit, llen) == 0);
}

static bool ct_str_eq(const uint8_t *a, size_t a_len, const char *b) {
    size_t b_len = strlen(b);
    if (a_len != b_len) return false;
    return ssh_ct_memeq(a, (const uint8_t *)b, b_len);
}

/* Search for exact token in RFC 4251 comma-separated name-list */
static bool namelist_contains(const uint8_t *list, size_t list_len, const char *token) {
    size_t tlen = strlen(token);
    size_t i = 0U;
    while (i <= list_len) {
        size_t start = i;
        while (i < list_len && list[i] != ',') {
            i++;
        }
        size_t seg_len = i - start;
        if (seg_len == tlen && memcmp(list + start, token, tlen) == 0) {
            return true;
        }
        i++;
    }
    return false;
}

/* Check whether first token in comma-separated name-list equals token */
static bool namelist_first_is(const uint8_t *list, size_t list_len, const char *token) {
    size_t tlen = strlen(token);
    size_t i = 0U;
    while (i < list_len && list[i] != ',') {
        i++;
    }
    return (i == tlen) && (memcmp(list, token, tlen) == 0);
}

static bool namelist_first_eq(const uint8_t *a, size_t a_len, const uint8_t *b, size_t b_len) {
    size_t i = 0U, j = 0U;
    while (i < a_len && a[i] != ',') i++;
    while (j < b_len && b[j] != ',') j++;
    return (i > 0U) && (i == j) && (memcmp(a, b, i) == 0);
}

/*
 * RFC 4253 Section 7.1 KEX algorithm selection (symmetric for server and client):
 * Always iterates the CLIENT name-list in preference order and selects the first
 * algorithm that also appears in the SERVER name-list and is supported by MagentaRTOS.
 */
static bool select_kex_alg(const uint8_t *client_kex, size_t client_len,
                           const uint8_t *server_kex, size_t server_len,
                           uint8_t *out_alg) {
    if (client_kex == NULL || server_kex == NULL || out_alg == NULL) {
        return false;
    }
    size_t i = 0U;
    while (i <= client_len) {
        size_t start = i;
        while (i < client_len && client_kex[i] != ',') {
            i++;
        }
        size_t seg_len = i - start;
        if (str_eq_lit(client_kex + start, seg_len, SSH_ALG_KEX_PQ) &&
            namelist_contains(server_kex, server_len, SSH_ALG_KEX_PQ)) {
            *out_alg = OS_SSH_KEX_PQ_MLKEM768_X25519;
            return true;
        }
        if (str_eq_lit(client_kex + start, seg_len, SSH_ALG_KEX_CLASSIC) &&
            namelist_contains(server_kex, server_len, SSH_ALG_KEX_CLASSIC)) {
            *out_alg = OS_SSH_KEX_CLASSIC_X25519;
            return true;
        }
        i++;
    }
    *out_alg = OS_SSH_KEX_NONE;
    return false;
}

#ifdef MAGENTA_HOST_TEST
bool ssh_test_select_kex(const char *client_kex_list, const char *server_kex_list, uint8_t *out_alg) {
    if (client_kex_list == NULL || server_kex_list == NULL) return false;
    return select_kex_alg((const uint8_t *)client_kex_list, strlen(client_kex_list),
                          (const uint8_t *)server_kex_list, strlen(server_kex_list),
                          out_alg);
}
#endif

/* ================= Lossless RX Pending FIFO (in ssh_session_work_t) ================= */

static bool rx_pend_enqueue(ssh_session_work_t *w, const uint8_t *data, size_t len) {
    if (len > SSH_LOCAL_WINDOW_SIZE - w->rx_pend_len) {
        return false;
    }
    for (size_t i = 0U; i < len; i++) {
        w->rx_pend[w->rx_pend_head] = data[i];
        w->rx_pend_head = (w->rx_pend_head + 1U) % SSH_LOCAL_WINDOW_SIZE;
    }
    w->rx_pend_len += (uint32_t)len;
    return true;
}

/* Push as many pending bytes as possible to kernel channel-1 RX ring; returns bytes accepted */
static uint32_t rx_pend_flush(const ssh_io_t *io, ssh_session_work_t *w) {
    if (io->rx_push == NULL || w->rx_pend_len == 0U) {
        return 0U;
    }
    uint32_t total_pushed = 0U;
    while (w->rx_pend_len > 0U) {
        uint32_t contig = SSH_LOCAL_WINDOW_SIZE - w->rx_pend_tail;
        if (contig > w->rx_pend_len) {
            contig = w->rx_pend_len;
        }
        uint32_t pushed = io->rx_push(io->ctx, &w->rx_pend[w->rx_pend_tail], contig);
        if (pushed == 0U) {
            break;
        }
        w->rx_pend_tail = (w->rx_pend_tail + pushed) % SSH_LOCAL_WINDOW_SIZE;
        w->rx_pend_len -= pushed;
        total_pushed += pushed;
        if (pushed < contig) {
            break;
        }
    }
    return total_pushed;
}

/* ================= Low-Level Deadline I/O ================= */

static int32_t read_exact_deadline(const ssh_io_t *io, uint8_t *dst, size_t len,
                                   uint64_t deadline_ms, bool has_deadline,
                                   uint32_t poll_ms) {
    size_t got = 0U;
    while (got < len) {
        uint32_t tmo = poll_ms;
        if (has_deadline) {
            uint64_t now = io->get_time_ms(io->ctx);
            if (now >= deadline_ms) {
                return (got == 0U) ? 0 : -2;
            }
            uint64_t rem = deadline_ms - now;
            if (rem < (uint64_t)tmo) tmo = (uint32_t)rem;
        }
        int32_t r = io->read_some(io->ctx, dst + got, len - got, tmo);
        if (r < 0) return -1;
        if (r == 0) {
            if (!has_deadline && got == 0U) {
                return 0;
            }
            if (!has_deadline && got > 0U) {
                has_deadline = true;
                deadline_ms = io->get_time_ms(io->ctx) + 5000ULL;
            }
            continue;
        }
        got += (size_t)r;
    }
    return (int32_t)got;
}

/* ================= Banner Exchange (RFC 4253 §4.2) ================= */

static bool send_banner(const ssh_io_t *io, const char *banner) {
    char line[64];
    size_t blen = strlen(banner);
    if (blen + 2U > sizeof(line)) return false;
    memcpy(line, banner, blen);
    line[blen]     = '\r';
    line[blen + 1] = '\n';
    return io->write_all(io->ctx, (const uint8_t *)line, blen + 2U, 5000U);
}

static ssh_server_result_t recv_banner(const ssh_io_t *io, char out_banner[256],
                                       size_t *out_len, uint64_t deadline_ms) {
    for (unsigned lines = 0U; lines < 8U; lines++) {
        size_t pos = 0U;
        while (pos < 255U) {
            uint8_t ch = 0U;
            int32_t r = read_exact_deadline(io, &ch, 1U, deadline_ms, true, 50U);
            if (r == 0 || r == -2) return SSH_SRV_ERR_TIMEOUT;
            if (r < 0) return SSH_SRV_ERR_IO;

            if (ch == '\n') {
                if (pos > 0U && out_banner[pos - 1U] == '\r') {
                    pos--;
                }
                out_banner[pos] = '\0';
                if (pos >= 8U && memcmp(out_banner, "SSH-2.0-", 8U) == 0) {
                    *out_len = pos;
                    return SSH_SRV_OK;
                }
                if (pos >= 4U && memcmp(out_banner, "SSH-", 4U) == 0) {
                    return SSH_SRV_ERR_PROTO;
                }
                break;
            }
            out_banner[pos++] = (char)ch;
        }
        if (pos >= 255U) {
            return SSH_SRV_ERR_PROTO;
        }
    }
    return SSH_SRV_ERR_PROTO;
}

/* ================= Binary Packet Protocol (RFC 4253 §6) ================= */

static ssh_server_result_t ssh_pkt_send(const ssh_io_t *io, ssh_session_work_t *w,
                                        const uint8_t *payload, size_t payload_len) {
    if (payload_len == 0U || payload_len > SSH_MAX_PAYLOAD_SIZE) {
        return SSH_SRV_ERR_PROTO;
    }

    size_t block_size = w->enc_tx_active ? 16U : 8U;
    size_t rem = (4U + 1U + payload_len) % block_size;
    size_t pad_len = (rem == 0U) ? block_size : (block_size - rem);
    if (pad_len < 4U) {
        pad_len += block_size;
    }

    size_t pkt_len = 1U + payload_len + pad_len;
    if (pkt_len > SSH_MAX_PACKET_SIZE) {
        return SSH_SRV_ERR_PROTO;
    }

    size_t plain_total = 4U + pkt_len;
    if (w->bytes_tx + plain_total > SSH_MAX_SESSION_BYTES) {
        return SSH_SRV_ERR_LIMIT;
    }

    ssh_put_u32(w->tx_pkt, (uint32_t)pkt_len);
    w->tx_pkt[4] = (uint8_t)pad_len;
    memcpy(w->tx_pkt + 5U, payload, payload_len);
    if (!ssh_crypto_random(w->tx_pkt + 5U + payload_len, pad_len)) {
        return SSH_SRV_ERR_CRYPTO;
    }

    size_t wire_total = plain_total;
    if (w->enc_tx_active) {
        uint8_t seq_be[4];
        ssh_put_u32(seq_be, w->seq_tx);
        ssh_chunk_t mac_chunks[2] = {
            { seq_be, 4U },
            { w->tx_pkt, plain_total }
        };
        if (!ssh_crypto_hmac_sha256_chunks(w->mac_key_tx, SSH_HMAC_KEY_LEN,
                                           mac_chunks, 2U, w->tx_pkt + plain_total)) {
            return SSH_SRV_ERR_CRYPTO;
        }
        if (!ssh_aes_ctr_crypt(&w->aes_tx, w->tx_pkt, w->tx_pkt, plain_total)) {
            return SSH_SRV_ERR_CRYPTO;
        }
        wire_total += SSH_SHA256_LEN;
    }

    w->seq_tx++;
    w->bytes_tx += plain_total;
    if (!io->write_all(io->ctx, w->tx_pkt, wire_total, 5000U)) {
        return SSH_SRV_ERR_IO;
    }
    return SSH_SRV_OK;
}

static void ssh_send_disconnect(const ssh_io_t *io, ssh_session_work_t *w,
                                uint32_t reason, const char *desc) {
    uint8_t pl[128];
    ssh_wr_t wr;
    wr_init(&wr, pl, sizeof(pl));
    wr_u8(&wr, SSH_MSG_DISCONNECT);
    wr_u32(&wr, reason);
    wr_cstr(&wr, desc);
    wr_cstr(&wr, "");
    if (!wr.err) {
        (void)ssh_pkt_send(io, w, pl, wr.pos);
    }
}

static int ssh_pkt_recv(const ssh_io_t *io, ssh_session_work_t *w,
                        const uint8_t **out_payload, size_t *out_len,
                        uint64_t deadline_ms, bool has_deadline, uint32_t poll_ms) {
    size_t first_block = w->enc_rx_active ? 16U : 8U;
    int32_t r = read_exact_deadline(io, w->rx_pkt, first_block, deadline_ms, has_deadline, poll_ms);
    if (r == 0)  return 0;
    if (r == -2) return (int)SSH_SRV_ERR_TIMEOUT;
    if (r < 0)   return (int)SSH_SRV_ERR_IO;

    if (w->enc_rx_active) {
        if (!ssh_aes_ctr_crypt(&w->aes_rx, w->rx_pkt, w->rx_pkt, first_block)) {
            return (int)SSH_SRV_ERR_CRYPTO;
        }
    }

    uint32_t pkt_len = ssh_get_u32(w->rx_pkt);
    if (pkt_len < (first_block - 4U) || pkt_len > SSH_MAX_PACKET_SIZE) {
        if (w->enc_rx_active) { SSH_COV_INC(enc_bad_pkt_len_rx); }
        return (int)SSH_SRV_ERR_PROTO;
    }
    size_t plain_total = 4U + (size_t)pkt_len;
    if ((plain_total % first_block) != 0U) {
        if (w->enc_rx_active) { SSH_COV_INC(enc_bad_pkt_len_rx); }
        return (int)SSH_SRV_ERR_PROTO;
    }
    if (w->bytes_rx + plain_total > SSH_MAX_SESSION_BYTES) {
        return (int)SSH_SRV_ERR_LIMIT;
    }

    size_t rem_cipher = plain_total - first_block;
    size_t mac_len = w->enc_rx_active ? SSH_SHA256_LEN : 0U;
    size_t rem_wire = rem_cipher + mac_len;

    if (rem_wire > 0U) {
        uint64_t pkt_dl = has_deadline ? deadline_ms : (io->get_time_ms(io->ctx) + 5000ULL);
        int32_t r2 = read_exact_deadline(io, w->rx_pkt + first_block, rem_wire, pkt_dl, true, 50U);
        if (r2 == 0 || r2 == -2) {
            if (w->enc_rx_active) { SSH_COV_INC(enc_timeout_rx); }
            return (int)SSH_SRV_ERR_TIMEOUT;
        }
        if (r2 < 0) return (int)SSH_SRV_ERR_IO;
    }

    if (w->enc_rx_active) {
        if (rem_cipher > 0U) {
            if (!ssh_aes_ctr_crypt(&w->aes_rx, w->rx_pkt + first_block,
                                   w->rx_pkt + first_block, rem_cipher)) {
                return (int)SSH_SRV_ERR_CRYPTO;
            }
        }
        uint8_t seq_be[4];
        ssh_put_u32(seq_be, w->seq_rx);
        ssh_chunk_t mac_chunks[2] = {
            { seq_be, 4U },
            { w->rx_pkt, plain_total }
        };
        uint8_t expected_mac[SSH_SHA256_LEN];
        if (!ssh_crypto_hmac_sha256_chunks(w->mac_key_rx, SSH_HMAC_KEY_LEN,
                                           mac_chunks, 2U, expected_mac)) {
            return (int)SSH_SRV_ERR_CRYPTO;
        }
        bool mac_ok = ssh_ct_memeq(expected_mac, w->rx_pkt + plain_total, SSH_SHA256_LEN);
        ssh_crypto_zeroize(expected_mac, sizeof(expected_mac));
        if (!mac_ok) {
            SSH_COV_INC(enc_bad_mac_rx);
            return (int)SSH_SRV_ERR_CRYPTO;
        }
    }

    uint8_t pad_len = w->rx_pkt[4];
    if (pad_len < 4U || (uint32_t)pad_len >= pkt_len) {
        if (w->enc_rx_active) { SSH_COV_INC(enc_bad_pad_rx); }
        return (int)SSH_SRV_ERR_PROTO;
    }

    size_t payload_len = (size_t)pkt_len - 1U - (size_t)pad_len;
    if (payload_len == 0U) {
        if (w->enc_rx_active) { SSH_COV_INC(enc_bad_pad_rx); }
        return (int)SSH_SRV_ERR_PROTO;
    }

    w->seq_rx++;
    w->bytes_rx += plain_total;
    *out_payload = w->rx_pkt + 5U;
    *out_len = payload_len;
    return 1;
}

/* ================= KEX Helpers (RFC 4253 §7 + RFC 8731 + ML-KEM-768 Hybrid) ================= */

static bool build_kexinit(const char *kex_list, uint8_t *out, size_t out_cap, size_t *out_len) {
    ssh_wr_t wr;
    wr_init(&wr, out, out_cap);
    wr_u8(&wr, SSH_MSG_KEXINIT);
    uint8_t cookie[16];
    if (!ssh_crypto_random(cookie, sizeof(cookie))) return false;
    wr_bytes(&wr, cookie, sizeof(cookie));
    wr_cstr(&wr, kex_list);
    wr_cstr(&wr, SSH_ALG_HOSTKEY);
    wr_cstr(&wr, SSH_ALG_CIPHER);
    wr_cstr(&wr, SSH_ALG_CIPHER);
    wr_cstr(&wr, SSH_ALG_MAC);
    wr_cstr(&wr, SSH_ALG_MAC);
    wr_cstr(&wr, SSH_ALG_COMP);
    wr_cstr(&wr, SSH_ALG_COMP);
    wr_cstr(&wr, "");
    wr_cstr(&wr, "");
    wr_u8(&wr, 0U);
    wr_u32(&wr, 0U);
    if (wr.err) return false;
    *out_len = wr.pos;
    return true;
}

typedef struct {
    const uint8_t *kex;
    size_t         kex_len;
    const uint8_t *hostkey;
    size_t         hostkey_len;
    uint8_t        first_follows;
} kexinit_peer_t;

static bool parse_kexinit_lists(const uint8_t *pl, size_t len, kexinit_peer_t *out_peer) {
    ssh_rd_t rd;
    rd_init(&rd, pl, len);
    uint8_t msg = 0U;
    const uint8_t *cookie = NULL;
    if (!rd_u8(&rd, &msg) || msg != SSH_MSG_KEXINIT || !rd_bytes(&rd, &cookie, 16U)) {
        return false;
    }

    const uint8_t *lists[10];
    size_t list_lens[10];
    for (int i = 0; i < 10; i++) {
        if (!rd_str(&rd, &lists[i], &list_lens[i])) return false;
    }
    uint8_t first_follows = 0U;
    uint32_t reserved = 0U;
    if (!rd_u8(&rd, &first_follows) || !rd_u32(&rd, &reserved)) {
        return false;
    }

    if (!namelist_contains(lists[1], list_lens[1], SSH_ALG_HOSTKEY) ||
        !namelist_contains(lists[2], list_lens[2], SSH_ALG_CIPHER) ||
        !namelist_contains(lists[3], list_lens[3], SSH_ALG_CIPHER) ||
        !namelist_contains(lists[4], list_lens[4], SSH_ALG_MAC) ||
        !namelist_contains(lists[5], list_lens[5], SSH_ALG_MAC) ||
        !namelist_contains(lists[6], list_lens[6], SSH_ALG_COMP) ||
        !namelist_contains(lists[7], list_lens[7], SSH_ALG_COMP)) {
        return false;
    }

    out_peer->kex           = lists[0];
    out_peer->kex_len       = list_lens[0];
    out_peer->hostkey       = lists[1];
    out_peer->hostkey_len   = list_lens[1];
    out_peer->first_follows = first_follows;
    return true;
}

static bool compute_exchange_hash(const char *v_c, size_t v_c_len,
                                  const char *v_s, size_t v_s_len,
                                  const uint8_t *i_c, size_t i_c_len,
                                  const uint8_t *i_s, size_t i_s_len,
                                  const uint8_t *k_s, size_t k_s_len,
                                  const uint8_t *c_init, size_t c_init_len,
                                  const uint8_t *s_reply, size_t s_reply_len,
                                  const uint8_t *k_encoded, size_t k_encoded_len,
                                  uint8_t out_h[SSH_SHA256_LEN]) {
    uint8_t l_vc[4], l_vs[4], l_ic[4], l_is[4], l_ks[4], l_ci[4], l_sr[4];
    ssh_put_u32(l_vc, (uint32_t)v_c_len);
    ssh_put_u32(l_vs, (uint32_t)v_s_len);
    ssh_put_u32(l_ic, (uint32_t)i_c_len);
    ssh_put_u32(l_is, (uint32_t)i_s_len);
    ssh_put_u32(l_ks, (uint32_t)k_s_len);
    ssh_put_u32(l_ci, (uint32_t)c_init_len);
    ssh_put_u32(l_sr, (uint32_t)s_reply_len);

    ssh_chunk_t chunks[15] = {
        { l_vc, 4U }, { (const uint8_t *)v_c, v_c_len },
        { l_vs, 4U }, { (const uint8_t *)v_s, v_s_len },
        { l_ic, 4U }, { i_c, i_c_len },
        { l_is, 4U }, { i_s, i_s_len },
        { l_ks, 4U }, { k_s, k_s_len },
        { l_ci, 4U }, { c_init, c_init_len },
        { l_sr, 4U }, { s_reply, s_reply_len },
        { k_encoded, k_encoded_len }
    };
    return ssh_crypto_sha256_chunks(chunks, 15U, out_h);
}

static bool derive_key_rfc4253(const uint8_t *k_encoded, size_t k_encoded_len,
                               const uint8_t h[SSH_SHA256_LEN],
                               uint8_t letter,
                               const uint8_t session_id[SSH_SHA256_LEN],
                               uint8_t out32[SSH_SHA256_LEN]) {
    ssh_chunk_t chunks[4] = {
        { k_encoded, k_encoded_len },
        { h, SSH_SHA256_LEN },
        { &letter, 1U },
        { session_id, SSH_SHA256_LEN }
    };
    return ssh_crypto_sha256_chunks(chunks, 4U, out32);
}

static bool derive_all_session_keys(ssh_session_work_t *w, size_t k_encoded_len,
                                    const uint8_t exch_h[SSH_SHA256_LEN]) {
    bool ok = derive_key_rfc4253(w->k_encoded, k_encoded_len, exch_h, 'A', w->session_id, w->iv_c2s) &&
              derive_key_rfc4253(w->k_encoded, k_encoded_len, exch_h, 'B', w->session_id, w->iv_s2c) &&
              derive_key_rfc4253(w->k_encoded, k_encoded_len, exch_h, 'C', w->session_id, w->enc_c2s) &&
              derive_key_rfc4253(w->k_encoded, k_encoded_len, exch_h, 'D', w->session_id, w->enc_s2c) &&
              derive_key_rfc4253(w->k_encoded, k_encoded_len, exch_h, 'E', w->session_id, w->mac_c2s) &&
              derive_key_rfc4253(w->k_encoded, k_encoded_len, exch_h, 'F', w->session_id, w->mac_s2c);
    ssh_crypto_zeroize(w->k_encoded, sizeof(w->k_encoded));
    if (!ok) {
        ssh_crypto_zeroize(w->iv_c2s, sizeof(w->iv_c2s));
        ssh_crypto_zeroize(w->iv_s2c, sizeof(w->iv_s2c));
        ssh_crypto_zeroize(w->enc_c2s, sizeof(w->enc_c2s));
        ssh_crypto_zeroize(w->enc_s2c, sizeof(w->enc_s2c));
        ssh_crypto_zeroize(w->mac_c2s, sizeof(w->mac_c2s));
        ssh_crypto_zeroize(w->mac_s2c, sizeof(w->mac_s2c));
    }
    return ok;
}

static void zeroize_kex_scratch(ssh_session_work_t *w) {
    ssh_crypto_zeroize(&w->kex, sizeof(w->kex));
    ssh_crypto_zeroize(w->k_encoded, sizeof(w->k_encoded));
    ssh_crypto_zeroize(w->iv_c2s, sizeof(w->iv_c2s));
    ssh_crypto_zeroize(w->iv_s2c, sizeof(w->iv_s2c));
    ssh_crypto_zeroize(w->enc_c2s, sizeof(w->enc_c2s));
    ssh_crypto_zeroize(w->enc_s2c, sizeof(w->enc_s2c));
    ssh_crypto_zeroize(w->mac_c2s, sizeof(w->mac_c2s));
    ssh_crypto_zeroize(w->mac_s2c, sizeof(w->mac_s2c));
}

/* ================= Server Implementation ================= */

static bool send_channel_reply(const ssh_io_t *io, ssh_session_work_t *w,
                               uint32_t remote_ch, bool want_reply, bool ok) {
    if (!want_reply) return true;
    uint8_t pl[5];
    pl[0] = ok ? SSH_MSG_CHANNEL_SUCCESS : SSH_MSG_CHANNEL_FAILURE;
    ssh_put_u32(pl + 1U, remote_ch);
    return (ssh_pkt_send(io, w, pl, sizeof(pl)) == SSH_SRV_OK);
}

static bool send_window_adjust(const ssh_io_t *io, ssh_session_work_t *w,
                               uint32_t remote_ch, uint32_t bytes_to_add) {
    if (bytes_to_add == 0U) return true;
    uint8_t pl[9];
    pl[0] = SSH_MSG_CHANNEL_WINDOW_ADJUST;
    ssh_put_u32(pl + 1U, remote_ch);
    ssh_put_u32(pl + 5U, bytes_to_add);
    return (ssh_pkt_send(io, w, pl, sizeof(pl)) == SSH_SRV_OK);
}

static bool send_channel_data(const ssh_io_t *io, ssh_session_work_t *w,
                              uint32_t remote_ch, const uint8_t *data, size_t len) {
    if (len == 0U || len > SSH_LOCAL_MAX_PACKET) return false;
    w->tx_ch_pl[0] = SSH_MSG_CHANNEL_DATA;
    ssh_put_u32(w->tx_ch_pl + 1U, remote_ch);
    ssh_put_u32(w->tx_ch_pl + 5U, (uint32_t)len);
    memcpy(w->tx_ch_pl + 9U, data, len);
    return (ssh_pkt_send(io, w, w->tx_ch_pl, 9U + len) == SSH_SRV_OK);
}

static bool send_exit_status_and_close(const ssh_io_t *io, ssh_session_work_t *w,
                                       uint32_t remote_ch, int32_t exit_code) {
    uint8_t pl[32];
    ssh_wr_t wr;
    wr_init(&wr, pl, sizeof(pl));
    wr_u8(&wr, SSH_MSG_CHANNEL_REQUEST);
    wr_u32(&wr, remote_ch);
    wr_cstr(&wr, "exit-status");
    wr_u8(&wr, 0U);
    wr_u32(&wr, (uint32_t)exit_code);
    if (wr.err || ssh_pkt_send(io, w, pl, wr.pos) != SSH_SRV_OK) return false;

    uint8_t eof[5];
    eof[0] = SSH_MSG_CHANNEL_EOF;
    ssh_put_u32(eof + 1U, remote_ch);
    if (ssh_pkt_send(io, w, eof, sizeof(eof)) != SSH_SRV_OK) return false;

    uint8_t cls[5];
    cls[0] = SSH_MSG_CHANNEL_CLOSE;
    ssh_put_u32(cls + 1U, remote_ch);
    return (ssh_pkt_send(io, w, cls, sizeof(cls)) == SSH_SRV_OK);
}

/* Drain console TX ring to SSH peer respecting remote_window & remote_max_pkt (off task stack) */
static bool drain_tx_to_client(const ssh_io_t *io, ssh_session_work_t *w,
                               uint32_t remote_ch, uint32_t *remote_window,
                               uint32_t remote_max_pkt, uint64_t *last_activity_ms) {
    while (*remote_window > 0U) {
        uint32_t max_chunk = *remote_window;
        if (max_chunk > remote_max_pkt) max_chunk = remote_max_pkt;
        if (max_chunk > SSH_LOCAL_MAX_PACKET) max_chunk = SSH_LOCAL_MAX_PACKET;
        if (max_chunk == 0U) break;

        uint32_t n = io->tx_pop(io->ctx, w->tx_chunk, max_chunk);
        if (n == 0U) break;

        if (!send_channel_data(io, w, remote_ch, w->tx_chunk, n)) {
            return false;
        }
        *remote_window -= n;
        if (last_activity_ms != NULL) {
            *last_activity_ms = io->get_time_ms(io->ctx);
        }
    }
    return true;
}

static bool match_allowed_pubkey(const ssh_server_config_t *cfg,
                                 const uint8_t *blob, size_t blob_len) {
    if (cfg->authorized_pubkey_blob != NULL && cfg->authorized_pubkey_len > 0U &&
        blob_len == cfg->authorized_pubkey_len &&
        ssh_ct_memeq(blob, cfg->authorized_pubkey_blob, blob_len)) {
        return true;
    }
    if (cfg->peer_is_loopback &&
        cfg->loopback_pubkey_blob != NULL && cfg->loopback_pubkey_len > 0U &&
        blob_len == cfg->loopback_pubkey_len &&
        ssh_ct_memeq(blob, cfg->loopback_pubkey_blob, blob_len)) {
        return true;
    }
    return false;
}

ssh_server_result_t magenta_sshd_handle_connection(const ssh_io_t *io,
                                                   const ssh_server_config_t *cfg,
                                                   ssh_session_work_t *work) {
    if (io == NULL || cfg == NULL || cfg->host_key == NULL || cfg->username == NULL ||
        work == NULL) {
        return SSH_SRV_ERR_PROTO;
    }

    memset(work, 0, sizeof(*work));

    uint32_t login_ms   = (cfg->login_deadline_ms > 0U) ? cfg->login_deadline_ms : SSH_DEFAULT_LOGIN_MS;
    uint32_t idle_ms    = (cfg->idle_timeout_ms > 0U)   ? cfg->idle_timeout_ms   : SSH_DEFAULT_IDLE_MS;
    uint32_t max_auth   = (cfg->max_auth_attempts > 0U) ? cfg->max_auth_attempts : SSH_DEFAULT_MAX_AUTH;
    uint32_t backoff_ms = (cfg->auth_backoff_unit_ms > 0U) ? cfg->auth_backoff_unit_ms : SSH_DEFAULT_BACKOFF_UNIT_MS;

    uint64_t start_ms = io->get_time_ms(io->ctx);
    uint64_t login_deadline = start_ms + (uint64_t)login_ms;

    ssh_server_result_t res = SSH_SRV_OK;
    uint32_t session_gen = 0U;

    /* Never inherit the window size of a previous connection that sent pty-req but no shell */
    if (io->set_term_size != NULL) {
        io->set_term_size(io->ctx, 80U, 24U);
    }

    /* 1. Banner exchange */
    if (!send_banner(io, SSH_SERVER_BANNER)) {
        res = SSH_SRV_ERR_IO;
        goto cleanup;
    }
    SSH_COV_INC(banner_rx);
    res = recv_banner(io, work->v_c, &work->v_c_len, login_deadline);
    if (res != SSH_SRV_OK) {
        goto cleanup;
    }

    /* 2. KEXINIT exchange (RFC 4253 §7.1: prefer mlkem768x25519-sha256, fallback curve25519-sha256) */
#ifdef MAGENTA_HOST_TEST
    const char *srv_kex_list = cfg->disable_pq_kex ? SSH_ALG_KEX_CLASSIC : SSH_ALG_KEX_SERVER_LIST;
#else
    const char *srv_kex_list = SSH_ALG_KEX_SERVER_LIST;
#endif
    if (!build_kexinit(srv_kex_list, work->i_s, sizeof(work->i_s), &work->i_s_len)) {
        res = SSH_SRV_ERR_CRYPTO;
        goto cleanup;
    }
    res = ssh_pkt_send(io, work, work->i_s, work->i_s_len);
    if (res != SSH_SRV_OK) goto cleanup;

    const uint8_t *pl = NULL;
    size_t pl_len = 0U;
    bool drop_guessed = false;
    uint8_t kex_alg = OS_SSH_KEX_NONE;
    for (;;) {
        int pr = ssh_pkt_recv(io, work, &pl, &pl_len, login_deadline, true, 50U);
        if (pr <= 0) { res = (pr == 0) ? SSH_SRV_ERR_TIMEOUT : (ssh_server_result_t)pr; goto cleanup; }
        if (pl[0] == SSH_MSG_IGNORE || pl[0] == SSH_MSG_DEBUG) continue;
        if (pl[0] == SSH_MSG_DISCONNECT) { res = SSH_SRV_OK; goto cleanup; }
        if (pl[0] != SSH_MSG_KEXINIT || pl_len > sizeof(work->i_c)) {
            ssh_send_disconnect(io, work, SSH_DISCONNECT_PROTOCOL_ERROR, "Expected KEXINIT");
            res = SSH_SRV_ERR_PROTO;
            goto cleanup;
        }
        SSH_COV_INC(kexinit_rx);
        memcpy(work->i_c, pl, pl_len);
        work->i_c_len = pl_len;
        kexinit_peer_t peer_kex;
        if (!parse_kexinit_lists(work->i_c, work->i_c_len, &peer_kex) ||
            !select_kex_alg(peer_kex.kex, peer_kex.kex_len,
                            (const uint8_t *)srv_kex_list, strlen(srv_kex_list),
                            &kex_alg)) {
            ssh_send_disconnect(io, work, SSH_DISCONNECT_KEY_EXCHANGE_FAIL, "No common KEX");
            res = SSH_SRV_ERR_PROTO;
            goto cleanup;
        }
        bool guess_right = namelist_first_eq(peer_kex.kex, peer_kex.kex_len,
                                             (const uint8_t *)srv_kex_list, strlen(srv_kex_list)) &&
                           namelist_first_is(peer_kex.hostkey, peer_kex.hostkey_len, SSH_ALG_HOSTKEY);
        drop_guessed = (peer_kex.first_follows != 0U) && !guess_right;
        break;
    }

    if (drop_guessed) {
        int pr = ssh_pkt_recv(io, work, &pl, &pl_len, login_deadline, true, 50U);
        if (pr <= 0) { res = (pr == 0) ? SSH_SRV_ERR_TIMEOUT : (ssh_server_result_t)pr; goto cleanup; }
    }

    /* 3. KEX_INIT (30) -> KEX_REPLY (31) + NEWKEYS (mlkem768x25519-sha256 or curve25519-sha256) */
    const bool is_pq = (kex_alg == OS_SSH_KEX_PQ_MLKEM768_X25519);
    const size_t expected_c_init_len = is_pq ? SSH_PQ_C_INIT_LEN : SSH_X25519_KEY_LEN;
    const size_t s_reply_len         = is_pq ? SSH_PQ_S_REPLY_LEN : SSH_X25519_KEY_LEN;
    uint8_t *c_init_buf = work->kex.c_init_pkt + 5U;

    for (;;) {
        int pr = ssh_pkt_recv(io, work, &pl, &pl_len, login_deadline, true, 50U);
        if (pr <= 0) { res = (pr == 0) ? SSH_SRV_ERR_TIMEOUT : (ssh_server_result_t)pr; goto cleanup; }
        if (pl[0] == SSH_MSG_IGNORE || pl[0] == SSH_MSG_DEBUG) continue;
        if (pl[0] == SSH_MSG_DISCONNECT) { res = SSH_SRV_OK; goto cleanup; }
        if (pl[0] != SSH_MSG_KEX_ECDH_INIT) {
            ssh_send_disconnect(io, work, SSH_DISCONNECT_KEY_EXCHANGE_FAIL, "Expected KEX_ECDH_INIT");
            res = SSH_SRV_ERR_PROTO;
            goto cleanup;
        }
        SSH_COV_INC(kex_ecdh_rx);
        if (is_pq) { SSH_COV_INC(kex_pq_rx); } else { SSH_COV_INC(kex_classic_rx); }
        ssh_rd_t rd;
        rd_init(&rd, pl + 1U, pl_len - 1U);
        const uint8_t *ci_ptr = NULL;
        size_t ci_len = 0U;
        if (!rd_str(&rd, &ci_ptr, &ci_len) || ci_len != expected_c_init_len) {
            ssh_send_disconnect(io, work, SSH_DISCONNECT_KEY_EXCHANGE_FAIL, "Invalid Q_C");
            res = SSH_SRV_ERR_PROTO;
            goto cleanup;
        }
        memcpy(c_init_buf, ci_ptr, expected_c_init_len);
        break;
    }

    uint8_t exch_h[SSH_SHA256_LEN];
    uint8_t sig_blob[144];
    size_t sig_len = 0U;
    size_t k_encoded_len = 0U;

    if (is_pq) {
        /* FIPS 203 Section 7.2 modulus check + ML-KEM-768 Encaps + X25519 + K = string(SHA-256(K_PQ || K_CL)) */
        if (!mlkem768_ek_is_valid(c_init_buf)) {
            ssh_send_disconnect(io, work, SSH_DISCONNECT_KEY_EXCHANGE_FAIL, "Invalid ML-KEM ek");
            res = SSH_SRV_ERR_PROTO;
            goto cleanup;
        }
        bool pq_ok = mlkem768_encaps(&work->kex.mlkem, c_init_buf, ssh_crypto_random,
                                     work->kex.s_reply, work->kex.k_pq) &&
                     ssh_crypto_x25519_gen_keypair(work->kex.s_priv, work->kex.s_reply + MLKEM768_CT_BYTES) &&
                     ssh_crypto_x25519_shared(work->kex.s_priv, c_init_buf + MLKEM768_EK_BYTES, work->kex.k_cl);
        ssh_crypto_zeroize(work->kex.s_priv, sizeof(work->kex.s_priv));
        if (!pq_ok) {
            ssh_send_disconnect(io, work, SSH_DISCONNECT_KEY_EXCHANGE_FAIL, "Hybrid KEX failed");
            res = SSH_SRV_ERR_CRYPTO;
            goto cleanup;
        }
        ssh_chunk_t k_parts[2] = {
            { work->kex.k_pq, MLKEM768_SS_BYTES },
            { work->kex.k_cl, SSH_X25519_KEY_LEN }
        };
        bool hash_ok = ssh_crypto_sha256_chunks(k_parts, 2U, work->kex.k_comb);
        ssh_crypto_zeroize(work->kex.k_pq, sizeof(work->kex.k_pq));
        ssh_crypto_zeroize(work->kex.k_cl, sizeof(work->kex.k_cl));
        if (!hash_ok) {
            ssh_send_disconnect(io, work, SSH_DISCONNECT_KEY_EXCHANGE_FAIL, "Hybrid KEX hash failed");
            res = SSH_SRV_ERR_CRYPTO;
            goto cleanup;
        }
        /* draft-ietf-sshm-mlkem-hybrid-kex §3.3: K is encoded as SSH string (NOT mpint!) */
        k_encoded_len = ssh_encode_string(work->kex.k_comb, SSH_SHA256_LEN,
                                          work->k_encoded, sizeof(work->k_encoded));
        ssh_crypto_zeroize(work->kex.k_comb, sizeof(work->kex.k_comb));
    } else {
        bool kex_ok = ssh_crypto_x25519_gen_keypair(work->kex.s_priv, work->kex.s_reply) &&
                      ssh_crypto_x25519_shared(work->kex.s_priv, c_init_buf, work->kex.k_cl);
        ssh_crypto_zeroize(work->kex.s_priv, sizeof(work->kex.s_priv));
        if (!kex_ok) {
            ssh_crypto_zeroize(work->kex.k_cl, sizeof(work->kex.k_cl));
            ssh_send_disconnect(io, work, SSH_DISCONNECT_KEY_EXCHANGE_FAIL, "X25519 failed");
            res = SSH_SRV_ERR_CRYPTO;
            goto cleanup;
        }
        k_encoded_len = ssh_encode_mpint(work->kex.k_cl, SSH_X25519_KEY_LEN,
                                         work->k_encoded, sizeof(work->k_encoded));
        ssh_crypto_zeroize(work->kex.k_cl, sizeof(work->kex.k_cl));
    }

    if (k_encoded_len == 0U ||
        !compute_exchange_hash(work->v_c, work->v_c_len,
                               SSH_SERVER_BANNER, strlen(SSH_SERVER_BANNER),
                               work->i_c, work->i_c_len,
                               work->i_s, work->i_s_len,
                               cfg->host_key->ssh_blob, cfg->host_key->ssh_blob_len,
                               c_init_buf, expected_c_init_len,
                               work->kex.s_reply, s_reply_len,
                               work->k_encoded, k_encoded_len, exch_h) ||
        !ssh_crypto_p256_sign_ssh(cfg->host_key, exch_h, SSH_SHA256_LEN,
                                  sig_blob, sizeof(sig_blob), &sig_len)) {
        ssh_send_disconnect(io, work, SSH_DISCONNECT_KEY_EXCHANGE_FAIL, "Host sign failed");
        res = SSH_SRV_ERR_CRYPTO;
        goto cleanup;
    }

    memcpy(work->session_id, exch_h, SSH_SHA256_LEN);

    /* Send SSH_MSG_KEX_ECDH_REPLY / SSH_MSG_KEX_HYBRID_REPLY (built in work->kex.role.reply_buf) */
    ssh_wr_t wr;
    wr_init(&wr, work->kex.role.reply_buf, sizeof(work->kex.role.reply_buf));
    wr_u8(&wr, SSH_MSG_KEX_ECDH_REPLY);
    wr_str(&wr, cfg->host_key->ssh_blob, cfg->host_key->ssh_blob_len);
    wr_str(&wr, work->kex.s_reply, s_reply_len);
    wr_str(&wr, sig_blob, sig_len);
    if (wr.err) {
        res = SSH_SRV_ERR_PROTO;
        goto cleanup;
    }
    res = ssh_pkt_send(io, work, work->kex.role.reply_buf, wr.pos);
    if (res != SSH_SRV_OK) goto cleanup;

    /* Send SSH_MSG_NEWKEYS and derive all 6 keys inside work (zeroized on every exit path) */
    uint8_t nk_msg = SSH_MSG_NEWKEYS;
    res = ssh_pkt_send(io, work, &nk_msg, 1U);
    if (res != SSH_SRV_OK) goto cleanup;

    if (!derive_all_session_keys(work, k_encoded_len, exch_h)) {
        res = SSH_SRV_ERR_CRYPTO;
        goto cleanup;
    }

    /* Activate TX encryption immediately after sending server NEWKEYS */
    ssh_aes_ctr_init(&work->aes_tx, work->enc_s2c, work->iv_s2c);
    memcpy(work->mac_key_tx, work->mac_s2c, SSH_HMAC_KEY_LEN);
    work->enc_tx_active = true;

    /* Wait for client SSH_MSG_NEWKEYS */
    for (;;) {
        int pr = ssh_pkt_recv(io, work, &pl, &pl_len, login_deadline, true, 50U);
        if (pr <= 0) {
            res = (pr == 0) ? SSH_SRV_ERR_TIMEOUT : (ssh_server_result_t)pr;
            goto cleanup;
        }
        if (pl[0] == SSH_MSG_IGNORE || pl[0] == SSH_MSG_DEBUG) continue;
        if (pl[0] == SSH_MSG_DISCONNECT) { res = SSH_SRV_OK; goto cleanup; }
        if (pl[0] != SSH_MSG_NEWKEYS) {
            ssh_send_disconnect(io, work, SSH_DISCONNECT_PROTOCOL_ERROR, "Expected NEWKEYS");
            res = SSH_SRV_ERR_PROTO;
            goto cleanup;
        }
        break;
    }

    /* Activate RX decryption immediately after receiving client NEWKEYS */
    ssh_aes_ctr_init(&work->aes_rx, work->enc_c2s, work->iv_c2s);
    memcpy(work->mac_key_rx, work->mac_c2s, SSH_HMAC_KEY_LEN);
    work->enc_rx_active  = true;
    work->kex_done       = true;
    work->negotiated_kex = kex_alg;
    zeroize_kex_scratch(work);
    if (io->on_kex_event != NULL) {
        io->on_kex_event(io->ctx, kex_alg);
    }

    /* 4. Service Request ("ssh-userauth") */
    for (;;) {
        int pr = ssh_pkt_recv(io, work, &pl, &pl_len, login_deadline, true, 50U);
        if (pr <= 0) { res = (pr == 0) ? SSH_SRV_ERR_TIMEOUT : (ssh_server_result_t)pr; goto cleanup; }
        if (pl[0] == SSH_MSG_IGNORE || pl[0] == SSH_MSG_DEBUG) continue;
        if (pl[0] == SSH_MSG_DISCONNECT) { res = SSH_SRV_OK; goto cleanup; }
        if (pl[0] == SSH_MSG_KEXINIT) {
            SSH_COV_INC(rekey_rx);
            SSH_COV_INC(preauth_rekey_rx);
            ssh_send_disconnect(io, work, SSH_DISCONNECT_KEY_EXCHANGE_FAIL, "Rekey unsupported");
            res = SSH_SRV_ERR_PROTO;
            goto cleanup;
        }
        if (pl[0] != SSH_MSG_SERVICE_REQUEST) {
            SSH_COV_INC(preauth_bad_svc_rx);
            ssh_send_disconnect(io, work, SSH_DISCONNECT_PROTOCOL_ERROR, "Expected SERVICE_REQUEST");
            res = SSH_SRV_ERR_PROTO;
            goto cleanup;
        }
        SSH_COV_INC(service_req_rx);
        ssh_rd_t rd;
        rd_init(&rd, pl + 1U, pl_len - 1U);
        const uint8_t *svc = NULL;
        size_t svc_len = 0U;
        if (!rd_str(&rd, &svc, &svc_len) || !str_eq_lit(svc, svc_len, "ssh-userauth")) {
            ssh_send_disconnect(io, work, SSH_DISCONNECT_PROTOCOL_ERROR, "Unsupported service");
            res = SSH_SRV_ERR_PROTO;
            goto cleanup;
        }
        uint8_t acc[32];
        wr_init(&wr, acc, sizeof(acc));
        wr_u8(&wr, SSH_MSG_SERVICE_ACCEPT);
        wr_cstr(&wr, "ssh-userauth");
        res = ssh_pkt_send(io, work, acc, wr.pos);
        if (res != SSH_SRV_OK) goto cleanup;
        break;
    }

    /* 5. User Authentication (RFC 4252: publickey + optional password) */
    bool authed = false;
    uint32_t auth_attempts = 0U;
    uint32_t probe_attempts = 0U;
    const bool pw_enabled = cfg->allow_password && cfg->password != NULL && cfg->password[0] != '\0';
    const char *auth_methods = pw_enabled ? "publickey,password" : "publickey";

    while (!authed) {
        int pr = ssh_pkt_recv(io, work, &pl, &pl_len, login_deadline, true, 50U);
        if (pr <= 0) { res = (pr == 0) ? SSH_SRV_ERR_TIMEOUT : (ssh_server_result_t)pr; goto cleanup; }
        if (pl[0] == SSH_MSG_IGNORE || pl[0] == SSH_MSG_DEBUG) continue;
        if (pl[0] == SSH_MSG_DISCONNECT) { res = SSH_SRV_OK; goto cleanup; }
        if (pl[0] == SSH_MSG_KEXINIT) {
            SSH_COV_INC(rekey_rx);
            SSH_COV_INC(preauth_rekey_rx);
            ssh_send_disconnect(io, work, SSH_DISCONNECT_KEY_EXCHANGE_FAIL, "Rekey unsupported");
            res = SSH_SRV_ERR_PROTO;
            goto cleanup;
        }
        if (pl[0] != SSH_MSG_USERAUTH_REQUEST) {
            SSH_COV_INC(preauth_bad_userauth_rx);
            ssh_send_disconnect(io, work, SSH_DISCONNECT_PROTOCOL_ERROR, "Expected USERAUTH_REQUEST");
            res = SSH_SRV_ERR_PROTO;
            goto cleanup;
        }
        SSH_COV_INC(userauth_rx);

        ssh_rd_t rd;
        rd_init(&rd, pl + 1U, pl_len - 1U);
        const uint8_t *user = NULL, *svc = NULL, *method = NULL;
        size_t user_len = 0U, svc_len = 0U, method_len = 0U;
        if (!rd_str(&rd, &user, &user_len) ||
            !rd_str(&rd, &svc, &svc_len) ||
            !rd_str(&rd, &method, &method_len) ||
            !str_eq_lit(svc, svc_len, "ssh-connection")) {
            ssh_send_disconnect(io, work, SSH_DISCONNECT_PROTOCOL_ERROR, "Bad USERAUTH");
            res = SSH_SRV_ERR_PROTO;
            goto cleanup;
        }

        bool user_ok = ct_str_eq(user, user_len, cfg->username);
        bool count_failure = true;

        if (str_eq_lit(method, method_len, "none")) {
            count_failure = false;
        } else if (str_eq_lit(method, method_len, "publickey")) {
            uint8_t has_sig = 0U;
            const uint8_t *alg = NULL, *pk_blob = NULL;
            size_t alg_len = 0U, pk_len = 0U;
            if (rd_u8(&rd, &has_sig) &&
                rd_str(&rd, &alg, &alg_len) &&
                rd_str(&rd, &pk_blob, &pk_len)) {

                bool key_ok = user_ok &&
                              str_eq_lit(alg, alg_len, SSH_ALG_HOSTKEY) &&
                              match_allowed_pubkey(cfg, pk_blob, pk_len);

                if (has_sig == 0U) {
                    count_failure = false;
                    probe_attempts++;
                    if (probe_attempts > 16U) {
                        ssh_send_disconnect(io, work, SSH_DISCONNECT_NO_MORE_AUTH, "Too many probes");
                        res = SSH_SRV_ERR_AUTH;
                        goto cleanup;
                    }
                    if (key_ok) {
                        uint8_t pkok[256];
                        wr_init(&wr, pkok, sizeof(pkok));
                        wr_u8(&wr, SSH_MSG_USERAUTH_PK_OK);
                        wr_str(&wr, alg, alg_len);
                        wr_str(&wr, pk_blob, pk_len);
                        if (!wr.err) {
                            res = ssh_pkt_send(io, work, pkok, wr.pos);
                            if (res != SSH_SRV_OK) goto cleanup;
                            continue;
                        }
                    }
                } else {
                    const uint8_t *sig = NULL;
                    size_t sig_l = 0U;
                    if (key_ok && rd_str(&rd, &sig, &sig_l)) {
                        uint8_t signed_buf[512];
                        wr_init(&wr, signed_buf, sizeof(signed_buf));
                        wr_str(&wr, work->session_id, SSH_SHA256_LEN);
                        wr_u8(&wr, SSH_MSG_USERAUTH_REQUEST);
                        wr_str(&wr, user, user_len);
                        wr_str(&wr, svc, svc_len);
                        wr_cstr(&wr, "publickey");
                        wr_u8(&wr, 1U);
                        wr_str(&wr, alg, alg_len);
                        wr_str(&wr, pk_blob, pk_len);
                        if (!wr.err &&
                            ssh_crypto_p256_verify_ssh(pk_blob, pk_len,
                                                       signed_buf, wr.pos, sig, sig_l)) {
                            authed = true;
                        }
                    }
                }
            }
        } else if (pw_enabled && str_eq_lit(method, method_len, "password")) {
            uint8_t change_pw = 0U;
            const uint8_t *pw = NULL;
            size_t pw_len = 0U;
            if (rd_u8(&rd, &change_pw) && change_pw == 0U && rd_str(&rd, &pw, &pw_len)) {
                if (user_ok && ct_str_eq(pw, pw_len, cfg->password)) {
                    authed = true;
                }
            }
        }

        if (authed) {
            if (cfg->consec_auth_fails != NULL) {
                *cfg->consec_auth_fails = 0U;
            }
            if (io->on_auth_event != NULL) {
                io->on_auth_event(io->ctx, true);
            }
            uint8_t ok_msg = SSH_MSG_USERAUTH_SUCCESS;
            res = ssh_pkt_send(io, work, &ok_msg, 1U);
            if (res != SSH_SRV_OK) goto cleanup;
            break;
        }

        if (count_failure) {
            auth_attempts++;
            uint32_t fails = auth_attempts;
            if (cfg->consec_auth_fails != NULL) {
                (*cfg->consec_auth_fails)++;
                fails = *cfg->consec_auth_fails;
            }
            if (io->on_auth_event != NULL) {
                io->on_auth_event(io->ctx, false);
            }

            uint32_t delay = fails * backoff_ms;
            if (delay > SSH_MAX_BACKOFF_MS) delay = SSH_MAX_BACKOFF_MS;
            uint64_t now = io->get_time_ms(io->ctx);
            if (now >= login_deadline) {
                res = SSH_SRV_ERR_TIMEOUT;
                goto cleanup;
            }
            if (now + delay > login_deadline) {
                delay = (uint32_t)(login_deadline - now);
            }
            if (delay > 0U && io->sleep_ms != NULL) {
                io->sleep_ms(io->ctx, delay);
            }
            if (auth_attempts >= max_auth) {
                ssh_send_disconnect(io, work, SSH_DISCONNECT_NO_MORE_AUTH, "Too many auth failures");
                res = SSH_SRV_ERR_AUTH;
                goto cleanup;
            }
        }

        uint8_t fail[64];
        wr_init(&wr, fail, sizeof(fail));
        wr_u8(&wr, SSH_MSG_USERAUTH_FAILURE);
        wr_cstr(&wr, auth_methods);
        wr_u8(&wr, 0U);
        res = ssh_pkt_send(io, work, fail, wr.pos);
        if (res != SSH_SRV_OK) goto cleanup;
    }

    /* 6. Connection Protocol (RFC 4254: 1 session channel -> User-Mode Task_SshShell) */
    bool     ch_open = false;
    bool     shell_started = false;
    bool     shell_done = false;
    int32_t  shell_exit_code = 0;
    bool     server_closed = false;
    bool     client_eof_pending = false;
    bool     eof_byte_queued = false;
    uint8_t  session_mode = OS_SSH_MODE_NONE;
    uint32_t remote_ch = 0U;
    uint32_t remote_window = 0U;
    uint32_t remote_max_pkt = SSH_LOCAL_MAX_PACKET;
    uint32_t local_window = SSH_LOCAL_WINDOW_SIZE;
    uint64_t last_activity_ms = io->get_time_ms(io->ctx);
    uint64_t done_drain_deadline = 0ULL;
    uint64_t close_wait_deadline = 0ULL;

    for (;;) {
        uint64_t now = io->get_time_ms(io->ctx);
        if (server_closed && now >= close_wait_deadline) {
            break;
        }
        if (!server_closed && (now - last_activity_ms) >= (uint64_t)idle_ms) {
            ssh_send_disconnect(io, work, SSH_DISCONNECT_BY_APPLICATION, "Idle timeout");
            res = SSH_SRV_ERR_TIMEOUT;
            goto cleanup;
        }

        /* Step A: Flush pending RX bytes to kernel channel-1 ring & replenish window accurately */
        if (ch_open && shell_started && !server_closed) {
            if (session_mode == OS_SSH_MODE_SHELL) {
                uint32_t pushed = rx_pend_flush(io, work);
                if (pushed > 0U) {
                    /* Only credit window for real client bytes (never for synthetic 0x04 EOF byte) */
                    uint32_t credit = pushed;
                    if (eof_byte_queued && work->rx_pend_len == 0U && credit > 0U) {
                        credit--;
                    }
                    if (credit > 0U) {
                        local_window += credit;
                        if (!send_window_adjust(io, work, remote_ch, credit)) {
                            res = SSH_SRV_ERR_IO;
                            goto cleanup;
                        }
                    }
                    last_activity_ms = io->get_time_ms(io->ctx);
                }

                /* After all real RX bytes have been delivered, inject 0x04 so shell exits cleanly */
                if (client_eof_pending && !eof_byte_queued && work->rx_pend_len == 0U) {
                    uint8_t eof_ch = 0x04U;
                    if (rx_pend_enqueue(work, &eof_ch, 1U)) {
                        eof_byte_queued = true;
                        (void)rx_pend_flush(io, work);
                    }
                }
            } else if (session_mode == OS_SSH_MODE_EXEC && work->rx_pend_len > 0U) {
                /* EXEC mode does not read stdin: discard buffered pre-exec bytes and credit window */
                uint32_t disc = work->rx_pend_len;
                work->rx_pend_head = work->rx_pend_tail = work->rx_pend_len = 0U;
                local_window += disc;
                if (!send_window_adjust(io, work, remote_ch, disc)) {
                    res = SSH_SRV_ERR_IO;
                    goto cleanup;
                }
            }

            /* Step B: Drain shell TX output to client respecting remote_window */
            if (!drain_tx_to_client(io, work, remote_ch, &remote_window,
                                    remote_max_pkt, &last_activity_ms)) {
                res = SSH_SRV_ERR_IO;
                goto cleanup;
            }

            /* Step C: Poll shell DONE and only send exit-status/EOF/CLOSE once TX ring is EMPTY */
            if (!shell_done && io->is_done != NULL &&
                io->is_done(io->ctx, session_gen, &shell_exit_code)) {
                shell_done = true;
                done_drain_deadline = io->get_time_ms(io->ctx) + (uint64_t)SSH_DONE_DRAIN_TIMEOUT_MS;
            }
            if (shell_done) {
                /* Re-drain in case more bytes arrived right before DONE */
                if (!drain_tx_to_client(io, work, remote_ch, &remote_window,
                                        remote_max_pkt, &last_activity_ms)) {
                    res = SSH_SRV_ERR_IO;
                    goto cleanup;
                }
                uint32_t tx_rem = (io->tx_available != NULL) ? io->tx_available(io->ctx) : 0U;
                if (tx_rem == 0U || io->get_time_ms(io->ctx) >= done_drain_deadline) {
                    if (!send_exit_status_and_close(io, work, remote_ch, shell_exit_code)) {
                        res = SSH_SRV_ERR_IO;
                        goto cleanup;
                    }
                    server_closed = true;
                    close_wait_deadline = io->get_time_ms(io->ctx) + 500ULL;
                }
            }
        }

        /* Poll incoming packet (shorter 5 ms slice if rx_pend has data waiting for shell) */
        uint32_t poll_slice = (work->rx_pend_len > 0U || shell_done) ? 5U : 20U;
        int pr = ssh_pkt_recv(io, work, &pl, &pl_len, 0ULL, false, poll_slice);
        if (pr == 0) {
            continue;
        }
        if (pr < 0) {
            res = server_closed ? SSH_SRV_OK : (ssh_server_result_t)pr;
            goto cleanup;
        }

        last_activity_ms = io->get_time_ms(io->ctx);
        uint8_t msg = pl[0];

        if (msg == SSH_MSG_IGNORE || msg == SSH_MSG_DEBUG) {
            continue;
        }
        if (msg == SSH_MSG_DISCONNECT) {
            res = SSH_SRV_OK;
            goto cleanup;
        }
        if (msg == SSH_MSG_KEXINIT) {
            SSH_COV_INC(rekey_rx);
            ssh_send_disconnect(io, work, SSH_DISCONNECT_KEY_EXCHANGE_FAIL, "Rekey unsupported");
            res = SSH_SRV_ERR_PROTO;
            goto cleanup;
        }
        if (msg == SSH_MSG_GLOBAL_REQUEST) {
            SSH_COV_INC(global_req_rx);
            ssh_rd_t rd;
            rd_init(&rd, pl + 1U, pl_len - 1U);
            const uint8_t *rname = NULL;
            size_t rname_len = 0U;
            uint8_t want_reply = 0U;
            if (rd_str(&rd, &rname, &rname_len) && rd_u8(&rd, &want_reply) && want_reply != 0U) {
                uint8_t rf = SSH_MSG_REQUEST_FAILURE;
                if (ssh_pkt_send(io, work, &rf, 1U) != SSH_SRV_OK) {
                    res = SSH_SRV_ERR_IO;
                    goto cleanup;
                }
            }
            continue;
        }

        if (msg == SSH_MSG_CHANNEL_OPEN) {
            SSH_COV_INC(channel_open_rx);
            ssh_rd_t rd;
            rd_init(&rd, pl + 1U, pl_len - 1U);
            const uint8_t *ctype = NULL;
            size_t ctype_len = 0U;
            uint32_t sender_ch = 0U, init_win = 0U, max_pkt = 0U;
            if (!rd_str(&rd, &ctype, &ctype_len) ||
                !rd_u32(&rd, &sender_ch) ||
                !rd_u32(&rd, &init_win) ||
                !rd_u32(&rd, &max_pkt)) {
                res = SSH_SRV_ERR_PROTO;
                goto cleanup;
            }
            if (!ch_open && str_eq_lit(ctype, ctype_len, "session")) {
                ch_open = true;
                remote_ch = sender_ch;
                remote_window = init_win;
                remote_max_pkt = (max_pkt > 0U && max_pkt < SSH_LOCAL_MAX_PACKET)
                                 ? max_pkt : SSH_LOCAL_MAX_PACKET;
                local_window = SSH_LOCAL_WINDOW_SIZE;
                uint8_t conf[17];
                conf[0] = SSH_MSG_CHANNEL_OPEN_CONFIRMATION;
                ssh_put_u32(conf + 1U, remote_ch);
                ssh_put_u32(conf + 5U, 0U);
                ssh_put_u32(conf + 9U, SSH_LOCAL_WINDOW_SIZE);
                ssh_put_u32(conf + 13U, SSH_LOCAL_MAX_PACKET);
                res = ssh_pkt_send(io, work, conf, sizeof(conf));
                if (res != SSH_SRV_OK) goto cleanup;
            } else {
                uint8_t fail[64];
                wr_init(&wr, fail, sizeof(fail));
                wr_u8(&wr, SSH_MSG_CHANNEL_OPEN_FAILURE);
                wr_u32(&wr, sender_ch);
                wr_u32(&wr, ch_open ? SSH_OPEN_ADMINISTRATIVELY_PROHIB
                                    : SSH_OPEN_UNKNOWN_CHANNEL_TYPE);
                wr_cstr(&wr, ch_open ? "Single channel only" : "Unsupported channel");
                wr_cstr(&wr, "");
                res = ssh_pkt_send(io, work, fail, wr.pos);
                if (res != SSH_SRV_OK) goto cleanup;
            }
            continue;
        }

        if (msg == SSH_MSG_CHANNEL_REQUEST && ch_open) {
            SSH_COV_INC(channel_req_rx);
            ssh_rd_t rd;
            rd_init(&rd, pl + 1U, pl_len - 1U);
            uint32_t recip = 0U;
            const uint8_t *rtype = NULL;
            size_t rtype_len = 0U;
            uint8_t want_reply = 0U;
            if (!rd_u32(&rd, &recip) || !rd_str(&rd, &rtype, &rtype_len) || !rd_u8(&rd, &want_reply)) {
                res = SSH_SRV_ERR_PROTO;
                goto cleanup;
            }

            bool ok = false;
            if (recip == 0U) {
                if (str_eq_lit(rtype, rtype_len, "pty-req")) {
                    const uint8_t *term_s = NULL;
                    size_t term_len = 0U;
                    uint32_t t_cols = 0U, t_rows = 0U;
                    if (io->set_term_size != NULL &&
                        rd_str(&rd, &term_s, &term_len) &&
                        rd_u32(&rd, &t_cols) && rd_u32(&rd, &t_rows) &&
                        t_cols > 0U && t_rows > 0U) {
                        uint16_t cc = (t_cols < 40U) ? 40U : ((t_cols > 200U) ? 200U : (uint16_t)t_cols);
                        uint16_t rr = (t_rows < 10U) ? 10U : ((t_rows > 60U) ? 60U : (uint16_t)t_rows);
                        io->set_term_size(io->ctx, cc, rr);
                    }
                    ok = true;
                } else if (str_eq_lit(rtype, rtype_len, "window-change")) {
                    uint32_t t_cols = 0U, t_rows = 0U;
                    if (io->set_term_size != NULL &&
                        rd_u32(&rd, &t_cols) && rd_u32(&rd, &t_rows) &&
                        t_cols > 0U && t_rows > 0U) {
                        uint16_t cc = (t_cols < 40U) ? 40U : ((t_cols > 200U) ? 200U : (uint16_t)t_cols);
                        uint16_t rr = (t_rows < 10U) ? 10U : ((t_rows > 60U) ? 60U : (uint16_t)t_rows);
                        io->set_term_size(io->ctx, cc, rr);
                    }
                    ok = true;
                } else if (str_eq_lit(rtype, rtype_len, "shell")) {
                    if (!shell_started && io->session_start != NULL) {
                        session_gen = io->session_start(io->ctx, OS_SSH_MODE_SHELL, NULL);
                        if (session_gen != 0U) {
                            shell_started = true;
                            session_mode = OS_SSH_MODE_SHELL;
                            ok = true;
                        }
                    }
                } else if (str_eq_lit(rtype, rtype_len, "exec")) {
                    const uint8_t *cmd = NULL;
                    size_t cmd_len = 0U;
                    if (!shell_started && io->session_start != NULL &&
                        rd_str(&rd, &cmd, &cmd_len) &&
                        cmd_len > 0U && cmd_len < OS_SSH_EXEC_CMD_MAX &&
                        memchr(cmd, '\0', cmd_len) == NULL) {
                        char cmd_buf[OS_SSH_EXEC_CMD_MAX];
                        memcpy(cmd_buf, cmd, cmd_len);
                        cmd_buf[cmd_len] = '\0';
                        session_gen = io->session_start(io->ctx, OS_SSH_MODE_EXEC, cmd_buf);
                        if (session_gen != 0U) {
                            shell_started = true;
                            session_mode = OS_SSH_MODE_EXEC;
                            ok = true;
                        }
                    }
                }
            }

            if (!send_channel_reply(io, work, remote_ch, want_reply != 0U, ok)) {
                res = SSH_SRV_ERR_IO;
                goto cleanup;
            }
            continue;
        }

        if (msg == SSH_MSG_CHANNEL_DATA && ch_open) {
            SSH_COV_INC(channel_data_rx);
            ssh_rd_t rd;
            rd_init(&rd, pl + 1U, pl_len - 1U);
            uint32_t recip = 0U;
            const uint8_t *data = NULL;
            size_t data_len = 0U;
            if (!rd_u32(&rd, &recip) || !rd_str(&rd, &data, &data_len)) {
                res = SSH_SRV_ERR_PROTO;
                goto cleanup;
            }
            if (recip == 0U && !server_closed && data_len > 0U) {
                /* RFC 4254 §5.2: data exceeding announced local window is a protocol error */
                if (data_len > local_window) {
                    SSH_COV_INC(window_exceeded_rx);
                    ssh_send_disconnect(io, work, SSH_DISCONNECT_PROTOCOL_ERROR, "Window exceeded");
                    res = SSH_SRV_ERR_PROTO;
                    goto cleanup;
                }
                local_window -= (uint32_t)data_len;

                if (shell_started && session_mode == OS_SSH_MODE_EXEC) {
                    /* EXEC does not consume stdin: discard & credit window immediately */
                    local_window += (uint32_t)data_len;
                    if (!send_window_adjust(io, work, remote_ch, (uint32_t)data_len)) {
                        res = SSH_SRV_ERR_IO;
                        goto cleanup;
                    }
                } else {
                    /* Buffer losslessly in work->rx_pend; flushed to kernel RX ring on loop */
                    if (!rx_pend_enqueue(work, data, data_len)) {
                        ssh_send_disconnect(io, work, SSH_DISCONNECT_PROTOCOL_ERROR, "RX buffer full");
                        res = SSH_SRV_ERR_PROTO;
                        goto cleanup;
                    }
                }
            }
            continue;
        }

        if (msg == SSH_MSG_CHANNEL_WINDOW_ADJUST && ch_open) {
            SSH_COV_INC(window_adjust_rx);
            ssh_rd_t rd;
            rd_init(&rd, pl + 1U, pl_len - 1U);
            uint32_t recip = 0U, add = 0U;
            if (rd_u32(&rd, &recip) && rd_u32(&rd, &add) && recip == 0U) {
                if (UINT32_MAX - remote_window < add) {
                    remote_window = UINT32_MAX;
                } else {
                    remote_window += add;
                }
            }
            continue;
        }

        if (msg == SSH_MSG_CHANNEL_EOF && ch_open) {
            ssh_rd_t rd;
            rd_init(&rd, pl + 1U, pl_len - 1U);
            uint32_t recip = 0U;
            if (!rd_u32(&rd, &recip)) {
                res = SSH_SRV_ERR_PROTO;
                goto cleanup;
            }
            if (recip != 0U) {
                continue;
            }
            /*
             * RFC 4254 §5.3: EOF means no more client->server data; do NOT prematurely
             * close the channel while rx_pend or shell input is still being processed!
             * In SHELL mode we defer an 0x04 byte behind rx_pend so the shell finishes all
             * queued commands and signals DONE cleanly.
             */
            if (session_mode == OS_SSH_MODE_SHELL && !server_closed) {
                client_eof_pending = true;
            }
            continue;
        }

        if (msg == SSH_MSG_CHANNEL_CLOSE && ch_open) {
            ssh_rd_t rd;
            rd_init(&rd, pl + 1U, pl_len - 1U);
            uint32_t recip = 0U;
            if (!rd_u32(&rd, &recip)) {
                res = SSH_SRV_ERR_PROTO;
                goto cleanup;
            }
            if (recip != 0U) {
                continue;
            }
            if (!server_closed) {
                uint8_t cls[5];
                cls[0] = SSH_MSG_CHANNEL_CLOSE;
                ssh_put_u32(cls + 1U, remote_ch);
                (void)ssh_pkt_send(io, work, cls, sizeof(cls));
                server_closed = true;
            }
            res = SSH_SRV_OK;
            break;
        }

        uint8_t unimpl[5];
        unimpl[0] = SSH_MSG_UNIMPLEMENTED;
        ssh_put_u32(unimpl + 1U, work->seq_rx - 1U);
        if (ssh_pkt_send(io, work, unimpl, sizeof(unimpl)) != SSH_SRV_OK) {
            res = SSH_SRV_ERR_IO;
            goto cleanup;
        }
    }

cleanup:
    if (session_gen != 0U && io->session_end != NULL) {
        io->session_end(io->ctx);
    }
    ssh_crypto_zeroize(work, sizeof(*work));
    return res;
}

/* ================= Minimal Loopback SSHv2 Client ================= */

ssh_client_result_t ssh_loopback_client_exec_kex(const ssh_io_t *io,
                                                 const uint8_t *expected_host_blob,
                                                 size_t expected_host_blob_len,
                                                 const char *username,
                                                 const ssh_p256_keypair_t *client_kp,
                                                 const char *exec_cmd,
                                                 uint32_t initial_window,
                                                 bool use_pq,
                                                 char *out_buf,
                                                 size_t out_buf_max,
                                                 size_t *out_len,
                                                 int32_t *out_exit_status,
                                                 ssh_session_work_t *work) {
    if (io == NULL || expected_host_blob == NULL || username == NULL ||
        client_kp == NULL || exec_cmd == NULL || work == NULL) {
        return SSH_CLI_ERR_PROTO;
    }
    if (initial_window == 0U) initial_window = SSH_LOCAL_WINDOW_SIZE;
    if (out_len != NULL) *out_len = 0U;
    if (out_exit_status != NULL) *out_exit_status = -1;
    if (out_buf != NULL && out_buf_max > 0U) out_buf[0] = '\0';

    memset(work, 0, sizeof(*work));
    uint64_t deadline = io->get_time_ms(io->ctx) + 15000ULL;
    ssh_client_result_t res = SSH_CLI_OK;

    const char *cli_kex_list = use_pq ? SSH_ALG_KEX_PQ : SSH_ALG_KEX_CLASSIC;
    const uint8_t expected_kex = use_pq ? OS_SSH_KEX_PQ_MLKEM768_X25519 : OS_SSH_KEX_CLASSIC_X25519;
    const size_t c_init_len  = use_pq ? SSH_PQ_C_INIT_LEN : SSH_X25519_KEY_LEN;
    const size_t s_reply_len = use_pq ? SSH_PQ_S_REPLY_LEN : SSH_X25519_KEY_LEN;

    /* 1. Banner */
    if (!send_banner(io, SSH_CLIENT_BANNER)) { res = SSH_CLI_ERR_IO; goto done; }
    if (recv_banner(io, work->v_c, &work->v_c_len, deadline) != SSH_SRV_OK) {
        res = SSH_CLI_ERR_PROTO;
        goto done;
    }

    /* 2. KEXINIT (advertise strictly requested KEX so silent downgrade is impossible) */
    if (!build_kexinit(cli_kex_list, work->i_s, sizeof(work->i_s), &work->i_s_len)) {
        res = SSH_CLI_ERR_PROTO;
        goto done;
    }
    if (ssh_pkt_send(io, work, work->i_s, work->i_s_len) != SSH_SRV_OK) {
        res = SSH_CLI_ERR_IO;
        goto done;
    }

    const uint8_t *pl = NULL;
    size_t pl_len = 0U;
    kexinit_peer_t srv_kex;
    uint8_t kex_alg = OS_SSH_KEX_NONE;
    if (ssh_pkt_recv(io, work, &pl, &pl_len, deadline, true, 50U) <= 0 ||
        pl[0] != SSH_MSG_KEXINIT || pl_len > sizeof(work->i_c) ||
        !parse_kexinit_lists(pl, pl_len, &srv_kex) ||
        !select_kex_alg((const uint8_t *)cli_kex_list, strlen(cli_kex_list),
                        srv_kex.kex, srv_kex.kex_len, &kex_alg) ||
        kex_alg != expected_kex) {
        res = SSH_CLI_ERR_PROTO;
        goto done;
    }
    memcpy(work->i_c, pl, pl_len);
    work->i_c_len = pl_len;

    /* 3. KEX_INIT (30) -> KEX_REPLY (31) (PQ mlkem768x25519-sha256 or classic curve25519-sha256) */
    uint8_t *c_init_buf = work->kex.c_init_pkt + 5U;
    work->kex.c_init_pkt[0] = SSH_MSG_KEX_ECDH_INIT;
    ssh_put_u32(work->kex.c_init_pkt + 1U, (uint32_t)c_init_len);

    if (use_pq) {
        if (!mlkem768_keygen(&work->kex.mlkem, ssh_crypto_random, c_init_buf, work->kex.role.mlkem_dk) ||
            !ssh_crypto_x25519_gen_keypair(work->kex.s_priv, c_init_buf + MLKEM768_EK_BYTES)) {
            res = SSH_CLI_ERR_PROTO;
            goto done;
        }
    } else {
        if (!ssh_crypto_x25519_gen_keypair(work->kex.s_priv, c_init_buf)) {
            res = SSH_CLI_ERR_PROTO;
            goto done;
        }
    }

    if (ssh_pkt_send(io, work, work->kex.c_init_pkt, 5U + c_init_len) != SSH_SRV_OK) {
        res = SSH_CLI_ERR_IO;
        goto done;
    }

    if (ssh_pkt_recv(io, work, &pl, &pl_len, deadline, true, 50U) <= 0 ||
        pl[0] != SSH_MSG_KEX_ECDH_REPLY) {
        res = SSH_CLI_ERR_PROTO;
        goto done;
    }

    ssh_rd_t rd;
    rd_init(&rd, pl + 1U, pl_len - 1U);
    const uint8_t *ks = NULL, *sr_ptr = NULL, *sig = NULL;
    size_t ks_len = 0U, sr_len = 0U, sig_len = 0U;
    if (!rd_str(&rd, &ks, &ks_len) || !rd_str(&rd, &sr_ptr, &sr_len) || !rd_str(&rd, &sig, &sig_len) ||
        sr_len != s_reply_len) {
        res = SSH_CLI_ERR_PROTO;
        goto done;
    }

    if (ks_len != expected_host_blob_len || !ssh_ct_memeq(ks, expected_host_blob, ks_len)) {
        res = SSH_CLI_ERR_HOSTKEY;
        goto done;
    }
    memcpy(work->kex.s_reply, sr_ptr, s_reply_len);

    size_t k_encoded_len = 0U;
    if (use_pq) {
        bool pq_ok = mlkem768_decaps(&work->kex.mlkem, work->kex.role.mlkem_dk,
                                     work->kex.s_reply, work->kex.k_pq) &&
                     ssh_crypto_x25519_shared(work->kex.s_priv,
                                              work->kex.s_reply + MLKEM768_CT_BYTES,
                                              work->kex.k_cl);
        ssh_crypto_zeroize(work->kex.role.mlkem_dk, sizeof(work->kex.role.mlkem_dk));
        ssh_crypto_zeroize(work->kex.s_priv, sizeof(work->kex.s_priv));
        if (pq_ok) {
            ssh_chunk_t k_parts[2] = {
                { work->kex.k_pq, MLKEM768_SS_BYTES },
                { work->kex.k_cl, SSH_X25519_KEY_LEN }
            };
            if (ssh_crypto_sha256_chunks(k_parts, 2U, work->kex.k_comb)) {
                k_encoded_len = ssh_encode_string(work->kex.k_comb, SSH_SHA256_LEN,
                                                  work->k_encoded, sizeof(work->k_encoded));
            }
        }
        ssh_crypto_zeroize(work->kex.k_pq, sizeof(work->kex.k_pq));
        ssh_crypto_zeroize(work->kex.k_cl, sizeof(work->kex.k_cl));
        ssh_crypto_zeroize(work->kex.k_comb, sizeof(work->kex.k_comb));
    } else {
        bool sh_ok = ssh_crypto_x25519_shared(work->kex.s_priv, work->kex.s_reply, work->kex.k_cl);
        ssh_crypto_zeroize(work->kex.s_priv, sizeof(work->kex.s_priv));
        k_encoded_len = sh_ok ? ssh_encode_mpint(work->kex.k_cl, SSH_X25519_KEY_LEN,
                                                 work->k_encoded, sizeof(work->k_encoded)) : 0U;
        ssh_crypto_zeroize(work->kex.k_cl, sizeof(work->kex.k_cl));
    }

    uint8_t exch_h[SSH_SHA256_LEN];
    if (k_encoded_len == 0U ||
        !compute_exchange_hash(SSH_CLIENT_BANNER, strlen(SSH_CLIENT_BANNER),
                               work->v_c, work->v_c_len,
                               work->i_s, work->i_s_len,
                               work->i_c, work->i_c_len,
                               ks, ks_len,
                               c_init_buf, c_init_len,
                               work->kex.s_reply, s_reply_len,
                               work->k_encoded, k_encoded_len, exch_h) ||
        !ssh_crypto_p256_verify_ssh(ks, ks_len, exch_h, SSH_SHA256_LEN, sig, sig_len)) {
        res = SSH_CLI_ERR_HOSTKEY;
        goto done;
    }

    memcpy(work->session_id, exch_h, SSH_SHA256_LEN);

    /* Receive server NEWKEYS, send client NEWKEYS */
    if (ssh_pkt_recv(io, work, &pl, &pl_len, deadline, true, 50U) <= 0 || pl[0] != SSH_MSG_NEWKEYS) {
        res = SSH_CLI_ERR_PROTO;
        goto done;
    }
    uint8_t nk = SSH_MSG_NEWKEYS;
    if (ssh_pkt_send(io, work, &nk, 1U) != SSH_SRV_OK) {
        res = SSH_CLI_ERR_IO;
        goto done;
    }

    /* Derive all 6 keys inside work (zeroized on every exit path) */
    if (!derive_all_session_keys(work, k_encoded_len, exch_h)) {
        res = SSH_CLI_ERR_PROTO;
        goto done;
    }

    ssh_aes_ctr_init(&work->aes_tx, work->enc_c2s, work->iv_c2s);
    memcpy(work->mac_key_tx, work->mac_c2s, SSH_HMAC_KEY_LEN);
    work->enc_tx_active = true;

    ssh_aes_ctr_init(&work->aes_rx, work->enc_s2c, work->iv_s2c);
    memcpy(work->mac_key_rx, work->mac_s2c, SSH_HMAC_KEY_LEN);
    work->enc_rx_active  = true;
    work->negotiated_kex = kex_alg;
    zeroize_kex_scratch(work);

    /* 4. SERVICE_REQUEST "ssh-userauth" */
    uint8_t msg_buf[512];
    ssh_wr_t wr;
    wr_init(&wr, msg_buf, sizeof(msg_buf));
    wr_u8(&wr, SSH_MSG_SERVICE_REQUEST);
    wr_cstr(&wr, "ssh-userauth");
    if (ssh_pkt_send(io, work, msg_buf, wr.pos) != SSH_SRV_OK ||
        ssh_pkt_recv(io, work, &pl, &pl_len, deadline, true, 50U) <= 0 ||
        pl[0] != SSH_MSG_SERVICE_ACCEPT) {
        res = SSH_CLI_ERR_PROTO;
        goto done;
    }

    /* 5. USERAUTH_REQUEST (publickey with ECDSA signature) */
    uint8_t signed_buf[512];
    wr_init(&wr, signed_buf, sizeof(signed_buf));
    wr_str(&wr, work->session_id, SSH_SHA256_LEN);
    wr_u8(&wr, SSH_MSG_USERAUTH_REQUEST);
    wr_cstr(&wr, username);
    wr_cstr(&wr, "ssh-connection");
    wr_cstr(&wr, "publickey");
    wr_u8(&wr, 1U);
    wr_cstr(&wr, SSH_ALG_HOSTKEY);
    wr_str(&wr, client_kp->ssh_blob, client_kp->ssh_blob_len);

    uint8_t auth_sig[144];
    size_t auth_sig_len = 0U;
    if (wr.err || !ssh_crypto_p256_sign_ssh(client_kp, signed_buf, wr.pos,
                                            auth_sig, sizeof(auth_sig), &auth_sig_len)) {
        res = SSH_CLI_ERR_PROTO;
        goto done;
    }

    wr_init(&wr, msg_buf, sizeof(msg_buf));
    wr_u8(&wr, SSH_MSG_USERAUTH_REQUEST);
    wr_cstr(&wr, username);
    wr_cstr(&wr, "ssh-connection");
    wr_cstr(&wr, "publickey");
    wr_u8(&wr, 1U);
    wr_cstr(&wr, SSH_ALG_HOSTKEY);
    wr_str(&wr, client_kp->ssh_blob, client_kp->ssh_blob_len);
    wr_str(&wr, auth_sig, auth_sig_len);
    if (wr.err || ssh_pkt_send(io, work, msg_buf, wr.pos) != SSH_SRV_OK) {
        res = SSH_CLI_ERR_IO;
        goto done;
    }

    if (ssh_pkt_recv(io, work, &pl, &pl_len, deadline, true, 50U) <= 0) {
        res = SSH_CLI_ERR_IO;
        goto done;
    }
    if (pl[0] == SSH_MSG_USERAUTH_FAILURE || pl[0] == SSH_MSG_DISCONNECT) {
        res = SSH_CLI_ERR_AUTH_DENIED;
        goto done;
    }
    if (pl[0] != SSH_MSG_USERAUTH_SUCCESS) {
        res = SSH_CLI_ERR_PROTO;
        goto done;
    }

    /* 6. CHANNEL_OPEN "session" */
    wr_init(&wr, msg_buf, sizeof(msg_buf));
    wr_u8(&wr, SSH_MSG_CHANNEL_OPEN);
    wr_cstr(&wr, "session");
    wr_u32(&wr, 0U);
    wr_u32(&wr, initial_window);
    wr_u32(&wr, SSH_LOCAL_MAX_PACKET);
    if (ssh_pkt_send(io, work, msg_buf, wr.pos) != SSH_SRV_OK ||
        ssh_pkt_recv(io, work, &pl, &pl_len, deadline, true, 50U) <= 0 ||
        pl[0] != SSH_MSG_CHANNEL_OPEN_CONFIRMATION) {
        res = SSH_CLI_ERR_PROTO;
        goto done;
    }
    rd_init(&rd, pl + 1U, pl_len - 1U);
    uint32_t recip = 0U, srv_ch = 0U;
    if (!rd_u32(&rd, &recip) || !rd_u32(&rd, &srv_ch)) {
        res = SSH_CLI_ERR_PROTO;
        goto done;
    }

    /* 7. CHANNEL_REQUEST "exec" */
    wr_init(&wr, msg_buf, sizeof(msg_buf));
    wr_u8(&wr, SSH_MSG_CHANNEL_REQUEST);
    wr_u32(&wr, srv_ch);
    wr_cstr(&wr, "exec");
    wr_u8(&wr, 1U);
    wr_cstr(&wr, exec_cmd);
    if (wr.err || ssh_pkt_send(io, work, msg_buf, wr.pos) != SSH_SRV_OK) {
        res = SSH_CLI_ERR_IO;
        goto done;
    }

    bool got_exec_ok = false;
    size_t captured = 0U;
    while (io->get_time_ms(io->ctx) < deadline) {
        int pr = ssh_pkt_recv(io, work, &pl, &pl_len, deadline, true, 50U);
        if (pr <= 0) { res = SSH_CLI_ERR_IO; goto done; }

        if (pl[0] == SSH_MSG_CHANNEL_SUCCESS) {
            got_exec_ok = true;
        } else if (pl[0] == SSH_MSG_CHANNEL_FAILURE) {
            res = SSH_CLI_ERR_EXEC_FAILED;
            goto done;
        } else if (pl[0] == SSH_MSG_CHANNEL_DATA) {
            rd_init(&rd, pl + 1U, pl_len - 1U);
            uint32_t ch = 0U;
            const uint8_t *d = NULL;
            size_t d_len = 0U;
            if (rd_u32(&rd, &ch) && rd_str(&rd, &d, &d_len) && d_len > 0U) {
                if (out_buf != NULL && out_buf_max > 1U && captured < out_buf_max - 1U) {
                    size_t copy = out_buf_max - 1U - captured;
                    if (copy > d_len) copy = d_len;
                    memcpy(out_buf + captured, d, copy);
                    captured += copy;
                    out_buf[captured] = '\0';
                }
                /* Replenish client receive window incrementally (exercises server WINDOW_ADJUST) */
                if (!send_window_adjust(io, work, srv_ch, (uint32_t)d_len)) {
                    res = SSH_CLI_ERR_IO;
                    goto done;
                }
            }
        } else if (pl[0] == SSH_MSG_CHANNEL_REQUEST) {
            rd_init(&rd, pl + 1U, pl_len - 1U);
            uint32_t ch = 0U;
            const uint8_t *rt = NULL;
            size_t rt_len = 0U;
            uint8_t wr_flag = 0U;
            uint32_t ec = 0U;
            if (rd_u32(&rd, &ch) && rd_str(&rd, &rt, &rt_len) && rd_u8(&rd, &wr_flag) &&
                str_eq_lit(rt, rt_len, "exit-status") && rd_u32(&rd, &ec)) {
                if (out_exit_status != NULL) *out_exit_status = (int32_t)ec;
            }
        } else if (pl[0] == SSH_MSG_CHANNEL_CLOSE) {
            uint8_t cls[5];
            cls[0] = SSH_MSG_CHANNEL_CLOSE;
            ssh_put_u32(cls + 1U, srv_ch);
            (void)ssh_pkt_send(io, work, cls, sizeof(cls));
            break;
        } else if (pl[0] == SSH_MSG_DISCONNECT) {
            break;
        }
    }

    if (!got_exec_ok) {
        res = SSH_CLI_ERR_EXEC_FAILED;
    }
    if (out_len != NULL) *out_len = captured;

done:
    ssh_crypto_zeroize(work, sizeof(*work));
    return res;
}

ssh_client_result_t ssh_loopback_client_exec_window(const ssh_io_t *io,
                                                    const uint8_t *expected_host_blob,
                                                    size_t expected_host_blob_len,
                                                    const char *username,
                                                    const ssh_p256_keypair_t *client_kp,
                                                    const char *exec_cmd,
                                                    uint32_t initial_window,
                                                    char *out_buf,
                                                    size_t out_buf_max,
                                                    size_t *out_len,
                                                    int32_t *out_exit_status,
                                                    ssh_session_work_t *work) {
    return ssh_loopback_client_exec_kex(io, expected_host_blob, expected_host_blob_len,
                                        username, client_kp, exec_cmd,
                                        initial_window, true,
                                        out_buf, out_buf_max, out_len,
                                        out_exit_status, work);
}

ssh_client_result_t ssh_loopback_client_exec(const ssh_io_t *io,
                                             const uint8_t *expected_host_blob,
                                             size_t expected_host_blob_len,
                                             const char *username,
                                             const ssh_p256_keypair_t *client_kp,
                                             const char *exec_cmd,
                                             char *out_buf,
                                             size_t out_buf_max,
                                             size_t *out_len,
                                             int32_t *out_exit_status,
                                             ssh_session_work_t *work) {
    return ssh_loopback_client_exec_kex(io, expected_host_blob, expected_host_blob_len,
                                        username, client_kp, exec_cmd,
                                        SSH_LOCAL_WINDOW_SIZE, true,
                                        out_buf, out_buf_max, out_len,
                                        out_exit_status, work);
}
