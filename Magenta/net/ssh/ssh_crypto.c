#include "ssh_crypto.h"
#include <string.h>

#include "mbedtls/aes.h"
#include "mbedtls/base64.h"
#include "mbedtls/bignum.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/ecdh.h"
#include "mbedtls/ecdsa.h"
#include "mbedtls/ecp.h"
#include "mbedtls/memory_buffer_alloc.h"
#include "mbedtls/platform_util.h"
#include "mbedtls/sha256.h"

#ifdef MAGENTA_HOST_TEST
#include <assert.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <unistd.h>

static pthread_mutex_t g_crypto_mutex = PTHREAD_MUTEX_INITIALIZER;
static atomic_int      g_sha256_active_contexts = 0;

static void crypto_lock(void)   { assert(pthread_mutex_lock(&g_crypto_mutex) == 0); }
static void crypto_unlock(void) { assert(pthread_mutex_unlock(&g_crypto_mutex) == 0); }

/* Host single-context SHA-256 shim: asserts at runtime if two contexts are EVER open at once! */
static int sha256_guarded_start(mbedtls_sha256_context *ctx) {
    mbedtls_sha256_init(ctx);
    int prev = atomic_fetch_add(&g_sha256_active_contexts, 1);
    assert(prev == 0 && "VIOLATION: two simultaneous SHA-256 contexts would deadlock RP2350 HW!");
    int rc = mbedtls_sha256_starts(ctx, 0);
    if (rc != 0) {
        atomic_fetch_sub(&g_sha256_active_contexts, 1);
        mbedtls_sha256_free(ctx);
    }
    return rc;
}

static void sha256_guarded_end(mbedtls_sha256_context *ctx) {
    mbedtls_sha256_free(ctx);
    int prev = atomic_fetch_sub(&g_sha256_active_contexts, 1);
    assert(prev == 1);
}

static int ssh_trng_entropy_cb(void *data, unsigned char *output, size_t len) {
    (void)data;
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) {
        return -1;
    }
    size_t got = 0U;
    while (got < len) {
        ssize_t r = read(fd, output + got, len - got);
        if (r <= 0) {
            close(fd);
            return -1;
        }
        got += (size_t)r;
    }
    close(fd);
    return 0;
}

#else /* RP2350 Target */

#include "magenta.h"
#include "pico/rand.h"

static os_handle_t g_crypto_mutex = OS_HANDLE_INVALID;

static void crypto_lock(void) {
    if (g_crypto_mutex > 0) {
        os_status_t st = OS_MutexLock(g_crypto_mutex, OS_WAIT_FOREVER);
        hard_assert(st == OS_OK);
    }
}

static void crypto_unlock(void) {
    if (g_crypto_mutex > 0) {
        (void)OS_MutexUnlock(g_crypto_mutex);
    }
}

static int sha256_guarded_start(mbedtls_sha256_context *ctx) {
    mbedtls_sha256_init(ctx);
    int rc = mbedtls_sha256_starts(ctx, 0);
    if (rc != 0) {
        mbedtls_sha256_free(ctx);
    }
    return rc;
}

static void sha256_guarded_end(mbedtls_sha256_context *ctx) {
    mbedtls_sha256_free(ctx);
}

/*
 * RP2350 entropy callback for CTR_DRBG (bypasses MBEDTLS_ENTROPY_C to avoid holding
 * BOOTROM_LOCK_SHA_256 permanently). pico_rand's get_rand_64() is a xoroshiro128** PRNG
 * mixed with the RP2350 hardware TRNG/ROSC on every call.
 */
static int ssh_trng_entropy_cb(void *data, unsigned char *output, size_t len) {
    (void)data;
    size_t done = 0U;
    while (done < len) {
        uint64_t r = get_rand_64();
        size_t chunk = (len - done < sizeof(r)) ? (len - done) : sizeof(r);
        memcpy(output + done, &r, chunk);
        done += chunk;
    }
    return 0;
}
#endif

/* Dedicated 32 KB deterministic static buffer for Mbed TLS (sized for server + loopback self-test) */
#define SSH_MBEDTLS_HEAP_BYTES (32U * 1024U)
__attribute__((aligned(8))) static unsigned char g_mbedtls_heap[SSH_MBEDTLS_HEAP_BYTES];

static mbedtls_ctr_drbg_context g_drbg;
static bool                     g_crypto_ready = false;

void ssh_crypto_zeroize(void *buf, size_t len) {
    if (buf != NULL && len > 0U) {
        mbedtls_platform_zeroize(buf, len);
    }
}

bool ssh_ct_memeq(const uint8_t *a, const uint8_t *b, size_t len) {
    volatile uint8_t diff = 0U;
    for (size_t i = 0U; i < len; i++) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0U;
}

size_t ssh_encode_string(const uint8_t *data, size_t len, uint8_t *out, size_t out_max) {
    if (out_max < 4U + len) {
        return 0U;
    }
    ssh_put_u32(out, (uint32_t)len);
    if (len > 0U && data != NULL) {
        memcpy(out + 4U, data, len);
    }
    return 4U + len;
}

size_t ssh_encode_mpint(const uint8_t *be_bytes, size_t len, uint8_t *out, size_t out_max) {
    /* Strip leading zero bytes (RFC 4251 Section 5) */
    size_t start = 0U;
    while (start < len && be_bytes[start] == 0U) {
        start++;
    }
    size_t rem = len - start;
    if (rem == 0U) {
        if (out_max < 4U) return 0U;
        ssh_put_u32(out, 0U);
        return 4U;
    }
    bool need_pad = (be_bytes[start] & 0x80U) != 0U;
    size_t payload_len = rem + (need_pad ? 1U : 0U);
    if (out_max < 4U + payload_len) {
        return 0U;
    }
    ssh_put_u32(out, (uint32_t)payload_len);
    size_t pos = 4U;
    if (need_pad) {
        out[pos++] = 0x00U;
    }
    memcpy(out + pos, be_bytes + start, rem);
    return 4U + payload_len;
}

/* Internal unlocked SHA-256 over scatter-gather chunks (caller MUST hold g_crypto_mutex) */
static bool sha256_chunks_locked(const ssh_chunk_t *chunks, size_t num_chunks, uint8_t out[SSH_SHA256_LEN]) {
    mbedtls_sha256_context ctx;
    if (sha256_guarded_start(&ctx) != 0) {
        return false;
    }
    bool ok = true;
    for (size_t i = 0U; i < num_chunks; i++) {
        if (chunks[i].len > 0U && chunks[i].data != NULL) {
            if (mbedtls_sha256_update(&ctx, chunks[i].data, chunks[i].len) != 0) {
                ok = false;
                break;
            }
        }
    }
    if (ok && mbedtls_sha256_finish(&ctx, out) != 0) {
        ok = false;
    }
    sha256_guarded_end(&ctx);
    return ok;
}

/* Internal unlocked HMAC-SHA2-256 using two strictly sequential single-context SHA-256 passes */
static bool hmac_sha256_chunks_locked(const uint8_t *key, size_t key_len,
                                      const ssh_chunk_t *chunks, size_t num_chunks,
                                      uint8_t out[SSH_SHA256_LEN]) {
    uint8_t k_block[64];
    uint8_t ipad[64];
    uint8_t opad[64];
    uint8_t inner_hash[SSH_SHA256_LEN];
    memset(k_block, 0, sizeof(k_block));

    if (key_len > sizeof(k_block)) {
        ssh_chunk_t kc = { key, key_len };
        if (!sha256_chunks_locked(&kc, 1U, k_block)) {
            ssh_crypto_zeroize(k_block, sizeof(k_block));
            return false;
        }
    } else if (key_len > 0U) {
        memcpy(k_block, key, key_len);
    }

    for (size_t i = 0U; i < 64U; i++) {
        ipad[i] = (uint8_t)(k_block[i] ^ 0x36U);
        opad[i] = (uint8_t)(k_block[i] ^ 0x5CU);
    }

    /* Pass 1: inner = SHA256(ipad || chunks...) */
    mbedtls_sha256_context ctx;
    bool ok = (sha256_guarded_start(&ctx) == 0);
    if (ok) {
        if (mbedtls_sha256_update(&ctx, ipad, sizeof(ipad)) != 0) {
            ok = false;
        }
        for (size_t i = 0U; ok && i < num_chunks; i++) {
            if (chunks[i].len > 0U && chunks[i].data != NULL) {
                if (mbedtls_sha256_update(&ctx, chunks[i].data, chunks[i].len) != 0) {
                    ok = false;
                }
            }
        }
        if (ok && mbedtls_sha256_finish(&ctx, inner_hash) != 0) {
            ok = false;
        }
        sha256_guarded_end(&ctx);
    }

    /* Pass 2: outer = SHA256(opad || inner_hash) — context #1 is already completely closed! */
    if (ok) {
        ssh_chunk_t outer_chunks[2] = {
            { opad, sizeof(opad) },
            { inner_hash, sizeof(inner_hash) }
        };
        ok = sha256_chunks_locked(outer_chunks, 2U, out);
    }

    ssh_crypto_zeroize(k_block, sizeof(k_block));
    ssh_crypto_zeroize(ipad, sizeof(ipad));
    ssh_crypto_zeroize(opad, sizeof(opad));
    ssh_crypto_zeroize(inner_hash, sizeof(inner_hash));
    return ok;
}

static bool build_p256_ssh_blob_locked(const uint8_t pub_q[SSH_P256_PUB_LEN], ssh_p256_keypair_t *kp) {
    /* RFC 5656: string "ecdsa-sha2-nistp256" || string "nistp256" || string Q(65 bytes) */
    const char *alg   = "ecdsa-sha2-nistp256";
    const char *curve = "nistp256";
    size_t pos = 0U;
    size_t n = ssh_encode_string((const uint8_t *)alg, strlen(alg),
                                 kp->ssh_blob + pos, sizeof(kp->ssh_blob) - pos);
    if (n == 0U) return false;
    pos += n;
    n = ssh_encode_string((const uint8_t *)curve, strlen(curve),
                          kp->ssh_blob + pos, sizeof(kp->ssh_blob) - pos);
    if (n == 0U) return false;
    pos += n;
    n = ssh_encode_string(pub_q, SSH_P256_PUB_LEN,
                          kp->ssh_blob + pos, sizeof(kp->ssh_blob) - pos);
    if (n == 0U) return false;
    pos += n;

    kp->ssh_blob_len = pos;
    ssh_chunk_t c = { kp->ssh_blob, kp->ssh_blob_len };
    return sha256_chunks_locked(&c, 1U, kp->fingerprint);
}

bool ssh_crypto_init(void) {
#ifndef MAGENTA_HOST_TEST
    if (g_crypto_mutex <= 0) {
        g_crypto_mutex = OS_MutexCreate("ssh_crypto_mtx");
        if (g_crypto_mutex <= 0) {
            return false;
        }
    }
#endif
    crypto_lock();
    if (g_crypto_ready) {
        crypto_unlock();
        return true;
    }

    mbedtls_memory_buffer_alloc_init(g_mbedtls_heap, sizeof(g_mbedtls_heap));
    mbedtls_ctr_drbg_init(&g_drbg);

    static const unsigned char pers[] = "MagentaRTOS-SSHv2-RP2350";
    int rc = mbedtls_ctr_drbg_seed(&g_drbg, ssh_trng_entropy_cb, NULL, pers, sizeof(pers) - 1U);
    if (rc != 0) {
        mbedtls_ctr_drbg_free(&g_drbg);
        crypto_unlock();
        return false;
    }

    g_crypto_ready = true;
    crypto_unlock();
    return true;
}

void ssh_crypto_get_heap_stats(size_t *out_max_used, size_t *out_cur_used) {
    crypto_lock();
    size_t max_u = 0U, cur_u = 0U;
#ifdef MBEDTLS_MEMORY_DEBUG
    size_t max_b = 0U, cur_b = 0U;
    if (g_crypto_ready) {
        mbedtls_memory_buffer_alloc_max_get(&max_u, &max_b);
        mbedtls_memory_buffer_alloc_cur_get(&cur_u, &cur_b);
    }
#endif
    if (out_max_used != NULL) *out_max_used = max_u;
    if (out_cur_used != NULL) *out_cur_used = cur_u;
    crypto_unlock();
}

bool ssh_crypto_random(uint8_t *out, size_t len) {
    if (out == NULL || len == 0U) return true;
    crypto_lock();
    bool ok = g_crypto_ready && (mbedtls_ctr_drbg_random(&g_drbg, out, len) == 0);
    crypto_unlock();
    return ok;
}

bool ssh_crypto_sha256_chunks(const ssh_chunk_t *chunks, size_t num_chunks, uint8_t out[SSH_SHA256_LEN]) {
    crypto_lock();
    bool ok = sha256_chunks_locked(chunks, num_chunks, out);
    crypto_unlock();
    return ok;
}

bool ssh_crypto_hmac_sha256_chunks(const uint8_t *key, size_t key_len,
                                   const ssh_chunk_t *chunks, size_t num_chunks,
                                   uint8_t out[SSH_SHA256_LEN]) {
    crypto_lock();
    bool ok = hmac_sha256_chunks_locked(key, key_len, chunks, num_chunks, out);
    crypto_unlock();
    return ok;
}

void ssh_aes_ctr_init(ssh_aes_ctr_state_t *st, const uint8_t key[SSH_AES128_KEY_LEN],
                      const uint8_t iv[SSH_AES128_IV_LEN]) {
    memset(st, 0, sizeof(*st));
    memcpy(st->key, key, SSH_AES128_KEY_LEN);
    memcpy(st->counter, iv, SSH_AES128_IV_LEN);
    st->nc_off = 0U;
    st->active = true;
}

bool ssh_aes_ctr_crypt(ssh_aes_ctr_state_t *st, const uint8_t *in, uint8_t *out, size_t len) {
    if (st == NULL || !st->active) return false;
    if (len == 0U) return true;
    crypto_lock();
    mbedtls_aes_context aes;
    mbedtls_aes_init(&aes);
    bool ok = (mbedtls_aes_setkey_enc(&aes, st->key, 128U) == 0) &&
              (mbedtls_aes_crypt_ctr(&aes, len, &st->nc_off, st->counter, st->stream_block, in, out) == 0);
    mbedtls_aes_free(&aes);
    crypto_unlock();
    return ok;
}

/* ================= X25519 (RFC 7748 / RFC 8731) ================= */

bool ssh_crypto_x25519_gen_keypair(uint8_t priv_out[SSH_X25519_KEY_LEN],
                                   uint8_t pub_out[SSH_X25519_KEY_LEN]) {
    crypto_lock();
    if (!g_crypto_ready) {
        crypto_unlock();
        return false;
    }

    mbedtls_ecp_group grp;
    mbedtls_mpi d;
    mbedtls_ecp_point Q;
    mbedtls_ecp_group_init(&grp);
    mbedtls_mpi_init(&d);
    mbedtls_ecp_point_init(&Q);

    size_t olen = 0U;
    bool ok = (mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_CURVE25519) == 0) &&
              (mbedtls_ecdh_gen_public(&grp, &d, &Q, mbedtls_ctr_drbg_random, &g_drbg) == 0) &&
              (mbedtls_mpi_write_binary_le(&d, priv_out, SSH_X25519_KEY_LEN) == 0) &&
              (mbedtls_ecp_point_write_binary(&grp, &Q, MBEDTLS_ECP_PF_UNCOMPRESSED,
                                              &olen, pub_out, SSH_X25519_KEY_LEN) == 0) &&
              (olen == SSH_X25519_KEY_LEN);

    mbedtls_ecp_point_free(&Q);
    mbedtls_mpi_free(&d);
    mbedtls_ecp_group_free(&grp);
    crypto_unlock();
    return ok;
}

bool ssh_crypto_x25519_shared(const uint8_t priv[SSH_X25519_KEY_LEN],
                              const uint8_t peer_pub[SSH_X25519_KEY_LEN],
                              uint8_t shared_out[SSH_X25519_KEY_LEN]) {
    crypto_lock();
    if (!g_crypto_ready) {
        crypto_unlock();
        return false;
    }

    mbedtls_ecp_group grp;
    mbedtls_mpi d, z;
    mbedtls_ecp_point Qp;
    mbedtls_ecp_group_init(&grp);
    mbedtls_mpi_init(&d);
    mbedtls_mpi_init(&z);
    mbedtls_ecp_point_init(&Qp);

    /*
     * RFC 7748 & RFC 8731:
     *   - Curve25519 public keys and shared secret are 32-byte little-endian u-coordinates.
     *   - Mbed TLS mbedtls_ecp_point_read_binary() expects LE for CURVE25519, and
     *     mbedtls_ecdh_compute_shared() outputs the scalar z in MPI form whose LE
     *     representation (mbedtls_mpi_write_binary_le) is the RFC 7748 shared secret K.
     *   - Reject all-zero shared secret (low-order peer point check, RFC 7748 §6.1).
     */
    /* RFC 7748 §5 decodeScalar25519 clamping on local copy */
    uint8_t clamped[SSH_X25519_KEY_LEN];
    memcpy(clamped, priv, SSH_X25519_KEY_LEN);
    clamped[0]  &= 248U;
    clamped[31] &= 127U;
    clamped[31] |= 64U;

    bool ok = (mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_CURVE25519) == 0) &&
              (mbedtls_mpi_read_binary_le(&d, clamped, SSH_X25519_KEY_LEN) == 0) &&
              (mbedtls_ecp_point_read_binary(&grp, &Qp, peer_pub, SSH_X25519_KEY_LEN) == 0) &&
              (mbedtls_ecdh_compute_shared(&grp, &z, &Qp, &d, mbedtls_ctr_drbg_random, &g_drbg) == 0) &&
              (mbedtls_mpi_write_binary_le(&z, shared_out, SSH_X25519_KEY_LEN) == 0);
    ssh_crypto_zeroize(clamped, sizeof(clamped));

    if (ok) {
        volatile uint8_t acc = 0U;
        for (size_t i = 0U; i < SSH_X25519_KEY_LEN; i++) {
            acc |= shared_out[i];
        }
        if (acc == 0U) {
            ok = false; /* Reject low-order point */
        }
    }

    mbedtls_ecp_point_free(&Qp);
    mbedtls_mpi_free(&z);
    mbedtls_mpi_free(&d);
    mbedtls_ecp_group_free(&grp);
    crypto_unlock();
    return ok;
}

/* ================= ECDSA NIST P-256 (RFC 5656) ================= */

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

bool ssh_crypto_p256_load_hex(const char *priv_hex64, ssh_p256_keypair_t *out_kp) {
    if (priv_hex64 == NULL || out_kp == NULL || strlen(priv_hex64) != 64U) {
        return false;
    }
    uint8_t priv[SSH_P256_PRIV_LEN];
    for (size_t i = 0U; i < SSH_P256_PRIV_LEN; i++) {
        int hi = hex_nibble(priv_hex64[2U * i]);
        int lo = hex_nibble(priv_hex64[2U * i + 1U]);
        if (hi < 0 || lo < 0) {
            ssh_crypto_zeroize(priv, sizeof(priv));
            return false;
        }
        priv[i] = (uint8_t)((hi << 4) | lo);
    }

    crypto_lock();
    if (!g_crypto_ready) {
        ssh_crypto_zeroize(priv, sizeof(priv));
        crypto_unlock();
        return false;
    }

    memset(out_kp, 0, sizeof(*out_kp));
    memcpy(out_kp->priv_d, priv, SSH_P256_PRIV_LEN);
    out_kp->ephemeral = false;

    mbedtls_ecp_group grp;
    mbedtls_mpi d;
    mbedtls_ecp_point Q;
    mbedtls_ecp_group_init(&grp);
    mbedtls_mpi_init(&d);
    mbedtls_ecp_point_init(&Q);

    size_t olen = 0U;
    bool ok = (mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1) == 0) &&
              (mbedtls_mpi_read_binary(&d, priv, SSH_P256_PRIV_LEN) == 0) &&
              (mbedtls_ecp_check_privkey(&grp, &d) == 0) &&
              (mbedtls_ecp_mul(&grp, &Q, &d, &grp.G, mbedtls_ctr_drbg_random, &g_drbg) == 0) &&
              (mbedtls_ecp_point_write_binary(&grp, &Q, MBEDTLS_ECP_PF_UNCOMPRESSED,
                                              &olen, out_kp->pub_q, SSH_P256_PUB_LEN) == 0) &&
              (olen == SSH_P256_PUB_LEN) &&
              build_p256_ssh_blob_locked(out_kp->pub_q, out_kp);

    mbedtls_ecp_point_free(&Q);
    mbedtls_mpi_free(&d);
    mbedtls_ecp_group_free(&grp);
    ssh_crypto_zeroize(priv, sizeof(priv));
    if (!ok) {
        ssh_crypto_zeroize(out_kp, sizeof(*out_kp));
    }
    crypto_unlock();
    return ok;
}

bool ssh_crypto_p256_gen_ephemeral(ssh_p256_keypair_t *out_kp) {
    if (out_kp == NULL) return false;
    crypto_lock();
    if (!g_crypto_ready) {
        crypto_unlock();
        return false;
    }

    memset(out_kp, 0, sizeof(*out_kp));
    out_kp->ephemeral = true;

    mbedtls_ecp_group grp;
    mbedtls_mpi d;
    mbedtls_ecp_point Q;
    mbedtls_ecp_group_init(&grp);
    mbedtls_mpi_init(&d);
    mbedtls_ecp_point_init(&Q);

    size_t olen = 0U;
    bool ok = (mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1) == 0) &&
              (mbedtls_ecp_gen_keypair(&grp, &d, &Q, mbedtls_ctr_drbg_random, &g_drbg) == 0) &&
              (mbedtls_mpi_write_binary(&d, out_kp->priv_d, SSH_P256_PRIV_LEN) == 0) &&
              (mbedtls_ecp_point_write_binary(&grp, &Q, MBEDTLS_ECP_PF_UNCOMPRESSED,
                                              &olen, out_kp->pub_q, SSH_P256_PUB_LEN) == 0) &&
              (olen == SSH_P256_PUB_LEN) &&
              build_p256_ssh_blob_locked(out_kp->pub_q, out_kp);

    mbedtls_ecp_point_free(&Q);
    mbedtls_mpi_free(&d);
    mbedtls_ecp_group_free(&grp);
    if (!ok) {
        ssh_crypto_zeroize(out_kp, sizeof(*out_kp));
    }
    crypto_unlock();
    return ok;
}

bool ssh_crypto_p256_sign_ssh(const ssh_p256_keypair_t *kp,
                              const uint8_t *msg, size_t msg_len,
                              uint8_t *out_sig_blob, size_t out_max, size_t *out_len) {
    if (kp == NULL || msg == NULL || out_sig_blob == NULL || out_len == NULL) {
        return false;
    }

    crypto_lock();
    if (!g_crypto_ready) {
        crypto_unlock();
        return false;
    }

    /* Step 1: hash message with single-context SHA-256 */
    uint8_t digest[SSH_SHA256_LEN];
    ssh_chunk_t mc = { msg, msg_len };
    if (!sha256_chunks_locked(&mc, 1U, digest)) {
        crypto_unlock();
        return false;
    }

    /* Step 2: ECDSA sign digest using CTR_DRBG (zero SHA-256 usage inside sign!) */
    mbedtls_ecp_group grp;
    mbedtls_mpi d, r, s;
    mbedtls_ecp_group_init(&grp);
    mbedtls_mpi_init(&d);
    mbedtls_mpi_init(&r);
    mbedtls_mpi_init(&s);

    uint8_t r_be[32], s_be[32];
    bool ok = (mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1) == 0) &&
              (mbedtls_mpi_read_binary(&d, kp->priv_d, SSH_P256_PRIV_LEN) == 0) &&
              (mbedtls_ecdsa_sign(&grp, &r, &s, &d, digest, sizeof(digest),
                                  mbedtls_ctr_drbg_random, &g_drbg) == 0) &&
              (mbedtls_mpi_write_binary(&r, r_be, sizeof(r_be)) == 0) &&
              (mbedtls_mpi_write_binary(&s, s_be, sizeof(s_be)) == 0);

    mbedtls_mpi_free(&s);
    mbedtls_mpi_free(&r);
    mbedtls_mpi_free(&d);
    mbedtls_ecp_group_free(&grp);
    crypto_unlock();

    if (!ok) {
        return false;
    }

    /* Encode RFC 5656 SSH signature blob: string "ecdsa-sha2-nistp256" || string (mpint r || mpint s) */
    uint8_t rs_buf[80];
    size_t rs_len = 0U;
    size_t n = ssh_encode_mpint(r_be, sizeof(r_be), rs_buf + rs_len, sizeof(rs_buf) - rs_len);
    if (n == 0U) return false;
    rs_len += n;
    n = ssh_encode_mpint(s_be, sizeof(s_be), rs_buf + rs_len, sizeof(rs_buf) - rs_len);
    if (n == 0U) return false;
    rs_len += n;

    const char *alg = "ecdsa-sha2-nistp256";
    size_t pos = 0U;
    n = ssh_encode_string((const uint8_t *)alg, strlen(alg), out_sig_blob + pos, out_max - pos);
    if (n == 0U) return false;
    pos += n;
    n = ssh_encode_string(rs_buf, rs_len, out_sig_blob + pos, out_max - pos);
    if (n == 0U) return false;
    pos += n;

    *out_len = pos;
    return true;
}

static bool parse_ssh_str(const uint8_t *buf, size_t buf_len, size_t *pos,
                          const uint8_t **out_ptr, size_t *out_len) {
    if (*pos + 4U > buf_len) return false;
    uint32_t slen = ssh_get_u32(buf + *pos);
    *pos += 4U;
    if (slen > buf_len - *pos) return false;
    *out_ptr = buf + *pos;
    *out_len = (size_t)slen;
    *pos += (size_t)slen;
    return true;
}

bool ssh_crypto_p256_verify_ssh(const uint8_t *pubkey_blob, size_t pubkey_blob_len,
                                const uint8_t *msg, size_t msg_len,
                                const uint8_t *sig_blob, size_t sig_blob_len) {
    if (pubkey_blob == NULL || msg == NULL || sig_blob == NULL) return false;

    /* Parse pubkey_blob: string "ecdsa-sha2-nistp256" || string "nistp256" || string Q(65) */
    size_t p = 0U;
    const uint8_t *alg, *curve, *q_ptr;
    size_t alg_len, curve_len, q_len;
    if (!parse_ssh_str(pubkey_blob, pubkey_blob_len, &p, &alg, &alg_len) ||
        !parse_ssh_str(pubkey_blob, pubkey_blob_len, &p, &curve, &curve_len) ||
        !parse_ssh_str(pubkey_blob, pubkey_blob_len, &p, &q_ptr, &q_len) ||
        p != pubkey_blob_len) {
        return false;
    }
    if (alg_len != 19U || memcmp(alg, "ecdsa-sha2-nistp256", 19U) != 0 ||
        curve_len != 8U || memcmp(curve, "nistp256", 8U) != 0 ||
        q_len != SSH_P256_PUB_LEN || q_ptr[0] != 0x04U) {
        return false;
    }

    /* Parse sig_blob: string "ecdsa-sha2-nistp256" || string (mpint r || mpint s) */
    size_t sp = 0U;
    const uint8_t *salg, *rs_ptr;
    size_t salg_len, rs_len;
    if (!parse_ssh_str(sig_blob, sig_blob_len, &sp, &salg, &salg_len) ||
        !parse_ssh_str(sig_blob, sig_blob_len, &sp, &rs_ptr, &rs_len) ||
        sp != sig_blob_len) {
        return false;
    }
    if (salg_len != 19U || memcmp(salg, "ecdsa-sha2-nistp256", 19U) != 0) {
        return false;
    }

    size_t rp = 0U;
    const uint8_t *r_ptr, *s_ptr;
    size_t r_len, s_len;
    if (!parse_ssh_str(rs_ptr, rs_len, &rp, &r_ptr, &r_len) ||
        !parse_ssh_str(rs_ptr, rs_len, &rp, &s_ptr, &s_len) ||
        rp != rs_len || r_len == 0U || s_len == 0U || r_len > 33U || s_len > 33U) {
        return false;
    }
    /* Reject negative SSH mpints (MSB set) */
    if ((r_ptr[0] & 0x80U) != 0U || (s_ptr[0] & 0x80U) != 0U) {
        return false;
    }

    crypto_lock();
    if (!g_crypto_ready) {
        crypto_unlock();
        return false;
    }

    uint8_t digest[SSH_SHA256_LEN];
    ssh_chunk_t mc = { msg, msg_len };
    if (!sha256_chunks_locked(&mc, 1U, digest)) {
        crypto_unlock();
        return false;
    }

    mbedtls_ecp_group grp;
    mbedtls_ecp_point Q;
    mbedtls_mpi r, s;
    mbedtls_ecp_group_init(&grp);
    mbedtls_ecp_point_init(&Q);
    mbedtls_mpi_init(&r);
    mbedtls_mpi_init(&s);

    bool ok = (mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1) == 0) &&
              (mbedtls_ecp_point_read_binary(&grp, &Q, q_ptr, q_len) == 0) &&
              (mbedtls_ecp_check_pubkey(&grp, &Q) == 0) &&
              (mbedtls_mpi_read_binary(&r, r_ptr, r_len) == 0) &&
              (mbedtls_mpi_read_binary(&s, s_ptr, s_len) == 0) &&
              (mbedtls_ecdsa_verify(&grp, digest, sizeof(digest), &Q, &r, &s) == 0);

    mbedtls_mpi_free(&s);
    mbedtls_mpi_free(&r);
    mbedtls_ecp_point_free(&Q);
    mbedtls_ecp_group_free(&grp);
    crypto_unlock();
    return ok;
}

bool ssh_crypto_parse_openssh_p256_pubkey(const char *line,
                                          uint8_t *out_blob, size_t out_max, size_t *out_len) {
    if (line == NULL || out_blob == NULL || out_len == NULL) return false;
    const char *prefix = "ecdsa-sha2-nistp256 ";
    size_t plen = strlen(prefix);
    if (strncmp(line, prefix, plen) != 0) {
        return false;
    }
    const char *b64 = line + plen;
    while (*b64 == ' ' || *b64 == '\t') b64++;
    size_t b64_len = 0U;
    while (b64[b64_len] != '\0' && b64[b64_len] != ' ' &&
           b64[b64_len] != '\t' && b64[b64_len] != '\r' && b64[b64_len] != '\n') {
        b64_len++;
    }
    if (b64_len == 0U) return false;

    size_t olen = 0U;
    if (mbedtls_base64_decode(out_blob, out_max, &olen, (const unsigned char *)b64, b64_len) != 0) {
        return false;
    }

    /* Validate wire structure matches ecdsa-sha2-nistp256 + nistp256 + 65B uncompressed point */
    size_t p = 0U;
    const uint8_t *alg, *curve, *q_ptr;
    size_t alg_len, curve_len, q_len;
    if (!parse_ssh_str(out_blob, olen, &p, &alg, &alg_len) ||
        !parse_ssh_str(out_blob, olen, &p, &curve, &curve_len) ||
        !parse_ssh_str(out_blob, olen, &p, &q_ptr, &q_len) ||
        p != olen || alg_len != 19U || memcmp(alg, "ecdsa-sha2-nistp256", 19U) != 0 ||
        curve_len != 8U || memcmp(curve, "nistp256", 8U) != 0 ||
        q_len != SSH_P256_PUB_LEN || q_ptr[0] != 0x04U) {
        return false;
    }

    *out_len = olen;
    return true;
}

/* ================= Hardware + Software Known-Answer Self-Test ================= */

bool ssh_crypto_selftest_with_scratch(uint8_t ek_buf[MLKEM768_EK_BYTES],
                                      uint8_t dk_buf[MLKEM768_DK_BYTES],
                                      uint8_t ct_buf[MLKEM768_CT_BYTES],
                                      mlkem768_work_t *mw) {
    if (ek_buf == NULL || dk_buf == NULL || ct_buf == NULL || mw == NULL) {
        return false;
    }
    if (!ssh_crypto_init()) {
        return false;
    }

    /* 1. SHA-256 NIST FIPS 180-4 KAT ("abc") */
    static const uint8_t exp_sha256_abc[32] = {
        0xBA,0x78,0x16,0xBF,0x8F,0x01,0xCF,0xEA,0x41,0x41,0x40,0xDE,0x5D,0xAE,0x22,0x23,
        0xB0,0x03,0x61,0xA3,0x96,0x17,0x7A,0x9C,0xB4,0x10,0xFF,0x61,0xF2,0x00,0x15,0xAD
    };
    uint8_t digest[32];
    ssh_chunk_t c_abc = { (const uint8_t *)"abc", 3U };
    if (!ssh_crypto_sha256_chunks(&c_abc, 1U, digest) || !ssh_ct_memeq(digest, exp_sha256_abc, 32U)) {
        return false;
    }

    /* 2. HMAC-SHA256 RFC 4231 Test Case 2 (key="Jefe", data="what do ya want for nothing?") */
    static const uint8_t exp_hmac_tc2[32] = {
        0x5B,0xDC,0xC1,0x46,0xBF,0x60,0x75,0x4E,0x6A,0x04,0x24,0x26,0x08,0x95,0x75,0xC7,
        0x5A,0x00,0x3F,0x08,0x9D,0x27,0x39,0x83,0x9D,0xEC,0x58,0xB9,0x64,0xEC,0x38,0x43
    };
    const uint8_t *k2 = (const uint8_t *)"Jefe";
    ssh_chunk_t d2 = { (const uint8_t *)"what do ya want for nothing?", 28U };
    if (!ssh_crypto_hmac_sha256_chunks(k2, 4U, &d2, 1U, digest) || !ssh_ct_memeq(digest, exp_hmac_tc2, 32U)) {
        return false;
    }

    /* 3. AES-128-CTR NIST SP 800-38A F.5.1, split off block boundaries to check the kept keystream */
    static const uint8_t aes_key[16] = {
        0x2b,0x7e,0x15,0x16,0x28,0xae,0xd2,0xa6,0xab,0xf7,0x15,0x88,0x09,0xcf,0x4f,0x3c
    };
    static const uint8_t aes_ctr[16] = {
        0xf0,0xf1,0xf2,0xf3,0xf4,0xf5,0xf6,0xf7,0xf8,0xf9,0xfa,0xfb,0xfc,0xfd,0xfe,0xff
    };
    static const uint8_t aes_pt[32] = {
        0x6b,0xc1,0xbe,0xe2,0x2e,0x40,0x9f,0x96,0xe9,0x3d,0x7e,0x11,0x73,0x93,0x17,0x2a,
        0xae,0x2d,0x8a,0x57,0x1e,0x03,0xac,0x9c,0x9e,0xb7,0x6f,0xac,0x45,0xaf,0x8e,0x51
    };
    static const uint8_t exp_aes_ct[32] = {
        0x87,0x4d,0x61,0x91,0xb6,0x20,0xe3,0x26,0x1b,0xef,0x68,0x64,0x99,0x0d,0xb6,0xce,
        0x98,0x06,0xf6,0x6b,0x79,0x70,0xfd,0xff,0x86,0x17,0x18,0x7b,0xb9,0xff,0xfd,0xff
    };
    ssh_aes_ctr_state_t aes_st;
    ssh_aes_ctr_init(&aes_st, aes_key, aes_ctr);
    bool aes_ok = ssh_aes_ctr_crypt(&aes_st, aes_pt, digest, 5U) &&
                  ssh_aes_ctr_crypt(&aes_st, aes_pt + 5, digest + 5, 27U) &&
                  ssh_ct_memeq(digest, exp_aes_ct, 32U);
    ssh_crypto_zeroize(&aes_st, sizeof(aes_st));
    if (!aes_ok) {
        return false;
    }

    /* 4. X25519 RFC 7748 Section 6.1 KAT (verifies exact LE wire byte order!) */
    static const uint8_t alice_priv[32] = {
        0x77,0x07,0x6d,0x0a,0x73,0x18,0xa5,0x7d,0x3c,0x16,0xc1,0x72,0x51,0xb2,0x66,0x45,
        0xdf,0x4c,0x2f,0x87,0xeb,0xc0,0x99,0x2a,0xb1,0x77,0xfb,0xa5,0x1d,0xb9,0x2c,0x2a
    };
    static const uint8_t bob_pub[32] = {
        0xde,0x9e,0xdb,0x7d,0x7b,0x7d,0xc1,0xb4,0xd3,0x5b,0x61,0xc2,0xec,0xe4,0x35,0x37,
        0x3f,0x83,0x43,0xc8,0x5b,0x78,0x67,0x4d,0xad,0xfc,0x7e,0x14,0x6f,0x88,0x2b,0x4f
    };
    static const uint8_t exp_shared[32] = {
        0x4a,0x5d,0x9d,0x5b,0xa4,0xce,0x2d,0xe1,0x72,0x8e,0x3b,0xf4,0x80,0x35,0x0f,0x25,
        0xe0,0x7e,0x21,0xc9,0x47,0xd1,0x9e,0x33,0x76,0xf0,0x9b,0x3c,0x1e,0x16,0x17,0x42
    };
    uint8_t shared[32];
    if (!ssh_crypto_x25519_shared(alice_priv, bob_pub, shared) || !ssh_ct_memeq(shared, exp_shared, 32U)) {
        return false;
    }

    /* 5. ECDSA P-256 ephemeral keygen + SSH sign + SSH verify (and bad-msg reject) */
    ssh_p256_keypair_t kp;
    if (!ssh_crypto_p256_gen_ephemeral(&kp)) {
        return false;
    }
    const uint8_t msg[] = "MagentaRTOS-SSH-SelfTest";
    uint8_t sig[128];
    size_t sig_len = 0U;
    bool ec_ok = ssh_crypto_p256_sign_ssh(&kp, msg, sizeof(msg) - 1U, sig, sizeof(sig), &sig_len) &&
                 ssh_crypto_p256_verify_ssh(kp.ssh_blob, kp.ssh_blob_len, msg, sizeof(msg) - 1U, sig, sig_len) &&
                 !ssh_crypto_p256_verify_ssh(kp.ssh_blob, kp.ssh_blob_len, (const uint8_t *)"tampered", 8U, sig, sig_len);
    ssh_crypto_zeroize(&kp, sizeof(kp));
    if (!ec_ok) {
        return false;
    }

    /*
     * 6. ML-KEM-768 deterministic KAT (FIPS 203 KeyGen/Encaps/Decaps + Implicit Rejection + §7.2 check)
     * Provenance: cross-verified against OpenSSL 3.5.5 native ML-KEM-768 (hexseed/hexikme).
     * Runs outside g_crypto_mutex using caller-provided scratch buffers (zero extra BSS/stack).
     */
    static const uint8_t kat_d[32] = {
        0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,
        0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f
    };
    static const uint8_t kat_z[32] = {
        0x20,0x21,0x22,0x23,0x24,0x25,0x26,0x27,0x28,0x29,0x2a,0x2b,0x2c,0x2d,0x2e,0x2f,
        0x30,0x31,0x32,0x33,0x34,0x35,0x36,0x37,0x38,0x39,0x3a,0x3b,0x3c,0x3d,0x3e,0x3f
    };
    static const uint8_t kat_m[32] = {
        0x40,0x41,0x42,0x43,0x44,0x45,0x46,0x47,0x48,0x49,0x4a,0x4b,0x4c,0x4d,0x4e,0x4f,
        0x50,0x51,0x52,0x53,0x54,0x55,0x56,0x57,0x58,0x59,0x5a,0x5b,0x5c,0x5d,0x5e,0x5f
    };
    static const uint8_t exp_ek_h[32] = {
        0x0b,0x79,0x34,0xc8,0x31,0x25,0xc7,0x88,0x99,0x5e,0x2b,0xa6,0xbd,0x76,0x1e,0x33,
        0x04,0x6b,0x3e,0x40,0x57,0x1b,0xe5,0x3e,0x02,0x33,0x09,0xa2,0x9f,0x39,0x8c,0xc9
    };
    static const uint8_t exp_dk_h[32] = {
        0xda,0xc2,0x68,0xbd,0xe6,0xa8,0xdd,0x23,0x8e,0x98,0x87,0x11,0x7d,0x6b,0x66,0x4e,
        0x7a,0x7a,0x93,0x50,0xad,0x6b,0x7c,0x08,0xa9,0x48,0xe5,0x04,0x80,0x95,0x72,0xa5
    };
    static const uint8_t exp_ct_h[32] = {
        0xdb,0xf4,0xe9,0xaa,0x48,0xb0,0x78,0xad,0x46,0xec,0x1c,0x9c,0x47,0xbd,0xa8,0xc2,
        0xd2,0xfe,0xc9,0xd0,0xe7,0xa2,0x1b,0xd4,0x8d,0x22,0x38,0xa2,0xab,0xed,0xb8,0x56
    };
    static const uint8_t exp_ss_ok[32] = {
        0x9c,0xdd,0xd0,0x89,0xff,0xe7,0x0e,0x39,0x96,0xe7,0x6f,0x7c,0x8d,0x06,0x74,0x6d,
        0xf3,0x4d,0x07,0xe8,0x65,0x7b,0xc0,0xfc,0xf2,0xbb,0x0e,0x1c,0x30,0x84,0xae,0xa1
    };
    static const uint8_t exp_ss_rej[32] = {
        0xdc,0xfc,0x80,0xc6,0xdb,0x46,0xff,0x70,0x28,0xe3,0xa4,0x39,0x86,0x51,0xc0,0x63,
        0xae,0x7a,0x42,0xc1,0x07,0xa6,0xdc,0x8c,0xb0,0x71,0x41,0x86,0x16,0x98,0xab,0x92
    };

    uint8_t ss_enc[MLKEM768_SS_BYTES];
    uint8_t ss_dec[MLKEM768_SS_BYTES];
    ssh_chunk_t ch;
    bool pq_ok = mlkem768_keygen_internal(mw, kat_d, kat_z, ek_buf, dk_buf);
    if (pq_ok) {
        ch.data = ek_buf; ch.len = MLKEM768_EK_BYTES;
        pq_ok = ssh_crypto_sha256_chunks(&ch, 1U, digest) && ssh_ct_memeq(digest, exp_ek_h, 32U);
    }
    if (pq_ok) {
        ch.data = dk_buf; ch.len = MLKEM768_DK_BYTES;
        pq_ok = ssh_crypto_sha256_chunks(&ch, 1U, digest) && ssh_ct_memeq(digest, exp_dk_h, 32U);
    }
    if (pq_ok) {
        pq_ok = mlkem768_encaps_internal(mw, ek_buf, kat_m, ct_buf, ss_enc) &&
                ssh_ct_memeq(ss_enc, exp_ss_ok, MLKEM768_SS_BYTES);
    }
    if (pq_ok) {
        ch.data = ct_buf; ch.len = MLKEM768_CT_BYTES;
        pq_ok = ssh_crypto_sha256_chunks(&ch, 1U, digest) && ssh_ct_memeq(digest, exp_ct_h, 32U);
    }
    if (pq_ok) {
        pq_ok = mlkem768_decaps_internal(mw, dk_buf, ct_buf, ss_dec) &&
                ssh_ct_memeq(ss_dec, exp_ss_ok, MLKEM768_SS_BYTES);
    }
    if (pq_ok) {
        /* Implicit rejection KAT (ct[0] ^= 0x01) */
        ct_buf[0] ^= 0x01U;
        pq_ok = mlkem768_decaps_internal(mw, dk_buf, ct_buf, ss_dec) &&
                ssh_ct_memeq(ss_dec, exp_ss_rej, MLKEM768_SS_BYTES);
    }
    if (pq_ok) {
        /* FIPS 203 §7.2 negative check: coeff 0 = 3329 MUST be rejected */
        ek_buf[0] = (uint8_t)(3329U & 0xFFU);
        ek_buf[1] = (uint8_t)((ek_buf[1] & 0xF0U) | ((3329U >> 8) & 0x0FU));
        pq_ok = !mlkem768_encaps_internal(mw, ek_buf, kat_m, ct_buf, ss_enc);
    }

    ssh_crypto_zeroize(ss_enc, sizeof(ss_enc));
    ssh_crypto_zeroize(ss_dec, sizeof(ss_dec));
    ssh_crypto_zeroize(ek_buf, MLKEM768_EK_BYTES);
    ssh_crypto_zeroize(dk_buf, MLKEM768_DK_BYTES);
    ssh_crypto_zeroize(ct_buf, MLKEM768_CT_BYTES);
    mlkem768_zeroize(mw, sizeof(*mw));
    return pq_ok;
}

#ifdef MAGENTA_HOST_TEST
bool ssh_crypto_selftest(void) {
    uint8_t ek[MLKEM768_EK_BYTES];
    uint8_t dk[MLKEM768_DK_BYTES];
    uint8_t ct[MLKEM768_CT_BYTES];
    mlkem768_work_t mw;
    return ssh_crypto_selftest_with_scratch(ek, dk, ct, &mw);
}
#endif
