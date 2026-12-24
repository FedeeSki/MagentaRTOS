#ifndef MAGENTA_SSH_CRYPTO_H
#define MAGENTA_SSH_CRYPTO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "mlkem768.h"

/*
 * MagentaRTOS SSHv2 Cryptographic Primitives Layer (Mbed TLS 3.6.6 + RP2350 HW TRNG/SHA-256)
 *
 * Thread-safety & HW-lock invariant (ADR-0004):
 *   - Every public function in this module acquires the internal global g_crypto_mutex
 *     before touching Mbed TLS static heap (32 KB), CTR_DRBG, or SHA-256 hardware, and
 *     releases it before returning (never held across network I/O).
 *   - Every SHA-256 hardware context is opened, updated, finished, and freed strictly
 *     within a single locked call (never two simultaneous SHA-256 contexts).
 */

#define SSH_SHA256_LEN         32U
#define SSH_X25519_KEY_LEN     32U
#define SSH_P256_PRIV_LEN      32U
#define SSH_P256_PUB_LEN       65U  /* Uncompressed 0x04 || X(32) || Y(32) */
#define SSH_AES128_KEY_LEN     16U
#define SSH_AES128_IV_LEN      16U
#define SSH_HMAC_KEY_LEN       32U
#define SSH_HOSTKEY_BLOB_MAX   128U

typedef struct {
    uint8_t priv_d[SSH_P256_PRIV_LEN];       /* Big-endian P-256 private scalar */
    uint8_t pub_q[SSH_P256_PUB_LEN];         /* Uncompressed 0x04 || X || Y */
    uint8_t ssh_blob[SSH_HOSTKEY_BLOB_MAX];  /* SSH wire blob: string "ecdsa-sha2-nistp256" ... */
    size_t  ssh_blob_len;
    uint8_t fingerprint[SSH_SHA256_LEN];     /* SHA-256(ssh_blob) */
    bool    ephemeral;
} ssh_p256_keypair_t;

typedef struct {
    uint8_t key[SSH_AES128_KEY_LEN];
    uint8_t counter[SSH_AES128_IV_LEN];
    uint8_t stream_block[16];
    size_t  nc_off;
    bool    active;
} ssh_aes_ctr_state_t;

typedef struct {
    const uint8_t *data;
    size_t         len;
} ssh_chunk_t;

/* Lifecycle & Self-Test */
bool ssh_crypto_init(void);
bool ssh_crypto_selftest_with_scratch(uint8_t ek_buf[MLKEM768_EK_BYTES],
                                      uint8_t dk_buf[MLKEM768_DK_BYTES],
                                      uint8_t ct_buf[MLKEM768_CT_BYTES],
                                      mlkem768_work_t *mw);
#ifdef MAGENTA_HOST_TEST
bool ssh_crypto_selftest(void);
#endif
void ssh_crypto_zeroize(void *buf, size_t len);
void ssh_crypto_get_heap_stats(size_t *out_max_used, size_t *out_cur_used);

/* Constant-time byte comparison (returns true iff equal) */
bool ssh_ct_memeq(const uint8_t *a, const uint8_t *b, size_t len);

/* Random bytes from TRNG-seeded CTR_DRBG */
bool ssh_crypto_random(uint8_t *out, size_t len);

/* Single-context SHA-256 over scatter-gather chunks */
bool ssh_crypto_sha256_chunks(const ssh_chunk_t *chunks, size_t num_chunks, uint8_t out[SSH_SHA256_LEN]);

/* Single-context HMAC-SHA2-256 (two sequential SHA-256 passes, zero clone/overlap) */
bool ssh_crypto_hmac_sha256_chunks(const uint8_t *key, size_t key_len,
                                   const ssh_chunk_t *chunks, size_t num_chunks,
                                   uint8_t out[SSH_SHA256_LEN]);

/* AES-128-CTR (RFC 4344) */
void ssh_aes_ctr_init(ssh_aes_ctr_state_t *st, const uint8_t key[SSH_AES128_KEY_LEN],
                      const uint8_t iv[SSH_AES128_IV_LEN]);
bool ssh_aes_ctr_crypt(ssh_aes_ctr_state_t *st, const uint8_t *in, uint8_t *out, size_t len);

/* X25519 (curve25519-sha256, RFC 8731) */
bool ssh_crypto_x25519_gen_keypair(uint8_t priv_out[SSH_X25519_KEY_LEN],
                                   uint8_t pub_out[SSH_X25519_KEY_LEN]);
bool ssh_crypto_x25519_shared(const uint8_t priv[SSH_X25519_KEY_LEN],
                              const uint8_t peer_pub[SSH_X25519_KEY_LEN],
                              uint8_t shared_out[SSH_X25519_KEY_LEN]);

/* ECDSA NIST P-256 (ecdsa-sha2-nistp256, RFC 5656) */
bool ssh_crypto_p256_load_hex(const char *priv_hex64, ssh_p256_keypair_t *out_kp);
bool ssh_crypto_p256_gen_ephemeral(ssh_p256_keypair_t *out_kp);
bool ssh_crypto_p256_sign_ssh(const ssh_p256_keypair_t *kp,
                              const uint8_t *msg, size_t msg_len,
                              uint8_t *out_sig_blob, size_t out_max, size_t *out_len);
bool ssh_crypto_p256_verify_ssh(const uint8_t *pubkey_blob, size_t pubkey_blob_len,
                                const uint8_t *msg, size_t msg_len,
                                const uint8_t *sig_blob, size_t sig_blob_len);

/* Parse OpenSSH authorized key line "ecdsa-sha2-nistp256 AAAA..." into wire pubkey blob */
bool ssh_crypto_parse_openssh_p256_pubkey(const char *line,
                                          uint8_t *out_blob, size_t out_max, size_t *out_len);

/* Encode raw big-endian unsigned integer as SSH mpint (4-byte len + minimal positive bytes) */
size_t ssh_encode_mpint(const uint8_t *be_bytes, size_t len, uint8_t *out, size_t out_max);

/* Encode raw bytes as SSH string (4-byte BE len + payload) */
size_t ssh_encode_string(const uint8_t *data, size_t len, uint8_t *out, size_t out_max);

/* Big-endian 32-bit helpers */
static inline uint32_t ssh_get_u32(const uint8_t p[4]) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  | (uint32_t)p[3];
}

static inline void ssh_put_u32(uint8_t p[4], uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v & 0xFFU);
}

#endif /* MAGENTA_SSH_CRYPTO_H */
