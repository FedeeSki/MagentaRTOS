#ifndef MAGENTA_MLKEM768_H
#define MAGENTA_MLKEM768_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * MagentaRTOS ML-KEM-768 (algorithm per NIST FIPS 203) & FIPS 202 (SHA-3 / SHAKE)
 *
 * Design invariants:
 *   - Pure C99, zero external dependencies, zero malloc, zero mutable globals.
 *   - Caller-supplied mlkem768_work_t workspace (<= 7424 B) holds all polynomial
 *     scratch buffers, Keccak state, and temporary secrets (m, k_bar, k_rej, kr,
 *     coins) off the task stack, and is zeroized on every exit path.
 *   - Constant-time arithmetic over Z_3329[X]/(X^256+1): no division/modulo
 *     instructions, no secret-dependent branches, integer masks with compiler
 *     value barriers for csubq, Decompress_1, and implicit rejection cmov.
 *   - Enforces FIPS 203 Section 7.2 (ek modulus check: all 768 coeffs < 3329)
 *     and Section 7.3 (dk hash check: SHA3-256(ek) == dk[2336..2367]).
 */

#define MLKEM768_K            3U
#define MLKEM768_N            256U
#define MLKEM768_Q            3329

#define MLKEM768_EK_BYTES     1184U /* 384 * k + 32 */
#define MLKEM768_DK_BYTES     2400U /* 384 * k + 1184 + 32 + 32 */
#define MLKEM768_CT_BYTES     1088U /* 32 * (10 * k + 4) */
#define MLKEM768_SS_BYTES     32U
#define MLKEM768_SEED_BYTES   32U

/* RNG callback matching ssh_crypto_random(out, len) */
typedef bool (*mlkem768_rng_fn)(uint8_t *out, size_t len);

/*
 * Explicit caller-owned workspace for ML-KEM-768 KeyGen / Encaps / Decaps.
 * Matrix A_hat is streamed one polynomial at a time from SHAKE128 (512 B vs 4608 B).
 */
typedef struct {
    uint64_t keccak_st[25];
    uint8_t  xof_buf[168];
    int16_t  pv0[MLKEM768_K][MLKEM768_N];
    int16_t  pv1[MLKEM768_K][MLKEM768_N];
    int16_t  pv2[MLKEM768_K][MLKEM768_N];
    int16_t  p0[MLKEM768_N];
    int16_t  p1[MLKEM768_N];
    uint8_t  ct_cmp[MLKEM768_CT_BYTES];
    uint8_t  m[MLKEM768_SEED_BYTES];
    uint8_t  k_bar[MLKEM768_SS_BYTES];
    uint8_t  k_rej[MLKEM768_SS_BYTES];
    uint8_t  kr[64];
    uint8_t  coins[MLKEM768_SEED_BYTES];
} mlkem768_work_t;

_Static_assert(sizeof(mlkem768_work_t) <= 7424U, "mlkem768_work_t exceeds 7424 B SRAM budget");

/* Secure zeroization (volatile write barrier) */
void mlkem768_zeroize(void *buf, size_t len);

/* FIPS 202 helpers (SHA3-256, SHA3-512, SHAKE128, SHAKE256) */
void mlkem_sha3_256(uint64_t st[25], const uint8_t *in, size_t in_len, uint8_t out[32]);
void mlkem_sha3_512(uint64_t st[25], const uint8_t *in, size_t in_len, uint8_t out[64]);
void mlkem_shake128(uint64_t st[25], const uint8_t *in, size_t in_len, uint8_t *out, size_t out_len);
void mlkem_shake256(uint64_t st[25], const uint8_t *in, size_t in_len, uint8_t *out, size_t out_len);

/* FIPS 203 Section 7.2 encapsulation key modulus check (all 768 12-bit coeffs < 3329) */
bool mlkem768_ek_is_valid(const uint8_t ek[MLKEM768_EK_BYTES]);

/* Deterministic internal FIPS 203 algorithms (for KAT verification & unit testing) */
bool mlkem768_keygen_internal(mlkem768_work_t *work,
                              const uint8_t d[MLKEM768_SEED_BYTES],
                              const uint8_t z[MLKEM768_SEED_BYTES],
                              uint8_t ek_out[MLKEM768_EK_BYTES],
                              uint8_t dk_out[MLKEM768_DK_BYTES]);

bool mlkem768_encaps_internal(mlkem768_work_t *work,
                              const uint8_t ek[MLKEM768_EK_BYTES],
                              const uint8_t m[MLKEM768_SEED_BYTES],
                              uint8_t ct_out[MLKEM768_CT_BYTES],
                              uint8_t ss_out[MLKEM768_SS_BYTES]);

bool mlkem768_decaps_internal(mlkem768_work_t *work,
                              const uint8_t dk[MLKEM768_DK_BYTES],
                              const uint8_t ct[MLKEM768_CT_BYTES],
                              uint8_t ss_out[MLKEM768_SS_BYTES]);

/* Randomized FIPS 203 public API */
bool mlkem768_keygen(mlkem768_work_t *work,
                     mlkem768_rng_fn rng,
                     uint8_t ek_out[MLKEM768_EK_BYTES],
                     uint8_t dk_out[MLKEM768_DK_BYTES]);

bool mlkem768_encaps(mlkem768_work_t *work,
                     const uint8_t ek[MLKEM768_EK_BYTES],
                     mlkem768_rng_fn rng,
                     uint8_t ct_out[MLKEM768_CT_BYTES],
                     uint8_t ss_out[MLKEM768_SS_BYTES]);

bool mlkem768_decaps(mlkem768_work_t *work,
                     const uint8_t dk[MLKEM768_DK_BYTES],
                     const uint8_t ct[MLKEM768_CT_BYTES],
                     uint8_t ss_out[MLKEM768_SS_BYTES]);

#ifdef MAGENTA_HOST_TEST
/* Host-only unit test hooks for exhaustive divisionless Compress/Decompress verification */
uint16_t mlkem768_test_compress_d(uint16_t x, uint32_t d);
uint16_t mlkem768_test_decompress_d(uint16_t y, uint32_t d);
#endif

#endif /* MAGENTA_MLKEM768_H */
