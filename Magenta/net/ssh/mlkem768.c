#include "mlkem768.h"
#include <string.h>

/*
 * MagentaRTOS ML-KEM-768 (algorithm per NIST FIPS 203) & FIPS 202 (Keccak-f[1600])
 *
 * All secret-handling routines use pure integer masks protected by compiler value
 * barriers and avoid division/modulo instructions and secret-dependent branches.
 */

#if defined(__GNUC__) && !defined(__clang__)
#define MLKEM_NOINLINE __attribute__((noinline, noclone))
static inline uint32_t ct_barrier_u32(uint32_t v) {
    __asm__ volatile("" : "+r"(v));
    return v;
}
#elif defined(__clang__)
#define MLKEM_NOINLINE __attribute__((noinline))
static inline uint32_t ct_barrier_u32(uint32_t v) {
    __asm__ volatile("" : "+r"(v));
    return v;
}
#else
#define MLKEM_NOINLINE
static inline uint32_t ct_barrier_u32(uint32_t v) {
    volatile uint32_t x = v;
    return x;
}
#endif

void mlkem768_zeroize(void *buf, size_t len) {
    if (buf == NULL || len == 0U) {
        return;
    }
    volatile uint8_t *p = (volatile uint8_t *)buf;
    for (size_t i = 0U; i < len; i++) {
        p[i] = 0U;
    }
}

/* Constant-time inequality mask: returns 0x00 if equal, 0xFF if any byte differs (no bool!) */
static MLKEM_NOINLINE uint8_t mlkem_ct_neq_mask(const uint8_t *a, const uint8_t *b, size_t len) {
    uint32_t diff = 0U;
    for (size_t i = 0U; i < len; i++) {
        diff |= (uint32_t)(a[i] ^ b[i]);
    }
    uint32_t nz = ct_barrier_u32((diff | (0U - diff)) >> 31);
    return (uint8_t)(0U - nz);
}

/* Constant-time conditional select: out[i] = (mask==0x00) ? on_eq[i] : on_neq[i] */
static MLKEM_NOINLINE void mlkem_cmov_ct(uint8_t *out,
                                         const uint8_t *on_eq,
                                         const uint8_t *on_neq,
                                         size_t len,
                                         uint8_t neq_mask) {
    uint32_t m = ct_barrier_u32((uint32_t)neq_mask);
    uint8_t m8 = (uint8_t)m;
    uint8_t nm8 = (uint8_t)(~m8);
    for (size_t i = 0U; i < len; i++) {
        out[i] = (uint8_t)((on_eq[i] & nm8) | (on_neq[i] & m8));
    }
}

/* =========================================================================
 * FIPS 202: Keccak-f[1600], SHA3-256, SHA3-512, SHAKE128, SHAKE256
 * ========================================================================= */

static inline uint64_t rotl64(uint64_t x, uint32_t n) {
    return (x << n) | (x >> (64U - n));
}

static inline uint64_t load_le64(const uint8_t p[8]) {
    return ((uint64_t)p[0])        |
           ((uint64_t)p[1] << 8)   |
           ((uint64_t)p[2] << 16)  |
           ((uint64_t)p[3] << 24)  |
           ((uint64_t)p[4] << 32)  |
           ((uint64_t)p[5] << 40)  |
           ((uint64_t)p[6] << 48)  |
           ((uint64_t)p[7] << 56);
}

static inline void store_le64(uint8_t p[8], uint64_t v) {
    p[0] = (uint8_t)(v);
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
    p[4] = (uint8_t)(v >> 32);
    p[5] = (uint8_t)(v >> 40);
    p[6] = (uint8_t)(v >> 48);
    p[7] = (uint8_t)(v >> 56);
}

static const uint64_t KECCAK_RC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL,
    0x800000000000808AULL, 0x8000000080008000ULL,
    0x000000000000808BULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL,
    0x000000000000008AULL, 0x0000000000000088ULL,
    0x0000000080008009ULL, 0x000000008000000AULL,
    0x000000008000808BULL, 0x800000000000008BULL,
    0x8000000000008089ULL, 0x8000000000008003ULL,
    0x8000000000008002ULL, 0x8000000000000080ULL,
    0x000000000000800AULL, 0x800000008000000AULL,
    0x8000000080008081ULL, 0x8000000000008080ULL,
    0x0000000080000001ULL, 0x8000000080008008ULL
};

static const uint8_t KECCAK_ROTC[24] = {
    1,  3,  6, 10, 15, 21, 28, 36, 45, 55,  2, 14,
   27, 41, 56,  8, 25, 43, 62, 18, 39, 61, 20, 44
};

static const uint8_t KECCAK_PILN[24] = {
   10,  7, 11, 17, 18,  3,  5, 16,  8, 21, 24,  4,
   15, 23, 19, 13, 12,  2, 20, 14, 22,  9,  6,  1
};

static MLKEM_NOINLINE void keccak_f1600(uint64_t st[25]) {
    uint64_t bc[5];
    for (uint32_t r = 0U; r < 24U; r++) {
        /* Theta */
        for (uint32_t i = 0U; i < 5U; i++) {
            bc[i] = st[i] ^ st[i + 5U] ^ st[i + 10U] ^ st[i + 15U] ^ st[i + 20U];
        }
        for (uint32_t i = 0U; i < 5U; i++) {
            uint64_t t = bc[(i + 4U) % 5U] ^ rotl64(bc[(i + 1U) % 5U], 1U);
            for (uint32_t j = 0U; j < 25U; j += 5U) {
                st[j + i] ^= t;
            }
        }
        /* Rho + Pi */
        uint64_t t = st[1];
        for (uint32_t i = 0U; i < 24U; i++) {
            uint32_t j = KECCAK_PILN[i];
            bc[0] = st[j];
            st[j] = rotl64(t, KECCAK_ROTC[i]);
            t = bc[0];
        }
        /* Chi */
        for (uint32_t j = 0U; j < 25U; j += 5U) {
            for (uint32_t i = 0U; i < 5U; i++) {
                bc[i] = st[j + i];
            }
            for (uint32_t i = 0U; i < 5U; i++) {
                st[j + i] ^= (~bc[(i + 1U) % 5U]) & bc[(i + 2U) % 5U];
            }
        }
        /* Iota */
        st[0] ^= KECCAK_RC[r];
    }
    mlkem768_zeroize(bc, sizeof(bc));
}

typedef struct {
    const uint8_t *data;
    size_t         len;
} keccak_chunk_t;

static MLKEM_NOINLINE void keccak_absorb_finalize(uint64_t st[25],
                                   size_t rate,
                                   uint8_t domain_pad,
                                   const keccak_chunk_t *chunks,
                                   size_t num_chunks) {
    uint8_t block[168];
    memset(st, 0, 25U * sizeof(uint64_t));
    size_t pos = 0U;

    for (size_t c = 0U; c < num_chunks; c++) {
        const uint8_t *p = chunks[c].data;
        size_t rem = chunks[c].len;
        while (rem > 0U) {
            if (pos == 0U && rem >= rate) {
                for (size_t i = 0U; i < rate / 8U; i++) {
                    st[i] ^= load_le64(p + 8U * i);
                }
                keccak_f1600(st);
                p += rate;
                rem -= rate;
            } else {
                size_t take = rate - pos;
                if (take > rem) {
                    take = rem;
                }
                memcpy(block + pos, p, take);
                pos += take;
                p += take;
                rem -= take;
                if (pos == rate) {
                    for (size_t i = 0U; i < rate / 8U; i++) {
                        st[i] ^= load_le64(block + 8U * i);
                    }
                    keccak_f1600(st);
                    pos = 0U;
                }
            }
        }
    }

    memset(block + pos, 0, rate - pos);
    block[pos] ^= domain_pad;
    block[rate - 1U] ^= 0x80U;
    for (size_t i = 0U; i < rate / 8U; i++) {
        st[i] ^= load_le64(block + 8U * i);
    }
    keccak_f1600(st);
    mlkem768_zeroize(block, sizeof(block));
}

static void keccak_squeeze_block(uint64_t st[25], size_t rate, uint8_t *out) {
    for (size_t i = 0U; i < rate / 8U; i++) {
        store_le64(out + 8U * i, st[i]);
    }
    keccak_f1600(st);
}

static void keccak_squeeze_bytes(uint64_t st[25], size_t rate, uint8_t *out, size_t out_len) {
    uint8_t block[168];
    size_t pos = 0U;
    while (pos < out_len) {
        size_t take = out_len - pos;
        if (take > rate) {
            take = rate;
        }
        for (size_t i = 0U; i < rate / 8U; i++) {
            store_le64(block + 8U * i, st[i]);
        }
        memcpy(out + pos, block, take);
        pos += take;
        if (pos < out_len) {
            keccak_f1600(st);
        }
    }
    mlkem768_zeroize(block, sizeof(block));
}

void mlkem_sha3_256(uint64_t st[25], const uint8_t *in, size_t in_len, uint8_t out[32]) {
    keccak_chunk_t ch = { in, in_len };
    keccak_absorb_finalize(st, 136U, 0x06U, &ch, 1U);
    keccak_squeeze_bytes(st, 136U, out, 32U);
}

void mlkem_sha3_512(uint64_t st[25], const uint8_t *in, size_t in_len, uint8_t out[64]) {
    keccak_chunk_t ch = { in, in_len };
    keccak_absorb_finalize(st, 72U, 0x06U, &ch, 1U);
    keccak_squeeze_bytes(st, 72U, out, 64U);
}

static void mlkem_sha3_512_2(uint64_t st[25],
                             const uint8_t *in1, size_t len1,
                             const uint8_t *in2, size_t len2,
                             uint8_t out[64]) {
    keccak_chunk_t ch[2] = { { in1, len1 }, { in2, len2 } };
    keccak_absorb_finalize(st, 72U, 0x06U, ch, 2U);
    keccak_squeeze_bytes(st, 72U, out, 64U);
}

void mlkem_shake128(uint64_t st[25], const uint8_t *in, size_t in_len, uint8_t *out, size_t out_len) {
    keccak_chunk_t ch = { in, in_len };
    keccak_absorb_finalize(st, 168U, 0x1FU, &ch, 1U);
    keccak_squeeze_bytes(st, 168U, out, out_len);
}

void mlkem_shake256(uint64_t st[25], const uint8_t *in, size_t in_len, uint8_t *out, size_t out_len) {
    keccak_chunk_t ch = { in, in_len };
    keccak_absorb_finalize(st, 136U, 0x1FU, &ch, 1U);
    keccak_squeeze_bytes(st, 136U, out, out_len);
}

static void mlkem_shake256_2(uint64_t st[25],
                             const uint8_t *in1, size_t len1,
                             const uint8_t *in2, size_t len2,
                             uint8_t *out, size_t out_len) {
    keccak_chunk_t ch[2] = { { in1, len1 }, { in2, len2 } };
    keccak_absorb_finalize(st, 136U, 0x1FU, ch, 2U);
    keccak_squeeze_bytes(st, 136U, out, out_len);
}

/* =========================================================================
 * Modular Arithmetic over Z_3329 & NTT (FIPS 203 Section 4.3)
 * ========================================================================= */

#define MLKEM_QINV     (-3327) /* q^-1 mod 2^16 (signed) */
#define MLKEM_MONT_R2  1353    /* 2^32 mod 3329 */
#define MLKEM_INVNTT_F 1441    /* 128^-1 * 2^32 mod 3329 */

/* Bit-reversed powers of zeta = 17 in Montgomery domain (centered in [-1664, 1664]) */
static const int16_t MLKEM_ZETAS[128] = {
    -1044,  -758,  -359, -1517,  1493,  1422,   287,   202,
     -171,   622,  1577,   182,   962, -1202, -1474,  1468,
      573, -1325,   264,   383,  -829,  1458, -1602,  -130,
     -681,  1017,   732,   608, -1542,   411,  -205, -1571,
     1223,   652,  -552,  1015, -1293,  1491,  -282, -1544,
      516,    -8,  -320,  -666, -1618, -1162,   126,  1469,
     -853,   -90,  -271,   830,   107, -1421,  -247,  -951,
     -398,   961, -1508,  -725,   448, -1065,   677, -1275,
    -1103,   430,   555,   843, -1251,   871,  1550,   105,
      422,   587,   177,  -235,  -291,  -460,  1574,  1653,
     -246,   778,  1159,  -147,  -777,  1483,  -602,  1119,
    -1590,   644,  -872,   349,   418,   329,  -156,   -75,
      817,  1097,   603,   610,  1322, -1285, -1465,   384,
    -1215,  -136,  1218, -1335,  -874,   220, -1187, -1659,
    -1185, -1530, -1278,   794, -1510,  -854,  -870,   478,
     -108,  -308,   996,   991,   958, -1460,  1522,  1628
};

static inline int16_t montgomery_reduce(int32_t a) {
    int16_t t = (int16_t)((int16_t)a * MLKEM_QINV);
    t = (int16_t)((a - (int32_t)t * MLKEM768_Q) >> 16);
    return t;
}

static inline int16_t barrett_reduce(int16_t a) {
    const int16_t v = 20159; /* floor((1<<26)/3329 + 0.5) */
    int16_t t = (int16_t)(((int32_t)v * (int32_t)a + (1 << 25)) >> 26);
    t = (int16_t)(t * MLKEM768_Q);
    return (int16_t)(a - t);
}

/* Constant-time reduction into canonical [0, 3328] (zero branches, value barrier protected) */
static MLKEM_NOINLINE uint16_t canon_mod_q(int16_t a) {
    int32_t r = (int32_t)barrett_reduce(a);
    uint32_t neg_mask = ct_barrier_u32((uint32_t)(r >> 31));
    r += (int32_t)(neg_mask & (uint32_t)MLKEM768_Q);
    int32_t d = r - (int32_t)MLKEM768_Q;
    uint32_t ge_mask = ct_barrier_u32(~(uint32_t)(d >> 31));
    r -= (int32_t)(ge_mask & (uint32_t)MLKEM768_Q);
    return (uint16_t)r;
}

static inline int16_t fqmul(int16_t a, int16_t b) {
    return montgomery_reduce((int32_t)a * (int32_t)b);
}

static MLKEM_NOINLINE void ntt(int16_t r[MLKEM768_N]) {
    uint32_t k = 1U;
    for (uint32_t len = 128U; len >= 2U; len >>= 1) {
        for (uint32_t start = 0U; start < MLKEM768_N; start += 2U * len) {
            int16_t zeta = MLKEM_ZETAS[k++];
            for (uint32_t j = start; j < start + len; j++) {
                int16_t t = fqmul(zeta, r[j + len]);
                r[j + len] = (int16_t)(r[j] - t);
                r[j]       = (int16_t)(r[j] + t);
            }
        }
    }
    for (uint32_t i = 0U; i < MLKEM768_N; i++) {
        r[i] = barrett_reduce(r[i]);
    }
}

static MLKEM_NOINLINE void invntt(int16_t r[MLKEM768_N]) {
    uint32_t k = 127U;
    for (uint32_t len = 2U; len <= 128U; len <<= 1) {
        for (uint32_t start = 0U; start < MLKEM768_N; start += 2U * len) {
            int16_t zeta = MLKEM_ZETAS[k--];
            for (uint32_t j = start; j < start + len; j++) {
                int16_t t = r[j];
                r[j]       = barrett_reduce((int16_t)(t + r[j + len]));
                r[j + len] = (int16_t)(r[j + len] - t);
                r[j + len] = fqmul(zeta, r[j + len]);
            }
        }
    }
    for (uint32_t i = 0U; i < MLKEM768_N; i++) {
        r[i] = fqmul(r[i], MLKEM_INVNTT_F);
    }
}

static inline void basemul(int16_t r[2], const int16_t a[2], const int16_t b[2], int16_t zeta) {
    r[0]  = fqmul(a[1], b[1]);
    r[0]  = fqmul(r[0], zeta);
    r[0]  = (int16_t)(r[0] + fqmul(a[0], b[0]));
    r[1]  = fqmul(a[0], b[1]);
    r[1]  = (int16_t)(r[1] + fqmul(a[1], b[0]));
}

static MLKEM_NOINLINE void poly_basemul_montgomery(int16_t r[MLKEM768_N],
                                                   const int16_t a[MLKEM768_N],
                                                   const int16_t b[MLKEM768_N]) {
    for (uint32_t i = 0U; i < 64U; i++) {
        basemul(&r[4U * i],      &a[4U * i],      &b[4U * i],      MLKEM_ZETAS[64U + i]);
        basemul(&r[4U * i + 2U], &a[4U * i + 2U], &b[4U * i + 2U], (int16_t)(-MLKEM_ZETAS[64U + i]));
    }
}

static MLKEM_NOINLINE void poly_tomont(int16_t r[MLKEM768_N]) {
    for (uint32_t i = 0U; i < MLKEM768_N; i++) {
        r[i] = montgomery_reduce((int32_t)r[i] * MLKEM_MONT_R2);
    }
}

static MLKEM_NOINLINE void poly_add_reduce(int16_t r[MLKEM768_N], const int16_t a[MLKEM768_N], const int16_t b[MLKEM768_N]) {
    for (uint32_t i = 0U; i < MLKEM768_N; i++) {
        r[i] = barrett_reduce((int16_t)(a[i] + b[i]));
    }
}

static MLKEM_NOINLINE void poly_sub_reduce(int16_t r[MLKEM768_N], const int16_t a[MLKEM768_N], const int16_t b[MLKEM768_N]) {
    for (uint32_t i = 0U; i < MLKEM768_N; i++) {
        r[i] = barrett_reduce((int16_t)(a[i] - b[i]));
    }
}

/* =========================================================================
 * Sampling: SampleNTT (public matrix A_hat) & SamplePolyCBD_2 (secret/noise)
 * ========================================================================= */

static MLKEM_NOINLINE void sample_ntt(mlkem768_work_t *w,
                       const uint8_t rho[32],
                       uint8_t col_j,
                       uint8_t row_i,
                       int16_t out[MLKEM768_N]) {
    uint8_t ext[34];
    memcpy(ext, rho, 32U);
    ext[32] = col_j;
    ext[33] = row_i;

    keccak_chunk_t ch = { ext, sizeof(ext) };
    keccak_absorb_finalize(w->keccak_st, 168U, 0x1FU, &ch, 1U);

    uint32_t ctr = 0U;
    while (ctr < MLKEM768_N) {
        keccak_squeeze_block(w->keccak_st, 168U, w->xof_buf);
        for (uint32_t pos = 0U; pos < 168U && ctr < MLKEM768_N; pos += 3U) {
            uint16_t d1 = (uint16_t)(((uint16_t)w->xof_buf[pos]) |
                                     (((uint16_t)w->xof_buf[pos + 1U] & 0x0FU) << 8));
            uint16_t d2 = (uint16_t)((((uint16_t)w->xof_buf[pos + 1U]) >> 4) |
                                     (((uint16_t)w->xof_buf[pos + 2U]) << 4));
            if (d1 < (uint16_t)MLKEM768_Q) {
                out[ctr++] = (int16_t)d1;
            }
            if (ctr < MLKEM768_N && d2 < (uint16_t)MLKEM768_Q) {
                out[ctr++] = (int16_t)d2;
            }
        }
    }
}

/* Centered Binomial Distribution eta = 2 (FIPS 203 Algorithm 8) — constant-time */
static MLKEM_NOINLINE void poly_cbd2(int16_t r[MLKEM768_N], const uint8_t buf[128]) {
    for (uint32_t i = 0U; i < 64U; i++) {
        uint32_t t = ((uint32_t)buf[2U * i]) | ((uint32_t)buf[2U * i + 1U] << 8);
        uint32_t d = (t & 0x5555U) + ((t >> 1) & 0x5555U);
        for (uint32_t j = 0U; j < 4U; j++) {
            int16_t a = (int16_t)((d >> (4U * j)) & 0x3U);
            int16_t b = (int16_t)((d >> (4U * j + 2U)) & 0x3U);
            r[4U * i + j] = (int16_t)(a - b);
        }
    }
}

static void poly_getnoise_eta2(mlkem768_work_t *w,
                               const uint8_t seed[32],
                               uint8_t nonce,
                               int16_t out[MLKEM768_N]) {
    mlkem_shake256_2(w->keccak_st, seed, 32U, &nonce, 1U, w->xof_buf, 128U);
    poly_cbd2(out, w->xof_buf);
}

/* =========================================================================
 * Encoding, Compression & Decompression (Divisionless, Constant-Time)
 * ========================================================================= */

static inline uint16_t compress_1(uint16_t u) {
    /* round(2 * u / 3329) mod 2 — exact for all u in [0, 3328] */
    return (uint16_t)(((((uint64_t)u << 1) + 1665ULL) * 80635ULL) >> 28) & 1U;
}

static inline uint16_t compress_4(uint16_t u) {
    /* round(16 * u / 3329) mod 16 — exact for all u in [0, 3328] */
    return (uint16_t)(((((uint64_t)u << 4) + 1665ULL) * 80635ULL) >> 28) & 0xFU;
}

static inline uint16_t compress_10(uint16_t u) {
    /* round(1024 * u / 3329) mod 1024 — exact for all u in [0, 3328] */
    return (uint16_t)(((((uint64_t)u << 10) + 1665ULL) * 1290167ULL) >> 32) & 0x3FFU;
}

static inline uint16_t decompress_4(uint16_t y) {
    return (uint16_t)(((uint32_t)y * (uint32_t)MLKEM768_Q + 8U) >> 4);
}

static inline uint16_t decompress_10(uint16_t y) {
    return (uint16_t)(((uint32_t)y * (uint32_t)MLKEM768_Q + 512U) >> 10);
}

#ifdef MAGENTA_HOST_TEST
uint16_t mlkem768_test_compress_d(uint16_t x, uint32_t d) {
    if (d == 1U)  return compress_1(x);
    if (d == 4U)  return compress_4(x);
    if (d == 10U) return compress_10(x);
    return 0U;
}

uint16_t mlkem768_test_decompress_d(uint16_t y, uint32_t d) {
    if (d == 1U)  return (uint16_t)((0U - ((uint32_t)y & 1U)) & 1665U);
    if (d == 4U)  return decompress_4(y);
    if (d == 10U) return decompress_10(y);
    return 0U;
}
#endif

static MLKEM_NOINLINE void poly_tobytes(uint8_t out[384], const int16_t a[MLKEM768_N]) {
    for (uint32_t i = 0U; i < 128U; i++) {
        uint16_t t0 = canon_mod_q(a[2U * i]);
        uint16_t t1 = canon_mod_q(a[2U * i + 1U]);
        out[3U * i]      = (uint8_t)(t0 & 0xFFU);
        out[3U * i + 1U] = (uint8_t)((t0 >> 8) | ((t1 & 0x0FU) << 4));
        out[3U * i + 2U] = (uint8_t)(t1 >> 4);
    }
}

static MLKEM_NOINLINE void poly_frombytes(int16_t out[MLKEM768_N], const uint8_t in[384]) {
    for (uint32_t i = 0U; i < 128U; i++) {
        out[2U * i]      = (int16_t)(((uint16_t)in[3U * i]) |
                                     (((uint16_t)in[3U * i + 1U] & 0x0FU) << 8));
        out[2U * i + 1U] = (int16_t)((((uint16_t)in[3U * i + 1U]) >> 4) |
                                     (((uint16_t)in[3U * i + 2U]) << 4));
    }
}

bool mlkem768_ek_is_valid(const uint8_t ek[MLKEM768_EK_BYTES]) {
    if (ek == NULL) {
        return false;
    }
    /* FIPS 203 Section 7.2: every 12-bit coefficient of t_hat must be strictly < 3329 */
    for (uint32_t i = 0U; i < MLKEM768_K * 128U; i++) {
        uint16_t t0 = (uint16_t)(((uint16_t)ek[3U * i]) |
                                 (((uint16_t)ek[3U * i + 1U] & 0x0FU) << 8));
        uint16_t t1 = (uint16_t)((((uint16_t)ek[3U * i + 1U]) >> 4) |
                                 (((uint16_t)ek[3U * i + 2U]) << 4));
        if (t0 >= (uint16_t)MLKEM768_Q || t1 >= (uint16_t)MLKEM768_Q) {
            return false;
        }
    }
    return true;
}

static MLKEM_NOINLINE void poly_frommsg(int16_t r[MLKEM768_N], const uint8_t msg[32]) {
    for (uint32_t i = 0U; i < 32U; i++) {
        uint32_t byte = (uint32_t)msg[i];
        for (uint32_t j = 0U; j < 8U; j++) {
            uint32_t bit = (byte >> j) & 1U;
            uint32_t mask = ct_barrier_u32(0U - bit);
            r[8U * i + j] = (int16_t)(mask & (uint32_t)((MLKEM768_Q + 1) / 2));
        }
    }
}

static MLKEM_NOINLINE void poly_tomsg(uint8_t msg[32], const int16_t a[MLKEM768_N]) {
    for (uint32_t i = 0U; i < 32U; i++) {
        uint8_t acc = 0U;
        for (uint32_t j = 0U; j < 8U; j++) {
            uint16_t u = canon_mod_q(a[8U * i + j]);
            uint16_t b = compress_1(u);
            acc |= (uint8_t)(b << j);
        }
        msg[i] = acc;
    }
}

static MLKEM_NOINLINE void poly_compress_v(uint8_t out[128], const int16_t a[MLKEM768_N]) {
    for (uint32_t i = 0U; i < 128U; i++) {
        uint16_t t0 = compress_4(canon_mod_q(a[2U * i]));
        uint16_t t1 = compress_4(canon_mod_q(a[2U * i + 1U]));
        out[i] = (uint8_t)(t0 | (t1 << 4));
    }
}

static MLKEM_NOINLINE void poly_decompress_v(int16_t out[MLKEM768_N], const uint8_t in[128]) {
    for (uint32_t i = 0U; i < 128U; i++) {
        out[2U * i]      = (int16_t)decompress_4((uint16_t)(in[i] & 0x0FU));
        out[2U * i + 1U] = (int16_t)decompress_4((uint16_t)(in[i] >> 4));
    }
}

static MLKEM_NOINLINE void polyvec_compress_u(uint8_t out[960],
                                              const int16_t u[MLKEM768_K][MLKEM768_N]) {
    size_t pos = 0U;
    for (uint32_t k = 0U; k < MLKEM768_K; k++) {
        for (uint32_t i = 0U; i < 64U; i++) {
            uint16_t t0 = compress_10(canon_mod_q(u[k][4U * i]));
            uint16_t t1 = compress_10(canon_mod_q(u[k][4U * i + 1U]));
            uint16_t t2 = compress_10(canon_mod_q(u[k][4U * i + 2U]));
            uint16_t t3 = compress_10(canon_mod_q(u[k][4U * i + 3U]));
            out[pos++] = (uint8_t)(t0 & 0xFFU);
            out[pos++] = (uint8_t)((t0 >> 8) | ((t1 & 0x3FU) << 2));
            out[pos++] = (uint8_t)((t1 >> 6) | ((t2 & 0x0FU) << 4));
            out[pos++] = (uint8_t)((t2 >> 4) | ((t3 & 0x03U) << 6));
            out[pos++] = (uint8_t)(t3 >> 2);
        }
    }
}

static MLKEM_NOINLINE void polyvec_decompress_u(int16_t u[MLKEM768_K][MLKEM768_N],
                                                const uint8_t in[960]) {
    size_t pos = 0U;
    for (uint32_t k = 0U; k < MLKEM768_K; k++) {
        for (uint32_t i = 0U; i < 64U; i++) {
            uint8_t b0 = in[pos++];
            uint8_t b1 = in[pos++];
            uint8_t b2 = in[pos++];
            uint8_t b3 = in[pos++];
            uint8_t b4 = in[pos++];
            uint16_t t0 = (uint16_t)(((uint16_t)b0) | (((uint16_t)b1 & 0x03U) << 8));
            uint16_t t1 = (uint16_t)((((uint16_t)b1) >> 2) | (((uint16_t)b2 & 0x0FU) << 6));
            uint16_t t2 = (uint16_t)((((uint16_t)b2) >> 4) | (((uint16_t)b3 & 0x3FU) << 4));
            uint16_t t3 = (uint16_t)((((uint16_t)b3) >> 6) | (((uint16_t)b4) << 2));
            u[k][4U * i]      = (int16_t)decompress_10(t0);
            u[k][4U * i + 1U] = (int16_t)decompress_10(t1);
            u[k][4U * i + 2U] = (int16_t)decompress_10(t2);
            u[k][4U * i + 3U] = (int16_t)decompress_10(t3);
        }
    }
}

/* =========================================================================
 * K-PKE Internal Helpers (FIPS 203 Algorithms 13, 14, 15)
 * ========================================================================= */

static void kpke_encrypt(mlkem768_work_t *w,
                         const uint8_t ek[MLKEM768_EK_BYTES],
                         const uint8_t msg[32],
                         const uint8_t coins[32],
                         uint8_t ct_out[MLKEM768_CT_BYTES]) {
    const uint8_t *rho = ek + (MLKEM768_K * 384U);

    /* pv0 = t_hat (decoded from ek) */
    for (uint32_t i = 0U; i < MLKEM768_K; i++) {
        poly_frombytes(w->pv0[i], ek + i * 384U);
    }

    /* pv1 = r_hat = NTT(CBD_2(PRF(coins, 0..2))) */
    for (uint32_t i = 0U; i < MLKEM768_K; i++) {
        poly_getnoise_eta2(w, coins, (uint8_t)i, w->pv1[i]);
        ntt(w->pv1[i]);
    }

    /* pv2 = u = INTT(A_hat^T * r_hat) + e1  (streaming A_hat^T[i][j] = A_hat[j][i] = XOF(rho||i||j)) */
    for (uint32_t i = 0U; i < MLKEM768_K; i++) {
        sample_ntt(w, rho, (uint8_t)i, 0U, w->p0);
        poly_basemul_montgomery(w->pv2[i], w->p0, w->pv1[0]);
        for (uint32_t j = 1U; j < MLKEM768_K; j++) {
            sample_ntt(w, rho, (uint8_t)i, (uint8_t)j, w->p0);
            poly_basemul_montgomery(w->p1, w->p0, w->pv1[j]);
            poly_add_reduce(w->pv2[i], w->pv2[i], w->p1);
        }
        invntt(w->pv2[i]);
        poly_getnoise_eta2(w, coins, (uint8_t)(MLKEM768_K + i), w->p0);
        poly_add_reduce(w->pv2[i], w->pv2[i], w->p0);
    }

    /* v = INTT(t_hat^T * r_hat) + e2 + Decompress_1(msg) */
    poly_basemul_montgomery(w->p0, w->pv0[0], w->pv1[0]);
    for (uint32_t j = 1U; j < MLKEM768_K; j++) {
        poly_basemul_montgomery(w->p1, w->pv0[j], w->pv1[j]);
        poly_add_reduce(w->p0, w->p0, w->p1);
    }
    invntt(w->p0);
    poly_getnoise_eta2(w, coins, (uint8_t)(2U * MLKEM768_K), w->p1);
    poly_add_reduce(w->p0, w->p0, w->p1);
    poly_frommsg(w->p1, msg);
    poly_add_reduce(w->p0, w->p0, w->p1);

    polyvec_compress_u(ct_out, w->pv2);
    poly_compress_v(ct_out + 960U, w->p0);
}

static void kpke_decrypt(mlkem768_work_t *w,
                         const uint8_t dk_pke[MLKEM768_K * 384U],
                         const uint8_t ct[MLKEM768_CT_BYTES],
                         uint8_t msg_out[32]) {
    /* pv0 = u = Decompress_10(c1), then NTT(u) */
    polyvec_decompress_u(w->pv0, ct);
    for (uint32_t i = 0U; i < MLKEM768_K; i++) {
        ntt(w->pv0[i]);
    }
    /* pv1 = s_hat = ByteDecode_12(dk_pke) */
    for (uint32_t i = 0U; i < MLKEM768_K; i++) {
        poly_frombytes(w->pv1[i], dk_pke + i * 384U);
    }
    /* p0 = INTT(s_hat^T * NTT(u)) */
    poly_basemul_montgomery(w->p0, w->pv1[0], w->pv0[0]);
    for (uint32_t j = 1U; j < MLKEM768_K; j++) {
        poly_basemul_montgomery(w->p1, w->pv1[j], w->pv0[j]);
        poly_add_reduce(w->p0, w->p0, w->p1);
    }
    invntt(w->p0);

    /* p1 = v = Decompress_4(c2); msg = Compress_1(v - p0) */
    poly_decompress_v(w->p1, ct + 960U);
    poly_sub_reduce(w->p0, w->p1, w->p0);
    poly_tomsg(msg_out, w->p0);
}

/* =========================================================================
 * ML-KEM-768 Internal & Public APIs (FIPS 203 Algorithms 16, 17, 18, 19, 20, 21)
 * ========================================================================= */

bool mlkem768_keygen_internal(mlkem768_work_t *work,
                              const uint8_t d[MLKEM768_SEED_BYTES],
                              const uint8_t z[MLKEM768_SEED_BYTES],
                              uint8_t ek_out[MLKEM768_EK_BYTES],
                              uint8_t dk_out[MLKEM768_DK_BYTES]) {
    if (work == NULL || d == NULL || z == NULL || ek_out == NULL || dk_out == NULL) {
        return false;
    }

    /* FIPS 203 Algorithm 13: (rho, sigma) = G(d || k) with k = 3 (33 bytes) */
    uint8_t k_byte = (uint8_t)MLKEM768_K;
    mlkem_sha3_512_2(work->keccak_st, d, MLKEM768_SEED_BYTES, &k_byte, 1U, work->kr);
    const uint8_t *rho   = work->kr;
    const uint8_t *sigma = work->kr + 32U;

    /* pv0 = s_hat = NTT(CBD_2(PRF(sigma, 0..2))) */
    for (uint32_t i = 0U; i < MLKEM768_K; i++) {
        poly_getnoise_eta2(work, sigma, (uint8_t)i, work->pv0[i]);
        ntt(work->pv0[i]);
    }

    /* pv1 = t_hat = A_hat * s_hat + e_hat (streaming A_hat[i][j] = XOF(rho || j || i)) */
    for (uint32_t i = 0U; i < MLKEM768_K; i++) {
        sample_ntt(work, rho, 0U, (uint8_t)i, work->p0);
        poly_basemul_montgomery(work->pv1[i], work->p0, work->pv0[0]);
        for (uint32_t j = 1U; j < MLKEM768_K; j++) {
            sample_ntt(work, rho, (uint8_t)j, (uint8_t)i, work->p0);
            poly_basemul_montgomery(work->p1, work->p0, work->pv0[j]);
            poly_add_reduce(work->pv1[i], work->pv1[i], work->p1);
        }
        poly_tomont(work->pv1[i]);

        /* e_i -> NTT(e_i) added to t_hat[i] */
        poly_getnoise_eta2(work, sigma, (uint8_t)(MLKEM768_K + i), work->p0);
        ntt(work->p0);
        poly_add_reduce(work->pv1[i], work->pv1[i], work->p0);
    }

    /* Serialize ek = ByteEncode_12(t_hat) || rho */
    for (uint32_t i = 0U; i < MLKEM768_K; i++) {
        poly_tobytes(ek_out + i * 384U, work->pv1[i]);
    }
    memcpy(ek_out + MLKEM768_K * 384U, rho, 32U);

    /* Serialize dk = ByteEncode_12(s_hat) || ek || H(ek) || z */
    for (uint32_t i = 0U; i < MLKEM768_K; i++) {
        poly_tobytes(dk_out + i * 384U, work->pv0[i]);
    }
    memcpy(dk_out + 1152U, ek_out, MLKEM768_EK_BYTES);
    mlkem_sha3_256(work->keccak_st, ek_out, MLKEM768_EK_BYTES, dk_out + 2336U);
    memcpy(dk_out + 2368U, z, MLKEM768_SEED_BYTES);

    mlkem768_zeroize(work, sizeof(*work));
    return true;
}

bool mlkem768_encaps_internal(mlkem768_work_t *work,
                              const uint8_t ek[MLKEM768_EK_BYTES],
                              const uint8_t m[MLKEM768_SEED_BYTES],
                              uint8_t ct_out[MLKEM768_CT_BYTES],
                              uint8_t ss_out[MLKEM768_SS_BYTES]) {
    if (work == NULL || ek == NULL || m == NULL || ct_out == NULL || ss_out == NULL) {
        return false;
    }

    /* FIPS 203 Section 7.2 mandatory encapsulation key modulus check */
    if (!mlkem768_ek_is_valid(ek)) {
        mlkem768_zeroize(work, sizeof(*work));
        return false;
    }

    /* (K, r) = G(m || H(ek)) */
    mlkem_sha3_256(work->keccak_st, ek, MLKEM768_EK_BYTES, work->k_bar); /* reuse k_bar for H(ek) */
    mlkem_sha3_512_2(work->keccak_st, m, MLKEM768_SEED_BYTES, work->k_bar, 32U, work->kr);
    memcpy(work->coins, work->kr + 32U, 32U);

    kpke_encrypt(work, ek, m, work->coins, ct_out);
    memcpy(ss_out, work->kr, MLKEM768_SS_BYTES);

    mlkem768_zeroize(work, sizeof(*work));
    return true;
}

bool mlkem768_decaps_internal(mlkem768_work_t *work,
                              const uint8_t dk[MLKEM768_DK_BYTES],
                              const uint8_t ct[MLKEM768_CT_BYTES],
                              uint8_t ss_out[MLKEM768_SS_BYTES]) {
    if (work == NULL || dk == NULL || ct == NULL || ss_out == NULL) {
        return false;
    }

    const uint8_t *ek   = dk + 1152U;
    const uint8_t *h_ek = dk + 2336U;
    const uint8_t *z    = dk + 2368U;

    /* FIPS 203 Section 7.3 decapsulation key hash check (H(ek) == h) + ek modulus check */
    mlkem_sha3_256(work->keccak_st, ek, MLKEM768_EK_BYTES, work->k_bar);
    uint8_t h_neq = mlkem_ct_neq_mask(work->k_bar, h_ek, 32U);
    if (h_neq != 0U || !mlkem768_ek_is_valid(ek)) {
        mlkem768_zeroize(work, sizeof(*work));
        return false;
    }

    /* 1. m' = K-PKE.Decrypt(dk_pke, ct) */
    kpke_decrypt(work, dk, ct, work->m);

    /* 2. (K', r') = G(m' || h_ek) */
    mlkem_sha3_512_2(work->keccak_st, work->m, 32U, h_ek, 32U, work->kr);
    memcpy(work->k_bar, work->kr, 32U);
    memcpy(work->coins, work->kr + 32U, 32U);

    /* 3. K_bar_rej = J(z || ct) */
    mlkem_shake256_2(work->keccak_st, z, 32U, ct, MLKEM768_CT_BYTES, work->k_rej, MLKEM768_SS_BYTES);

    /* 4. ct' = K-PKE.Encrypt(ek, m', r') */
    kpke_encrypt(work, ek, work->m, work->coins, work->ct_cmp);

    /* 5. Constant-time implicit rejection: select K' if ct == ct', else K_rej */
    uint8_t neq_mask = mlkem_ct_neq_mask(ct, work->ct_cmp, MLKEM768_CT_BYTES);
    mlkem_cmov_ct(ss_out, work->k_bar, work->k_rej, MLKEM768_SS_BYTES, neq_mask);

    mlkem768_zeroize(work, sizeof(*work));
    return true;
}

bool mlkem768_keygen(mlkem768_work_t *work,
                     mlkem768_rng_fn rng,
                     uint8_t ek_out[MLKEM768_EK_BYTES],
                     uint8_t dk_out[MLKEM768_DK_BYTES]) {
    if (work == NULL || rng == NULL || ek_out == NULL || dk_out == NULL) {
        return false;
    }
    if (!rng(work->m, MLKEM768_SEED_BYTES) || !rng(work->k_rej, MLKEM768_SEED_BYTES)) {
        mlkem768_zeroize(work, sizeof(*work));
        return false;
    }
    /* work->m (d) and work->k_rej (z) are disjoint from all fields written by keygen_internal
     * prior to its final mlkem768_zeroize(work, sizeof(*work)) — zero stack secret buffers! */
    return mlkem768_keygen_internal(work, work->m, work->k_rej, ek_out, dk_out);
}

bool mlkem768_encaps(mlkem768_work_t *work,
                     const uint8_t ek[MLKEM768_EK_BYTES],
                     mlkem768_rng_fn rng,
                     uint8_t ct_out[MLKEM768_CT_BYTES],
                     uint8_t ss_out[MLKEM768_SS_BYTES]) {
    if (work == NULL || ek == NULL || rng == NULL || ct_out == NULL || ss_out == NULL) {
        return false;
    }
    if (!rng(work->m, MLKEM768_SEED_BYTES)) {
        mlkem768_zeroize(work, sizeof(*work));
        return false;
    }
    return mlkem768_encaps_internal(work, ek, work->m, ct_out, ss_out);
}

bool mlkem768_decaps(mlkem768_work_t *work,
                     const uint8_t dk[MLKEM768_DK_BYTES],
                     const uint8_t ct[MLKEM768_CT_BYTES],
                     uint8_t ss_out[MLKEM768_SS_BYTES]) {
    return mlkem768_decaps_internal(work, dk, ct, ss_out);
}
