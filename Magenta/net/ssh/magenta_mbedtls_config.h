#ifndef MAGENTA_MBEDTLS_CONFIG_H
#define MAGENTA_MBEDTLS_CONFIG_H

/*
 * MagentaRTOS Minimal Deterministic Mbed TLS 3.6.6 Configuration for SSHv2
 *
 * CRITICAL (ADR-0004):
 *   - MBEDTLS_ENTROPY_C is intentionally DISABLED! On RP2350 with MBEDTLS_SHA256_ALT,
 *     entropy.c keeps an open SHA-256 accumulator holding BOOTROM_LOCK_SHA_256 permanently,
 *     which would deadlock any subsequent hardware SHA-256 call. Instead, ssh_crypto.c
 *     seeds CTR_DRBG via pico_rand's get_rand_64() (xoroshiro128** mixed with RP2350
 *     hardware TRNG/ROSC on every call).
 *   - All dynamic allocations are served from a dedicated 32 KB static pool via
 *     MBEDTLS_MEMORY_BUFFER_ALLOC_C, serialized by g_crypto_mutex (zero libc heap growth).
 */

/* Platform & deterministic static memory buffer allocator */
#define MBEDTLS_PLATFORM_C
#define MBEDTLS_PLATFORM_MEMORY
#define MBEDTLS_MEMORY_BUFFER_ALLOC_C
#ifdef MAGENTA_HOST_TEST
#define MBEDTLS_MEMORY_DEBUG
#endif

/* Symmetric cipher: AES-128-CTR (RFC 4344) */
#define MBEDTLS_AES_C
#define MBEDTLS_CIPHER_MODE_CTR
#define MBEDTLS_AES_ROM_TABLES

/* Hash: SHA-256 (hardware-accelerated on RP2350 via pico_sha256, software on host) */
#define MBEDTLS_SHA256_C
#ifndef MAGENTA_HOST_TEST
#define MBEDTLS_SHA256_ALT
#endif

/* Big-number math & Elliptic Curve Crypto: X25519 (KEX) + NIST P-256 (ECDSA) */
#define MBEDTLS_BIGNUM_C
#define MBEDTLS_ECP_C
#define MBEDTLS_ECP_DP_CURVE25519_ENABLED
#define MBEDTLS_ECP_DP_SECP256R1_ENABLED
#define MBEDTLS_ECP_NIST_OPTIM
#define MBEDTLS_ECDH_C
#define MBEDTLS_ECDSA_C
#define MBEDTLS_ASN1_PARSE_C
#define MBEDTLS_ASN1_WRITE_C

/* CSPRNG: AES-256 CTR_DRBG seeded via pico_rand::get_rand_64() (xoroshiro128** + RP2350 TRNG/ROSC; NO MBEDTLS_ENTROPY_C!) */
#define MBEDTLS_CTR_DRBG_C

/* Base64 decoding for OpenSSH authorized public key parsing */
#define MBEDTLS_BASE64_C

/* Silence unneeded legacy features */
#define MBEDTLS_NO_PLATFORM_ENTROPY

#endif /* MAGENTA_MBEDTLS_CONFIG_H */
