#include "tcp_isn.h"
#include <string.h>

#define ROTL64(x, b) (((x) << (b)) | ((x) >> (64U - (b))))

static void sip_rounds(uint64_t v[4], uint32_t rounds) {
    for (uint32_t i = 0U; i < rounds; i++) {
        v[0] += v[1]; v[1] = ROTL64(v[1], 13U); v[1] ^= v[0]; v[0] = ROTL64(v[0], 32U);
        v[2] += v[3]; v[3] = ROTL64(v[3], 16U); v[3] ^= v[2];
        v[0] += v[3]; v[3] = ROTL64(v[3], 21U); v[3] ^= v[0];
        v[2] += v[1]; v[1] = ROTL64(v[1], 17U); v[1] ^= v[2]; v[2] = ROTL64(v[2], 32U);
    }
}

uint64_t OS_Net_SipHash24(const uint64_t key[2], const uint8_t *data, size_t len) {
    uint64_t v[4] = {
        key[0] ^ 0x736f6d6570736575ULL, key[1] ^ 0x646f72616e646f6dULL,
        key[0] ^ 0x6c7967656e657261ULL, key[1] ^ 0x7465646279746573ULL
    };
    for (size_t off = 0U; off <= len; off += 8U) {
        /* Last word: remaining bytes, then the length in the top byte */
        size_t   take = (len - off < 8U) ? (len - off) : 8U;
        uint64_t m    = (take < 8U) ? ((uint64_t)(len & 0xFFU) << 56) : 0U;
        for (size_t i = 0U; i < take; i++) {
            m |= (uint64_t)data[off + i] << (8U * i);
        }
        v[3] ^= m;
        sip_rounds(v, 2U);
        v[0] ^= m;
    }
    v[2] ^= 0xFFU;
    sip_rounds(v, 4U);
    return v[0] ^ v[1] ^ v[2] ^ v[3];
}

uint32_t OS_Net_TcpIsn(const uint64_t key[2], uint32_t local_ip, uint16_t local_port,
                       uint32_t remote_ip, uint16_t remote_port, uint64_t now_us) {
    uint8_t id[12];
    memcpy(&id[0],  &local_ip,    4U);
    memcpy(&id[4],  &remote_ip,   4U);
    memcpy(&id[8],  &local_port,  2U);
    memcpy(&id[10], &remote_port, 2U);
    return (uint32_t)OS_Net_SipHash24(key, id, sizeof(id)) + (uint32_t)(now_us >> 2);
}

#ifndef MAGENTA_HOST_TEST
#include "lwip_hooks.h"
#include "pico/rand.h"
#include "pico/time.h"

/* Always called with the lwIP core lock held, which also protects the one-time key setup */
u32_t magenta_tcp_isn(const ip_addr_t *local_ip, u16_t local_port,
                      const ip_addr_t *remote_ip, u16_t remote_port) {
    static uint64_t key[2];
    static bool     key_ready;
    if (!key_ready) {
        key[0]    = get_rand_64();
        key[1]    = get_rand_64();
        key_ready = true;
    }
    return OS_Net_TcpIsn(key, ip_addr_get_ip4_u32(local_ip), local_port,
                         ip_addr_get_ip4_u32(remote_ip), remote_port, time_us_64());
}
#endif
