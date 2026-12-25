#ifndef MAGENTA_TCP_ISN_H
#define MAGENTA_TCP_ISN_H

#include <stddef.h>
#include <stdint.h>

/* SipHash-2-4: keyed hash for short inputs, unpredictable without the 128-bit key */
uint64_t OS_Net_SipHash24(const uint64_t key[2], const uint8_t *data, size_t len);

/* RFC 9293 3.4.1: ISN = M + F(local, remote, secret), with M a 4 us clock */
uint32_t OS_Net_TcpIsn(const uint64_t key[2], uint32_t local_ip, uint16_t local_port,
                       uint32_t remote_ip, uint16_t remote_port, uint64_t now_us);

#endif /* MAGENTA_TCP_ISN_H */
