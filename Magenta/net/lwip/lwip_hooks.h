#ifndef MAGENTA_LWIP_HOOKS_H
#define MAGENTA_LWIP_HOOKS_H

#include "lwip/arch.h"
#include "lwip/ip_addr.h"

/* Unpredictable TCP initial sequence numbers (RFC 9293 3.4.1), see net/tcp_isn.c */
u32_t magenta_tcp_isn(const ip_addr_t *local_ip, u16_t local_port,
                      const ip_addr_t *remote_ip, u16_t remote_port);

#define LWIP_HOOK_TCP_ISN(local_ip, local_port, remote_ip, remote_port) \
    magenta_tcp_isn((local_ip), (local_port), (remote_ip), (remote_port))

#endif /* MAGENTA_LWIP_HOOKS_H */
