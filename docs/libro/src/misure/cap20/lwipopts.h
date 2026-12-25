/* La configurazione di MagentaRTOS, senza ciò che richiede il kernel: lwIP gira in un solo flusso. */
#include "../../../../../Magenta/net/lwip/lwipopts.h"
#undef NO_SYS
#define NO_SYS 1
#undef SYS_LIGHTWEIGHT_PROT
#define SYS_LIGHTWEIGHT_PROT 0
#undef LWIP_TCPIP_CORE_LOCKING
#define LWIP_TCPIP_CORE_LOCKING 0
#undef LWIP_SOCKET
#define LWIP_SOCKET 0
#undef LWIP_NETCONN
#define LWIP_NETCONN 0
#undef LWIP_HAVE_LOOPIF
#define LWIP_HAVE_LOOPIF 0
#undef LWIP_NETIF_LOOPBACK
#define LWIP_NETIF_LOOPBACK 0
#undef LWIP_DHCP
#define LWIP_DHCP 0
#undef LWIP_DNS
#define LWIP_DNS 0
#undef LWIP_ARP
#define LWIP_ARP 0
#undef LWIP_ETHERNET
#define LWIP_ETHERNET 0
#undef MEM_ALIGNMENT
#define MEM_ALIGNMENT 8                     /* PC a 64 bit */
#undef MEM_SIZE
#define MEM_SIZE (1024 * 1024)              /* nessuna scarsita' artificiale */
#undef LWIP_HOOK_FILENAME                   /* numeri di sequenza di lwIP: prove ripetibili */
#ifdef FINESTRA
#undef TCP_WND
#define TCP_WND (FINESTRA * TCP_MSS)
#undef TCP_SND_BUF
#define TCP_SND_BUF (FINESTRA * TCP_MSS)
#undef MEMP_NUM_TCP_SEG
#define MEMP_NUM_TCP_SEG 256
#undef PBUF_POOL_SIZE
#define PBUF_POOL_SIZE 128
#endif
