#ifndef MAGENTA_LWIPOPTS_H
#define MAGENTA_LWIPOPTS_H

/*
 * MagentaRTOS lwIP Configuration (NO_SYS = 0, Native IPC Layer 2 Port)
 * Targets RP2350 (Raspberry Pi Pico 2 W/WH) with CYW43439 + magenta_sshd.
 */

/* Full RTOS multithreaded mode backed by MagentaRTOS Layer 2 IPC */
#define NO_SYS                          0
#define SYS_LIGHTWEIGHT_PROT            1

/* Use custom core lock hooked into async_context_magenta recursive mutex */
#define PICO_LWIP_CUSTOM_LOCK_TCPIP_CORE 1
#define LWIP_TCPIP_CORE_LOCKING         1

/* Socket & Netconn APIs for magenta_sshd */
#define LWIP_SOCKET                     1
#define LWIP_NETCONN                    1
#define LWIP_COMPAT_SOCKETS             1
#define LWIP_POSIX_SOCKETS_IO_NAMES     0
#define LWIP_SO_RCVTIMEO                1
#define LWIP_SO_SNDTIMEO                1
#define LWIP_SO_RCVBUF                  1
#define LWIP_TCP_KEEPALIVE              1
#define SO_REUSE                        1
#define LWIP_PROVIDE_ERRNO              1
#define LWIP_TIMEVAL_PRIVATE            0

/* Loopback interface enabled for mandatory RP2350 on-silicon SSH self-test */
#define LWIP_HAVE_LOOPIF                1
#define LWIP_NETIF_LOOPBACK             1
#define LWIP_LOOPBACK_MAX_PBUFS         8

/* Protocol selection (IPv4 + DHCP + TCP + UDP + ICMP + ARP) */
#define LWIP_IPV4                       1
#define LWIP_IPV6                       0
#define LWIP_ARP                        1
#define LWIP_ETHERNET                   1
#define LWIP_ICMP                       1
#define LWIP_RAW                        0
#define LWIP_DHCP                       1
#define LWIP_DNS                        1
#define LWIP_UDP                        1
#define LWIP_TCP                        1
#define LWIP_IGMP                       0
#define LWIP_NETIF_HOSTNAME             1
#define LWIP_NETIF_STATUS_CALLBACK      1
#define LWIP_NETIF_LINK_CALLBACK        1
#define LWIP_DHCP_DOES_ACD_CHECK        0

/* Memory pools & buffers (tuned for 520 KB SRAM RP2350 + 1 active SSH session) */
#define MEM_LIBC_MALLOC                 0
#define MEM_ALIGNMENT                   4
#define MEM_SIZE                        (16 * 1024)
#define MEMP_NUM_TCP_PCB                8
#define MEMP_NUM_TCP_PCB_LISTEN         4
#define MEMP_NUM_TCP_SEG                32
#define MEMP_NUM_ARP_QUEUE              10
#define MEMP_NUM_NETBUF                 8
#define MEMP_NUM_NETCONN                8
#define MEMP_NUM_SYS_TIMEOUT            16
#define PBUF_POOL_SIZE                  24

/* TCP tuning (MSS 1460, 4*MSS window) */
#define TCP_MSS                         1460
#define TCP_WND                         (4 * TCP_MSS)
#define TCP_SND_BUF                     (4 * TCP_MSS)
#define TCP_SND_QUEUELEN                ((4 * (TCP_SND_BUF) + (TCP_MSS - 1)) / (TCP_MSS))

/* Thread & Mailbox sizing (each mbox holds void* items inside 512B os_fifo slots) */
#define TCPIP_THREAD_NAME               "tcpip_thread"
#define TCPIP_THREAD_STACKSIZE          4096
#define TCPIP_THREAD_PRIO               12
#define TCPIP_MBOX_SIZE                 16
#define DEFAULT_RAW_RECVMBOX_SIZE       8
#define DEFAULT_UDP_RECVMBOX_SIZE       8
#define DEFAULT_TCP_RECVMBOX_SIZE       16
#define DEFAULT_ACCEPTMBOX_SIZE         8
#define DEFAULT_THREAD_STACKSIZE        4096
#define DEFAULT_THREAD_PRIO             10

/* Keyed TCP initial sequence numbers: lwIP's default ones can be guessed */
#define LWIP_HOOK_FILENAME              "lwip_hooks.h"

/* Checksums */
#define CHECKSUM_GEN_IP                 1
#define CHECKSUM_GEN_UDP                1
#define CHECKSUM_GEN_TCP                1
#define CHECKSUM_CHECK_IP               1
#define CHECKSUM_CHECK_UDP              1
#define CHECKSUM_CHECK_TCP              1

/* Diagnostics: never call blocking stdio_usb printf after OS_Start() */
#define LWIP_STATS                      0
#define LWIP_DEBUG                      0

#ifndef MAGENTA_HOST_TEST
extern void OS_LogPrintfNonBlocking(const char *format, ...);
#define LWIP_PLATFORM_DIAG(x)           do { OS_LogPrintfNonBlocking x; } while (0)
#endif

#endif /* MAGENTA_LWIPOPTS_H */
