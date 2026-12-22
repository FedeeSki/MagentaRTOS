#ifndef MAGENTA_LWIP_SYS_ARCH_H
#define MAGENTA_LWIP_SYS_ARCH_H

#include "os_types.h"

/*
 * MagentaRTOS lwIP sys_arch types (NO_SYS = 0).
 * Maps lwIP semaphores, mutexes, and mailboxes directly onto Layer 2 opaque handles.
 */
typedef struct {
    os_handle_t handle;
} sys_sem_t;

typedef struct {
    os_handle_t handle;
} sys_mutex_t;

typedef struct {
    os_handle_t handle;
} sys_mbox_t;

typedef os_tcb_t *sys_thread_t;

/* Nestable BASEPRI critical section token for SYS_ARCH_PROTECT/UNPROTECT */
typedef uint32_t sys_prot_t;

#define SYS_MBOX_NULL   { OS_HANDLE_INVALID }
#define SYS_SEM_NULL    { OS_HANDLE_INVALID }
#define SYS_MUTEX_NULL  { OS_HANDLE_INVALID }

#define sys_sem_valid(sem)           (((sem) != NULL) && ((sem)->handle > 0))
#define sys_sem_set_invalid(sem)     do { if ((sem) != NULL) (sem)->handle = OS_HANDLE_INVALID; } while (0)

#define sys_mutex_valid(mtx)         (((mtx) != NULL) && ((mtx)->handle > 0))
#define sys_mutex_set_invalid(mtx)   do { if ((mtx) != NULL) (mtx)->handle = OS_HANDLE_INVALID; } while (0)

#define sys_mbox_valid(mbox)         (((mbox) != NULL) && ((mbox)->handle > 0))
#define sys_mbox_set_invalid(mbox)   do { if ((mbox) != NULL) (mbox)->handle = OS_HANDLE_INVALID; } while (0)

/* Fast delay without allocating a temporary semaphore inside lwIP's default sys_msleep */
void sys_arch_msleep(uint32_t ms);
#define sys_msleep(ms) sys_arch_msleep(ms)

/* Custom core lock hooked to async_context_magenta (see async_context_magenta.c) */
void pico_lwip_custom_lock_tcpip_core(void);
void pico_lwip_custom_unlock_tcpip_core(void);

#endif /* MAGENTA_LWIP_SYS_ARCH_H */
