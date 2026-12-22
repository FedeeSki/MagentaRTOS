#ifndef MAGENTA_HOST_TEST
#include "lwip/opt.h"
#include "lwip/sys.h"
#include "lwip/err.h"
#include "arch/sys_arch.h"
#else
#include <assert.h>
#include "arch/sys_arch.h"
typedef uint8_t  u8_t;
typedef uint32_t u32_t;
typedef int8_t   err_t;
typedef void (*lwip_thread_fn)(void *arg);
#define ERR_OK            0
#define ERR_MEM          -1
#define ERR_ARG         -16
#define SYS_ARCH_TIMEOUT 0xFFFFFFFFUL
#define SYS_MBOX_EMPTY   SYS_ARCH_TIMEOUT
#define TCPIP_THREAD_PRIO 12U
#define LWIP_ASSERT(msg, cond) assert(cond)
#endif

#include "magenta.h"
#include <string.h>

/*
 * MagentaRTOS Native lwIP sys_arch Implementation (NO_SYS = 0)
 *
 * Key contracts preserved:
 *   1. lwIP timeout == 0 means "wait forever" -> mapped explicitly to OS_WAIT_FOREVER.
 *   2. Blocking operations in Thread Mode invoke the SVC wrappers so PendSV restores
 *      the wakeup status cleanly into R0 (on host builds, calls OS_Internal_* directly).
 *   3. sys_arch_protect()/unprotect() use nestable BASEPRI save/restore — NO SVC inside!
 *   4. sys_now() reads OS_Time_GetTicks() locklessly without SVC (safe inside protect/ISR).
 *   5. sys_thread_new() uses OS_TaskCreatePrivilegedWithArg on a zero-malloc static pool.
 */

#ifndef MAGENTA_HOST_TEST
#define SYS_CALL_SEM_CREATE(init, max)          OS_SemCreate(NULL, (init), (max))
#define SYS_CALL_SEM_DESTROY(h)                 OS_SemDestroy(h)
#define SYS_CALL_SEM_WAIT(h, tmo)               OS_SemWait((h), (tmo))
#define SYS_CALL_SEM_POST(h)                    OS_SemPost(h)
#define SYS_CALL_MUTEX_CREATE()                 OS_MutexCreate(NULL)
#define SYS_CALL_MUTEX_DESTROY(h)               OS_MutexDestroy(h)
#define SYS_CALL_MUTEX_LOCK(h, tmo)             OS_MutexLock((h), (tmo))
#define SYS_CALL_MUTEX_UNLOCK(h)                OS_MutexUnlock(h)
#define SYS_CALL_QUEUE_CREATE(sz, cap)          OS_QueueCreate(NULL, (sz), (cap))
#define SYS_CALL_QUEUE_DESTROY(h)               OS_QueueDestroy(h)
#define SYS_CALL_QUEUE_SEND(h, item, tmo)       OS_QueueSend((h), (item), (tmo))
#define SYS_CALL_QUEUE_RECV(h, out, tmo)        OS_QueueRecv((h), (out), (tmo))
#define SYS_CALL_DELAY(ms)                      OS_Delay(ms)
#else
#define SYS_CALL_SEM_CREATE(init, max)          OS_Internal_SemCreate(NULL, (init), (max))
#define SYS_CALL_SEM_DESTROY(h)                 OS_Internal_SemDestroy(h)
#define SYS_CALL_SEM_WAIT(h, tmo)               ((os_status_t)OS_Internal_SemWait((h), (tmo), NULL))
#define SYS_CALL_SEM_POST(h)                    OS_Internal_SemPost(h)
#define SYS_CALL_MUTEX_CREATE()                 OS_Internal_MutexCreate(NULL)
#define SYS_CALL_MUTEX_DESTROY(h)               OS_Internal_MutexDestroy(h)
#define SYS_CALL_MUTEX_LOCK(h, tmo)             ((os_status_t)OS_Internal_MutexLock((h), (tmo), NULL))
#define SYS_CALL_MUTEX_UNLOCK(h)                OS_Internal_MutexUnlock(h)
#define SYS_CALL_QUEUE_CREATE(sz, cap)          OS_Internal_QueueCreate(NULL, (sz), (cap))
#define SYS_CALL_QUEUE_DESTROY(h)               OS_Internal_QueueDestroy(h)
#define SYS_CALL_QUEUE_SEND(h, item, tmo)       ((os_status_t)OS_Internal_QueueSend((h), (item), (tmo), NULL))
#define SYS_CALL_QUEUE_RECV(h, out, tmo)        ((os_status_t)OS_Internal_QueueRecv((h), (out), (tmo), NULL))
#define SYS_CALL_DELAY(ms)                      OS_Internal_Delay(ms)
#endif

/* Static thread pool for lwIP threads (tcpip_thread + 1 spare slot) */
#define LWIP_MAX_THREADS        2U
#define LWIP_THREAD_STACK_WORDS 1024U /* 4096 bytes per lwIP thread */

typedef struct {
    lwip_thread_fn fn;
    void          *arg;
} lwip_thread_start_t;

__attribute__((aligned(8)))  static os_tcb_t   g_lwip_tcbs[LWIP_MAX_THREADS];
__attribute__((aligned(32))) static os_stack_t g_lwip_stacks[LWIP_MAX_THREADS][LWIP_THREAD_STACK_WORDS];
static lwip_thread_start_t                     g_lwip_starts[LWIP_MAX_THREADS];
static uint32_t                                g_lwip_thread_count = 0U;

static void lwip_thread_trampoline(uintptr_t slot_idx) {
    uint32_t idx = (uint32_t)slot_idx;
    if (idx < LWIP_MAX_THREADS && g_lwip_starts[idx].fn != NULL) {
        g_lwip_starts[idx].fn(g_lwip_starts[idx].arg);
    }
#ifndef MAGENTA_HOST_TEST
    OS_TaskExit();
#endif
}

void sys_init(void) {
    g_lwip_thread_count = 0U;
    memset(g_lwip_starts, 0, sizeof(g_lwip_starts));
}

u32_t sys_now(void) {
    return (u32_t)OS_Time_GetTicks();
}

u32_t sys_jiffies(void) {
    return (u32_t)OS_Time_GetTicks();
}

sys_prot_t sys_arch_protect(void) {
    return (sys_prot_t)os_port_enter_critical();
}

void sys_arch_unprotect(sys_prot_t pval) {
    os_port_exit_critical((uint32_t)pval);
}

void sys_arch_msleep(uint32_t ms) {
    if (ms > 0U) {
        SYS_CALL_DELAY(ms);
    }
}

/* ================= Semaphores ================= */

err_t sys_sem_new(sys_sem_t *sem, u8_t count) {
    if (sem == NULL) {
        return ERR_ARG;
    }
    os_handle_t h = SYS_CALL_SEM_CREATE((uint32_t)count, 0xFFFFU);
    if (h <= 0) {
        sem->handle = OS_HANDLE_INVALID;
        return ERR_MEM;
    }
    sem->handle = h;
    return ERR_OK;
}

void sys_sem_free(sys_sem_t *sem) {
    if (sys_sem_valid(sem)) {
        (void)SYS_CALL_SEM_DESTROY(sem->handle);
        sem->handle = OS_HANDLE_INVALID;
    }
}

void sys_sem_signal(sys_sem_t *sem) {
    if (!sys_sem_valid(sem)) {
        return;
    }
#ifndef MAGENTA_HOST_TEST
    if (OS_Port_InISR()) {
        (void)OS_SemPostFromISR(sem->handle);
        return;
    }
#endif
    (void)SYS_CALL_SEM_POST(sem->handle);
}

u32_t sys_arch_sem_wait(sys_sem_t *sem, u32_t timeout) {
    if (!sys_sem_valid(sem)) {
        return SYS_ARCH_TIMEOUT;
    }
    /* lwIP contract: timeout == 0 means wait forever */
    uint32_t os_tmo = (timeout == 0U) ? OS_WAIT_FOREVER : (uint32_t)timeout;
    os_tick_t t0 = OS_Time_GetTicks();
    os_status_t st = SYS_CALL_SEM_WAIT(sem->handle, os_tmo);
    if (st != OS_OK) {
        return SYS_ARCH_TIMEOUT;
    }
    os_tick_t elapsed = OS_Time_GetTicks() - t0;
    return (u32_t)elapsed;
}

/* ================= Mutexes ================= */

err_t sys_mutex_new(sys_mutex_t *mutex) {
    if (mutex == NULL) {
        return ERR_ARG;
    }
    os_handle_t h = SYS_CALL_MUTEX_CREATE();
    if (h <= 0) {
        mutex->handle = OS_HANDLE_INVALID;
        return ERR_MEM;
    }
    mutex->handle = h;
    return ERR_OK;
}

void sys_mutex_free(sys_mutex_t *mutex) {
    if (sys_mutex_valid(mutex)) {
        (void)SYS_CALL_MUTEX_DESTROY(mutex->handle);
        mutex->handle = OS_HANDLE_INVALID;
    }
}

void sys_mutex_lock(sys_mutex_t *mutex) {
    if (sys_mutex_valid(mutex)) {
        os_status_t st = SYS_CALL_MUTEX_LOCK(mutex->handle, OS_WAIT_FOREVER);
        LWIP_ASSERT("sys_mutex_lock failed", st == OS_OK);
    }
}

void sys_mutex_unlock(sys_mutex_t *mutex) {
    if (sys_mutex_valid(mutex)) {
        (void)SYS_CALL_MUTEX_UNLOCK(mutex->handle);
    }
}

/* ================= Mailboxes (void* items over os_fifo) ================= */

err_t sys_mbox_new(sys_mbox_t *mbox, int size) {
    if (mbox == NULL) {
        return ERR_ARG;
    }
    uint32_t cap = (size > 0) ? (uint32_t)size : 16U;
    uint32_t max_cap = OS_QUEUE_SLOT_BYTES / (uint32_t)sizeof(void *);
    if (cap > max_cap) {
        cap = max_cap;
    }
    os_handle_t h = SYS_CALL_QUEUE_CREATE((uint32_t)sizeof(void *), cap);
    if (h <= 0) {
        mbox->handle = OS_HANDLE_INVALID;
        return ERR_MEM;
    }
    mbox->handle = h;
    return ERR_OK;
}

void sys_mbox_free(sys_mbox_t *mbox) {
    if (sys_mbox_valid(mbox)) {
        (void)SYS_CALL_QUEUE_DESTROY(mbox->handle);
        mbox->handle = OS_HANDLE_INVALID;
    }
}

void sys_mbox_post(sys_mbox_t *mbox, void *msg) {
    if (!sys_mbox_valid(mbox)) {
        return;
    }
    void *item = msg;
    (void)SYS_CALL_QUEUE_SEND(mbox->handle, &item, OS_WAIT_FOREVER);
}

err_t sys_mbox_trypost(sys_mbox_t *mbox, void *msg) {
    if (!sys_mbox_valid(mbox)) {
        return ERR_ARG;
    }
    void *item = msg;
#ifndef MAGENTA_HOST_TEST
    if (OS_Port_InISR()) {
        return (OS_QueueSendFromISR(mbox->handle, &item) == OS_OK) ? ERR_OK : ERR_MEM;
    }
#endif
    os_status_t st = SYS_CALL_QUEUE_SEND(mbox->handle, &item, OS_NO_WAIT);
    return (st == OS_OK) ? ERR_OK : ERR_MEM;
}

err_t sys_mbox_trypost_fromisr(sys_mbox_t *mbox, void *msg) {
    if (!sys_mbox_valid(mbox)) {
        return ERR_ARG;
    }
    void *item = msg;
    return (OS_QueueSendFromISR(mbox->handle, &item) == OS_OK) ? ERR_OK : ERR_MEM;
}

u32_t sys_arch_mbox_fetch(sys_mbox_t *mbox, void **msg, u32_t timeout) {
    if (!sys_mbox_valid(mbox)) {
        return SYS_ARCH_TIMEOUT;
    }
    /* lwIP contract: timeout == 0 means wait forever */
    uint32_t os_tmo = (timeout == 0U) ? OS_WAIT_FOREVER : (uint32_t)timeout;
    void *discard = NULL;
    void **dst = (msg != NULL) ? msg : &discard;
    os_tick_t t0 = OS_Time_GetTicks();
    os_status_t st = SYS_CALL_QUEUE_RECV(mbox->handle, dst, os_tmo);
    if (st != OS_OK) {
        return SYS_ARCH_TIMEOUT;
    }
    os_tick_t elapsed = OS_Time_GetTicks() - t0;
    return (u32_t)elapsed;
}

u32_t sys_arch_mbox_tryfetch(sys_mbox_t *mbox, void **msg) {
    if (!sys_mbox_valid(mbox)) {
        return SYS_MBOX_EMPTY;
    }
    void *discard = NULL;
    void **dst = (msg != NULL) ? msg : &discard;
    os_status_t st = SYS_CALL_QUEUE_RECV(mbox->handle, dst, OS_NO_WAIT);
    if (st != OS_OK) {
        return SYS_MBOX_EMPTY;
    }
    return 0U;
}

/* ================= Threads ================= */

sys_thread_t sys_thread_new(const char *name, lwip_thread_fn thread, void *arg,
                            int stacksize, int prio) {
    (void)stacksize;
    if (thread == NULL || g_lwip_thread_count >= LWIP_MAX_THREADS) {
        LWIP_ASSERT("sys_thread_new: static lwIP thread pool exhausted", 0);
        return NULL;
    }

    uint32_t idx = g_lwip_thread_count++;
    g_lwip_starts[idx].fn  = thread;
    g_lwip_starts[idx].arg = arg;

    os_priority_t os_prio = (prio >= (int)OS_PRIO_MIN_USER && prio <= (int)OS_PRIO_MAX_USER)
                                ? (os_priority_t)prio
                                : (os_priority_t)TCPIP_THREAD_PRIO;

    os_status_t st = OS_TaskCreatePrivilegedWithArg(
        &g_lwip_tcbs[idx],
        (name != NULL) ? name : "lwip_thr",
        lwip_thread_trampoline,
        (uintptr_t)idx,
        g_lwip_stacks[idx],
        (uint32_t)sizeof(g_lwip_stacks[idx]),
        os_prio);
    if (st != OS_OK) {
        LWIP_ASSERT("sys_thread_new: OS_TaskCreatePrivilegedWithArg failed", 0);
        return NULL;
    }
    return &g_lwip_tcbs[idx];
}
