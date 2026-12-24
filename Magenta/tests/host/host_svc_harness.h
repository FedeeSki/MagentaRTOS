/*
 * Host harness that runs REAL User-Mode code (shell, nano, UserApp) against the REAL
 * OS_Syscall_Handler: every OS_* wrapper below builds a 32-bit SVC frame, so capability checks and
 * OS_Syscall_ValidateUserBuffer see exactly the pointers they would see on the RP2350.
 *
 * Requirements: x86-64 Linux, link with -no-pie (globals and .rodata below 4 GB) and -pthread.
 *
 * Scheduling is cooperative and deterministic. Each task is a thread on a MAP_32BIT stack, but only
 * one runs at a time: h_step() picks the task with the earliest wake-up, moves the virtual clock
 * there and waits until the task delays, yields, faults or returns.
 */
#ifndef HOST_SVC_HARNESS_H
#define HOST_SVC_HARNESS_H

#include <assert.h>
#include <pthread.h>
#include <semaphore.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

#include "magenta.h"
#include "flash_hal.h"
#include "magenta_fs.h"
#include "os_mpu.h"
#include "os_shell.h"

#define H_UNUSED __attribute__((unused))

/* ASan "fake stacks" live above 4 GB: keep locals on the real MAP_32BIT task stacks */
const char *__asan_default_options(void);
const char *__asan_default_options(void) { return "detect_stack_use_after_return=0"; }

/* ================= Port stubs ================= */
static uint64_t g_host_us = 0ULL;
static uint8_t  g_h_domains[16][4096] __attribute__((aligned(4096)));
extern char __executable_start, __data_start;

os_stack_t *OS_Port_StackInit(void (*fn)(void), uintptr_t arg, os_stack_t *top) {
    (void)fn; (void)arg; return top - 16;
}
void      OS_Port_InitTick(uint32_t ms) { (void)ms; }
void      os_host_trigger_pendsv(void) {}
uint32_t  os_host_get_time_us32(void) { return (uint32_t)g_host_us; }
uint64_t  os_host_get_time_us64(void) { return g_host_us; }
void      OS_Port_Reboot(void) {}
bool      OS_Port_GetLastFault(os_fault_record_t *out) { (void)out; return false; }
void      OS_Port_FaultRecordBootCheck(void) {}
bool      OS_Port_GetFaultRing(uint32_t idx, os_fault_record_t *out) { (void)idx; (void)out; return false; }
uintptr_t OS_Port_FlashStart(void) { return (uintptr_t)&__executable_start; }
uintptr_t OS_Port_FlashEnd(void) { return (uintptr_t)&__data_start; }
uintptr_t OS_Port_KernelSramStart(void) { return 0x20000000UL; }
uintptr_t OS_Port_KernelSramEnd(void) { return 0x20010000UL; }
uintptr_t OS_Port_UserDomainsStart(void) { return (uintptr_t)g_h_domains; }
uintptr_t OS_Port_UserDomainsEnd(void) { return (uintptr_t)g_h_domains + sizeof(g_h_domains); }
uint32_t  OS_Port_ConfigureCoprocessors(void) { return 0U; }
void      OS_Port_EnableFaultHandlers(void) {}
uint32_t  OS_Port_GetFpuScrubCount(void) { return 0U; }
void      OS_Port_ResetContainGuard(void) {}

extern os_tcb_t *currentTCB;
extern void     OS_Kernel_HostSetStarted(bool started);
extern uint32_t OS_Syscall_HostConsoleTxPop(uint8_t *dst, uint32_t max_len);
extern void     OS_Time_SyncToHwMs(void);

/* ================= Cooperative scheduler ================= */
#define H_MAX_TASKS  4U
#define H_STACK_SIZE (1024U * 1024U)

typedef struct {
    os_tcb_t       tcb;
    pthread_t      thread;
    sem_t          go;
    void         (*fn)(uintptr_t);
    uintptr_t      arg;
    void          *stack;
    uint64_t       wake_us;
    bool           alive;
    bool           faulted;
} h_task_t;

static h_task_t           g_h_tasks[H_MAX_TASKS];
static uint32_t           g_h_ntasks = 0U;
static sem_t              g_h_back;
static bool               g_h_quit = false;
static __thread h_task_t *t_h_self = NULL;

static void h_wait_go(void) {
    while (sem_wait(&t_h_self->go) != 0) {
    }
    if (g_h_quit) {
        pthread_exit(NULL);
    }
}

static void h_thread_exit(bool faulted) {
    t_h_self->faulted = faulted;
    t_h_self->alive   = false;
    sem_post(&g_h_back);
    pthread_exit(NULL);
}

static void *h_thread_main(void *p) {
    t_h_self = (h_task_t *)p;
    h_wait_go();
    t_h_self->fn(t_h_self->arg);
    h_thread_exit(false);
    return NULL;
}

static void h_spawn(h_task_t *t) {
    pthread_attr_t at;
    assert(pthread_attr_init(&at) == 0);
    assert(pthread_attr_setstack(&at, t->stack, H_STACK_SIZE) == 0);
    assert(sem_init(&t->go, 0, 0U) == 0);
    t->alive   = true;
    t->faulted = false;
    assert(pthread_create(&t->thread, &at, h_thread_main, t) == 0);
    (void)pthread_attr_destroy(&at);
}

/* Create the TCB through the real kernel API; h_start() then launches the threads */
static H_UNUSED h_task_t *h_add_task(const char *name, void (*fn)(uintptr_t), uintptr_t arg,
                                     os_priority_t prio, uint8_t flags) {
    assert(g_h_ntasks < H_MAX_TASKS);
    h_task_t *t = &g_h_tasks[g_h_ntasks++];
    memset(t, 0, sizeof(*t));
    t->fn    = fn;
    t->arg   = arg;
    t->stack = mmap(NULL, H_STACK_SIZE, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS | MAP_32BIT, -1, 0);
    assert(t->stack != MAP_FAILED);
    assert(OS_TaskCreateWithArg(&t->tcb, name, fn, arg, (os_stack_t *)t->stack, H_STACK_SIZE,
                                prio, flags) == OS_OK);
    return t;
}

/* Terminate the tasks of the previous scenario, then reboot the kernel */
static H_UNUSED void h_init(void) {
    g_h_quit = true;
    for (uint32_t i = 0U; i < g_h_ntasks; i++) {
        if (g_h_tasks[i].alive) {
            sem_post(&g_h_tasks[i].go);
            assert(pthread_join(g_h_tasks[i].thread, NULL) == 0);
        }
        (void)munmap(g_h_tasks[i].stack, H_STACK_SIZE);
    }
    g_h_quit = false;
    memset(g_h_domains, 0, sizeof(g_h_domains));
    assert(sem_init(&g_h_back, 0, 0U) == 0);
    g_h_ntasks = 0U;
    g_host_us  = 0ULL;
    OS_Kernel_HostSetStarted(false);
    currentTCB = NULL;
    OS_Init();
}

static H_UNUSED void h_start(void) {
    OS_Kernel_HostSetStarted(true);
    for (uint32_t i = 0U; i < g_h_ntasks; i++) {
        h_spawn(&g_h_tasks[i]);
    }
}

static void h_block_us(uint64_t us) {
    assert(t_h_self != NULL);
    t_h_self->wake_us = g_host_us + us;
    sem_post(&g_h_back);
    h_wait_go();
}

/* Simulated hardware fault in the calling task: never returns */
static H_UNUSED void h_fault(void) {
    h_thread_exit(true);
}

/* Run the next ready task, if it wakes no later than limit_us */
static bool h_step(uint64_t limit_us) {
    h_task_t *best = NULL;
    for (uint32_t i = 0U; i < g_h_ntasks; i++) {
        h_task_t *t = &g_h_tasks[i];
        if (t->alive && (best == NULL || t->wake_us < best->wake_us ||
                         (t->wake_us == best->wake_us && t->tcb.priority > best->tcb.priority))) {
            best = t;
        }
    }
    if (best == NULL || best->wake_us > limit_us) {
        return false;
    }
    if (best->wake_us > g_host_us) {
        g_host_us = best->wake_us;
        OS_Time_SyncToHwMs();
    }
    currentTCB = &best->tcb;
    sem_post(&best->go);
    while (sem_wait(&g_h_back) != 0) {
    }
    currentTCB = NULL;
    if (!best->alive) {
        assert(pthread_join(best->thread, NULL) == 0);
        if (best->faulted && OS_Kernel_HandleUserFault(&best->tcb)) {
            best->wake_us = best->tcb.wake_tick * 1000ULL;
            h_spawn(best);
        }
    }
    return true;
}

static H_UNUSED void h_run_ms(uint32_t ms) {
    uint64_t end = g_host_us + (uint64_t)ms * 1000ULL;
    while (h_step(end)) {
    }
    if (g_host_us < end) {
        g_host_us = end;
        OS_Time_SyncToHwMs();
    }
}

/* ================= SVC wrappers over the real handler ================= */
static uint32_t h_ptr(const void *p) {
    assert(((uintptr_t)p >> 32) == 0U); /* Build with -no-pie and run on h_add_task() stacks */
    return (uint32_t)(uintptr_t)p;
}

static uint32_t h_svc(uint32_t id, uint32_t a, uint32_t b, uint32_t c) {
    uint32_t frame[8] = { a, b, c, 0U, 0U, 0U, 0U, 0U };
    assert(t_h_self != NULL && currentTCB == &t_h_self->tcb);
    OS_Syscall_Handler(id, frame, 0xFFFFFFFDUL);
    return frame[0];
}

void OS_Yield(void) { h_block_us(20U); }
void OS_Delay(uint32_t ms) { h_block_us((ms == 0U) ? 20U : (uint64_t)ms * 1000ULL); }
os_status_t OS_DelayUntil(os_tick_t *l, uint32_t p) { (void)l; OS_Delay(p); return OS_OK; }
os_tick_t OS_GetTicks(void) { return OS_Time_GetTicks(); }
void OS_TaskExit(void) { h_thread_exit(false); }

int32_t OS_ConsoleWrite(const char *b, uint32_t l, uint32_t f) { return (int32_t)h_svc(SYSCALL_CONSOLE_WRITE, h_ptr(b), l, f); }
int32_t OS_ConsoleGetChar(void) { return (int32_t)h_svc(SYSCALL_CONSOLE_GETC, 0U, 0U, 0U); }
os_status_t OS_GetTaskInfo(uint32_t i, os_task_info_t *o) { return (os_status_t)h_svc(SYSCALL_GET_TASK_INFO, i, h_ptr(o), 0U); }
os_status_t OS_GetMemInfo(os_mem_info_t *o) { return (os_status_t)h_svc(SYSCALL_GET_MEM_INFO, h_ptr(o), 0U, 0U); }
os_status_t OS_Reboot(void) { return (os_status_t)h_svc(SYSCALL_REBOOT, 0U, 0U, 0U); }
os_status_t OS_GetLastFault(os_fault_record_t *o) { return (os_status_t)h_svc(SYSCALL_GET_LAST_FAULT, h_ptr(o), 0U, 0U); }
os_status_t OS_GpioSet(uint32_t p, uint32_t v) { return (os_status_t)h_svc(SYSCALL_GPIO_SET, p, v, 0U); }
os_status_t OS_GetIpcInfo(uint32_t i, os_ipc_info_t *o) { return (os_status_t)h_svc(SYSCALL_GET_IPC_INFO, i, h_ptr(o), 0U); }
os_status_t OS_GetSelfInfo(os_task_info_t *o) { return (os_status_t)h_svc(SYSCALL_GET_SELF_INFO, h_ptr(o), 0U, 0U); }
os_status_t OS_GetNetInfo(os_net_info_t *o) { return (os_status_t)h_svc(SYSCALL_GET_NET_INFO, h_ptr(o), 0U, 0U); }
os_status_t OS_GetTaskCaps(uint32_t i, os_task_caps_info_t *o) { return (os_status_t)h_svc(SYSCALL_GET_TASK_CAPS, i, h_ptr(o), 0U); }
os_status_t OS_GetFaultRing(uint32_t i, os_fault_record_t *o) { return (os_status_t)h_svc(SYSCALL_GET_FAULT_RING, i, h_ptr(o), 0U); }
os_status_t OS_ConsoleSessionPoll(os_ssh_session_ev_t *o) { return (os_status_t)h_svc(SYSCALL_CONSOLE_SESSION, OS_CONSOLE_SESSION_OP_POLL, h_ptr(o), 0U); }
os_status_t OS_ConsoleSessionDone(uint32_t g, int32_t e) { return (os_status_t)h_svc(SYSCALL_CONSOLE_SESSION, OS_CONSOLE_SESSION_OP_DONE, g, (uint32_t)e); }
os_status_t OS_ConsoleGetTermSize(uint16_t *c, uint16_t *r) {
    uint32_t packed = 0U;
    os_status_t st = (os_status_t)h_svc(SYSCALL_CONSOLE_TERM_SZ, h_ptr(&packed), 0U, 0U);
    if (st == OS_OK) {
        *c = (uint16_t)(packed >> 16);
        *r = (uint16_t)packed;
    }
    return st;
}

int32_t     OS_FsOpen(const char *p, uint32_t fl) { return (int32_t)h_svc(SYSCALL_FS_OPEN, h_ptr(p), fl, 0U); }
os_status_t OS_FsFlush(int32_t fd) { return (os_status_t)h_svc(SYSCALL_FS_FLUSH, (uint32_t)fd, 0U, 0U); }
os_status_t OS_FsClose(int32_t fd) {
    (void)OS_FsFlush(fd);
    return (os_status_t)h_svc(SYSCALL_FS_CLOSE, (uint32_t)fd, 0U, 0U);
}
os_status_t OS_FsAbort(int32_t fd) { return (os_status_t)h_svc(SYSCALL_FS_CLOSE, (uint32_t)fd, 1U, 0U); }
int32_t     OS_FsRead(int32_t fd, void *b, uint32_t l) { return (int32_t)h_svc(SYSCALL_FS_READ, (uint32_t)fd, h_ptr(b), l); }
int32_t     OS_FsWrite(int32_t fd, const void *b, uint32_t l) { return (int32_t)h_svc(SYSCALL_FS_WRITE, (uint32_t)fd, h_ptr(b), l); }
os_status_t OS_FsStat(const char *p, os_fs_stat_t *o) { return (os_status_t)h_svc(SYSCALL_FS_STAT, h_ptr(p), h_ptr(o), 0U); }
os_status_t OS_FsReaddir(const char *p, uint32_t i, os_fs_dirent_t *o) { return (os_status_t)h_svc(SYSCALL_FS_READDIR, h_ptr(p), i, h_ptr(o)); }
os_status_t OS_FsMkdir(const char *p) { return (os_status_t)h_svc(SYSCALL_FS_MKDIR, h_ptr(p), 0U, 0U); }
os_status_t OS_FsUnlink(const char *p) { return (os_status_t)h_svc(SYSCALL_FS_UNLINK, h_ptr(p), 0U, 0U); }
os_status_t OS_FsRmdir(const char *p) { return (os_status_t)h_svc(SYSCALL_FS_RMDIR, h_ptr(p), 0U, 0U); }
os_status_t OS_FsRename(const char *a, const char *b) { return (os_status_t)h_svc(SYSCALL_FS_RENAME, h_ptr(a), h_ptr(b), 0U); }
os_status_t OS_FsInfo(os_fs_info_t *o) { return (os_status_t)h_svc(SYSCALL_FS_INFO, h_ptr(o), 0U, 0U); }
os_status_t OS_FsMkfs(void) { return (os_status_t)h_svc(SYSCALL_FS_MKFS, 0U, 0U, 0U); }

int32_t     OS_UserAppStart(const os_userapp_job_t *j) { return (int32_t)h_svc(SYSCALL_USERAPP_CTL, OS_USERAPP_OP_START, h_ptr(j), 0U); }
os_status_t OS_UserAppStop(void) { return (os_status_t)h_svc(SYSCALL_USERAPP_CTL, OS_USERAPP_OP_STOP, 0U, 0U); }
os_status_t OS_UserAppStatus(os_userapp_status_t *o) { return (os_status_t)h_svc(SYSCALL_USERAPP_CTL, OS_USERAPP_OP_STATUS, h_ptr(o), 0U); }
os_status_t OS_UserAppPollJob(os_userapp_job_t *o) { return (os_status_t)h_svc(SYSCALL_USERAPP_CTL, OS_USERAPP_OP_POLL_JOB, h_ptr(o), 0U); }
int32_t     OS_UserAppCheckStop(void) { return (int32_t)h_svc(SYSCALL_USERAPP_CTL, OS_USERAPP_OP_CHECK_STOP, 0U, 0U); }
os_status_t OS_UserAppFinish(const os_userapp_result_t *r) { return (os_status_t)h_svc(SYSCALL_USERAPP_CTL, OS_USERAPP_OP_FINISH, h_ptr(r), 0U); }
os_status_t OS_UserAppPushKey(uint8_t c) { return (os_status_t)h_svc(SYSCALL_USERAPP_CTL, OS_USERAPP_OP_PUSH_KEY, c, 0U); }
int32_t     OS_UserAppGetKey(void) { return (int32_t)h_svc(SYSCALL_USERAPP_CTL, OS_USERAPP_OP_GET_KEY, 0U, 0U); }

/* Same retry policy as the target OS_SafePrintf */
void OS_SafePrintf(const char *format, ...) {
    char buf[160];
    va_list ap;
    va_start(ap, format);
    size_t n = os_vsnprintf(buf, sizeof(buf), format, ap);
    va_end(ap);
    size_t total = (n < sizeof(buf) - 1U) ? n : (sizeof(buf) - 1U);
    size_t off = 0U;
    for (int tries = 0; off < total && tries < 210; tries++) {
        uint32_t chunk = (total - off > OS_CONSOLE_MAX_WRITE) ? OS_CONSOLE_MAX_WRITE : (uint32_t)(total - off);
        int32_t w = OS_ConsoleWrite(&buf[off], chunk, 0U);
        if (w < 0 && w != (int32_t)OS_ERR_RESOURCE_BUSY) {
            return;
        }
        if (w > 0) {
            off += (size_t)w;
        } else {
            OS_Delay(10U);
        }
    }
}

#endif /* HOST_SVC_HARNESS_H */
