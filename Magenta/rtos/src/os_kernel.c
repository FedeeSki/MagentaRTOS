#include "os_kernel.h"
#include "os_mpu.h"
#include "os_time.h"
#include "os_sync.h"
#include "os_syscall.h"
#include "os_fault_core.h"
#include <stddef.h>
#include <string.h>
#if defined(MAGENTA_FS_ENABLED)
extern void OS_Fs_CloseTaskFds(const os_tcb_t *tcb);
#endif

#ifndef MAGENTA_HOST_TEST
#include <stdio.h>
extern uint8_t __flash_binary_end;
extern uint8_t __bss_end__;
extern uint8_t __StackBottom;
extern uint8_t __StackTop;
#endif

/* Compile-time ABI verification against os_port_asm.s (ARM 32-bit target) */
#if defined(__arm__)
_Static_assert(offsetof(os_tcb_t, stackPtr) == 0U,          "ABI mismatch: stackPtr offset != 0");
_Static_assert(offsetof(os_tcb_t, stack_base) == 4U,        "ABI mismatch: stack_base offset != 4");
_Static_assert(offsetof(os_tcb_t, stack_size_bytes) == 8U,  "ABI mismatch: stack_size_bytes offset != 8");
_Static_assert(offsetof(os_tcb_t, flags) == 12U,            "ABI mismatch: flags offset != 12");
_Static_assert(OS_CTX_SW_FRAME_MAX == 104U,                 "ABI mismatch: OS_CTX_SW_FRAME_MAX != 104");
_Static_assert(OS_BASEPRI_KERNEL == 0xA0U,                  "ABI mismatch: OS_BASEPRI_KERNEL != 0xA0");
_Static_assert(OS_TASK_FLAG_PRIVILEGED == 1U,               "ABI mismatch: OS_TASK_FLAG_PRIVILEGED != 1");
_Static_assert(OS_MAX_PRIORITIES == 32U,                    "ABI mismatch: OS_MAX_PRIORITIES != 32");
#endif

/* Global kernel state */
os_tcb_t *currentTCB = NULL;
static os_tcb_t *all_tasks_head = NULL;
static os_tcb_t *all_tasks_tail = NULL;
static uint32_t next_task_id = 0U;
static bool     g_os_started = false;

/* O(1) Priority Ready Table (ADR-0002): bit p == 1 iff ready_heads[p] != NULL */
static uint32_t ready_bitmap = 0U;
static os_tcb_t *ready_heads[OS_MAX_PRIORITIES];

/* High-resolution CPU accounting timestamps */
static uint32_t last_switch_us = 0U;
static uint64_t boot_time_us = 0U;

/* Idle task static resources (priority 0, Privileged for WFI) */
#define IDLE_STACK_WORDS 128U /* 512 bytes */
__attribute__((aligned(32))) static os_stack_t idle_stack[IDLE_STACK_WORDS];
__attribute__((aligned(8)))  static os_tcb_t idleTCB;

/* Kernel Console Flush task (priority 4, Privileged temporary until Phase 4/5) */
#ifndef MAGENTA_HOST_TEST
#define CONSOLE_STACK_WORDS 512U /* 2048 bytes: ample headroom for TinyUSB + stdio */
__attribute__((aligned(32))) static os_stack_t console_stack[CONSOLE_STACK_WORDS];
__attribute__((aligned(8)))  static os_tcb_t consoleTCB;
#endif

static void OS_IdleTask(void) {
    while (1) {
#ifndef MAGENTA_HOST_TEST
        __asm volatile ("wfi");
#else
        break;
#endif
    }
}

static void copy_task_name(char dst[OS_TASK_NAME_MAX], const char *src) {
    if (src == NULL) {
        src = "task";
    }
    size_t i = 0;
    for (; i < OS_TASK_NAME_MAX - 1U && src[i] != '\0'; i++) {
        dst[i] = src[i];
    }
    for (; i < OS_TASK_NAME_MAX; i++) {
        dst[i] = '\0';
    }
}

/* Must be called inside critical section */
static bool tcb_is_registered(const os_tcb_t *tcb) {
    const os_tcb_t *it = all_tasks_head;
    while (it != NULL) {
        if (it == tcb) {
            return true;
        }
        it = it->all_next;
    }
    return false;
}

/* O(1) insert at tail of circular doubly-linked ready queue for tcb->priority */
void OS_Kernel_ReadyInsert(os_tcb_t *tcb) {
    if (tcb == NULL || tcb->priority >= OS_MAX_PRIORITIES) {
        return;
    }
    /* Idempotent guard: already linked in a ready queue */
    if (tcb->ready_next != NULL) {
        return;
    }

    os_priority_t p = tcb->priority;
    os_tcb_t *head = ready_heads[p];

    if (head == NULL) {
        ready_heads[p] = tcb;
        tcb->ready_next = tcb;
        tcb->ready_prev = tcb;
        ready_bitmap |= (1UL << p);
    } else {
        os_tcb_t *tail = head->ready_prev;
        tcb->ready_next = head;
        tcb->ready_prev = tail;
        tail->ready_next = tcb;
        head->ready_prev = tcb;
    }
}

/* O(1) removal from circular doubly-linked ready queue for tcb->priority */
void OS_Kernel_ReadyRemove(os_tcb_t *tcb) {
    if (tcb == NULL || tcb->priority >= OS_MAX_PRIORITIES) {
        return;
    }
    if (tcb->ready_next == NULL) {
        return;
    }

    os_priority_t p = tcb->priority;
    if (tcb->ready_next == tcb) {
        ready_heads[p] = NULL;
        ready_bitmap &= ~(1UL << p);
    } else {
        tcb->ready_prev->ready_next = tcb->ready_next;
        tcb->ready_next->ready_prev = tcb->ready_prev;
        if (ready_heads[p] == tcb) {
            ready_heads[p] = tcb->ready_next;
        }
    }
    tcb->ready_next = NULL;
    tcb->ready_prev = NULL;
}

os_status_t OS_Kernel_SetTaskPriority(os_tcb_t *tcb, os_priority_t new_prio) {
    if (tcb == NULL || tcb == &idleTCB ||
        new_prio < OS_PRIO_MIN_USER || new_prio > OS_PRIO_MAX_USER) {
        return OS_ERR_PARAM;
    }

    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();

    if (tcb->priority == new_prio) {
        OS_EXIT_CRITICAL();
        return OS_OK;
    }

    if (tcb->state == OS_TASK_STATE_READY || tcb->state == OS_TASK_STATE_RUNNING) {
        OS_Kernel_ReadyRemove(tcb);
        tcb->priority = new_prio;
        OS_Kernel_ReadyInsert(tcb);
    } else {
        /* SLEEPING, BLOCKED, or TERMINATED.
         * Note: transitive priority inheritance across mutex wait_list chains is scheduled
         * for Phase 2; mutex_handoff_locked scans wait_list for highest dynamic priority. */
        tcb->priority = new_prio;
    }

    OS_EXIT_CRITICAL();
    return OS_OK;
}

/*
 * Unified atomic task wake helper (caller MUST hold kernel critical section
 * AND MUST have already detached tcb from any IPC wait_list before calling):
 *   1. Removes tcb from sorted sleep_list in O(1) if linked
 *   2. Clears all IPC blocking metadata
 *   3. Records wait_result and writes it directly to stacked R0 (wait_ret_slot) if waiting in SVC
 *   4. Transitions task to READY and inserts into O(1) ready_heads[priority]
 */
void OS_Kernel_WakeTask(os_tcb_t *tcb, os_status_t result) {
    if (tcb == NULL || tcb->state == OS_TASK_STATE_TERMINATED) {
        return;
    }

    if (tcb->in_sleep_list) {
        OS_Time_SleepRemove(tcb);
    }

    tcb->wait_obj_type = OS_WAIT_NONE;
    tcb->wait_obj_idx  = 0U;
    tcb->blocked_mutex = NULL;
    tcb->wait_buf      = NULL;
    tcb->wait_mask     = 0U;
    tcb->wait_options  = 0U;
    tcb->wait_result   = result;

    if (tcb->wait_ret_slot != NULL) {
        *(tcb->wait_ret_slot) = (uint32_t)result;
        tcb->wait_ret_slot = NULL;
    }

    tcb->state = OS_TASK_STATE_READY;
    OS_Kernel_ReadyInsert(tcb);
}

/* Internal task creation (allows priority 0 for Idle and arbitrary flags) */
static os_status_t os_task_create_internal(os_tcb_t *tcb, const char *name,
                                           void (*task_func)(void),
                                           uintptr_t arg,
                                           os_stack_t *stack_base,
                                           uint32_t stack_size_bytes,
                                           os_priority_t priority,
                                           uint8_t flags,
                                           bool allow_idle_prio) {
    if (tcb == NULL || task_func == NULL || stack_base == NULL) {
        return OS_ERR_PARAM;
    }

    if (allow_idle_prio) {
        if (priority >= OS_MAX_PRIORITIES) {
            return OS_ERR_PARAM;
        }
    } else {
        if (priority < OS_PRIO_MIN_USER || priority > OS_PRIO_MAX_USER) {
            return OS_ERR_PARAM;
        }
    }

    /* Validate 32-byte MPU alignment, minimum size, multiple of 32, and no wraparound */
    uintptr_t base_addr = (uintptr_t)stack_base;
    if ((base_addr & 31U) != 0U) {
        return OS_ERR_PARAM;
    }
    if (stack_size_bytes < OS_TASK_MIN_STACK_BYTES || (stack_size_bytes & 31U) != 0U) {
        return OS_ERR_PARAM;
    }
    if (base_addr + stack_size_bytes < base_addr) {
        return OS_ERR_PARAM;
    }

    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();

    if (tcb_is_registered(tcb)) {
        OS_EXIT_CRITICAL();
        return OS_ERR_PARAM;
    }

    /* Paint entire stack with watermark pattern before initializing synthetic frame */
    uint32_t total_words = stack_size_bytes / sizeof(os_stack_t);
    for (uint32_t i = 0U; i < total_words; i++) {
        stack_base[i] = OS_STACK_WATERMARK_PATTERN;
    }

    uintptr_t top_addr = (base_addr + stack_size_bytes) & ~(uintptr_t)0x7U;
    os_stack_t *stack_top = (os_stack_t *)top_addr;

    memset(tcb, 0, sizeof(os_tcb_t));
    tcb->stackPtr         = OS_Port_StackInit(task_func, arg, stack_top);
    tcb->stack_base       = stack_base;
    tcb->stack_size_bytes = stack_size_bytes;
    tcb->flags            = flags;
    tcb->state            = OS_TASK_STATE_READY;
    tcb->priority         = priority;
    tcb->base_priority    = priority;
    tcb->task_id          = next_task_id++;
    tcb->entry_func       = task_func;
    tcb->entry_arg        = arg;
    copy_task_name(tcb->name, name);

    /* Derive capability bitmask, GPIO mask & IPC quota (single source of truth) */
    if ((flags & OS_TASK_FLAG_PRIVILEGED) != 0U) {
        tcb->caps              = OS_CAP_ALL;
        tcb->allowed_gpio_mask = 0xFFFFFFFFUL;
        tcb->ipc_quota         = OS_IPC_QUOTA_UNLIMITED;
    } else {
        tcb->caps              = OS_CAP_DEFAULT_USER;
        if ((flags & OS_TASK_FLAG_SYS_ADMIN) != 0U) {
            tcb->caps |= OS_CAP_SYS_ADMIN_SET;
        }
        tcb->allowed_gpio_mask = OS_GPIO_DEFAULT_USER_MASK;
        tcb->ipc_quota         = OS_IPC_DEFAULT_USER_QUOTA;
    }
    tcb->max_restarts = ((flags & OS_TASK_FLAG_RESTARTABLE) != 0U)
                        ? OS_TASK_DEFAULT_MAX_RESTARTS : 0U;

    /* Append to global task list */
    if (all_tasks_head == NULL) {
        all_tasks_head = tcb;
        all_tasks_tail = tcb;
    } else {
        all_tasks_tail->all_next = tcb;
        all_tasks_tail = tcb;
    }

    /* Insert into O(1) ready queue */
    OS_Kernel_ReadyInsert(tcb);

    OS_EXIT_CRITICAL();
    return OS_OK;
}

os_status_t OS_TaskCreate(os_tcb_t *tcb, const char *name, void (*task_func)(void),
                          os_stack_t *stack_base, uint32_t stack_size_bytes,
                          os_priority_t priority) {
    return os_task_create_internal(tcb, name, task_func, 0U, stack_base, stack_size_bytes,
                                   priority, OS_TASK_FLAG_STATIC, false);
}

os_status_t OS_TaskCreateWithArg(os_tcb_t *tcb, const char *name,
                                 void (*task_func)(uintptr_t), uintptr_t arg,
                                 os_stack_t *stack_base, uint32_t stack_size_bytes,
                                 os_priority_t priority, uint8_t extra_flags) {
    uint8_t safe_flags = (uint8_t)((extra_flags & (uint8_t)~OS_TASK_FLAG_PRIVILEGED) | OS_TASK_FLAG_STATIC);
    /* ARM AAPCS: R0 carries arg into both (void)(void) and (void)(uintptr_t) entry points */
    union {
        void (*fn_arg)(uintptr_t);
        void (*fn_void)(void);
    } entry;
    entry.fn_arg = task_func;
    return os_task_create_internal(tcb, name, entry.fn_void, arg, stack_base, stack_size_bytes,
                                   priority, safe_flags, false);
}

os_status_t OS_TaskCreateWithFlags(os_tcb_t *tcb, const char *name, void (*task_func)(void),
                                   os_stack_t *stack_base, uint32_t stack_size_bytes,
                                   os_priority_t priority, uint8_t extra_flags) {
    /* Strip PRIVILEGED bit: unprivileged API cannot mint privileged tasks */
    uint8_t safe_flags = (uint8_t)((extra_flags & (uint8_t)~OS_TASK_FLAG_PRIVILEGED) | OS_TASK_FLAG_STATIC);
    return os_task_create_internal(tcb, name, task_func, 0U, stack_base, stack_size_bytes,
                                   priority, safe_flags, false);
}

os_status_t OS_TaskCreatePrivileged(os_tcb_t *tcb, const char *name, void (*task_func)(void),
                                    os_stack_t *stack_base, uint32_t stack_size_bytes,
                                    os_priority_t priority) {
    return os_task_create_internal(tcb, name, task_func, 0U, stack_base, stack_size_bytes,
                                   priority, OS_TASK_FLAG_PRIVILEGED | OS_TASK_FLAG_STATIC, false);
}

os_status_t OS_TaskCreatePrivilegedWithArg(os_tcb_t *tcb, const char *name,
                                           void (*task_func)(uintptr_t), uintptr_t arg,
                                           os_stack_t *stack_base, uint32_t stack_size_bytes,
                                           os_priority_t priority) {
    union {
        void (*fn_arg)(uintptr_t);
        void (*fn_void)(void);
    } entry;
    entry.fn_arg = task_func;
    return os_task_create_internal(tcb, name, entry.fn_void, arg, stack_base, stack_size_bytes,
                                   priority, OS_TASK_FLAG_PRIVILEGED | OS_TASK_FLAG_STATIC, false);
}

bool OS_Kernel_IsStarted(void) {
    return g_os_started;
}

#ifdef MAGENTA_HOST_TEST
void OS_Kernel_HostSetStarted(bool started) {
    g_os_started = started;
}
#endif

os_status_t OS_Kernel_SetTaskCaps(os_tcb_t *tcb, uint32_t caps, uint32_t gpio_mask, uint8_t ipc_quota) {
    if (tcb == NULL || tcb == &idleTCB) {
        return OS_ERR_PARAM;
    }
    if (g_os_started) {
        return OS_ERR_PERM;
    }
    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();
    if (!tcb_is_registered(tcb)) {
        OS_EXIT_CRITICAL();
        return OS_ERR_NOT_FOUND;
    }
    tcb->caps              = caps;
    tcb->allowed_gpio_mask = gpio_mask;
    tcb->ipc_quota         = ipc_quota;
    OS_EXIT_CRITICAL();
    return OS_OK;
}

os_status_t OS_Kernel_SetTaskRestartPolicy(os_tcb_t *tcb, bool restartable, uint8_t max_restarts) {
    if (tcb == NULL || tcb == &idleTCB) {
        return OS_ERR_PARAM;
    }
    if (g_os_started) {
        return OS_ERR_PERM;
    }
    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();
    if (!tcb_is_registered(tcb)) {
        OS_EXIT_CRITICAL();
        return OS_ERR_NOT_FOUND;
    }
    if (restartable) {
        tcb->flags        |= OS_TASK_FLAG_RESTARTABLE;
        tcb->max_restarts  = (max_restarts > 0U) ? max_restarts : OS_TASK_DEFAULT_MAX_RESTARTS;
    } else {
        tcb->flags        &= (uint8_t)~OS_TASK_FLAG_RESTARTABLE;
        tcb->max_restarts  = 0U;
    }
    OS_EXIT_CRITICAL();
    return OS_OK;
}

void OS_Kernel_SetTaskConsoleChannel(os_tcb_t *tcb, uint8_t channel) {
    if (tcb == NULL) {
        return;
    }
    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();
#if defined(MAGENTA_FS_ENABLED)
    if (channel == OS_CONSOLE_CH_SSH) {
        tcb->console_channel = OS_CONSOLE_CH_SSH;
    } else if (channel == OS_CONSOLE_CH_USERAPP) {
        tcb->console_channel = OS_CONSOLE_CH_USERAPP;
    } else {
        tcb->console_channel = OS_CONSOLE_CH_USB;
    }
#else
    tcb->console_channel = (channel == OS_CONSOLE_CH_SSH) ? OS_CONSOLE_CH_SSH : OS_CONSOLE_CH_USB;
#endif
    OS_EXIT_CRITICAL();
}

/* Returns false if tasks are assigned to `channel` and ALL of them are TERMINATED (quarantined).
 * Returns true if at least one assigned task is alive (or no TCB is assigned, e.g. POSIX host harness). */
bool OS_Kernel_IsConsoleChannelAlive(uint8_t channel) {
    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();
    bool has_owner = false;
    bool any_alive = false;
    for (const os_tcb_t *it = all_tasks_head; it != NULL; it = it->all_next) {
        if (it->console_channel == channel) {
            has_owner = true;
            if (it->state != OS_TASK_STATE_TERMINATED) {
                any_alive = true;
                break;
            }
        }
    }
    OS_EXIT_CRITICAL();
    return (!has_owner) || any_alive;
}

void OS_Init(void) {
    currentTCB     = NULL;
    all_tasks_head = NULL;
    all_tasks_tail = NULL;
    next_task_id   = 0U;
    ready_bitmap   = 0U;
    g_os_started   = false;
    memset(ready_heads, 0, sizeof(ready_heads));

    OS_Time_Init();
    OS_Ipc_Init();
    OS_Syscall_Init();
    OS_Fault_RingReset();

#ifndef MAGENTA_HOST_TEST
    /* Hardware main-stack overflow protection via ARMv8-M MSPLIM */
    __asm volatile ("msr msplim, %0" :: "r" ((uint32_t)(uintptr_t)&__StackBottom) : "memory");
    __asm volatile ("isb" ::: "memory");

    /* Deterministically zero NOLOAD .magenta_user_domains SRAM partition at boot */
    uintptr_t ud_lo = OS_Port_UserDomainsStart();
    uintptr_t ud_hi = OS_Port_UserDomainsEnd();
    if (ud_hi > ud_lo) {
        memset((void *)ud_lo, 0, (size_t)(ud_hi - ud_lo));
    }

    printf("[KERNEL] Initializing MagentaRTOS Phase 1 (O(1) 32-prio Microkernel)...\n");
    OS_Port_FaultRecordBootCheck();

    uint32_t init_cpacr = OS_Port_ConfigureCoprocessors();
    uint32_t cur_cpacr  = scb_hw->cpacr;
    printf("[KERNEL] CPACR initial=0x%08lX -> hardened=0x%08lX (CP10/11=User, CP0/4/7=Priv)\n",
           (unsigned long)init_cpacr, (unsigned long)cur_cpacr);
#endif

    boot_time_us   = OS_Port_GetTimeUs64();
    last_switch_us = OS_Port_GetTimeUs32();

    /* Create mandatory Idle task at priority 0 (guarantees ready_bitmap != 0) */
    (void)os_task_create_internal(&idleTCB, "Idle", OS_IdleTask, 0U,
                                  idle_stack, (uint32_t)sizeof(idle_stack),
                                  OS_PRIO_IDLE,
                                  OS_TASK_FLAG_PRIVILEGED | OS_TASK_FLAG_STATIC,
                                  true);

#ifndef MAGENTA_HOST_TEST
    /* Create dedicated Console Flush task (prio 4, Privileged temporary until Phase 4/5) */
    (void)os_task_create_internal(&consoleTCB, "Console", OS_Console_TaskFunc, 0U,
                                  console_stack, (uint32_t)sizeof(console_stack),
                                  4U,
                                  OS_TASK_FLAG_PRIVILEGED | OS_TASK_FLAG_STATIC,
                                  false);
#endif

    OS_MPU_Init();
}

/* Give up the rest of the current turn; the caller then triggers PendSV */
void OS_Kernel_YieldTurn(void) {
    if (currentTCB != NULL) {
        currentTCB->slice_us = OS_RR_YIELD;
    }
}

/*
 * Charge ran_us to the Round-Robin turn of tcb. Returns true if the turn is over.
 * Time used beyond the quantum is charged to the next turn (at most one quantum),
 * so equal-priority tasks share the CPU evenly whatever interrupts them.
 */
static bool rr_turn_expired(os_tcb_t *tcb, uint32_t ran_us) {
    if (tcb->slice_us == OS_RR_YIELD || tcb->ready_next == tcb) {
        tcb->slice_us = 0U; /* Voluntary yield, or no peer to share with */
        return true;
    }
    if (ran_us > 2U * OS_RR_QUANTUM_US) {
        ran_us = 2U * OS_RR_QUANTUM_US;
    }
    tcb->slice_us += ran_us;
    if (tcb->slice_us + OS_RR_SLACK_US < OS_RR_QUANTUM_US) {
        return false;
    }
    uint32_t excess = (tcb->slice_us > OS_RR_QUANTUM_US) ? (tcb->slice_us - OS_RR_QUANTUM_US) : 0U;
    tcb->slice_us = (excess > OS_RR_QUANTUM_US) ? OS_RR_QUANTUM_US : excess;
    return true;
}

/*
 * O(1) Real-Time Priority Preemptive + Round-Robin Scheduler (called from PendSV).
 * Invariant: bit p of ready_bitmap is 1 iff ready_heads[p] != NULL, and every
 * task in ready_heads[p] is in state READY or RUNNING.
 */
void OS_Scheduler(void) {
    /* Clear fault containment reentry guard on clean scheduler handoff */
    OS_Port_ResetContainGuard();

    uint32_t now_us = OS_Port_GetTimeUs32();
    if (currentTCB != NULL) {
        uint32_t ran_us = now_us - last_switch_us;
        currentTCB->cpu_time_us += (uint64_t)ran_us;

        if (currentTCB->state == OS_TASK_STATE_RUNNING) {
            currentTCB->state = OS_TASK_STATE_READY;
            /* A task preempted by a more urgent one keeps the rest of its turn */
            if (rr_turn_expired(currentTCB, ran_us) &&
                ready_heads[currentTCB->priority] == currentTCB) {
                ready_heads[currentTCB->priority] = currentTCB->ready_next;
            }
        } else {
            currentTCB->slice_us = 0U; /* Blocked, sleeping or ended: next turn is a new one */
        }
    }
    last_switch_us = now_us;

    /* Select highest-priority ready task in 1 ARM Thumb-2 instruction: CLZ */
    uint32_t highest_prio = 31U - (uint32_t)__builtin_clz(ready_bitmap);
    os_tcb_t *next = ready_heads[highest_prio];
    next->state = OS_TASK_STATE_RUNNING;
    currentTCB = next;
}

os_status_t OS_Internal_TaskExit(void) {
    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();

    if (currentTCB == NULL || currentTCB == &idleTCB) {
        OS_EXIT_CRITICAL();
        return OS_ERR_PERM;
    }

    /* Detach defensively from any wait/sleep list, release mutexes & reclaim IPC */
    OS_Ipc_DetachBlockedTaskLocked(currentTCB);
    if (currentTCB->in_sleep_list) {
        OS_Time_SleepRemove(currentTCB);
    }
    currentTCB->wait_obj_type = OS_WAIT_NONE;
    currentTCB->wait_obj_idx  = 0U;
    currentTCB->blocked_mutex = NULL;
    currentTCB->wait_ret_slot = NULL;
    currentTCB->wait_buf      = NULL;
    currentTCB->wait_mask     = 0U;
    currentTCB->wait_options  = 0U;

    /* Release owned mutexes (clean exit -> OS_OK) and reclaim task-created IPC objects */
    OS_Sync_ReleaseAllOwnedMutexes(currentTCB, false);
    (void)OS_Ipc_ReclaimTaskObjectsLocked(currentTCB);
#if defined(MAGENTA_FS_ENABLED)
    OS_Fs_CloseTaskFds(currentTCB);
    OS_UserApp_OnTaskFaultOrExit(currentTCB);
#endif

    OS_Kernel_ReadyRemove(currentTCB);
    currentTCB->state = OS_TASK_STATE_TERMINATED;

    OS_EXIT_CRITICAL();
    OS_TRIGGER_PENDSV();
    return OS_OK;
}

/*
 * Fault Containment & Controlled Recovery for an Unprivileged User task.
 * Called inside fault containment (or host tests). Returns true if the task was
 * cleanly reset and scheduled for backoff restart, false if quarantined (TERMINATED).
 */
bool OS_Kernel_HandleUserFault(os_tcb_t *tcb) {
    if (tcb == NULL || tcb == &idleTCB || (tcb->flags & OS_TASK_FLAG_PRIVILEGED) != 0U) {
        return false;
    }

    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();

    /* 1. Detach from any IPC wait_list (incl. mutex PI recalc), ready queue & sleep list */
    OS_Ipc_DetachBlockedTaskLocked(tcb);
    OS_Kernel_ReadyRemove(tcb);
    if (tcb->in_sleep_list) {
        OS_Time_SleepRemove(tcb);
    }
    tcb->wait_obj_type = OS_WAIT_NONE;
    tcb->wait_obj_idx  = 0U;
    tcb->blocked_mutex = NULL;
    tcb->wait_ret_slot = NULL;
    tcb->wait_buf      = NULL;
    tcb->wait_mask     = 0U;
    tcb->wait_options  = 0U;

    /* 2. Release owned mutexes (from_fault=true -> OS_ERR_OWNER_DEAD) & reclaim created IPC */
    OS_Sync_ReleaseAllOwnedMutexes(tcb, true);
    (void)OS_Ipc_ReclaimTaskObjectsLocked(tcb);
#if defined(MAGENTA_FS_ENABLED)
    OS_Fs_CloseTaskFds(tcb);
    OS_UserApp_OnTaskFaultOrExit(tcb);
#endif

    /* 3. If faulted task owned SSH console channel, abort active session atomically (exit=139) */
#if defined(MAGENTA_NET_ENABLED) || defined(MAGENTA_HOST_TEST)
    if (tcb->console_channel == OS_CONSOLE_CH_SSH) {
        OS_Console_SshAbortSession(139);
    }
#endif

    /* 4. Update fault counters & sliding 10-second crash-burst window */
    os_tick_t now = OS_Time_GetTicks();
    if (tcb->fault_total < UINT16_MAX) {
        tcb->fault_total++;
    }
    if (tcb->crash_burst_count == 0U ||
        (now - tcb->last_fault_tick) >= OS_TASK_RESTART_WINDOW_MS) {
        tcb->crash_burst_count = 1U;
    } else if (tcb->crash_burst_count < 0xFFU) {
        tcb->crash_burst_count++;
    }
    tcb->last_fault_tick = now;
    tcb->priority        = tcb->base_priority;
    tcb->flags          &= (uint8_t)~OS_TASK_FLAG_FPU_ACTIVE;

    /* 5. Controlled restart (if RESTARTABLE and within burst budget) or quarantine */
    bool can_restart = ((tcb->flags & OS_TASK_FLAG_RESTARTABLE) != 0U) &&
                       (tcb->entry_func != NULL) &&
                       (tcb->crash_burst_count <= tcb->max_restarts);

    if (can_restart) {
        /* Scrub ONLY private (!SHARED) USER_RW_DATA domains (preserve SHARED & RO & MMIO) */
        uint32_t rcnt = tcb->mpu_region_count;
        if (rcnt > OS_MPU_MAX_TASK_REGIONS) {
            rcnt = OS_MPU_MAX_TASK_REGIONS;
        }
        for (uint32_t i = 0U; i < rcnt; i++) {
            const os_mpu_region_t *reg = &tcb->mpu_regions[i];
            if ((reg->flags & OS_MPU_REG_FLAG_VALID) != 0U &&
                (reg->flags & OS_MPU_REG_FLAG_SHARED) == 0U &&
                reg->attr == OS_MPU_ATTR_USER_RW_DATA &&
                reg->size > 0U) {
                memset((void *)reg->base, 0, (size_t)reg->size);
            }
        }

        /* Re-paint stack watermark & re-initialize synthetic hardware/software frame */
        uint32_t words = tcb->stack_size_bytes / (uint32_t)sizeof(os_stack_t);
        for (uint32_t i = 0U; i < words; i++) {
            tcb->stack_base[i] = OS_STACK_WATERMARK_PATTERN;
        }
        tcb->stackPtr = OS_Port_StackInit(tcb->entry_func, tcb->entry_arg,
                                          tcb->stack_base + words);

        /* Linear anti-crash-loop backoff: 50 ms * crash_burst_count */
        uint32_t backoff_ms = 50U * (uint32_t)tcb->crash_burst_count;
        tcb->state = OS_TASK_STATE_SLEEPING;
        OS_Time_SleepAdd(tcb, now + (os_tick_t)backoff_ms);

        OS_EXIT_CRITICAL();
        return true;
    }

    tcb->state    = OS_TASK_STATE_TERMINATED;
    tcb->stackPtr = NULL;
    OS_EXIT_CRITICAL();
    return false;
}

uint32_t OS_Kernel_ComputeStackHwm(const os_tcb_t *tcb) {
    if (tcb == NULL || tcb->stack_base == NULL || tcb->stack_size_bytes == 0U) {
        return 0U;
    }
    uint32_t total_words = tcb->stack_size_bytes / sizeof(os_stack_t);
    uint32_t free_words = 0U;
    while (free_words < total_words &&
           tcb->stack_base[free_words] == OS_STACK_WATERMARK_PATTERN) {
        free_words++;
    }
    return (total_words - free_words) * (uint32_t)sizeof(os_stack_t);
}

uint32_t OS_Kernel_GetTaskCount(void) {
    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();
    uint32_t count = 0U;
    const os_tcb_t *it = all_tasks_head;
    while (it != NULL) {
        count++;
        it = it->all_next;
    }
    OS_EXIT_CRITICAL();
    return count;
}

os_status_t OS_Kernel_GetTaskInfo(uint32_t index, os_task_info_t *out_info) {
    if (out_info == NULL) {
        return OS_ERR_PARAM;
    }
    memset(out_info, 0, sizeof(*out_info));

    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();

    const os_tcb_t *it = all_tasks_head;
    uint32_t cur = 0U;
    while (it != NULL && cur < index) {
        it = it->all_next;
        cur++;
    }

    if (it == NULL) {
        OS_EXIT_CRITICAL();
        return OS_ERR_NOT_FOUND;
    }

    out_info->task_id          = it->task_id;
    memcpy(out_info->name, it->name, OS_TASK_NAME_MAX);
    out_info->state            = it->state;
    out_info->priority         = it->priority;
    out_info->base_priority    = it->base_priority;
    out_info->flags            = it->flags;
    out_info->stack_size_bytes = it->stack_size_bytes;
    out_info->stack_hwm_bytes  = OS_Kernel_ComputeStackHwm(it);
    out_info->cpu_time_us      = it->cpu_time_us;

    if (it == currentTCB && it->state == OS_TASK_STATE_RUNNING) {
        uint32_t now_us = OS_Port_GetTimeUs32();
        out_info->cpu_time_us += (uint64_t)(uint32_t)(now_us - last_switch_us);
    }

    OS_EXIT_CRITICAL();
    return OS_OK;
}

os_status_t OS_Kernel_GetTaskCapsInfo(uint32_t index, os_task_caps_info_t *out_info) {
    if (out_info == NULL) {
        return OS_ERR_PARAM;
    }
    memset(out_info, 0, sizeof(*out_info));

    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();

    const os_tcb_t *it = all_tasks_head;
    uint32_t cur = 0U;
    while (it != NULL && cur < index) {
        it = it->all_next;
        cur++;
    }
    if (it == NULL) {
        OS_EXIT_CRITICAL();
        return OS_ERR_NOT_FOUND;
    }

    out_info->task_id           = it->task_id;
    memcpy(out_info->name, it->name, OS_TASK_NAME_MAX);
    out_info->caps              = it->caps;
    out_info->allowed_gpio_mask = it->allowed_gpio_mask;
    out_info->flags             = it->flags;
    out_info->ipc_owned_count   = it->ipc_owned_count;
    out_info->ipc_quota         = it->ipc_quota;
    out_info->mpu_region_count  = it->mpu_region_count;
    out_info->fault_total       = it->fault_total;
    out_info->crash_burst_count = it->crash_burst_count;
    out_info->max_restarts      = it->max_restarts;

    OS_EXIT_CRITICAL();
    return OS_OK;
}

os_status_t OS_Kernel_GetSelfInfo(os_task_info_t *out_info) {
    if (out_info == NULL) {
        return OS_ERR_PARAM;
    }
    memset(out_info, 0, sizeof(*out_info));

    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();

    const os_tcb_t *it = currentTCB;
    if (it == NULL) {
        OS_EXIT_CRITICAL();
        return OS_ERR_NOT_FOUND;
    }

    out_info->task_id          = it->task_id;
    memcpy(out_info->name, it->name, OS_TASK_NAME_MAX);
    out_info->state            = it->state;
    out_info->priority         = it->priority;
    out_info->base_priority    = it->base_priority;
    out_info->flags            = it->flags;
    out_info->stack_size_bytes = it->stack_size_bytes;
    out_info->stack_hwm_bytes  = OS_Kernel_ComputeStackHwm(it);
    out_info->cpu_time_us      = it->cpu_time_us;
    if (it->state == OS_TASK_STATE_RUNNING) {
        uint32_t now_us = OS_Port_GetTimeUs32();
        out_info->cpu_time_us += (uint64_t)(uint32_t)(now_us - last_switch_us);
    }

    OS_EXIT_CRITICAL();
    return OS_OK;
}

void OS_Kernel_GetMemInfo(os_mem_info_t *out_info) {
    if (out_info == NULL) {
        return;
    }
    memset(out_info, 0, sizeof(*out_info));

    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();

    uint32_t stacks_total = 0U;
    const os_tcb_t *it = all_tasks_head;
    while (it != NULL) {
        stacks_total += it->stack_size_bytes;
        it = it->all_next;
    }
    out_info->tasks_stack_total_bytes = stacks_total;
    out_info->console_tx_dropped      = OS_Syscall_GetConsoleTxDropped();
    out_info->hw_time_us              = OS_Port_GetTimeUs64() - boot_time_us;

#ifndef MAGENTA_HOST_TEST
    out_info->sram_total_bytes       = (uint32_t)((uintptr_t)SRAM_END - (uintptr_t)SRAM_BASE);
    out_info->sram_static_used_bytes = (uint32_t)((uintptr_t)&__bss_end__ - (uintptr_t)SRAM_BASE);
    out_info->kernel_stack_bytes     = (uint32_t)((uintptr_t)&__StackTop - (uintptr_t)&__StackBottom);
#if defined(MAGENTA_FS_ENABLED)
    const uint32_t *msp_free = (const uint32_t *)(const void *)&__StackBottom;
    while ((uintptr_t)msp_free < (uintptr_t)&__StackTop && *msp_free == OS_STACK_WATERMARK_PATTERN) {
        msp_free++;
    }
    out_info->kernel_stack_hwm_bytes = (uint32_t)((uintptr_t)&__StackTop - (uintptr_t)msp_free);
#endif
    out_info->flash_used_bytes       = (uint32_t)((uintptr_t)&__flash_binary_end - (uintptr_t)XIP_BASE);
#endif

    OS_EXIT_CRITICAL();
}

uint32_t OS_Kernel_GetReadyBitmap(void) {
    return ready_bitmap;
}

os_tcb_t *OS_Kernel_GetReadyHead(os_priority_t prio) {
    if (prio >= OS_MAX_PRIORITIES) {
        return NULL;
    }
    return ready_heads[prio];
}

os_tcb_t *OS_Kernel_GetIdleTCB(void) {
    return &idleTCB;
}

os_tcb_t *OS_Kernel_GetTaskListHead(void) {
    return all_tasks_head;
}

#if defined(MAGENTA_FS_ENABLED)
uint64_t OS_Kernel_GetBootTimeUs(void) {
    return boot_time_us;
}
#endif

#ifndef MAGENTA_HOST_TEST
#if defined(MAGENTA_FS_ENABLED)
/* Paint the unused part of the kernel stack so its peak use can be measured on the live system */
static void os_paint_kernel_stack(void) {
    uint32_t msp;
    __asm volatile ("cpsid i" ::: "memory");
    __asm volatile ("mrs %0, msp" : "=r" (msp));
    for (volatile uint32_t *p = (volatile uint32_t *)(void *)&__StackBottom;
         (uint32_t)(uintptr_t)p < msp - 64U; p++) {
        *p = OS_STACK_WATERMARK_PATTERN;
    }
    __asm volatile ("cpsie i" ::: "memory");
}
#endif

void OS_Start(void) {
    printf("[KERNEL] Launching O(1) Scheduler (SysTick 1kHz)...\n");
#if defined(MAGENTA_FS_ENABLED)
    os_paint_kernel_stack();
#endif

    g_os_started   = true;
    boot_time_us   = OS_Port_GetTimeUs64();
    last_switch_us = OS_Port_GetTimeUs32();

    /* Ensure PSP is 0 so isr_pendsv recognizes the initial boot switch */
    __asm volatile ("msr psp, %0" :: "r" (0U) : "memory");
    __asm volatile ("msr basepri, %0" :: "r" (0U) : "memory");
    __asm volatile ("cpsie i" ::: "memory");
    __asm volatile ("isb" ::: "memory");

    /* Start 1 ms SysTick with NVIC priorities configured */
    OS_Port_InitTick(1U);

    /* Trigger initial PendSV to enter highest-priority task */
    OS_TRIGGER_PENDSV();

    while (1) {
        __asm volatile ("wfi");
    }
}
#endif
