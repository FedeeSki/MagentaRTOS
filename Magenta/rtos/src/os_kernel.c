#include "os_kernel.h"
#include "os_mpu.h"
#include "os_time.h"
#include "os_sync.h"
#include "os_syscall.h"
#include <stddef.h>
#include <string.h>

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
    copy_task_name(tcb->name, name);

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

void OS_Kernel_SetTaskConsoleChannel(os_tcb_t *tcb, uint8_t channel) {
    if (tcb == NULL) {
        return;
    }
    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();
    tcb->console_channel = (channel == OS_CONSOLE_CH_SSH) ? OS_CONSOLE_CH_SSH : OS_CONSOLE_CH_USB;
    OS_EXIT_CRITICAL();
}

void OS_Init(void) {
    currentTCB     = NULL;
    all_tasks_head = NULL;
    all_tasks_tail = NULL;
    next_task_id   = 0U;
    ready_bitmap   = 0U;
    memset(ready_heads, 0, sizeof(ready_heads));

    OS_Time_Init();
    OS_Ipc_Init();
    OS_Syscall_Init();

#ifndef MAGENTA_HOST_TEST
    /* Hardware main-stack overflow protection via ARMv8-M MSPLIM */
    __asm volatile ("msr msplim, %0" :: "r" ((uint32_t)(uintptr_t)&__StackBottom) : "memory");
    __asm volatile ("isb" ::: "memory");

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

/*
 * O(1) Real-Time Priority Preemptive + Round-Robin Scheduler (called from PendSV).
 * Invariant: bit p of ready_bitmap is 1 iff ready_heads[p] != NULL, and every
 * task in ready_heads[p] is in state READY or RUNNING.
 */
void OS_Scheduler(void) {
    uint32_t now_us = OS_Port_GetTimeUs32();
    if (currentTCB != NULL) {
        currentTCB->cpu_time_us += (uint64_t)(uint32_t)(now_us - last_switch_us);

        if (currentTCB->state == OS_TASK_STATE_RUNNING) {
            currentTCB->state = OS_TASK_STATE_READY;
            os_priority_t p = currentTCB->priority;
            /* Rotate Round-Robin head ONLY if currentTCB is currently at the head */
            if (ready_heads[p] == currentTCB) {
                ready_heads[p] = currentTCB->ready_next;
            }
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

    /* Release any mutexes owned by the exiting task so waiters do not deadlock */
    OS_Sync_ReleaseAllOwnedMutexes(currentTCB);

    OS_Kernel_ReadyRemove(currentTCB);
    currentTCB->state = OS_TASK_STATE_TERMINATED;

    OS_EXIT_CRITICAL();
    OS_TRIGGER_PENDSV();
    return OS_OK;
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

#ifndef MAGENTA_HOST_TEST
void OS_Start(void) {
    printf("[KERNEL] Launching O(1) Scheduler (SysTick 1kHz)...\n");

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
