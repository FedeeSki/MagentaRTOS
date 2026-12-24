#ifndef OS_KERNEL_H
#define OS_KERNEL_H

#include "os_types.h"
#include "os_port.h"

/* Core Kernel Lifecycle API */
void OS_Init(void);
void OS_Start(void);

/* Task Creation API (User Mode Unprivileged by default) */
os_status_t OS_TaskCreate(os_tcb_t *tcb, const char *name, void (*task_func)(void),
                          os_stack_t *stack_base, uint32_t stack_size_bytes,
                          os_priority_t priority);

/* Task Creation passing an optional uintptr_t argument in R0 */
os_status_t OS_TaskCreateWithArg(os_tcb_t *tcb, const char *name,
                                 void (*task_func)(uintptr_t), uintptr_t arg,
                                 os_stack_t *stack_base, uint32_t stack_size_bytes,
                                 os_priority_t priority, uint8_t extra_flags);

/* Task Creation with explicit non-privileged flags (e.g. OS_TASK_FLAG_SYS_ADMIN) */
os_status_t OS_TaskCreateWithFlags(os_tcb_t *tcb, const char *name, void (*task_func)(void),
                                   os_stack_t *stack_base, uint32_t stack_size_bytes,
                                   os_priority_t priority, uint8_t extra_flags);

/*
 * Kernel/Driver Privileged Task Creation APIs (used by Console & Phase 3 Network Services
 * until Phase 4 driver isolation). Sets OS_TASK_FLAG_PRIVILEGED BEFORE ready-queue insertion.
 */
os_status_t OS_TaskCreatePrivileged(os_tcb_t *tcb, const char *name, void (*task_func)(void),
                                    os_stack_t *stack_base, uint32_t stack_size_bytes,
                                    os_priority_t priority);

os_status_t OS_TaskCreatePrivilegedWithArg(os_tcb_t *tcb, const char *name,
                                           void (*task_func)(uintptr_t), uintptr_t arg,
                                           os_stack_t *stack_base, uint32_t stack_size_bytes,
                                           os_priority_t priority);

void OS_Kernel_SetTaskConsoleChannel(os_tcb_t *tcb, uint8_t channel);
bool OS_Kernel_IsConsoleChannelAlive(uint8_t channel);

/* Phase 4 pre-OS_Start() task configuration setters (return OS_ERR_PERM after OS_Start) */
bool        OS_Kernel_IsStarted(void);
os_status_t OS_Kernel_SetTaskCaps(os_tcb_t *tcb, uint32_t caps, uint32_t gpio_mask, uint8_t ipc_quota);
os_status_t OS_Kernel_SetTaskRestartPolicy(os_tcb_t *tcb, bool restartable, uint8_t max_restarts);

/* Static Allocation Macros (32-byte MPU stack alignment + 8-byte TCB alignment for uint64_t) */
#define OS_TASK_STACK_DEFINE(name, words) \
    _Static_assert(((words) * sizeof(os_stack_t)) >= OS_TASK_MIN_STACK_BYTES, \
                   "Stack too small: must be >= OS_TASK_MIN_STACK_BYTES"); \
    _Static_assert((((words) * sizeof(os_stack_t)) % 32U) == 0U, \
                   "Stack byte size must be a multiple of 32 for ARMv8-M MPU"); \
    __attribute__((aligned(32))) static os_stack_t name##_stack[(words)]

#define OS_TASK_TCB_DEFINE(name) \
    __attribute__((aligned(8))) static os_tcb_t name##_tcb

#define OS_TASK_CREATE_STATIC(name, task_func, words, priority) \
    OS_TaskCreate(&name##_tcb, #name, (task_func), name##_stack, \
                  (uint32_t)((words) * sizeof(os_stack_t)), (priority))

#define OS_TASK_CREATE_STATIC_FLAGS(name, task_func, words, priority, flags) \
    OS_TaskCreateWithFlags(&name##_tcb, #name, (task_func), name##_stack, \
                           (uint32_t)((words) * sizeof(os_stack_t)), (priority), (flags))

#define OS_TASK_CREATE_STATIC_ARG(name, task_func, arg, words, priority, flags) \
    OS_TaskCreateWithArg(&name##_tcb, #name, (task_func), (uintptr_t)(arg), name##_stack, \
                         (uint32_t)((words) * sizeof(os_stack_t)), (priority), (flags))

#define OS_TASK_CREATE_STATIC_PRIVILEGED(name, task_func, words, priority) \
    OS_TaskCreatePrivileged(&name##_tcb, #name, (task_func), name##_stack, \
                            (uint32_t)((words) * sizeof(os_stack_t)), (priority))

#define OS_TASK_CREATE_STATIC_PRIVILEGED_ARG(name, task_func, arg, words, priority) \
    OS_TaskCreatePrivilegedWithArg(&name##_tcb, #name, (task_func), (uintptr_t)(arg), name##_stack, \
                                   (uint32_t)((words) * sizeof(os_stack_t)), (priority))

/* --- Internal Kernel Helpers (Privileged / Handler Mode only) --- */
void OS_Scheduler(void);
void OS_Kernel_YieldTurn(void);
void OS_Kernel_ReadyInsert(os_tcb_t *tcb);
void OS_Kernel_ReadyRemove(os_tcb_t *tcb);
void OS_Kernel_WakeTask(os_tcb_t *tcb, os_status_t result);
os_status_t OS_Kernel_SetTaskPriority(os_tcb_t *tcb, os_priority_t new_prio);
os_status_t OS_Internal_TaskExit(void);
bool OS_Kernel_HandleUserFault(os_tcb_t *tcb);

/* Accounting & Introspection Helpers (used by Syscall handlers & host tests) */
uint32_t OS_Kernel_ComputeStackHwm(const os_tcb_t *tcb);
uint32_t OS_Kernel_GetTaskCount(void);
os_status_t OS_Kernel_GetTaskInfo(uint32_t index, os_task_info_t *out_info);
os_status_t OS_Kernel_GetTaskCapsInfo(uint32_t index, os_task_caps_info_t *out_info);
os_status_t OS_Kernel_GetSelfInfo(os_task_info_t *out_info);
void OS_Kernel_GetMemInfo(os_mem_info_t *out_info);
uint32_t OS_Kernel_GetReadyBitmap(void);
os_tcb_t *OS_Kernel_GetReadyHead(os_priority_t prio);
os_tcb_t *OS_Kernel_GetIdleTCB(void);
os_tcb_t *OS_Kernel_GetTaskListHead(void);
#if defined(MAGENTA_FS_ENABLED)
uint64_t OS_Kernel_GetBootTimeUs(void);
#endif

#endif /* OS_KERNEL_H */
