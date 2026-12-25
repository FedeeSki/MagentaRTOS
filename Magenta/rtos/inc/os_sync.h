#ifndef OS_SYNC_H
#define OS_SYNC_H

#include "os_kernel.h"

/*
 * MagentaRTOS Layer 2 — Kernel Object Table, Semaphores, Recursive Mutexes
 * (with Transitive Priority Inheritance & Deadlock Detection) and Event Flags.
 *
 * All kernel IPC objects live in static kernel pools and are referenced from User Mode
 * exclusively through opaque handles (os_handle_t: [0 | type:3 | gen:20 | idx:8]).
 * A handle only names an object: Unprivileged tasks may use it only if they created the object
 * or found it by name (per-task access list in the TCB), so guessed handles are useless.
 * Waiter wake order for Semaphores, Mutexes, and Queues is dynamic priority-ordered
 * (FIFO among equal priorities).
 *
 * RULE FOR FromISR APIs: May only be invoked from Thread Mode (Privileged) or from
 * ISRs with numerical priority >= OS_BASEPRI_KERNEL (0xA0). Enforced at runtime via
 * OS_Port_IsSafeFromISR().
 */

/* Compile-time bounds ensuring 8-bit handle index and TCB wait_obj_idx never overflow */
_Static_assert(OS_MAX_SEMS    >= 1U && OS_MAX_SEMS    <= 255U, "OS_MAX_SEMS must be in 1..255");
_Static_assert(OS_MAX_MUTEXES >= 1U && OS_MAX_MUTEXES <= 255U, "OS_MAX_MUTEXES must be in 1..255");
_Static_assert(OS_MAX_QUEUES  >= 1U && OS_MAX_QUEUES  <= 255U, "OS_MAX_QUEUES must be in 1..255");
_Static_assert(OS_MAX_EVENTS  >= 1U && OS_MAX_EVENTS  <= 255U, "OS_MAX_EVENTS must be in 1..255");
_Static_assert(OS_IPC_NAME_MAX >= 2U, "OS_IPC_NAME_MAX must be at least 2");
_Static_assert(OS_QUEUE_SLOT_BYTES >= 16U, "OS_QUEUE_SLOT_BYTES must be at least 16");

/* --- Handle helpers shared with os_fifo.c --- */
static inline os_handle_t os_handle_make(uint8_t type, uint32_t gen, uint8_t idx) {
    return (os_handle_t)((((uint32_t)type & OS_HANDLE_TYPE_MASK) << OS_HANDLE_TYPE_SHIFT) |
                         ((gen & OS_HANDLE_GEN_MASK) << OS_HANDLE_GEN_SHIFT) |
                         ((uint32_t)idx & OS_HANDLE_IDX_MASK));
}

static inline uint8_t os_handle_type(os_handle_t h) {
    return (h > 0) ? (uint8_t)(((uint32_t)h >> OS_HANDLE_TYPE_SHIFT) & OS_HANDLE_TYPE_MASK) : OS_OBJ_NONE;
}

static inline uint32_t os_handle_gen(os_handle_t h) {
    return (h > 0) ? (((uint32_t)h >> OS_HANDLE_GEN_SHIFT) & OS_HANDLE_GEN_MASK) : 0U;
}

static inline uint8_t os_handle_idx(os_handle_t h) {
    return (h > 0) ? (uint8_t)((uint32_t)h & OS_HANDLE_IDX_MASK) : 0U;
}

static inline uint32_t os_handle_next_gen(uint32_t gen) {
    uint32_t next = (gen + 1U) & OS_HANDLE_GEN_MASK;
    return (next == 0U) ? 1U : next;
}

/* Shared intrusive wait-list helpers (used by os_sync.c & os_fifo.c) */
void os_wait_list_append_fifo(os_tcb_t **list, os_tcb_t *tcb);
os_tcb_t *os_wait_list_remove_highest(os_tcb_t **list);
bool os_wait_list_remove_specific(os_tcb_t **list, os_tcb_t *target);
uint32_t os_wait_list_count(const os_tcb_t *list);

/* Shared byte-safe copy helper (prevents unaligned LDRD/STRD on user buffers) */
void os_ipc_byte_copy(void *dst, const void *src, size_t n);

/* Shared name registry, capability, quota & permission helpers */
bool        OS_Ipc_NameValid(const char *name);
bool        OS_Ipc_NameAllowedForCaller(const char *name, const os_tcb_t *caller);
void        os_ipc_copy_name(char dst[OS_IPC_NAME_MAX], const char *src);
bool        os_ipc_name_eq(const char *a, const char *b);
bool        OS_Ipc_NameExistsLocked(const char *name);
bool        OS_Ipc_CallerCanAccess(const os_tcb_t *caller, uint8_t ipc_flags);
bool        OS_Ipc_CallerCanUseLocked(const os_tcb_t *caller, uint8_t type, uint8_t idx, uint8_t ipc_flags);
void        OS_Ipc_GrantLocked(os_tcb_t *tcb, uint8_t type, uint8_t idx);
void        OS_Ipc_GrantNewObjectLocked(os_tcb_t *creator, uint8_t type, uint8_t idx);
bool        OS_Ipc_CallerCanDestroy(const os_tcb_t *caller, uint32_t creator_id, uint8_t ipc_flags);
os_status_t OS_Ipc_CheckCreateQuotaLocked(const os_tcb_t *caller, uint32_t free_slots, uint32_t reserve);
void        OS_Ipc_AccountCreateLocked(os_tcb_t *caller);
void        OS_Ipc_AccountDestroyLocked(os_tcb_t *creator_tcb);

/* --- Kernel IPC Lifecycle & Registry --- */
void        OS_Ipc_Init(void);
os_handle_t OS_Internal_IpcFind(const char *name);
os_status_t OS_Ipc_GetInfo(uint32_t index, os_ipc_info_t *out_info);
bool        OS_Ipc_ReclaimTaskObjectsLocked(os_tcb_t *tcb);
void        OS_Ipc_DetachBlockedTaskLocked(os_tcb_t *tcb);
#ifdef MAGENTA_HOST_TEST
void        OS_Ipc_AssertInvariantsHost(void);
uint32_t    OS_Ipc_CountOrphanedMutexesHost(void);
#endif

/* --- Kernel-Internal Semaphore API (Privileged / Handler Mode) --- */
os_handle_t OS_Internal_SemCreate(const char *name, uint32_t initial_count, uint32_t max_count);
os_handle_t OS_Kernel_SemCreateShared(const char *name, uint32_t initial_count, uint32_t max_count);
os_status_t OS_Internal_SemDestroy(os_handle_t handle);
int32_t     OS_Internal_SemWait(os_handle_t handle, uint32_t timeout_ms, uint32_t *ret_slot);
os_status_t OS_Internal_SemPost(os_handle_t handle);
os_status_t OS_SemPostFromISR(os_handle_t handle);

/* --- Kernel-Internal Mutex API (Privileged / Handler Mode) --- */
os_handle_t OS_Internal_MutexCreate(const char *name);
os_handle_t OS_Kernel_MutexCreateShared(const char *name);
os_status_t OS_Internal_MutexDestroy(os_handle_t handle);
int32_t     OS_Internal_MutexLock(os_handle_t handle, uint32_t timeout_ms, uint32_t *ret_slot);
os_status_t OS_Internal_MutexUnlock(os_handle_t handle);
void        OS_Sync_ReleaseAllOwnedMutexes(os_tcb_t *tcb, bool from_fault);

/* --- Kernel-Internal Event Flags API (Privileged / Handler Mode) --- */
os_handle_t OS_Internal_EventCreate(const char *name);
os_handle_t OS_Kernel_EventCreateShared(const char *name);
os_status_t OS_Internal_EventDestroy(os_handle_t handle);
os_status_t OS_Internal_EventSet(os_handle_t handle, uint32_t bits);
os_status_t OS_Internal_EventClear(os_handle_t handle, uint32_t bits);
int32_t     OS_Internal_EventWait(os_handle_t handle, uint32_t wait_mask, uint32_t options,
                                  uint32_t *out_bits, uint32_t timeout_ms, uint32_t *ret_slot);
os_status_t OS_EventSetFromISR(os_handle_t handle, uint32_t bits);

/* Boot-time convenience aliases (Privileged main() before OS_Start()) */
static inline os_handle_t OS_Kernel_SemCreate(const char *name, uint32_t init, uint32_t max) {
    return OS_Internal_SemCreate(name, init, max);
}
static inline os_handle_t OS_Kernel_MutexCreate(const char *name) {
    return OS_Internal_MutexCreate(name);
}
static inline os_handle_t OS_Kernel_EventCreate(const char *name) {
    return OS_Internal_EventCreate(name);
}

#endif /* OS_SYNC_H */
