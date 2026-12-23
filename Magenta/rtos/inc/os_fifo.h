#ifndef OS_FIFO_H
#define OS_FIFO_H

#include "os_types.h"

/*
 * MagentaRTOS Layer 2 — Thread-Safe Message Queues (os_fifo)
 *
 * Fixed-slot kernel storage (OS_MAX_QUEUES x OS_QUEUE_SLOT_BYTES, zero fragmentation),
 * opaque handles (os_handle_t), direct handoff on blocked receivers, atomic FIFO
 * sender promotion on receive, unified timeout, and FromISR support.
 * Directly maps to lwIP sys_mbox_t (item_size = sizeof(void *)) for Phase 3.
 */

/* Kernel-Internal Queue API (Privileged / Handler Mode) */
os_handle_t OS_Internal_QueueCreate(const char *name, uint32_t item_size, uint32_t capacity);
os_handle_t OS_Kernel_QueueCreateShared(const char *name, uint32_t item_size, uint32_t capacity);
os_status_t OS_Internal_QueueDestroy(os_handle_t handle);
int32_t     OS_Internal_QueueSend(os_handle_t handle, const void *item, uint32_t timeout_ms, uint32_t *ret_slot);
int32_t     OS_Internal_QueueRecv(os_handle_t handle, void *out_item, uint32_t timeout_ms, uint32_t *ret_slot);
os_status_t OS_Internal_QueueGetStats(os_handle_t handle, uint32_t *out_count, uint32_t *out_space);
os_status_t OS_Internal_QueueGetItemSize(os_handle_t handle, uint32_t *out_item_size);
os_status_t OS_QueueSendFromISR(os_handle_t handle, const void *item);

/* Boot-time convenience alias (Privileged main() before OS_Start()) */
static inline os_handle_t OS_Kernel_QueueCreate(const char *name, uint32_t item_size, uint32_t capacity) {
    return OS_Internal_QueueCreate(name, item_size, capacity);
}

/* Internal coordination hooks called under critical section by os_sync.c */
void        OS_Fifo_InitLocked(void);
os_handle_t OS_Fifo_FindByNameLocked(const char *name, const os_tcb_t *caller, bool *out_perm_denied);
void        OS_Fifo_OnTaskTimeoutLocked(os_tcb_t *tcb);
bool        OS_Fifo_GetActiveInfoLocked(uint32_t rel_index, const os_tcb_t *caller, os_ipc_info_t *out_info);
uint32_t    OS_Fifo_ActiveCountLocked(void);
bool        OS_Fifo_ReclaimTaskQueuesLocked(os_tcb_t *tcb);

#endif /* OS_FIFO_H */
