#include "os_fifo.h"
#include "os_sync.h"
#include "os_kernel.h"
#include "os_time.h"
#include <stddef.h>
#include <string.h>

extern os_tcb_t *currentTCB;

typedef struct {
    uint8_t  *storage;
    uint32_t  item_size;
    uint32_t  capacity;
    uint32_t  head;           /* Next slot to read */
    uint32_t  tail;           /* Next slot to write */
    uint32_t  count;          /* Current items stored */
    os_tcb_t *send_wait_list; /* Tasks blocked on full queue */
    os_tcb_t *recv_wait_list; /* Tasks blocked on empty queue */
    char      name[OS_IPC_NAME_MAX];
    uint32_t  gen;
    uint32_t  creator_id;
    os_tcb_t *creator_tcb;
    uint8_t   ipc_flags;
    bool      in_use;
} os_queue_t;

/* Zero-fragmentation static kernel pool: OS_MAX_QUEUES x OS_QUEUE_SLOT_BYTES (default 8 x 512 = 4 KB) */
static os_queue_t g_queues[OS_MAX_QUEUES];
static uint8_t    g_queue_storage[OS_MAX_QUEUES][OS_QUEUE_SLOT_BYTES];

static os_queue_t *queue_lookup_locked(os_handle_t h, uint8_t *out_idx) {
    if (os_handle_type(h) != OS_OBJ_QUEUE) return NULL;
    uint8_t idx = os_handle_idx(h);
    if (idx >= OS_MAX_QUEUES) return NULL;
    if (!g_queues[idx].in_use || g_queues[idx].gen != os_handle_gen(h)) return NULL;
    if (out_idx != NULL) *out_idx = idx;
    return &g_queues[idx];
}

void OS_Fifo_InitLocked(void) {
    memset(g_queues, 0, sizeof(g_queues));
    memset(g_queue_storage, 0, sizeof(g_queue_storage));
    for (uint32_t i = 0U; i < OS_MAX_QUEUES; i++) {
        g_queues[i].gen     = 1U;
        g_queues[i].storage = g_queue_storage[i];
    }
}

os_handle_t OS_Fifo_FindByNameLocked(const char *name, const os_tcb_t *caller, bool *out_perm_denied) {
    if (out_perm_denied != NULL) *out_perm_denied = false;
    for (uint32_t i = 0U; i < OS_MAX_QUEUES; i++) {
        if (g_queues[i].in_use && os_ipc_name_eq(g_queues[i].name, name)) {
            if (!OS_Ipc_CallerCanAccess(caller, g_queues[i].ipc_flags)) {
                if (out_perm_denied != NULL) *out_perm_denied = true;
                return OS_HANDLE_INVALID;
            }
            return os_handle_make(OS_OBJ_QUEUE, g_queues[i].gen, (uint8_t)i);
        }
    }
    return OS_HANDLE_INVALID;
}

uint32_t OS_Fifo_ActiveCountLocked(void) {
    uint32_t n = 0U;
    for (uint32_t i = 0U; i < OS_MAX_QUEUES; i++) {
        if (g_queues[i].in_use) n++;
    }
    return n;
}

bool OS_Fifo_GetActiveInfoLocked(uint32_t rel_index, const os_tcb_t *caller, os_ipc_info_t *out_info) {
    bool mask_kernel_handles = (caller != NULL &&
                                (caller->flags & OS_TASK_FLAG_PRIVILEGED) == 0U);
    uint32_t cur = 0U;
    for (uint32_t i = 0U; i < OS_MAX_QUEUES; i++) {
        if (!g_queues[i].in_use) continue;
        if (cur == rel_index) {
            bool ko = (g_queues[i].ipc_flags & OS_IPC_FLAG_KERNEL_ONLY) != 0U;
            out_info->handle   = (ko && mask_kernel_handles) ? 0 : os_handle_make(OS_OBJ_QUEUE, g_queues[i].gen, (uint8_t)i);
            out_info->type     = OS_OBJ_QUEUE;
            memcpy(out_info->name, g_queues[i].name, OS_IPC_NAME_MAX);
            out_info->val1     = g_queues[i].count;
            out_info->val2     = g_queues[i].capacity;
            out_info->waiters  = os_wait_list_count(g_queues[i].send_wait_list) +
                                 os_wait_list_count(g_queues[i].recv_wait_list);
            out_info->owner_id = OS_TASK_ID_KERNEL;
            return true;
        }
        cur++;
    }
    return false;
}

bool OS_Fifo_ReclaimTaskQueuesLocked(os_tcb_t *tcb) {
    bool need_switch = false;
    for (uint32_t i = 0U; i < OS_MAX_QUEUES; i++) {
        if (!g_queues[i].in_use || g_queues[i].creator_tcb != tcb) continue;
        while (g_queues[i].recv_wait_list != NULL) {
            os_tcb_t *w = os_wait_list_remove_highest(&g_queues[i].recv_wait_list);
            OS_Kernel_WakeTask(w, OS_ERR_DESTROYED);
            need_switch = true;
        }
        while (g_queues[i].send_wait_list != NULL) {
            os_tcb_t *w = os_wait_list_remove_highest(&g_queues[i].send_wait_list);
            OS_Kernel_WakeTask(w, OS_ERR_DESTROYED);
            need_switch = true;
        }
        g_queues[i].in_use      = false;
        g_queues[i].gen         = os_handle_next_gen(g_queues[i].gen);
        g_queues[i].name[0]     = '\0';
        g_queues[i].item_size   = 0U;
        g_queues[i].capacity    = 0U;
        g_queues[i].head        = 0U;
        g_queues[i].tail        = 0U;
        g_queues[i].count       = 0U;
        g_queues[i].creator_tcb = NULL;
        g_queues[i].ipc_flags   = OS_IPC_FLAG_NONE;
    }
    return need_switch;
}

void OS_Fifo_OnTaskTimeoutLocked(os_tcb_t *tcb) {
    uint8_t idx = tcb->wait_obj_idx;
    if (idx >= OS_MAX_QUEUES || !g_queues[idx].in_use) {
        return;
    }
    if (tcb->wait_obj_type == OS_WAIT_QUEUE_SEND) {
        (void)os_wait_list_remove_specific(&g_queues[idx].send_wait_list, tcb);
    } else if (tcb->wait_obj_type == OS_WAIT_QUEUE_RECV) {
        (void)os_wait_list_remove_specific(&g_queues[idx].recv_wait_list, tcb);
    }
}

static os_handle_t queue_create_common(const char *name, uint32_t item_size, uint32_t capacity,
                                       os_tcb_t *caller, bool force_shared) {
    /* Overflow-safe bounds check against per-slot fixed storage */
    if (!OS_Ipc_NameValid(name) ||
        item_size == 0U || capacity == 0U ||
        item_size > OS_QUEUE_SLOT_BYTES ||
        capacity > (OS_QUEUE_SLOT_BYTES / item_size)) {
        return (os_handle_t)OS_ERR_PARAM;
    }
    if (!force_shared && !OS_Ipc_NameAllowedForCaller(name, caller)) {
        return (os_handle_t)OS_ERR_PERM;
    }

    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();

    uint32_t free_slots = 0U;
    int32_t first_free = -1;
    for (uint32_t i = 0U; i < OS_MAX_QUEUES; i++) {
        if (!g_queues[i].in_use) {
            if (first_free < 0) first_free = (int32_t)i;
            free_slots++;
        }
    }

    os_status_t qst = OS_Ipc_CheckCreateQuotaLocked(caller, free_slots, OS_IPC_PRIV_RESERVE);
    if (qst != OS_OK) {
        OS_EXIT_CRITICAL();
        return (os_handle_t)qst;
    }

    if (OS_Ipc_NameExistsLocked(name)) {
        OS_EXIT_CRITICAL();
        return (os_handle_t)OS_ERR_EXISTS;
    }

    uint32_t idx = (uint32_t)first_free;
    g_queues[idx].in_use         = true;
    g_queues[idx].storage        = g_queue_storage[idx];
    g_queues[idx].item_size      = item_size;
    g_queues[idx].capacity       = capacity;
    g_queues[idx].head           = 0U;
    g_queues[idx].tail           = 0U;
    g_queues[idx].count          = 0U;
    g_queues[idx].send_wait_list = NULL;
    g_queues[idx].recv_wait_list = NULL;
    g_queues[idx].creator_id     = (force_shared || caller == NULL) ? OS_TASK_ID_KERNEL : caller->task_id;
    g_queues[idx].creator_tcb    = force_shared ? NULL : caller;
    g_queues[idx].ipc_flags      = (!force_shared && caller != NULL &&
                                    (caller->flags & OS_TASK_FLAG_PRIVILEGED) != 0U)
                                   ? OS_IPC_FLAG_KERNEL_ONLY : OS_IPC_FLAG_NONE;
    os_ipc_copy_name(g_queues[idx].name, name);
    OS_Ipc_GrantNewObjectLocked(force_shared ? NULL : caller, OS_OBJ_QUEUE, (uint8_t)idx);
    if (!force_shared) {
        OS_Ipc_AccountCreateLocked(caller);
    }
    os_handle_t h = os_handle_make(OS_OBJ_QUEUE, g_queues[idx].gen, (uint8_t)idx);
    OS_EXIT_CRITICAL();
    return h;
}

os_handle_t OS_Internal_QueueCreate(const char *name, uint32_t item_size, uint32_t capacity) {
    return queue_create_common(name, item_size, capacity, currentTCB, false);
}

os_handle_t OS_Kernel_QueueCreateShared(const char *name, uint32_t item_size, uint32_t capacity) {
    return queue_create_common(name, item_size, capacity, NULL, true);
}

os_status_t OS_Internal_QueueDestroy(os_handle_t handle) {
    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();

    os_queue_t *q = queue_lookup_locked(handle, NULL);
    if (q == NULL) {
        OS_EXIT_CRITICAL();
        return OS_ERR_INVALID_HANDLE;
    }
    if (!OS_Ipc_CallerCanDestroy(currentTCB, q->creator_id, q->ipc_flags)) {
        OS_EXIT_CRITICAL();
        return OS_ERR_PERM;
    }

    bool need_switch = false;
    while (q->recv_wait_list != NULL) {
        os_tcb_t *w = os_wait_list_remove_highest(&q->recv_wait_list);
        OS_Kernel_WakeTask(w, OS_ERR_DESTROYED);
        if (currentTCB == NULL || w->priority > currentTCB->priority) {
            need_switch = true;
        }
    }
    while (q->send_wait_list != NULL) {
        os_tcb_t *w = os_wait_list_remove_highest(&q->send_wait_list);
        OS_Kernel_WakeTask(w, OS_ERR_DESTROYED);
        if (currentTCB == NULL || w->priority > currentTCB->priority) {
            need_switch = true;
        }
    }

    OS_Ipc_AccountDestroyLocked(q->creator_tcb);
    q->in_use      = false;
    q->gen         = os_handle_next_gen(q->gen);
    q->name[0]     = '\0';
    q->item_size   = 0U;
    q->capacity    = 0U;
    q->head        = 0U;
    q->tail        = 0U;
    q->count       = 0U;
    q->creator_tcb = NULL;
    q->ipc_flags   = OS_IPC_FLAG_NONE;

    OS_EXIT_CRITICAL();
    if (need_switch) {
        OS_TRIGGER_PENDSV();
    }
    return OS_OK;
}

os_status_t OS_Internal_QueueGetItemSize(os_handle_t handle, uint32_t *out_item_size) {
    if (out_item_size == NULL) return OS_ERR_PARAM;

    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();
    os_queue_t *q = queue_lookup_locked(handle, NULL);
    if (q == NULL) {
        OS_EXIT_CRITICAL();
        return OS_ERR_INVALID_HANDLE;
    }
    if (!OS_Ipc_CallerCanUseLocked(currentTCB, OS_OBJ_QUEUE, os_handle_idx(handle), q->ipc_flags)) {
        OS_EXIT_CRITICAL();
        return OS_ERR_PERM;
    }
    *out_item_size = q->item_size;
    OS_EXIT_CRITICAL();
    return OS_OK;
}

os_status_t OS_Internal_QueueGetStats(os_handle_t handle, uint32_t *out_count, uint32_t *out_space) {
    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();
    os_queue_t *q = queue_lookup_locked(handle, NULL);
    if (q == NULL) {
        OS_EXIT_CRITICAL();
        return OS_ERR_INVALID_HANDLE;
    }
    if (!OS_Ipc_CallerCanUseLocked(currentTCB, OS_OBJ_QUEUE, os_handle_idx(handle), q->ipc_flags)) {
        OS_EXIT_CRITICAL();
        return OS_ERR_PERM;
    }
    if (out_count != NULL) *out_count = q->count;
    if (out_space != NULL) *out_space = q->capacity - q->count;
    OS_EXIT_CRITICAL();
    return OS_OK;
}

static void queue_ring_push_locked(os_queue_t *q, const void *item) {
    uint8_t *slot = q->storage + (q->tail * q->item_size);
    os_ipc_byte_copy(slot, item, q->item_size);
    q->tail++;
    if (q->tail >= q->capacity) {
        q->tail = 0U;
    }
    q->count++;
}

static void queue_ring_pop_locked(os_queue_t *q, void *out_item) {
    const uint8_t *slot = q->storage + (q->head * q->item_size);
    os_ipc_byte_copy(out_item, slot, q->item_size);
    q->head++;
    if (q->head >= q->capacity) {
        q->head = 0U;
    }
    q->count--;
}

static int32_t queue_send_common(os_handle_t handle, const void *item, uint32_t timeout_ms,
                                 uint32_t *ret_slot, const os_tcb_t *caller) {
    if (item == NULL) {
        return (int32_t)OS_ERR_PARAM;
    }

    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();

    uint8_t idx = 0U;
    os_queue_t *q = queue_lookup_locked(handle, &idx);
    if (q == NULL) {
        OS_EXIT_CRITICAL();
        return (int32_t)OS_ERR_INVALID_HANDLE;
    }
    if (!OS_Ipc_CallerCanUseLocked(caller, OS_OBJ_QUEUE, os_handle_idx(handle), q->ipc_flags)) {
        OS_EXIT_CRITICAL();
        return (int32_t)OS_ERR_PERM;
    }

    /* Fast path 1: direct handoff to highest-priority waiting receiver (if queue empty) */
    if (q->count == 0U && q->recv_wait_list != NULL) {
        os_tcb_t *cons = os_wait_list_remove_highest(&q->recv_wait_list);
        if (cons->wait_buf != NULL) {
            os_ipc_byte_copy(cons->wait_buf, item, q->item_size);
        }
        OS_Kernel_WakeTask(cons, OS_OK);
        bool preempt = (currentTCB == NULL || cons->priority > currentTCB->priority);
        OS_EXIT_CRITICAL();
        if (preempt) {
            OS_TRIGGER_PENDSV();
        }
        return (int32_t)OS_OK;
    }

    /* Fast path 2: space available in ring buffer */
    if (q->count < q->capacity) {
        queue_ring_push_locked(q, item);
        OS_EXIT_CRITICAL();
        return (int32_t)OS_OK;
    }

    /* Queue full */
    if (timeout_ms == OS_NO_WAIT) {
        OS_EXIT_CRITICAL();
        return (int32_t)OS_ERR_TIMEOUT;
    }

    if (currentTCB == NULL || currentTCB == OS_Kernel_GetIdleTCB()) {
        OS_EXIT_CRITICAL();
        return (int32_t)OS_ERR_PERM;
    }

    OS_Kernel_ReadyRemove(currentTCB);
    currentTCB->state         = OS_TASK_STATE_BLOCKED;
    currentTCB->wait_obj_type = OS_WAIT_QUEUE_SEND;
    currentTCB->wait_obj_idx  = idx;
    currentTCB->wait_ret_slot = ret_slot;
    currentTCB->wait_buf      = (void *)(uintptr_t)item;
    currentTCB->wait_result   = OS_ERR_TIMEOUT;
    os_wait_list_append_fifo(&q->send_wait_list, currentTCB);

    if (timeout_ms != OS_WAIT_FOREVER) {
        OS_Time_SleepAdd(currentTCB, OS_Time_GetTicks() + (os_tick_t)timeout_ms);
    }

    OS_EXIT_CRITICAL();
    OS_TRIGGER_PENDSV();
    return OS_INTERNAL_BLOCKED;
}

int32_t OS_Internal_QueueSend(os_handle_t handle, const void *item, uint32_t timeout_ms, uint32_t *ret_slot) {
    return queue_send_common(handle, item, timeout_ms, ret_slot, currentTCB);
}

int32_t OS_Internal_QueueRecv(os_handle_t handle, void *out_item, uint32_t timeout_ms, uint32_t *ret_slot) {
    if (out_item == NULL) {
        return (int32_t)OS_ERR_PARAM;
    }

    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();

    uint8_t idx = 0U;
    os_queue_t *q = queue_lookup_locked(handle, &idx);
    if (q == NULL) {
        OS_EXIT_CRITICAL();
        return (int32_t)OS_ERR_INVALID_HANDLE;
    }
    if (!OS_Ipc_CallerCanUseLocked(currentTCB, OS_OBJ_QUEUE, os_handle_idx(handle), q->ipc_flags)) {
        OS_EXIT_CRITICAL();
        return (int32_t)OS_ERR_PERM;
    }

    /* Fast path: item available in ring buffer */
    if (q->count > 0U) {
        queue_ring_pop_locked(q, out_item);

        /* Atomically promote highest-priority blocked sender into ring tail to preserve FIFO order */
        bool preempt = false;
        if (q->send_wait_list != NULL) {
            os_tcb_t *prod = os_wait_list_remove_highest(&q->send_wait_list);
            if (prod->wait_buf != NULL) {
                queue_ring_push_locked(q, prod->wait_buf);
            }
            OS_Kernel_WakeTask(prod, OS_OK);
            if (currentTCB == NULL || prod->priority > currentTCB->priority) {
                preempt = true;
            }
        }

        OS_EXIT_CRITICAL();
        if (preempt) {
            OS_TRIGGER_PENDSV();
        }
        return (int32_t)OS_OK;
    }

    /* Queue empty */
    if (timeout_ms == OS_NO_WAIT) {
        OS_EXIT_CRITICAL();
        return (int32_t)OS_ERR_TIMEOUT;
    }

    if (currentTCB == NULL || currentTCB == OS_Kernel_GetIdleTCB()) {
        OS_EXIT_CRITICAL();
        return (int32_t)OS_ERR_PERM;
    }

    OS_Kernel_ReadyRemove(currentTCB);
    currentTCB->state         = OS_TASK_STATE_BLOCKED;
    currentTCB->wait_obj_type = OS_WAIT_QUEUE_RECV;
    currentTCB->wait_obj_idx  = idx;
    currentTCB->wait_ret_slot = ret_slot;
    currentTCB->wait_buf      = out_item;
    currentTCB->wait_result   = OS_ERR_TIMEOUT;
    os_wait_list_append_fifo(&q->recv_wait_list, currentTCB);

    if (timeout_ms != OS_WAIT_FOREVER) {
        OS_Time_SleepAdd(currentTCB, OS_Time_GetTicks() + (os_tick_t)timeout_ms);
    }

    OS_EXIT_CRITICAL();
    OS_TRIGGER_PENDSV();
    return OS_INTERNAL_BLOCKED;
}

os_status_t OS_QueueSendFromISR(os_handle_t handle, const void *item) {
    if (!OS_Port_IsSafeFromISR()) {
        return OS_ERR_PERM;
    }
    /* Pass caller=NULL so ISR is never blocked by interrupted User task's ACL */
    int32_t r = queue_send_common(handle, item, OS_NO_WAIT, NULL, NULL);
    return (os_status_t)r;
}

#ifdef MAGENTA_HOST_TEST
#include <assert.h>

uint32_t OS_Fifo_CountCreatedByHost(const os_tcb_t *tcb) {
    uint32_t n = 0U;
    for (uint32_t i = 0U; i < OS_MAX_QUEUES; i++) {
        if (g_queues[i].in_use && g_queues[i].creator_tcb == tcb) {
            n++;
        }
    }
    return n;
}

uint32_t OS_Fifo_CountTaskInWaitListHost(const os_tcb_t *tcb) {
    uint32_t hits = 0U;
    for (uint32_t i = 0U; i < OS_MAX_QUEUES; i++) {
        if (!g_queues[i].in_use) continue;
        for (const os_tcb_t *it = g_queues[i].send_wait_list; it != NULL; it = it->wait_next) {
            if (it == tcb) hits++;
        }
        for (const os_tcb_t *it = g_queues[i].recv_wait_list; it != NULL; it = it->wait_next) {
            if (it == tcb) hits++;
        }
    }
    return hits;
}

bool OS_Fifo_TaskInTargetWaitListHost(const os_tcb_t *tcb) {
    uint8_t idx = tcb->wait_obj_idx;
    if (idx >= OS_MAX_QUEUES || !g_queues[idx].in_use) return false;
    const os_tcb_t *list = (tcb->wait_obj_type == OS_WAIT_QUEUE_SEND)
                               ? g_queues[idx].send_wait_list
                               : g_queues[idx].recv_wait_list;
    uint32_t hits = 0U;
    for (const os_tcb_t *it = list; it != NULL; it = it->wait_next) {
        if (it == tcb) hits++;
    }
    return hits == 1U;
}

void OS_Fifo_AssertInvariantsHost(void) {
    for (uint32_t i = 0U; i < OS_MAX_QUEUES; i++) {
        if (!g_queues[i].in_use) {
            assert(g_queues[i].send_wait_list == NULL);
            assert(g_queues[i].recv_wait_list == NULL);
            continue;
        }
        assert(g_queues[i].count <= g_queues[i].capacity);
        uint32_t steps = 0U;
        for (const os_tcb_t *it = g_queues[i].send_wait_list; it != NULL; it = it->wait_next) {
            assert(it->state == OS_TASK_STATE_BLOCKED);
            assert(it->wait_obj_type == OS_WAIT_QUEUE_SEND);
            assert(it->wait_obj_idx == i);
            steps++;
            assert(steps <= 64U);
        }
        steps = 0U;
        for (const os_tcb_t *it = g_queues[i].recv_wait_list; it != NULL; it = it->wait_next) {
            assert(it->state == OS_TASK_STATE_BLOCKED);
            assert(it->wait_obj_type == OS_WAIT_QUEUE_RECV);
            assert(it->wait_obj_idx == i);
            steps++;
            assert(steps <= 64U);
        }
    }
}
#endif
