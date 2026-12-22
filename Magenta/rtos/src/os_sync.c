#include "os_sync.h"
#include "os_fifo.h"
#include "os_time.h"
#include <stddef.h>
#include <string.h>

extern os_tcb_t *currentTCB;

/* --- Kernel Object Structs (private to kernel RAM, never exposed to User Mode) --- */

typedef struct {
    uint32_t  count;
    uint32_t  max_count;
    os_tcb_t *wait_list;
    char      name[OS_IPC_NAME_MAX];
    uint32_t  gen;
    uint32_t  creator_id;
    bool      in_use;
} os_sem_t;

typedef struct os_mutex {
    os_tcb_t        *owner;
    uint32_t         lock_count;
    os_tcb_t        *wait_list;
    struct os_mutex *next_owned;
    char             name[OS_IPC_NAME_MAX];
    uint32_t         gen;
    uint32_t         creator_id;
    bool             in_use;
} os_mutex_t;

typedef struct {
    uint32_t  bits;
    os_tcb_t *wait_list;
    char      name[OS_IPC_NAME_MAX];
    uint32_t  gen;
    uint32_t  creator_id;
    bool      in_use;
} os_event_t;

/* Static zero-malloc kernel object pools */
static os_sem_t   g_sems[OS_MAX_SEMS];
static os_mutex_t g_mutexes[OS_MAX_MUTEXES];
static os_event_t g_events[OS_MAX_EVENTS];

/* =========================================================================
 * Shared Utilities (wait lists, byte-safe copy, names, permissions)
 * ========================================================================= */

void os_ipc_byte_copy(void *dst, const void *src, size_t n) {
    volatile uint8_t *d = (volatile uint8_t *)dst;
    const volatile uint8_t *s = (const volatile uint8_t *)src;
    for (size_t i = 0U; i < n; i++) {
        d[i] = s[i];
    }
}

bool OS_Ipc_NameValid(const char *name) {
    if (name == NULL) {
        return true; /* Anonymous object allowed on Create */
    }
    for (size_t i = 0U; i < OS_IPC_NAME_MAX; i++) {
        if (name[i] == '\0') {
            return true;
        }
    }
    return false;
}

void os_ipc_copy_name(char dst[OS_IPC_NAME_MAX], const char *src) {
    size_t i = 0U;
    if (src != NULL) {
        for (; i < OS_IPC_NAME_MAX - 1U && src[i] != '\0'; i++) {
            dst[i] = src[i];
        }
    }
    for (; i < OS_IPC_NAME_MAX; i++) {
        dst[i] = '\0';
    }
}

bool os_ipc_name_eq(const char *a, const char *b) {
    if (a == NULL || b == NULL) return false;
    while (*a != '\0' && *b != '\0') {
        if (*a != *b) return false;
        a++;
        b++;
    }
    return (*a == '\0' && *b == '\0');
}

void os_wait_list_append_fifo(os_tcb_t **list, os_tcb_t *tcb) {
    tcb->wait_next = NULL;
    if (*list == NULL) {
        *list = tcb;
    } else {
        os_tcb_t *cur = *list;
        while (cur->wait_next != NULL) {
            cur = cur->wait_next;
        }
        cur->wait_next = tcb;
    }
}

/*
 * Dynamic highest-priority removal using strict '>' comparison:
 * guarantees highest dynamic priority wakes first (even after transitive PI boosts)
 * while preserving FIFO order among equal-priority waiters.
 */
os_tcb_t *os_wait_list_remove_highest(os_tcb_t **list) {
    if (*list == NULL) return NULL;
    os_tcb_t **best_pp = list;
    os_tcb_t **cur_pp  = &(*list)->wait_next;
    while (*cur_pp != NULL) {
        if ((*cur_pp)->priority > (*best_pp)->priority) {
            best_pp = cur_pp;
        }
        cur_pp = &(*cur_pp)->wait_next;
    }
    os_tcb_t *best = *best_pp;
    *best_pp = best->wait_next;
    best->wait_next = NULL;
    return best;
}

bool os_wait_list_remove_specific(os_tcb_t **list, os_tcb_t *target) {
    os_tcb_t **pp = list;
    while (*pp != NULL) {
        if (*pp == target) {
            *pp = target->wait_next;
            target->wait_next = NULL;
            return true;
        }
        pp = &(*pp)->wait_next;
    }
    return false;
}

uint32_t os_wait_list_count(const os_tcb_t *list) {
    uint32_t n = 0U;
    while (list != NULL) {
        n++;
        list = list->wait_next;
    }
    return n;
}

bool OS_Ipc_CallerCanDestroy(const os_tcb_t *caller, uint32_t creator_id) {
    if (caller == NULL) {
        return true; /* Boot/kernel context */
    }
    if ((caller->flags & (OS_TASK_FLAG_PRIVILEGED | OS_TASK_FLAG_SYS_ADMIN)) != 0U) {
        return true;
    }
    return (creator_id != OS_TASK_ID_KERNEL && caller->task_id == creator_id);
}

static uint32_t current_creator_id(void) {
    return (currentTCB != NULL) ? currentTCB->task_id : OS_TASK_ID_KERNEL;
}

bool OS_Ipc_NameExistsLocked(const char *name) {
    if (name == NULL || name[0] == '\0') {
        return false;
    }
    for (uint32_t i = 0U; i < OS_MAX_SEMS; i++) {
        if (g_sems[i].in_use && os_ipc_name_eq(g_sems[i].name, name)) return true;
    }
    for (uint32_t i = 0U; i < OS_MAX_MUTEXES; i++) {
        if (g_mutexes[i].in_use && os_ipc_name_eq(g_mutexes[i].name, name)) return true;
    }
    for (uint32_t i = 0U; i < OS_MAX_EVENTS; i++) {
        if (g_events[i].in_use && os_ipc_name_eq(g_events[i].name, name)) return true;
    }
    if (OS_Fifo_FindByNameLocked(name) > 0) {
        return true;
    }
    return false;
}

/* =========================================================================
 * IPC Lifecycle & Named Registry
 * ========================================================================= */

void OS_Ipc_Init(void) {
    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();

    memset(g_sems, 0, sizeof(g_sems));
    for (uint32_t i = 0U; i < OS_MAX_SEMS; i++) {
        g_sems[i].gen = 1U;
    }

    memset(g_mutexes, 0, sizeof(g_mutexes));
    for (uint32_t i = 0U; i < OS_MAX_MUTEXES; i++) {
        g_mutexes[i].gen = 1U;
    }

    memset(g_events, 0, sizeof(g_events));
    for (uint32_t i = 0U; i < OS_MAX_EVENTS; i++) {
        g_events[i].gen = 1U;
    }

    OS_Fifo_InitLocked();

    OS_EXIT_CRITICAL();
}

os_handle_t OS_Internal_IpcFind(const char *name) {
    if (name == NULL || name[0] == '\0' || !OS_Ipc_NameValid(name)) {
        return (os_handle_t)OS_ERR_PARAM;
    }

    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();

    for (uint32_t i = 0U; i < OS_MAX_SEMS; i++) {
        if (g_sems[i].in_use && os_ipc_name_eq(g_sems[i].name, name)) {
            os_handle_t h = os_handle_make(OS_OBJ_SEM, g_sems[i].gen, (uint8_t)i);
            OS_EXIT_CRITICAL();
            return h;
        }
    }
    for (uint32_t i = 0U; i < OS_MAX_MUTEXES; i++) {
        if (g_mutexes[i].in_use && os_ipc_name_eq(g_mutexes[i].name, name)) {
            os_handle_t h = os_handle_make(OS_OBJ_MUTEX, g_mutexes[i].gen, (uint8_t)i);
            OS_EXIT_CRITICAL();
            return h;
        }
    }
    for (uint32_t i = 0U; i < OS_MAX_EVENTS; i++) {
        if (g_events[i].in_use && os_ipc_name_eq(g_events[i].name, name)) {
            os_handle_t h = os_handle_make(OS_OBJ_EVENT, g_events[i].gen, (uint8_t)i);
            OS_EXIT_CRITICAL();
            return h;
        }
    }
    os_handle_t qh = OS_Fifo_FindByNameLocked(name);
    OS_EXIT_CRITICAL();
    return (qh > 0) ? qh : (os_handle_t)OS_ERR_NOT_FOUND;
}

os_status_t OS_Ipc_GetInfo(uint32_t index, os_ipc_info_t *out_info) {
    if (out_info == NULL) {
        return OS_ERR_PARAM;
    }
    memset(out_info, 0, sizeof(*out_info));

    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();

    uint32_t cur = 0U;

    for (uint32_t i = 0U; i < OS_MAX_SEMS; i++) {
        if (!g_sems[i].in_use) continue;
        if (cur == index) {
            out_info->handle   = os_handle_make(OS_OBJ_SEM, g_sems[i].gen, (uint8_t)i);
            out_info->type     = OS_OBJ_SEM;
            memcpy(out_info->name, g_sems[i].name, OS_IPC_NAME_MAX);
            out_info->val1     = g_sems[i].count;
            out_info->val2     = g_sems[i].max_count;
            out_info->waiters  = os_wait_list_count(g_sems[i].wait_list);
            out_info->owner_id = OS_TASK_ID_KERNEL;
            OS_EXIT_CRITICAL();
            return OS_OK;
        }
        cur++;
    }

    for (uint32_t i = 0U; i < OS_MAX_MUTEXES; i++) {
        if (!g_mutexes[i].in_use) continue;
        if (cur == index) {
            out_info->handle   = os_handle_make(OS_OBJ_MUTEX, g_mutexes[i].gen, (uint8_t)i);
            out_info->type     = OS_OBJ_MUTEX;
            memcpy(out_info->name, g_mutexes[i].name, OS_IPC_NAME_MAX);
            out_info->val1     = g_mutexes[i].lock_count;
            out_info->val2     = (g_mutexes[i].owner != NULL) ? g_mutexes[i].owner->priority : 0U;
            out_info->waiters  = os_wait_list_count(g_mutexes[i].wait_list);
            out_info->owner_id = (g_mutexes[i].owner != NULL) ? g_mutexes[i].owner->task_id : OS_TASK_ID_KERNEL;
            OS_EXIT_CRITICAL();
            return OS_OK;
        }
        cur++;
    }

    if (OS_Fifo_GetActiveInfoLocked(index - cur, out_info)) {
        OS_EXIT_CRITICAL();
        return OS_OK;
    }
    cur += OS_Fifo_ActiveCountLocked();

    for (uint32_t i = 0U; i < OS_MAX_EVENTS; i++) {
        if (!g_events[i].in_use) continue;
        if (cur == index) {
            out_info->handle   = os_handle_make(OS_OBJ_EVENT, g_events[i].gen, (uint8_t)i);
            out_info->type     = OS_OBJ_EVENT;
            memcpy(out_info->name, g_events[i].name, OS_IPC_NAME_MAX);
            out_info->val1     = g_events[i].bits;
            out_info->val2     = 0U;
            out_info->waiters  = os_wait_list_count(g_events[i].wait_list);
            out_info->owner_id = OS_TASK_ID_KERNEL;
            OS_EXIT_CRITICAL();
            return OS_OK;
        }
        cur++;
    }

    OS_EXIT_CRITICAL();
    return OS_ERR_NOT_FOUND;
}

/* =========================================================================
 * Semaphores (Pool + Priority-Ordered Wake + Timeout + Destroy + FromISR)
 * ========================================================================= */

static os_sem_t *sem_lookup_locked(os_handle_t h, uint8_t *out_idx) {
    if (os_handle_type(h) != OS_OBJ_SEM) return NULL;
    uint8_t idx = os_handle_idx(h);
    if (idx >= OS_MAX_SEMS) return NULL;
    if (!g_sems[idx].in_use || g_sems[idx].gen != os_handle_gen(h)) return NULL;
    if (out_idx != NULL) *out_idx = idx;
    return &g_sems[idx];
}

os_handle_t OS_Internal_SemCreate(const char *name, uint32_t initial_count, uint32_t max_count) {
    if (max_count == 0U || initial_count > max_count || !OS_Ipc_NameValid(name)) {
        return (os_handle_t)OS_ERR_PARAM;
    }

    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();

    if (OS_Ipc_NameExistsLocked(name)) {
        OS_EXIT_CRITICAL();
        return (os_handle_t)OS_ERR_EXISTS;
    }

    for (uint32_t i = 0U; i < OS_MAX_SEMS; i++) {
        if (!g_sems[i].in_use) {
            g_sems[i].in_use     = true;
            g_sems[i].count      = initial_count;
            g_sems[i].max_count  = max_count;
            g_sems[i].wait_list  = NULL;
            g_sems[i].creator_id = current_creator_id();
            os_ipc_copy_name(g_sems[i].name, name);
            os_handle_t h = os_handle_make(OS_OBJ_SEM, g_sems[i].gen, (uint8_t)i);
            OS_EXIT_CRITICAL();
            return h;
        }
    }

    OS_EXIT_CRITICAL();
    return (os_handle_t)OS_ERR_NO_MEM;
}

os_status_t OS_Internal_SemDestroy(os_handle_t handle) {
    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();

    os_sem_t *sem = sem_lookup_locked(handle, NULL);
    if (sem == NULL) {
        OS_EXIT_CRITICAL();
        return OS_ERR_INVALID_HANDLE;
    }
    if (!OS_Ipc_CallerCanDestroy(currentTCB, sem->creator_id)) {
        OS_EXIT_CRITICAL();
        return OS_ERR_PERM;
    }

    bool need_switch = false;
    while (sem->wait_list != NULL) {
        os_tcb_t *w = os_wait_list_remove_highest(&sem->wait_list);
        OS_Kernel_WakeTask(w, OS_ERR_DESTROYED);
        if (currentTCB == NULL || w->priority > currentTCB->priority) {
            need_switch = true;
        }
    }

    sem->in_use     = false;
    sem->gen        = os_handle_next_gen(sem->gen);
    sem->name[0]    = '\0';
    sem->count      = 0U;
    sem->max_count  = 0U;

    OS_EXIT_CRITICAL();
    if (need_switch) {
        OS_TRIGGER_PENDSV();
    }
    return OS_OK;
}

int32_t OS_Internal_SemWait(os_handle_t handle, uint32_t timeout_ms, uint32_t *ret_slot) {
    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();

    uint8_t idx = 0U;
    os_sem_t *sem = sem_lookup_locked(handle, &idx);
    if (sem == NULL) {
        OS_EXIT_CRITICAL();
        return (int32_t)OS_ERR_INVALID_HANDLE;
    }

    if (sem->count > 0U) {
        sem->count--;
        OS_EXIT_CRITICAL();
        return (int32_t)OS_OK;
    }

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
    currentTCB->wait_obj_type = OS_WAIT_SEM;
    currentTCB->wait_obj_idx  = idx;
    currentTCB->wait_ret_slot = ret_slot;
    currentTCB->wait_result   = OS_ERR_TIMEOUT;
    os_wait_list_append_fifo(&sem->wait_list, currentTCB);

    if (timeout_ms != OS_WAIT_FOREVER) {
        OS_Time_SleepAdd(currentTCB, OS_Time_GetTicks() + (os_tick_t)timeout_ms);
    }

    OS_EXIT_CRITICAL();
    OS_TRIGGER_PENDSV();
    return OS_INTERNAL_BLOCKED;
}

static os_status_t sem_post_common(os_handle_t handle) {
    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();

    os_sem_t *sem = sem_lookup_locked(handle, NULL);
    if (sem == NULL) {
        OS_EXIT_CRITICAL();
        return OS_ERR_INVALID_HANDLE;
    }

    os_tcb_t *w = os_wait_list_remove_highest(&sem->wait_list);
    if (w != NULL) {
        OS_Kernel_WakeTask(w, OS_OK);
        bool preempt = (currentTCB == NULL || w->priority > currentTCB->priority);
        OS_EXIT_CRITICAL();
        if (preempt) {
            OS_TRIGGER_PENDSV();
        }
        return OS_OK;
    }

    if (sem->count < sem->max_count) {
        sem->count++;
        OS_EXIT_CRITICAL();
        return OS_OK;
    }

    OS_EXIT_CRITICAL();
    return OS_ERR_RESOURCE_BUSY;
}

os_status_t OS_Internal_SemPost(os_handle_t handle) {
    return sem_post_common(handle);
}

os_status_t OS_SemPostFromISR(os_handle_t handle) {
    if (!OS_Port_IsSafeFromISR()) {
        return OS_ERR_PERM;
    }
    return sem_post_common(handle);
}

/* =========================================================================
 * Recursive Mutexes with Transitive Priority Inheritance & Deadlock Detection
 * ========================================================================= */

static os_mutex_t *mutex_lookup_locked(os_handle_t h, uint8_t *out_idx) {
    if (os_handle_type(h) != OS_OBJ_MUTEX) return NULL;
    uint8_t idx = os_handle_idx(h);
    if (idx >= OS_MAX_MUTEXES) return NULL;
    if (!g_mutexes[idx].in_use || g_mutexes[idx].gen != os_handle_gen(h)) return NULL;
    if (out_idx != NULL) *out_idx = idx;
    return &g_mutexes[idx];
}

/* Walk owner -> blocked_mutex chain to detect circular deadlock before blocking */
static bool mutex_would_deadlock_locked(os_mutex_t *m, const os_tcb_t *requester) {
    uint32_t steps = 0U;
    os_mutex_t *cur = m;
    while (cur != NULL && cur->owner != NULL && steps < OS_MAX_MUTEXES) {
        if (cur->owner == requester) {
            return true;
        }
        cur = cur->owner->blocked_mutex;
        steps++;
    }
    return false;
}

/* Propagate boosted priority up the entire chain of mutex owners */
static void mutex_propagate_pi_locked(os_mutex_t *m, os_priority_t prio) {
    uint32_t steps = 0U;
    os_mutex_t *cur = m;
    while (cur != NULL && cur->owner != NULL && steps < OS_MAX_MUTEXES) {
        os_tcb_t *owner = cur->owner;
        if (prio > owner->priority) {
            (void)OS_Kernel_SetTaskPriority(owner, prio);
            cur = owner->blocked_mutex;
            steps++;
        } else {
            break;
        }
    }
}

/* Recalculate a task's effective priority and propagate changes upward if it is blocked on a mutex */
static void mutex_recalculate_chain_locked(os_tcb_t *tcb) {
    uint32_t steps = 0U;
    os_tcb_t *cur = tcb;
    while (cur != NULL && steps <= OS_MAX_MUTEXES) {
        os_priority_t highest = cur->base_priority;
        os_mutex_t *m = cur->owned_mutexes;
        while (m != NULL) {
            os_tcb_t *w = m->wait_list;
            while (w != NULL) {
                if (w->priority > highest) {
                    highest = w->priority;
                }
                w = w->wait_next;
            }
            m = m->next_owned;
        }

        os_priority_t old_prio = cur->priority;
        if (highest != old_prio) {
            (void)OS_Kernel_SetTaskPriority(cur, highest);
        } else {
            break;
        }

        if (cur->blocked_mutex != NULL && cur->blocked_mutex->owner != NULL) {
            cur = cur->blocked_mutex->owner;
            steps++;
        } else {
            break;
        }
    }
}

static os_tcb_t *mutex_handoff_locked(os_mutex_t *mutex) {
    os_tcb_t *waiting_task = os_wait_list_remove_highest(&mutex->wait_list);
    if (waiting_task != NULL) {
        mutex->owner      = waiting_task;
        mutex->lock_count = 1U;
        mutex->next_owned = waiting_task->owned_mutexes;
        waiting_task->owned_mutexes = mutex;

        OS_Kernel_WakeTask(waiting_task, OS_OK);
        mutex_recalculate_chain_locked(waiting_task);
    } else {
        mutex->owner      = NULL;
        mutex->lock_count = 0U;
    }
    return waiting_task;
}

os_handle_t OS_Internal_MutexCreate(const char *name) {
    if (!OS_Ipc_NameValid(name)) {
        return (os_handle_t)OS_ERR_PARAM;
    }
    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();

    if (OS_Ipc_NameExistsLocked(name)) {
        OS_EXIT_CRITICAL();
        return (os_handle_t)OS_ERR_EXISTS;
    }

    for (uint32_t i = 0U; i < OS_MAX_MUTEXES; i++) {
        if (!g_mutexes[i].in_use) {
            g_mutexes[i].in_use     = true;
            g_mutexes[i].owner      = NULL;
            g_mutexes[i].lock_count = 0U;
            g_mutexes[i].wait_list  = NULL;
            g_mutexes[i].next_owned = NULL;
            g_mutexes[i].creator_id = current_creator_id();
            os_ipc_copy_name(g_mutexes[i].name, name);
            os_handle_t h = os_handle_make(OS_OBJ_MUTEX, g_mutexes[i].gen, (uint8_t)i);
            OS_EXIT_CRITICAL();
            return h;
        }
    }

    OS_EXIT_CRITICAL();
    return (os_handle_t)OS_ERR_NO_MEM;
}

os_status_t OS_Internal_MutexDestroy(os_handle_t handle) {
    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();

    os_mutex_t *mutex = mutex_lookup_locked(handle, NULL);
    if (mutex == NULL) {
        OS_EXIT_CRITICAL();
        return OS_ERR_INVALID_HANDLE;
    }
    if (!OS_Ipc_CallerCanDestroy(currentTCB, mutex->creator_id)) {
        OS_EXIT_CRITICAL();
        return OS_ERR_PERM;
    }
    if (mutex->owner != NULL || mutex->wait_list != NULL) {
        OS_EXIT_CRITICAL();
        return OS_ERR_RESOURCE_BUSY;
    }

    mutex->in_use  = false;
    mutex->gen     = os_handle_next_gen(mutex->gen);
    mutex->name[0] = '\0';

    OS_EXIT_CRITICAL();
    return OS_OK;
}

int32_t OS_Internal_MutexLock(os_handle_t handle, uint32_t timeout_ms, uint32_t *ret_slot) {
    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();

    uint8_t idx = 0U;
    os_mutex_t *mutex = mutex_lookup_locked(handle, &idx);
    if (mutex == NULL) {
        OS_EXIT_CRITICAL();
        return (int32_t)OS_ERR_INVALID_HANDLE;
    }

    if (currentTCB == NULL || currentTCB == OS_Kernel_GetIdleTCB()) {
        OS_EXIT_CRITICAL();
        return (int32_t)OS_ERR_PERM;
    }

    if (mutex->owner == NULL) {
        mutex->owner      = currentTCB;
        mutex->lock_count = 1U;
        mutex->next_owned = currentTCB->owned_mutexes;
        currentTCB->owned_mutexes = mutex;
        OS_EXIT_CRITICAL();
        return (int32_t)OS_OK;
    }

    if (mutex->owner == currentTCB) {
        if (mutex->lock_count == UINT32_MAX) {
            OS_EXIT_CRITICAL();
            return (int32_t)OS_ERR_RESOURCE_BUSY;
        }
        mutex->lock_count++;
        OS_EXIT_CRITICAL();
        return (int32_t)OS_OK;
    }

    if (timeout_ms == OS_NO_WAIT) {
        OS_EXIT_CRITICAL();
        return (int32_t)OS_ERR_TIMEOUT;
    }

    /* Detect circular deadlock before blocking */
    if (mutex_would_deadlock_locked(mutex, currentTCB)) {
        OS_EXIT_CRITICAL();
        return (int32_t)OS_ERR_DEADLOCK;
    }

    OS_Kernel_ReadyRemove(currentTCB);
    currentTCB->state         = OS_TASK_STATE_BLOCKED;
    currentTCB->wait_obj_type = OS_WAIT_MUTEX;
    currentTCB->wait_obj_idx  = idx;
    currentTCB->blocked_mutex = mutex;
    currentTCB->wait_ret_slot = ret_slot;
    currentTCB->wait_result   = OS_ERR_TIMEOUT;
    os_wait_list_append_fifo(&mutex->wait_list, currentTCB);

    if (timeout_ms != OS_WAIT_FOREVER) {
        OS_Time_SleepAdd(currentTCB, OS_Time_GetTicks() + (os_tick_t)timeout_ms);
    }

    /* Transitive Priority Inheritance up the entire ownership chain */
    mutex_propagate_pi_locked(mutex, currentTCB->priority);

    OS_EXIT_CRITICAL();
    OS_TRIGGER_PENDSV();
    return OS_INTERNAL_BLOCKED;
}

os_status_t OS_Internal_MutexUnlock(os_handle_t handle) {
    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();

    os_mutex_t *mutex = mutex_lookup_locked(handle, NULL);
    if (mutex == NULL) {
        OS_EXIT_CRITICAL();
        return OS_ERR_INVALID_HANDLE;
    }

    if (currentTCB == NULL || mutex->owner != currentTCB) {
        OS_EXIT_CRITICAL();
        return OS_ERR_PERM;
    }

    mutex->lock_count--;
    if (mutex->lock_count > 0U) {
        OS_EXIT_CRITICAL();
        return OS_OK;
    }

    /* Detach from currentTCB->owned_mutexes */
    os_mutex_t **indirect = &currentTCB->owned_mutexes;
    while (*indirect != NULL && (*indirect) != mutex) {
        indirect = &(*indirect)->next_owned;
    }
    if (*indirect == mutex) {
        *indirect = mutex->next_owned;
    }
    mutex->next_owned = NULL;

    /* Recalculate caller priority (may drop) */
    mutex_recalculate_chain_locked(currentTCB);

    /* Hand off to highest-priority waiter (if any) */
    (void)mutex_handoff_locked(mutex);
    /* Trigger PendSV only if a strictly higher-priority ready task exists */
    bool need_switch = ((OS_Kernel_GetReadyBitmap() >> currentTCB->priority) > 1U);

    OS_EXIT_CRITICAL();
    if (need_switch) {
        OS_TRIGGER_PENDSV();
    }
    return OS_OK;
}

/* Called inside critical section by OS_Internal_TaskExit */
void OS_Sync_ReleaseAllOwnedMutexes(os_tcb_t *tcb) {
    if (tcb == NULL) return;
    while (tcb->owned_mutexes != NULL) {
        os_mutex_t *m = tcb->owned_mutexes;
        tcb->owned_mutexes = m->next_owned;
        m->next_owned = NULL;
        (void)mutex_handoff_locked(m);
    }
}

/* =========================================================================
 * Event Flags (32-bit bitmask, WAIT_ANY / WAIT_ALL, CLEAR_ON_EXIT, Broadcast)
 * ========================================================================= */

static os_event_t *event_lookup_locked(os_handle_t h, uint8_t *out_idx) {
    if (os_handle_type(h) != OS_OBJ_EVENT) return NULL;
    uint8_t idx = os_handle_idx(h);
    if (idx >= OS_MAX_EVENTS) return NULL;
    if (!g_events[idx].in_use || g_events[idx].gen != os_handle_gen(h)) return NULL;
    if (out_idx != NULL) *out_idx = idx;
    return &g_events[idx];
}

static bool event_condition_met(uint32_t current_bits, uint32_t mask, uint32_t options) {
    uint32_t matched = current_bits & mask;
    if ((options & OS_EVENT_WAIT_ALL) != 0U) {
        return (matched == mask);
    }
    return (matched != 0U);
}

os_handle_t OS_Internal_EventCreate(const char *name) {
    if (!OS_Ipc_NameValid(name)) {
        return (os_handle_t)OS_ERR_PARAM;
    }
    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();

    if (OS_Ipc_NameExistsLocked(name)) {
        OS_EXIT_CRITICAL();
        return (os_handle_t)OS_ERR_EXISTS;
    }

    for (uint32_t i = 0U; i < OS_MAX_EVENTS; i++) {
        if (!g_events[i].in_use) {
            g_events[i].in_use     = true;
            g_events[i].bits       = 0U;
            g_events[i].wait_list  = NULL;
            g_events[i].creator_id = current_creator_id();
            os_ipc_copy_name(g_events[i].name, name);
            os_handle_t h = os_handle_make(OS_OBJ_EVENT, g_events[i].gen, (uint8_t)i);
            OS_EXIT_CRITICAL();
            return h;
        }
    }

    OS_EXIT_CRITICAL();
    return (os_handle_t)OS_ERR_NO_MEM;
}

os_status_t OS_Internal_EventDestroy(os_handle_t handle) {
    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();

    os_event_t *ev = event_lookup_locked(handle, NULL);
    if (ev == NULL) {
        OS_EXIT_CRITICAL();
        return OS_ERR_INVALID_HANDLE;
    }
    if (!OS_Ipc_CallerCanDestroy(currentTCB, ev->creator_id)) {
        OS_EXIT_CRITICAL();
        return OS_ERR_PERM;
    }

    bool need_switch = false;
    while (ev->wait_list != NULL) {
        os_tcb_t *w = os_wait_list_remove_highest(&ev->wait_list);
        OS_Kernel_WakeTask(w, OS_ERR_DESTROYED);
        if (currentTCB == NULL || w->priority > currentTCB->priority) {
            need_switch = true;
        }
    }

    ev->in_use  = false;
    ev->gen     = os_handle_next_gen(ev->gen);
    ev->name[0] = '\0';
    ev->bits    = 0U;

    OS_EXIT_CRITICAL();
    if (need_switch) {
        OS_TRIGGER_PENDSV();
    }
    return OS_OK;
}

static os_status_t event_set_common(os_handle_t handle, uint32_t bits) {
    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();

    os_event_t *ev = event_lookup_locked(handle, NULL);
    if (ev == NULL) {
        OS_EXIT_CRITICAL();
        return OS_ERR_INVALID_HANDLE;
    }

    ev->bits |= bits;

    /* Broadcast: wake ALL waiters whose condition is now satisfied */
    uint32_t clear_mask = 0U;
    bool need_switch = false;
    os_tcb_t **pp = &ev->wait_list;
    while (*pp != NULL) {
        os_tcb_t *w = *pp;
        if (event_condition_met(ev->bits, w->wait_mask, w->wait_options)) {
            *pp = w->wait_next;
            w->wait_next = NULL;

            uint32_t matched = ev->bits & w->wait_mask;
            if (w->wait_buf != NULL) {
                os_ipc_byte_copy(w->wait_buf, &matched, sizeof(matched));
            }
            if ((w->wait_options & OS_EVENT_CLEAR_ON_EXIT) != 0U) {
                clear_mask |= matched;
            }
            OS_Kernel_WakeTask(w, OS_OK);
            if (currentTCB == NULL || w->priority > currentTCB->priority) {
                need_switch = true;
            }
        } else {
            pp = &w->wait_next;
        }
    }

    ev->bits &= ~clear_mask;

    OS_EXIT_CRITICAL();
    if (need_switch) {
        OS_TRIGGER_PENDSV();
    }
    return OS_OK;
}

os_status_t OS_Internal_EventSet(os_handle_t handle, uint32_t bits) {
    return event_set_common(handle, bits);
}

os_status_t OS_EventSetFromISR(os_handle_t handle, uint32_t bits) {
    if (!OS_Port_IsSafeFromISR()) {
        return OS_ERR_PERM;
    }
    return event_set_common(handle, bits);
}

os_status_t OS_Internal_EventClear(os_handle_t handle, uint32_t bits) {
    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();

    os_event_t *ev = event_lookup_locked(handle, NULL);
    if (ev == NULL) {
        OS_EXIT_CRITICAL();
        return OS_ERR_INVALID_HANDLE;
    }

    ev->bits &= ~bits;

    OS_EXIT_CRITICAL();
    return OS_OK;
}

int32_t OS_Internal_EventWait(os_handle_t handle, uint32_t wait_mask, uint32_t options,
                              uint32_t *out_bits, uint32_t timeout_ms, uint32_t *ret_slot) {
    if (wait_mask == 0U || (options & ~(OS_EVENT_WAIT_ALL | OS_EVENT_CLEAR_ON_EXIT)) != 0U) {
        return (int32_t)OS_ERR_PARAM;
    }

    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();

    uint8_t idx = 0U;
    os_event_t *ev = event_lookup_locked(handle, &idx);
    if (ev == NULL) {
        OS_EXIT_CRITICAL();
        return (int32_t)OS_ERR_INVALID_HANDLE;
    }

    if (event_condition_met(ev->bits, wait_mask, options)) {
        uint32_t matched = ev->bits & wait_mask;
        if (out_bits != NULL) {
            os_ipc_byte_copy(out_bits, &matched, sizeof(matched));
        }
        if ((options & OS_EVENT_CLEAR_ON_EXIT) != 0U) {
            ev->bits &= ~matched;
        }
        OS_EXIT_CRITICAL();
        return (int32_t)OS_OK;
    }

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
    currentTCB->wait_obj_type = OS_WAIT_EVENT;
    currentTCB->wait_obj_idx  = idx;
    currentTCB->wait_ret_slot = ret_slot;
    currentTCB->wait_buf      = (void *)out_bits;
    currentTCB->wait_mask     = wait_mask;
    currentTCB->wait_options  = options;
    currentTCB->wait_result   = OS_ERR_TIMEOUT;
    os_wait_list_append_fifo(&ev->wait_list, currentTCB);

    if (timeout_ms != OS_WAIT_FOREVER) {
        OS_Time_SleepAdd(currentTCB, OS_Time_GetTicks() + (os_tick_t)timeout_ms);
    }

    OS_EXIT_CRITICAL();
    OS_TRIGGER_PENDSV();
    return OS_INTERNAL_BLOCKED;
}

/* =========================================================================
 * Unified IPC Timeout Handler (called inside critical section by OS_Time_Update)
 * ========================================================================= */

void OS_Ipc_OnTaskTimeout(os_tcb_t *tcb) {
    if (tcb == NULL) {
        return;
    }

    uint8_t wtype = tcb->wait_obj_type;
    uint8_t widx  = tcb->wait_obj_idx;

    switch (wtype) {
        case OS_WAIT_SEM:
            if (widx < OS_MAX_SEMS && g_sems[widx].in_use) {
                (void)os_wait_list_remove_specific(&g_sems[widx].wait_list, tcb);
            }
            OS_Kernel_WakeTask(tcb, OS_ERR_TIMEOUT);
            break;

        case OS_WAIT_MUTEX: {
            os_mutex_t *m = tcb->blocked_mutex;
            os_tcb_t *owner = NULL;
            if (m != NULL && m->in_use) {
                (void)os_wait_list_remove_specific(&m->wait_list, tcb);
                owner = m->owner;
            }
            OS_Kernel_WakeTask(tcb, OS_ERR_TIMEOUT);
            /* Recalculate owner's transitive PI chain now that a waiter left */
            if (owner != NULL) {
                mutex_recalculate_chain_locked(owner);
            }
            break;
        }

        case OS_WAIT_QUEUE_SEND:
        case OS_WAIT_QUEUE_RECV:
            OS_Fifo_OnTaskTimeoutLocked(tcb);
            OS_Kernel_WakeTask(tcb, OS_ERR_TIMEOUT);
            break;

        case OS_WAIT_EVENT:
            if (widx < OS_MAX_EVENTS && g_events[widx].in_use) {
                (void)os_wait_list_remove_specific(&g_events[widx].wait_list, tcb);
            }
            OS_Kernel_WakeTask(tcb, OS_ERR_TIMEOUT);
            break;

        default:
            OS_Kernel_WakeTask(tcb, OS_ERR_TIMEOUT);
            break;
    }
}
