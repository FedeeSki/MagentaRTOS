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
    os_tcb_t *creator_tcb;
    uint8_t   ipc_flags;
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
    os_tcb_t        *creator_tcb;
    uint8_t          ipc_flags;
    bool             in_use;
} os_mutex_t;

typedef struct {
    uint32_t  bits;
    os_tcb_t *wait_list;
    char      name[OS_IPC_NAME_MAX];
    uint32_t  gen;
    uint32_t  creator_id;
    os_tcb_t *creator_tcb;
    uint8_t   ipc_flags;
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

bool OS_Ipc_CallerCanAccess(const os_tcb_t *caller, uint8_t ipc_flags) {
    /* caller == NULL represents boot/kernel/FromISR context -> always permitted */
    if (caller == NULL || (caller->flags & OS_TASK_FLAG_PRIVILEGED) != 0U) {
        return true;
    }
    return (ipc_flags & OS_IPC_FLAG_KERNEL_ONLY) == 0U;
}

static uint32_t ipc_access_bit(uint8_t type, uint8_t idx) {
    uint32_t base = 0U;
    switch (type) {
        case OS_OBJ_SEM:   base = 0U; break;
        case OS_OBJ_MUTEX: base = OS_MAX_SEMS; break;
        case OS_OBJ_QUEUE: base = OS_MAX_SEMS + OS_MAX_MUTEXES; break;
        default:           base = OS_MAX_SEMS + OS_MAX_MUTEXES + OS_MAX_QUEUES; break; /* OS_OBJ_EVENT */
    }
    return base + idx;
}

/* Authorizes every operation on an existing object. Knowing the handle value is not enough:
 * an Unprivileged caller must also hold the slot in its own access list. */
bool OS_Ipc_CallerCanUseLocked(const os_tcb_t *caller, uint8_t type, uint8_t idx, uint8_t ipc_flags) {
    if (!OS_Ipc_CallerCanAccess(caller, ipc_flags)) {
        return false;
    }
    if (caller == NULL || (caller->flags & OS_TASK_FLAG_PRIVILEGED) != 0U) {
        return true;
    }
    uint32_t bit = ipc_access_bit(type, idx);
    return (caller->ipc_access[bit / 32U] & (1UL << (bit % 32U))) != 0U;
}

void OS_Ipc_GrantLocked(os_tcb_t *tcb, uint8_t type, uint8_t idx) {
    if (tcb != NULL) {
        uint32_t bit = ipc_access_bit(type, idx);
        tcb->ipc_access[bit / 32U] |= (1UL << (bit % 32U));
    }
}

/* A new object may reuse a slot that other tasks could access: revoke it from everyone, then
 * grant it to the creator. Called on every Create, so no Destroy path has to do it. */
void OS_Ipc_GrantNewObjectLocked(os_tcb_t *creator, uint8_t type, uint8_t idx) {
    uint32_t bit = ipc_access_bit(type, idx);
    for (os_tcb_t *it = OS_Kernel_GetTaskListHead(); it != NULL; it = it->all_next) {
        it->ipc_access[bit / 32U] &= ~(1UL << (bit % 32U));
    }
    OS_Ipc_GrantLocked(creator, type, idx);
}

bool OS_Ipc_NameAllowedForCaller(const char *name, const os_tcb_t *caller) {
    if (name == NULL || name[0] == '\0') {
        return true;
    }
    if (caller == NULL || (caller->flags & OS_TASK_FLAG_PRIVILEGED) != 0U) {
        return true;
    }
    /* Reserve kernel/driver IPC name prefixes against User-Mode name squatting */
    if (strncmp(name, "cyw43_", 6U) == 0 ||
        strncmp(name, "ssh_", 4U) == 0 ||
        strncmp(name, "lwip_", 5U) == 0 ||
        strncmp(name, "kern_", 5U) == 0) {
        return false;
    }
    return true;
}

bool OS_Ipc_CallerCanDestroy(const os_tcb_t *caller, uint32_t creator_id, uint8_t ipc_flags) {
    if (!OS_Ipc_CallerCanAccess(caller, ipc_flags)) {
        return false;
    }
    if (caller == NULL || (caller->flags & OS_TASK_FLAG_PRIVILEGED) != 0U) {
        return true;
    }
    /* Boot-created, shared-kernel, and orphaned objects (creator_id == OS_TASK_ID_KERNEL)
     * cannot be destroyed by any Unprivileged task, even with OS_CAP_IPC_ADMIN. */
    if (creator_id == OS_TASK_ID_KERNEL) {
        return false;
    }
    if ((caller->caps & OS_CAP_IPC_ADMIN) != 0U) {
        return true;
    }
    return (caller->task_id == creator_id);
}

os_status_t OS_Ipc_CheckCreateQuotaLocked(const os_tcb_t *caller, uint32_t free_slots, uint32_t reserve) {
    if (free_slots == 0U) {
        return OS_ERR_NO_MEM;
    }
    if (caller == NULL || (caller->flags & OS_TASK_FLAG_PRIVILEGED) != 0U) {
        return OS_OK;
    }
    if ((caller->caps & OS_CAP_IPC_CREATE) == 0U) {
        return OS_ERR_PERM;
    }
    if (caller->ipc_quota != OS_IPC_QUOTA_UNLIMITED &&
        caller->ipc_owned_count >= caller->ipc_quota) {
        return OS_ERR_NO_MEM;
    }
    if (free_slots <= reserve) {
        return OS_ERR_NO_MEM;
    }
    return OS_OK;
}

void OS_Ipc_AccountCreateLocked(os_tcb_t *caller) {
    if (caller != NULL && caller->ipc_owned_count < 0xFFU) {
        caller->ipc_owned_count++;
    }
}

void OS_Ipc_AccountDestroyLocked(os_tcb_t *creator_tcb) {
    if (creator_tcb != NULL && creator_tcb->ipc_owned_count > 0U) {
        creator_tcb->ipc_owned_count--;
    }
}

static uint8_t default_create_flags(const os_tcb_t *caller, bool force_shared) {
    if (force_shared || caller == NULL) {
        return OS_IPC_FLAG_NONE;
    }
    if ((caller->flags & OS_TASK_FLAG_PRIVILEGED) != 0U) {
        return OS_IPC_FLAG_KERNEL_ONLY;
    }
    return OS_IPC_FLAG_NONE;
}

static uint32_t current_creator_id_for(const os_tcb_t *caller, bool force_shared) {
    if (force_shared || caller == NULL) {
        return OS_TASK_ID_KERNEL;
    }
    return caller->task_id;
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
    if (OS_Fifo_FindByNameLocked(name, NULL, NULL) > 0) {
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

    os_tcb_t *caller = currentTCB;
    if (caller != NULL && (caller->flags & OS_TASK_FLAG_PRIVILEGED) == 0U &&
        (caller->caps & OS_CAP_IPC_LOOKUP) == 0U) {
        OS_EXIT_CRITICAL();
        return (os_handle_t)OS_ERR_PERM;
    }

    for (uint32_t i = 0U; i < OS_MAX_SEMS; i++) {
        if (g_sems[i].in_use && os_ipc_name_eq(g_sems[i].name, name)) {
            if (!OS_Ipc_CallerCanAccess(caller, g_sems[i].ipc_flags)) {
                OS_EXIT_CRITICAL();
                return (os_handle_t)OS_ERR_PERM;
            }
            OS_Ipc_GrantLocked(caller, OS_OBJ_SEM, (uint8_t)i);
            os_handle_t h = os_handle_make(OS_OBJ_SEM, g_sems[i].gen, (uint8_t)i);
            OS_EXIT_CRITICAL();
            return h;
        }
    }
    for (uint32_t i = 0U; i < OS_MAX_MUTEXES; i++) {
        if (g_mutexes[i].in_use && os_ipc_name_eq(g_mutexes[i].name, name)) {
            if (!OS_Ipc_CallerCanAccess(caller, g_mutexes[i].ipc_flags)) {
                OS_EXIT_CRITICAL();
                return (os_handle_t)OS_ERR_PERM;
            }
            OS_Ipc_GrantLocked(caller, OS_OBJ_MUTEX, (uint8_t)i);
            os_handle_t h = os_handle_make(OS_OBJ_MUTEX, g_mutexes[i].gen, (uint8_t)i);
            OS_EXIT_CRITICAL();
            return h;
        }
    }
    for (uint32_t i = 0U; i < OS_MAX_EVENTS; i++) {
        if (g_events[i].in_use && os_ipc_name_eq(g_events[i].name, name)) {
            if (!OS_Ipc_CallerCanAccess(caller, g_events[i].ipc_flags)) {
                OS_EXIT_CRITICAL();
                return (os_handle_t)OS_ERR_PERM;
            }
            OS_Ipc_GrantLocked(caller, OS_OBJ_EVENT, (uint8_t)i);
            os_handle_t h = os_handle_make(OS_OBJ_EVENT, g_events[i].gen, (uint8_t)i);
            OS_EXIT_CRITICAL();
            return h;
        }
    }
    bool q_perm_denied = false;
    os_handle_t qh = OS_Fifo_FindByNameLocked(name, caller, &q_perm_denied);
    if (qh > 0) {
        OS_Ipc_GrantLocked(caller, OS_OBJ_QUEUE, os_handle_idx(qh));
    }
    OS_EXIT_CRITICAL();
    if (q_perm_denied) {
        return (os_handle_t)OS_ERR_PERM;
    }
    return (qh > 0) ? qh : (os_handle_t)OS_ERR_NOT_FOUND;
}

os_status_t OS_Ipc_GetInfo(uint32_t index, os_ipc_info_t *out_info) {
    if (out_info == NULL) {
        return OS_ERR_PARAM;
    }
    memset(out_info, 0, sizeof(*out_info));

    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();

    const os_tcb_t *caller = currentTCB;
    if (caller != NULL &&
        (caller->flags & OS_TASK_FLAG_PRIVILEGED) == 0U &&
        (caller->caps & (OS_CAP_IPC_LOOKUP | OS_CAP_IPC_ADMIN)) == 0U) {
        OS_EXIT_CRITICAL();
        return OS_ERR_PERM;
    }
    bool mask_kernel_handles = (caller != NULL &&
                                (caller->flags & OS_TASK_FLAG_PRIVILEGED) == 0U);
    uint32_t cur = 0U;

    for (uint32_t i = 0U; i < OS_MAX_SEMS; i++) {
        if (!g_sems[i].in_use) continue;
        if (cur == index) {
            bool ko = (g_sems[i].ipc_flags & OS_IPC_FLAG_KERNEL_ONLY) != 0U;
            out_info->handle   = (ko && mask_kernel_handles) ? 0 : os_handle_make(OS_OBJ_SEM, g_sems[i].gen, (uint8_t)i);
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
            bool ko = (g_mutexes[i].ipc_flags & OS_IPC_FLAG_KERNEL_ONLY) != 0U;
            out_info->handle   = (ko && mask_kernel_handles) ? 0 : os_handle_make(OS_OBJ_MUTEX, g_mutexes[i].gen, (uint8_t)i);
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

    if (OS_Fifo_GetActiveInfoLocked(index - cur, caller, out_info)) {
        OS_EXIT_CRITICAL();
        return OS_OK;
    }
    cur += OS_Fifo_ActiveCountLocked();

    for (uint32_t i = 0U; i < OS_MAX_EVENTS; i++) {
        if (!g_events[i].in_use) continue;
        if (cur == index) {
            bool ko = (g_events[i].ipc_flags & OS_IPC_FLAG_KERNEL_ONLY) != 0U;
            out_info->handle   = (ko && mask_kernel_handles) ? 0 : os_handle_make(OS_OBJ_EVENT, g_events[i].gen, (uint8_t)i);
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

static os_handle_t sem_create_common(const char *name, uint32_t initial_count,
                                     uint32_t max_count, os_tcb_t *caller, bool force_shared) {
    if (max_count == 0U || initial_count > max_count || !OS_Ipc_NameValid(name)) {
        return (os_handle_t)OS_ERR_PARAM;
    }
    if (!force_shared && !OS_Ipc_NameAllowedForCaller(name, caller)) {
        return (os_handle_t)OS_ERR_PERM;
    }

    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();

    uint32_t free_slots = 0U;
    int32_t first_free = -1;
    for (uint32_t i = 0U; i < OS_MAX_SEMS; i++) {
        if (!g_sems[i].in_use) {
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
    g_sems[idx].in_use      = true;
    g_sems[idx].count       = initial_count;
    g_sems[idx].max_count   = max_count;
    g_sems[idx].wait_list   = NULL;
    g_sems[idx].creator_id  = current_creator_id_for(caller, force_shared);
    g_sems[idx].creator_tcb = force_shared ? NULL : caller;
    g_sems[idx].ipc_flags   = default_create_flags(caller, force_shared);
    os_ipc_copy_name(g_sems[idx].name, name);
    OS_Ipc_GrantNewObjectLocked(force_shared ? NULL : caller, OS_OBJ_SEM, (uint8_t)idx);
    if (!force_shared) {
        OS_Ipc_AccountCreateLocked(caller);
    }
    os_handle_t h = os_handle_make(OS_OBJ_SEM, g_sems[idx].gen, (uint8_t)idx);
    OS_EXIT_CRITICAL();
    return h;
}

os_handle_t OS_Internal_SemCreate(const char *name, uint32_t initial_count, uint32_t max_count) {
    return sem_create_common(name, initial_count, max_count, currentTCB, false);
}

os_handle_t OS_Kernel_SemCreateShared(const char *name, uint32_t initial_count, uint32_t max_count) {
    return sem_create_common(name, initial_count, max_count, NULL, true);
}

os_status_t OS_Internal_SemDestroy(os_handle_t handle) {
    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();

    os_sem_t *sem = sem_lookup_locked(handle, NULL);
    if (sem == NULL) {
        OS_EXIT_CRITICAL();
        return OS_ERR_INVALID_HANDLE;
    }
    if (!OS_Ipc_CallerCanDestroy(currentTCB, sem->creator_id, sem->ipc_flags)) {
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

    OS_Ipc_AccountDestroyLocked(sem->creator_tcb);
    sem->in_use      = false;
    sem->gen         = os_handle_next_gen(sem->gen);
    sem->name[0]     = '\0';
    sem->count       = 0U;
    sem->max_count   = 0U;
    sem->creator_tcb = NULL;
    sem->ipc_flags   = OS_IPC_FLAG_NONE;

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
    if (!OS_Ipc_CallerCanUseLocked(currentTCB, OS_OBJ_SEM, os_handle_idx(handle), sem->ipc_flags)) {
        OS_EXIT_CRITICAL();
        return (int32_t)OS_ERR_PERM;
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

static os_status_t sem_post_common(os_handle_t handle, const os_tcb_t *caller) {
    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();

    os_sem_t *sem = sem_lookup_locked(handle, NULL);
    if (sem == NULL) {
        OS_EXIT_CRITICAL();
        return OS_ERR_INVALID_HANDLE;
    }
    if (!OS_Ipc_CallerCanUseLocked(caller, OS_OBJ_SEM, os_handle_idx(handle), sem->ipc_flags)) {
        OS_EXIT_CRITICAL();
        return OS_ERR_PERM;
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
    return sem_post_common(handle, currentTCB);
}

os_status_t OS_SemPostFromISR(os_handle_t handle) {
    if (!OS_Port_IsSafeFromISR()) {
        return OS_ERR_PERM;
    }
    /* Pass caller=NULL so ISR is never blocked by interrupted User task's ACL */
    return sem_post_common(handle, NULL);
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

static os_tcb_t *mutex_handoff_locked(os_mutex_t *mutex, bool from_fault) {
    if (from_fault) {
        mutex->ipc_flags |= OS_IPC_FLAG_OWNER_DEAD;
    }
    os_tcb_t *waiting_task = os_wait_list_remove_highest(&mutex->wait_list);
    if (waiting_task != NULL) {
        mutex->owner      = waiting_task;
        mutex->lock_count = 1U;
        mutex->next_owned = waiting_task->owned_mutexes;
        waiting_task->owned_mutexes = mutex;

        os_status_t wake_res = OS_OK;
        if ((mutex->ipc_flags & OS_IPC_FLAG_OWNER_DEAD) != 0U) {
            mutex->ipc_flags &= (uint8_t)~OS_IPC_FLAG_OWNER_DEAD;
            wake_res = OS_ERR_OWNER_DEAD;
        }
        OS_Kernel_WakeTask(waiting_task, wake_res);
        mutex_recalculate_chain_locked(waiting_task);
    } else {
        mutex->owner      = NULL;
        mutex->lock_count = 0U;
    }
    return waiting_task;
}

static os_handle_t mutex_create_common(const char *name, os_tcb_t *caller, bool force_shared) {
    if (!OS_Ipc_NameValid(name)) {
        return (os_handle_t)OS_ERR_PARAM;
    }
    if (!force_shared && !OS_Ipc_NameAllowedForCaller(name, caller)) {
        return (os_handle_t)OS_ERR_PERM;
    }
    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();

    uint32_t free_slots = 0U;
    int32_t first_free = -1;
    for (uint32_t i = 0U; i < OS_MAX_MUTEXES; i++) {
        if (!g_mutexes[i].in_use) {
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
    g_mutexes[idx].in_use      = true;
    g_mutexes[idx].owner       = NULL;
    g_mutexes[idx].lock_count  = 0U;
    g_mutexes[idx].wait_list   = NULL;
    g_mutexes[idx].next_owned  = NULL;
    g_mutexes[idx].creator_id  = current_creator_id_for(caller, force_shared);
    g_mutexes[idx].creator_tcb = force_shared ? NULL : caller;
    g_mutexes[idx].ipc_flags   = default_create_flags(caller, force_shared);
    os_ipc_copy_name(g_mutexes[idx].name, name);
    OS_Ipc_GrantNewObjectLocked(force_shared ? NULL : caller, OS_OBJ_MUTEX, (uint8_t)idx);
    if (!force_shared) {
        OS_Ipc_AccountCreateLocked(caller);
    }
    os_handle_t h = os_handle_make(OS_OBJ_MUTEX, g_mutexes[idx].gen, (uint8_t)idx);
    OS_EXIT_CRITICAL();
    return h;
}

os_handle_t OS_Internal_MutexCreate(const char *name) {
    return mutex_create_common(name, currentTCB, false);
}

os_handle_t OS_Kernel_MutexCreateShared(const char *name) {
    return mutex_create_common(name, NULL, true);
}

os_status_t OS_Internal_MutexDestroy(os_handle_t handle) {
    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();

    os_mutex_t *mutex = mutex_lookup_locked(handle, NULL);
    if (mutex == NULL) {
        OS_EXIT_CRITICAL();
        return OS_ERR_INVALID_HANDLE;
    }
    if (!OS_Ipc_CallerCanDestroy(currentTCB, mutex->creator_id, mutex->ipc_flags)) {
        OS_EXIT_CRITICAL();
        return OS_ERR_PERM;
    }
    if (mutex->owner != NULL || mutex->wait_list != NULL) {
        OS_EXIT_CRITICAL();
        return OS_ERR_RESOURCE_BUSY;
    }

    OS_Ipc_AccountDestroyLocked(mutex->creator_tcb);
    mutex->in_use      = false;
    mutex->gen         = os_handle_next_gen(mutex->gen);
    mutex->name[0]     = '\0';
    mutex->creator_tcb = NULL;
    mutex->ipc_flags   = OS_IPC_FLAG_NONE;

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
    if (!OS_Ipc_CallerCanUseLocked(currentTCB, OS_OBJ_MUTEX, os_handle_idx(handle), mutex->ipc_flags)) {
        OS_EXIT_CRITICAL();
        return (int32_t)OS_ERR_PERM;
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
        os_status_t res = OS_OK;
        if ((mutex->ipc_flags & OS_IPC_FLAG_OWNER_DEAD) != 0U) {
            mutex->ipc_flags &= (uint8_t)~OS_IPC_FLAG_OWNER_DEAD;
            res = OS_ERR_OWNER_DEAD;
        }
        OS_EXIT_CRITICAL();
        return (int32_t)res;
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
    if (!OS_Ipc_CallerCanUseLocked(currentTCB, OS_OBJ_MUTEX, os_handle_idx(handle), mutex->ipc_flags)) {
        OS_EXIT_CRITICAL();
        return OS_ERR_PERM;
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
    (void)mutex_handoff_locked(mutex, false);

    /* Auto-destroy orphaned mutex once final owner releases it and no waiters remain */
    if ((mutex->ipc_flags & OS_IPC_FLAG_ORPHANED) != 0U &&
        mutex->owner == NULL && mutex->wait_list == NULL) {
        mutex->in_use      = false;
        mutex->gen         = os_handle_next_gen(mutex->gen);
        mutex->name[0]     = '\0';
        mutex->creator_tcb = NULL;
        mutex->ipc_flags   = OS_IPC_FLAG_NONE;
    }

    /* Trigger PendSV only if a strictly higher-priority ready task exists */
    bool need_switch = ((OS_Kernel_GetReadyBitmap() >> currentTCB->priority) > 1U);

    OS_EXIT_CRITICAL();
    if (need_switch) {
        OS_TRIGGER_PENDSV();
    }
    return OS_OK;
}

/* Called inside critical section by OS_Internal_TaskExit (from_fault=false) or Fault Handler (true) */
void OS_Sync_ReleaseAllOwnedMutexes(os_tcb_t *tcb, bool from_fault) {
    if (tcb == NULL) return;
    while (tcb->owned_mutexes != NULL) {
        os_mutex_t *m = tcb->owned_mutexes;
        tcb->owned_mutexes = m->next_owned;
        m->next_owned = NULL;
        (void)mutex_handoff_locked(m, from_fault);
        if ((m->ipc_flags & OS_IPC_FLAG_ORPHANED) != 0U &&
            m->owner == NULL && m->wait_list == NULL) {
            m->in_use      = false;
            m->gen         = os_handle_next_gen(m->gen);
            m->name[0]     = '\0';
            m->creator_tcb = NULL;
            m->ipc_flags   = OS_IPC_FLAG_NONE;
        }
    }
}

/* Reclaim all IPC objects created by a terminating or faulted task (caller holds critical section) */
bool OS_Ipc_ReclaimTaskObjectsLocked(os_tcb_t *tcb) {
    if (tcb == NULL) {
        return false;
    }
    bool need_switch = false;

    for (uint32_t i = 0U; i < OS_MAX_SEMS; i++) {
        if (!g_sems[i].in_use || g_sems[i].creator_tcb != tcb) continue;
        while (g_sems[i].wait_list != NULL) {
            os_tcb_t *w = os_wait_list_remove_highest(&g_sems[i].wait_list);
            OS_Kernel_WakeTask(w, OS_ERR_DESTROYED);
            need_switch = true;
        }
        g_sems[i].in_use      = false;
        g_sems[i].gen         = os_handle_next_gen(g_sems[i].gen);
        g_sems[i].name[0]     = '\0';
        g_sems[i].count       = 0U;
        g_sems[i].max_count   = 0U;
        g_sems[i].creator_tcb = NULL;
        g_sems[i].ipc_flags   = OS_IPC_FLAG_NONE;
    }

    for (uint32_t i = 0U; i < OS_MAX_MUTEXES; i++) {
        if (!g_mutexes[i].in_use || g_mutexes[i].creator_tcb != tcb) continue;
        if (g_mutexes[i].owner == NULL && g_mutexes[i].wait_list == NULL) {
            g_mutexes[i].in_use      = false;
            g_mutexes[i].gen         = os_handle_next_gen(g_mutexes[i].gen);
            g_mutexes[i].name[0]     = '\0';
            g_mutexes[i].creator_tcb = NULL;
            g_mutexes[i].ipc_flags   = OS_IPC_FLAG_NONE;
        } else {
            /* Held by a third party: orphan it, free its name immediately, auto-destroy on final Unlock */
            g_mutexes[i].ipc_flags  |= OS_IPC_FLAG_ORPHANED;
            g_mutexes[i].name[0]     = '\0';
            g_mutexes[i].creator_id  = OS_TASK_ID_KERNEL;
            g_mutexes[i].creator_tcb = NULL;
        }
    }

    for (uint32_t i = 0U; i < OS_MAX_EVENTS; i++) {
        if (!g_events[i].in_use || g_events[i].creator_tcb != tcb) continue;
        while (g_events[i].wait_list != NULL) {
            os_tcb_t *w = os_wait_list_remove_highest(&g_events[i].wait_list);
            OS_Kernel_WakeTask(w, OS_ERR_DESTROYED);
            need_switch = true;
        }
        g_events[i].in_use      = false;
        g_events[i].gen         = os_handle_next_gen(g_events[i].gen);
        g_events[i].name[0]     = '\0';
        g_events[i].bits        = 0U;
        g_events[i].creator_tcb = NULL;
        g_events[i].ipc_flags   = OS_IPC_FLAG_NONE;
    }

    if (OS_Fifo_ReclaimTaskQueuesLocked(tcb)) {
        need_switch = true;
    }

    tcb->ipc_owned_count = 0U;
    memset(tcb->ipc_access, 0, sizeof(tcb->ipc_access)); /* A restarted task must find its objects again */
    return need_switch;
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

static os_handle_t event_create_common(const char *name, os_tcb_t *caller, bool force_shared) {
    if (!OS_Ipc_NameValid(name)) {
        return (os_handle_t)OS_ERR_PARAM;
    }
    if (!force_shared && !OS_Ipc_NameAllowedForCaller(name, caller)) {
        return (os_handle_t)OS_ERR_PERM;
    }
    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();

    uint32_t free_slots = 0U;
    int32_t first_free = -1;
    for (uint32_t i = 0U; i < OS_MAX_EVENTS; i++) {
        if (!g_events[i].in_use) {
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
    g_events[idx].in_use      = true;
    g_events[idx].bits        = 0U;
    g_events[idx].wait_list   = NULL;
    g_events[idx].creator_id  = current_creator_id_for(caller, force_shared);
    g_events[idx].creator_tcb = force_shared ? NULL : caller;
    g_events[idx].ipc_flags   = default_create_flags(caller, force_shared);
    os_ipc_copy_name(g_events[idx].name, name);
    OS_Ipc_GrantNewObjectLocked(force_shared ? NULL : caller, OS_OBJ_EVENT, (uint8_t)idx);
    if (!force_shared) {
        OS_Ipc_AccountCreateLocked(caller);
    }
    os_handle_t h = os_handle_make(OS_OBJ_EVENT, g_events[idx].gen, (uint8_t)idx);
    OS_EXIT_CRITICAL();
    return h;
}

os_handle_t OS_Internal_EventCreate(const char *name) {
    return event_create_common(name, currentTCB, false);
}

os_handle_t OS_Kernel_EventCreateShared(const char *name) {
    return event_create_common(name, NULL, true);
}

os_status_t OS_Internal_EventDestroy(os_handle_t handle) {
    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();

    os_event_t *ev = event_lookup_locked(handle, NULL);
    if (ev == NULL) {
        OS_EXIT_CRITICAL();
        return OS_ERR_INVALID_HANDLE;
    }
    if (!OS_Ipc_CallerCanDestroy(currentTCB, ev->creator_id, ev->ipc_flags)) {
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

    OS_Ipc_AccountDestroyLocked(ev->creator_tcb);
    ev->in_use      = false;
    ev->gen         = os_handle_next_gen(ev->gen);
    ev->name[0]     = '\0';
    ev->bits        = 0U;
    ev->creator_tcb = NULL;
    ev->ipc_flags   = OS_IPC_FLAG_NONE;

    OS_EXIT_CRITICAL();
    if (need_switch) {
        OS_TRIGGER_PENDSV();
    }
    return OS_OK;
}

static os_status_t event_set_common(os_handle_t handle, uint32_t bits, const os_tcb_t *caller) {
    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();

    os_event_t *ev = event_lookup_locked(handle, NULL);
    if (ev == NULL) {
        OS_EXIT_CRITICAL();
        return OS_ERR_INVALID_HANDLE;
    }
    if (!OS_Ipc_CallerCanUseLocked(caller, OS_OBJ_EVENT, os_handle_idx(handle), ev->ipc_flags)) {
        OS_EXIT_CRITICAL();
        return OS_ERR_PERM;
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
    return event_set_common(handle, bits, currentTCB);
}

os_status_t OS_EventSetFromISR(os_handle_t handle, uint32_t bits) {
    if (!OS_Port_IsSafeFromISR()) {
        return OS_ERR_PERM;
    }
    /* Pass caller=NULL so ISR is never blocked by interrupted User task's ACL */
    return event_set_common(handle, bits, NULL);
}

os_status_t OS_Internal_EventClear(os_handle_t handle, uint32_t bits) {
    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();

    os_event_t *ev = event_lookup_locked(handle, NULL);
    if (ev == NULL) {
        OS_EXIT_CRITICAL();
        return OS_ERR_INVALID_HANDLE;
    }
    if (!OS_Ipc_CallerCanUseLocked(currentTCB, OS_OBJ_EVENT, os_handle_idx(handle), ev->ipc_flags)) {
        OS_EXIT_CRITICAL();
        return OS_ERR_PERM;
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
    if (!OS_Ipc_CallerCanUseLocked(currentTCB, OS_OBJ_EVENT, os_handle_idx(handle), ev->ipc_flags)) {
        OS_EXIT_CRITICAL();
        return (int32_t)OS_ERR_PERM;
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
 * Unified IPC Wait-List Detachment & Timeout Handler
 * ========================================================================= */

/*
 * Detach a blocked task from whichever IPC wait_list it currently belongs to
 * (caller MUST hold kernel critical section). Does not alter wait_ret_slot so
 * OS_Ipc_OnTaskTimeout can immediately invoke OS_Kernel_WakeTask afterward.
 */
void OS_Ipc_DetachBlockedTaskLocked(os_tcb_t *tcb) {
    if (tcb == NULL || tcb->wait_obj_type == OS_WAIT_NONE) {
        return;
    }

    uint8_t wtype = tcb->wait_obj_type;
    uint8_t widx  = tcb->wait_obj_idx;

    switch (wtype) {
        case OS_WAIT_SEM:
            if (widx < OS_MAX_SEMS && g_sems[widx].in_use) {
                (void)os_wait_list_remove_specific(&g_sems[widx].wait_list, tcb);
            }
            break;

        case OS_WAIT_MUTEX: {
            os_mutex_t *m = tcb->blocked_mutex;
            os_tcb_t *owner = NULL;
            if (m != NULL && m->in_use) {
                (void)os_wait_list_remove_specific(&m->wait_list, tcb);
                owner = m->owner;
            }
            if (owner != NULL) {
                mutex_recalculate_chain_locked(owner);
            }
            break;
        }

        case OS_WAIT_QUEUE_SEND:
        case OS_WAIT_QUEUE_RECV:
            OS_Fifo_OnTaskTimeoutLocked(tcb);
            break;

        case OS_WAIT_EVENT:
            if (widx < OS_MAX_EVENTS && g_events[widx].in_use) {
                (void)os_wait_list_remove_specific(&g_events[widx].wait_list, tcb);
            }
            break;

        default:
            break;
    }
}

void OS_Ipc_OnTaskTimeout(os_tcb_t *tcb) {
    if (tcb == NULL) {
        return;
    }
    OS_Ipc_DetachBlockedTaskLocked(tcb);
    OS_Kernel_WakeTask(tcb, OS_ERR_TIMEOUT);
}

#ifdef MAGENTA_HOST_TEST
#include <assert.h>

extern void OS_Fifo_AssertInvariantsHost(void);

static void assert_wait_list_invariants(const os_tcb_t *list, uint8_t expected_type, uint8_t expected_idx) {
    uint32_t steps = 0U;
    for (const os_tcb_t *it = list; it != NULL; it = it->wait_next) {
        assert(it->state == OS_TASK_STATE_BLOCKED);
        assert(it->wait_obj_type == expected_type);
        assert(it->wait_obj_idx == expected_idx);
        steps++;
        assert(steps <= 64U);
    }
}

uint32_t OS_Ipc_CountOrphanedMutexesHost(void) {
    uint32_t n = 0U;
    for (uint32_t i = 0U; i < OS_MAX_MUTEXES; i++) {
        if (g_mutexes[i].in_use && (g_mutexes[i].ipc_flags & OS_IPC_FLAG_ORPHANED) != 0U) {
            n++;
        }
    }
    return n;
}

void OS_Ipc_AssertInvariantsHost(void) {
    /* 1. Validate every active/inactive semaphore, mutex, event, and queue */
    for (uint32_t i = 0U; i < OS_MAX_SEMS; i++) {
        if (!g_sems[i].in_use) {
            assert(g_sems[i].wait_list == NULL);
        } else {
            assert(g_sems[i].count <= g_sems[i].max_count);
            assert_wait_list_invariants(g_sems[i].wait_list, OS_WAIT_SEM, (uint8_t)i);
        }
    }

    for (uint32_t i = 0U; i < OS_MAX_MUTEXES; i++) {
        if (!g_mutexes[i].in_use) {
            assert(g_mutexes[i].wait_list == NULL);
            assert(g_mutexes[i].owner == NULL);
        } else {
            assert_wait_list_invariants(g_mutexes[i].wait_list, OS_WAIT_MUTEX, (uint8_t)i);
            if (g_mutexes[i].owner != NULL) {
                assert(g_mutexes[i].owner->state != OS_TASK_STATE_TERMINATED);
                assert(g_mutexes[i].lock_count >= 1U);
                /* Owner's effective priority must be >= every waiter's priority */
                for (const os_tcb_t *w = g_mutexes[i].wait_list; w != NULL; w = w->wait_next) {
                    assert(w->blocked_mutex == &g_mutexes[i]);
                    assert(g_mutexes[i].owner->priority >= w->priority);
                }
            } else {
                assert(g_mutexes[i].lock_count == 0U);
                assert(g_mutexes[i].wait_list == NULL);
            }
        }
    }

    for (uint32_t i = 0U; i < OS_MAX_EVENTS; i++) {
        if (!g_events[i].in_use) {
            assert(g_events[i].wait_list == NULL);
        } else {
            assert_wait_list_invariants(g_events[i].wait_list, OS_WAIT_EVENT, (uint8_t)i);
        }
    }

    OS_Fifo_AssertInvariantsHost();

    /* 2. Cross-check every task's wait_list membership (reverse direction!), owned_mutexes,
     *    effective priority, and ipc_owned_count */
    extern uint32_t OS_Fifo_CountTaskInWaitListHost(const os_tcb_t *tcb);
    extern bool     OS_Fifo_TaskInTargetWaitListHost(const os_tcb_t *tcb);

    for (const os_tcb_t *t = OS_Kernel_GetTaskListHead(); t != NULL; t = t->all_next) {
        /* Count total occurrences of t across ALL IPC wait_lists */
        uint32_t total_wait_hits = OS_Fifo_CountTaskInWaitListHost(t);
        for (uint32_t i = 0U; i < OS_MAX_SEMS; i++) {
            if (!g_sems[i].in_use) continue;
            for (const os_tcb_t *w = g_sems[i].wait_list; w != NULL; w = w->wait_next) {
                if (w == t) total_wait_hits++;
            }
        }
        for (uint32_t i = 0U; i < OS_MAX_MUTEXES; i++) {
            if (!g_mutexes[i].in_use) continue;
            for (const os_tcb_t *w = g_mutexes[i].wait_list; w != NULL; w = w->wait_next) {
                if (w == t) total_wait_hits++;
            }
        }
        for (uint32_t i = 0U; i < OS_MAX_EVENTS; i++) {
            if (!g_events[i].in_use) continue;
            for (const os_tcb_t *w = g_events[i].wait_list; w != NULL; w = w->wait_next) {
                if (w == t) total_wait_hits++;
            }
        }

        if (t->state == OS_TASK_STATE_BLOCKED) {
            assert(t->wait_obj_type != OS_WAIT_NONE);
            assert(total_wait_hits == 1U);
            /* Must be in the exact wait_list referenced by wait_obj_type / wait_obj_idx */
            uint32_t target_hits = 0U;
            if (t->wait_obj_type == OS_WAIT_SEM) {
                assert(t->wait_obj_idx < OS_MAX_SEMS && g_sems[t->wait_obj_idx].in_use);
                for (const os_tcb_t *w = g_sems[t->wait_obj_idx].wait_list; w != NULL; w = w->wait_next) {
                    if (w == t) target_hits++;
                }
            } else if (t->wait_obj_type == OS_WAIT_MUTEX) {
                assert(t->wait_obj_idx < OS_MAX_MUTEXES && g_mutexes[t->wait_obj_idx].in_use);
                assert(t->blocked_mutex == &g_mutexes[t->wait_obj_idx]);
                for (const os_tcb_t *w = g_mutexes[t->wait_obj_idx].wait_list; w != NULL; w = w->wait_next) {
                    if (w == t) target_hits++;
                }
            } else if (t->wait_obj_type == OS_WAIT_EVENT) {
                assert(t->wait_obj_idx < OS_MAX_EVENTS && g_events[t->wait_obj_idx].in_use);
                for (const os_tcb_t *w = g_events[t->wait_obj_idx].wait_list; w != NULL; w = w->wait_next) {
                    if (w == t) target_hits++;
                }
            } else if (t->wait_obj_type == OS_WAIT_QUEUE_SEND || t->wait_obj_type == OS_WAIT_QUEUE_RECV) {
                assert(OS_Fifo_TaskInTargetWaitListHost(t));
                target_hits = 1U;
            }
            assert(target_hits == 1U);
        } else {
            assert(total_wait_hits == 0U);
            assert(t->wait_obj_type == OS_WAIT_NONE);
            assert(t->blocked_mutex == NULL);
        }

        os_priority_t expected_prio = t->base_priority;
        uint32_t m_cnt = 0U;
        for (const os_mutex_t *m = t->owned_mutexes; m != NULL; m = m->next_owned) {
            assert(m->in_use);
            assert(m->owner == t);
            for (const os_tcb_t *w = m->wait_list; w != NULL; w = w->wait_next) {
                if (w->priority > expected_prio) {
                    expected_prio = w->priority;
                }
            }
            m_cnt++;
            assert(m_cnt <= OS_MAX_MUTEXES);
        }
        if (t->state == OS_TASK_STATE_TERMINATED) {
            assert(t->owned_mutexes == NULL);
            assert(t->wait_obj_type == OS_WAIT_NONE);
            assert(t->blocked_mutex == NULL);
            assert(!t->in_sleep_list);
            assert(t->ipc_owned_count == 0U);
        } else {
            assert(t->priority == expected_prio);
        }

        /* Count IPC objects created by t */
        uint32_t actual_owned = 0U;
        for (uint32_t i = 0U; i < OS_MAX_SEMS; i++) {
            if (g_sems[i].in_use && g_sems[i].creator_tcb == t) actual_owned++;
        }
        for (uint32_t i = 0U; i < OS_MAX_MUTEXES; i++) {
            if (g_mutexes[i].in_use && g_mutexes[i].creator_tcb == t) actual_owned++;
        }
        for (uint32_t i = 0U; i < OS_MAX_EVENTS; i++) {
            if (g_events[i].in_use && g_events[i].creator_tcb == t) actual_owned++;
        }
        extern uint32_t OS_Fifo_CountCreatedByHost(const os_tcb_t *tcb);
        actual_owned += OS_Fifo_CountCreatedByHost(t);
        if ((t->flags & OS_TASK_FLAG_PRIVILEGED) == 0U) {
            assert(t->ipc_owned_count == actual_owned);
        }
    }
}
#endif
