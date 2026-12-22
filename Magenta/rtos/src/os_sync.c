#include "os_sync.h"
#include <stddef.h>

extern os_tcb_t *currentTCB;

/* Internal: Add a task to a FIFO wait list (used by Semaphores) */
static void wait_list_add_fifo(os_tcb_t **list, os_tcb_t *tcb) {
    if (*list == NULL) {
        *list = tcb;
        tcb->wait_next = NULL;
    } else {
        os_tcb_t *temp = *list;
        while (temp->wait_next != NULL) {
            temp = temp->wait_next;
        }
        temp->wait_next = tcb;
        tcb->wait_next = NULL;
    }
}

/* Internal: Add a task to a Priority-ordered wait list (used by Mutexes) */
static void wait_list_add_priority(os_tcb_t **list, os_tcb_t *tcb) {
    if (*list == NULL || tcb->priority > (*list)->priority) {
        tcb->wait_next = *list;
        *list = tcb;
    } else {
        os_tcb_t *current = *list;
        while (current->wait_next != NULL && current->wait_next->priority >= tcb->priority) {
            current = current->wait_next;
        }
        tcb->wait_next = current->wait_next;
        current->wait_next = tcb;
    }
}

/* Internal: Remove the first task from any wait list */
static os_tcb_t *wait_list_remove(os_tcb_t **list) {
    if (*list == NULL) return NULL;
    os_tcb_t *tcb = *list;
    *list = tcb->wait_next;
    tcb->wait_next = NULL;
    return tcb;
}

/* Internal: Remove the highest-priority task from a wait list (handles dynamic PI changes) */
static os_tcb_t *wait_list_remove_highest(os_tcb_t **list) {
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

/* Internal: Recalculate task priority based on base_priority and all owned mutexes */
static void OS_Mutex_Recalculate_Priority(os_tcb_t *tcb) {
    os_priority_t highest_prio = tcb->base_priority;
    os_mutex_t *mutex = tcb->owned_mutexes;

    while (mutex != NULL) {
        os_tcb_t *w = mutex->wait_list;
        while (w != NULL) {
            if (w->priority > highest_prio) {
                highest_prio = w->priority;
            }
            w = w->wait_next;
        }
        mutex = mutex->next_owned;
    }
    (void)OS_Kernel_SetTaskPriority(tcb, highest_prio);
}

/* --- Semaphore Implementation --- */

void OS_SemInit(os_sem_t *sem, uint32_t initial_count, uint32_t max_count) {
    if (sem == NULL) return;
    sem->count     = initial_count;
    sem->max_count = max_count;
    sem->wait_list = NULL;
}

os_status_t OS_SemWait(os_sem_t *sem) {
    if (sem == NULL) return OS_ERR_PARAM;

    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();

    if (sem->count > 0U) {
        sem->count--;
        OS_EXIT_CRITICAL();
        return OS_OK;
    }

    OS_Kernel_ReadyRemove(currentTCB);
    currentTCB->state = OS_TASK_STATE_BLOCKED;
    wait_list_add_fifo(&sem->wait_list, currentTCB);

    OS_EXIT_CRITICAL();
    OS_TRIGGER_PENDSV();
    return OS_OK;
}

void OS_SemPost(os_sem_t *sem) {
    if (sem == NULL) return;

    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();

    os_tcb_t *waiting_task = wait_list_remove(&sem->wait_list);
    if (waiting_task != NULL) {
        waiting_task->state = OS_TASK_STATE_READY;
        OS_Kernel_ReadyInsert(waiting_task);
        bool preempt = (currentTCB == NULL || waiting_task->priority > currentTCB->priority);
        OS_EXIT_CRITICAL();
        if (preempt) {
            OS_TRIGGER_PENDSV();
        }
    } else {
        if (sem->count < sem->max_count) {
            sem->count++;
        }
        OS_EXIT_CRITICAL();
    }
}

/* --- Mutex Implementation --- */

void OS_MutexInit(os_mutex_t *mutex) {
    if (mutex == NULL) return;
    mutex->owner      = NULL;
    mutex->lock_count = 0U;
    mutex->wait_list  = NULL;
    mutex->next_owned = NULL;
}

os_status_t OS_MutexLock(os_mutex_t *mutex) {
    if (mutex == NULL) return OS_ERR_PARAM;

    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();

    if (mutex->owner == NULL) {
        mutex->owner = currentTCB;
        mutex->lock_count = 1U;
        mutex->next_owned = currentTCB->owned_mutexes;
        currentTCB->owned_mutexes = mutex;
        OS_EXIT_CRITICAL();
        return OS_OK;
    }

    if (mutex->owner == currentTCB) {
        mutex->lock_count++;
        OS_EXIT_CRITICAL();
        return OS_OK;
    }

    OS_Kernel_ReadyRemove(currentTCB);
    currentTCB->state = OS_TASK_STATE_BLOCKED;
    wait_list_add_priority(&mutex->wait_list, currentTCB);

    /* Priority Inheritance: raise owner priority across ready queues (handles READY/RUNNING/SLEEPING/BLOCKED) */
    if (currentTCB->priority > mutex->owner->priority) {
        (void)OS_Kernel_SetTaskPriority(mutex->owner, currentTCB->priority);
    }

    OS_EXIT_CRITICAL();
    OS_TRIGGER_PENDSV();
    return OS_OK;
}

static void mutex_handoff_locked(os_mutex_t *mutex) {
    os_tcb_t *waiting_task = wait_list_remove_highest(&mutex->wait_list);
    if (waiting_task != NULL) {
        mutex->owner      = waiting_task;
        mutex->lock_count = 1U;
        mutex->next_owned = waiting_task->owned_mutexes;
        waiting_task->owned_mutexes = mutex;

        waiting_task->state = OS_TASK_STATE_READY;
        OS_Kernel_ReadyInsert(waiting_task);
        OS_Mutex_Recalculate_Priority(waiting_task);
    } else {
        mutex->owner      = NULL;
        mutex->lock_count = 0U;
    }
}

void OS_MutexUnlock(os_mutex_t *mutex) {
    if (mutex == NULL) return;

    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();

    if (mutex->owner != currentTCB) {
        OS_EXIT_CRITICAL();
        return;
    }

    mutex->lock_count--;
    if (mutex->lock_count > 0U) {
        OS_EXIT_CRITICAL();
        return;
    }

    /* Remove mutex from currentTCB->owned_mutexes */
    os_mutex_t **indirect = &currentTCB->owned_mutexes;
    while (*indirect != NULL && (*indirect) != mutex) {
        indirect = &(*indirect)->next_owned;
    }
    if (*indirect == mutex) {
        *indirect = mutex->next_owned;
    }
    mutex->next_owned = NULL;

    /* Restore priority based on remaining owned mutexes */
    OS_Mutex_Recalculate_Priority(currentTCB);

    /* Hand off ownership to highest-priority waiter (if any) */
    bool had_waiter = (mutex->wait_list != NULL);
    mutex_handoff_locked(mutex);

    OS_EXIT_CRITICAL();
    if (had_waiter) {
        OS_TRIGGER_PENDSV();
    }
}

/* Called inside critical section by OS_Internal_TaskExit */
void OS_Sync_ReleaseAllOwnedMutexes(os_tcb_t *tcb) {
    if (tcb == NULL) return;
    while (tcb->owned_mutexes != NULL) {
        os_mutex_t *m = tcb->owned_mutexes;
        tcb->owned_mutexes = m->next_owned;
        m->next_owned = NULL;
        mutex_handoff_locked(m);
    }
}
