#include "os_kernel.h"
#include "os_time.h"
#include <stddef.h>

extern os_tcb_t *currentTCB;

static volatile os_tick_t system_ticks = 0ULL;
static os_tcb_t *sleep_list_head = NULL;

void OS_Time_Init(void) {
    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();
    system_ticks = 0ULL;
    sleep_list_head = NULL;
    OS_EXIT_CRITICAL();
}

os_tick_t OS_Time_GetTicks(void) {
    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();
    os_tick_t ticks = system_ticks;
    OS_EXIT_CRITICAL();
    return ticks;
}

/* Insert tcb into sleep_list_head sorted in ascending order of wake_tick (caller holds critical section) */
static void sleep_list_insert(os_tcb_t *tcb) {
    if (sleep_list_head == NULL || tcb->wake_tick < sleep_list_head->wake_tick) {
        tcb->sleep_next = sleep_list_head;
        sleep_list_head = tcb;
    } else {
        os_tcb_t *cur = sleep_list_head;
        while (cur->sleep_next != NULL && cur->sleep_next->wake_tick <= tcb->wake_tick) {
            cur = cur->sleep_next;
        }
        tcb->sleep_next = cur->sleep_next;
        cur->sleep_next = tcb;
    }
}

void OS_Internal_Delay(uint32_t ticks) {
    if (ticks == 0U) {
        OS_TRIGGER_PENDSV();
        return;
    }

    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();

    if (currentTCB == NULL || currentTCB == OS_Kernel_GetIdleTCB()) {
        OS_EXIT_CRITICAL();
        return;
    }

    OS_Kernel_ReadyRemove(currentTCB);
    currentTCB->wake_tick = system_ticks + (os_tick_t)ticks;
    currentTCB->state     = OS_TASK_STATE_SLEEPING;
    sleep_list_insert(currentTCB);

    OS_EXIT_CRITICAL();
    OS_TRIGGER_PENDSV();
}

/*
 * Absolute periodic delay (zero cumulative phase drift):
 *   *last_wake_tick is ALWAYS advanced by period_ticks.
 *   If target <= now (deadline missed), returns OS_ERR_OVERRUN immediately without sleeping.
 */
os_status_t OS_Internal_DelayUntil(os_tick_t *last_wake_tick, uint32_t period_ticks) {
    if (last_wake_tick == NULL || period_ticks == 0U) {
        return OS_ERR_PARAM;
    }

    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();

    if (currentTCB == NULL || currentTCB == OS_Kernel_GetIdleTCB()) {
        OS_EXIT_CRITICAL();
        return OS_ERR_PERM;
    }

    os_tick_t target = *last_wake_tick + (os_tick_t)period_ticks;
    *last_wake_tick = target;

    if (target <= system_ticks) {
        OS_EXIT_CRITICAL();
        return OS_ERR_OVERRUN;
    }

    OS_Kernel_ReadyRemove(currentTCB);
    currentTCB->wake_tick = target;
    currentTCB->state     = OS_TASK_STATE_SLEEPING;
    sleep_list_insert(currentTCB);

    OS_EXIT_CRITICAL();
    OS_TRIGGER_PENDSV();
    return OS_OK;
}

/*
 * Called from isr_systick every 1 ms.
 * O(1) in the common case when no sleeper expires at this tick.
 * Returns true if PendSV should be pended.
 */
bool OS_Time_Update(void) {
    bool need_switch = false;

    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();

    os_tick_t now = system_ticks + 1ULL;
    system_ticks = now;

    /* Wake all tasks whose wake_tick <= now from the sorted head */
    while (sleep_list_head != NULL && sleep_list_head->wake_tick <= now) {
        os_tcb_t *woken = sleep_list_head;
        sleep_list_head = woken->sleep_next;
        woken->sleep_next = NULL;
        woken->state = OS_TASK_STATE_READY;
        OS_Kernel_ReadyInsert(woken);

        if (currentTCB == NULL || woken->priority > currentTCB->priority) {
            need_switch = true;
        }
    }

    if (currentTCB == NULL) {
        need_switch = true;
    } else if (currentTCB->state != OS_TASK_STATE_RUNNING) {
        need_switch = true;
    } else if (currentTCB->ready_next != NULL && currentTCB->ready_next != currentTCB) {
        /* Peer task(s) exist at the same priority: 1 ms Round-Robin quantum expired */
        need_switch = true;
    }

    OS_EXIT_CRITICAL();
    return need_switch;
}
