#include "os_kernel.h"
#include "os_time.h"
#include <stddef.h>
#if defined(MAGENTA_FS_ENABLED) && !defined(MAGENTA_HOST_TEST)
#include "hardware/structs/scb.h"
#include "hardware/regs/m33.h"
#endif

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

/*
 * Insert tcb into doubly-linked sleep_list_head sorted ascending by wake_tick.
 * Caller MUST hold kernel critical section.
 */
void OS_Time_SleepAdd(os_tcb_t *tcb, os_tick_t wake_tick) {
    if (tcb == NULL) {
        return;
    }
    if (tcb->in_sleep_list) {
        OS_Time_SleepRemove(tcb);
    }

    tcb->wake_tick     = wake_tick;
    tcb->in_sleep_list = 1U;

    if (sleep_list_head == NULL || wake_tick < sleep_list_head->wake_tick) {
        tcb->sleep_prev = NULL;
        tcb->sleep_next = sleep_list_head;
        if (sleep_list_head != NULL) {
            sleep_list_head->sleep_prev = tcb;
        }
        sleep_list_head = tcb;
    } else {
        os_tcb_t *cur = sleep_list_head;
        while (cur->sleep_next != NULL && cur->sleep_next->wake_tick <= wake_tick) {
            cur = cur->sleep_next;
        }
        tcb->sleep_next = cur->sleep_next;
        tcb->sleep_prev = cur;
        if (cur->sleep_next != NULL) {
            cur->sleep_next->sleep_prev = tcb;
        }
        cur->sleep_next = tcb;
    }
}

/*
 * O(1) removal of tcb from doubly-linked sleep_list_head.
 * Caller MUST hold kernel critical section.
 */
void OS_Time_SleepRemove(os_tcb_t *tcb) {
    if (tcb == NULL || !tcb->in_sleep_list) {
        return;
    }

    if (tcb->sleep_prev != NULL) {
        tcb->sleep_prev->sleep_next = tcb->sleep_next;
    } else if (sleep_list_head == tcb) {
        sleep_list_head = tcb->sleep_next;
    }

    if (tcb->sleep_next != NULL) {
        tcb->sleep_next->sleep_prev = tcb->sleep_prev;
    }

    tcb->sleep_prev    = NULL;
    tcb->sleep_next    = NULL;
    tcb->in_sleep_list = 0U;
}

void OS_Internal_Delay(uint32_t ticks) {
    if (ticks == 0U) {
        OS_Kernel_YieldTurn();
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
    currentTCB->state = OS_TASK_STATE_SLEEPING;
    OS_Time_SleepAdd(currentTCB, system_ticks + (os_tick_t)ticks);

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
    currentTCB->state = OS_TASK_STATE_SLEEPING;
    OS_Time_SleepAdd(currentTCB, target);

    OS_EXIT_CRITICAL();
    OS_TRIGGER_PENDSV();
    return OS_OK;
}

/*
 * Called from isr_systick every 1 ms.
 * O(1) in the common case when no sleeper/timeout expires at this tick.
 * Returns true if PendSV should be pended.
 */
bool OS_Time_Update(void) {
    bool need_switch = false;

    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();

    os_tick_t now = system_ticks + 1ULL;
    system_ticks = now;

    /* Wake all sleeping/timed-out tasks whose wake_tick <= now from sorted head */
    while (sleep_list_head != NULL && sleep_list_head->wake_tick <= now) {
        os_tcb_t *woken = sleep_list_head;
        OS_Time_SleepRemove(woken);

        if (woken->state == OS_TASK_STATE_BLOCKED) {
            /* Timed out while waiting on an IPC object (removes from wait_list & wakes with OS_ERR_TIMEOUT) */
            OS_Ipc_OnTaskTimeout(woken);
        } else {
            /* Normal OS_Delay / OS_DelayUntil expiry */
            OS_Kernel_WakeTask(woken, OS_OK);
        }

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

#if defined(MAGENTA_FS_ENABLED)
/*
 * Realign 64-bit system_ticks to hardware timer0_hw after a Flash-mutating SVC.
 * No-op before OS_Start() so boot mount/auto-format never introduces positive drift.
 * Clears pending SysTick (PENDSTCLR) before realigning to prevent +1 ms double-count.
 */
void OS_Time_SyncToHwMs(void) {
    if (!OS_Kernel_IsStarted()) {
        return;
    }

    bool need_switch = false;
    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();

#ifndef MAGENTA_HOST_TEST
    scb_hw->icsr = M33_ICSR_PENDSTCLR_BITS;
#endif

    uint64_t now_us  = OS_Port_GetTimeUs64();
    uint64_t boot_us = OS_Kernel_GetBootTimeUs();
    if (now_us >= boot_us) {
        os_tick_t hw_ms = (os_tick_t)((now_us - boot_us) / 1000ULL);
        if (hw_ms > system_ticks) {
            system_ticks = hw_ms;

            while (sleep_list_head != NULL && sleep_list_head->wake_tick <= system_ticks) {
                os_tcb_t *woken = sleep_list_head;
                OS_Time_SleepRemove(woken);
                if (woken->state == OS_TASK_STATE_BLOCKED) {
                    OS_Ipc_OnTaskTimeout(woken);
                } else {
                    OS_Kernel_WakeTask(woken, OS_OK);
                }
                if (currentTCB == NULL || woken->priority > currentTCB->priority) {
                    need_switch = true;
                }
            }
        }
    }

    OS_EXIT_CRITICAL();
    if (need_switch) {
        OS_TRIGGER_PENDSV();
    }
}
#endif /* MAGENTA_FS_ENABLED */

#ifdef MAGENTA_HOST_TEST
#include <assert.h>

void OS_Time_AssertSleepListInvariantsHost(void) {
    /* 1. Walk sleep_list_head verifying doubly-linked pointers, ascending wake_tick & bounds */
    uint32_t list_cnt = 0U;
    const os_tcb_t *prev = NULL;
    for (const os_tcb_t *cur = sleep_list_head; cur != NULL; cur = cur->sleep_next) {
        assert(cur->sleep_prev == prev);
        assert(cur->in_sleep_list == 1U);
        assert(cur->state == OS_TASK_STATE_SLEEPING || cur->state == OS_TASK_STATE_BLOCKED);
        if (prev != NULL) {
            /* Sorted non-decreasing wake_tick (wrap-safe signed 64-bit difference) */
            assert((int64_t)(cur->wake_tick - prev->wake_tick) >= 0);
        }
        prev = cur;
        list_cnt++;
        assert(list_cnt <= 64U);
    }

    /* 2. Exact 1-to-1 bijection with every TCB's in_sleep_list flag */
    uint32_t flag_cnt = 0U;
    for (const os_tcb_t *t = OS_Kernel_GetTaskListHead(); t != NULL; t = t->all_next) {
        uint32_t hits = 0U;
        for (const os_tcb_t *cur = sleep_list_head; cur != NULL; cur = cur->sleep_next) {
            if (cur == t) {
                hits++;
            }
        }
        if (t->in_sleep_list) {
            assert(hits == 1U);
            flag_cnt++;
        } else {
            assert(hits == 0U);
            assert(t->sleep_prev == NULL && t->sleep_next == NULL);
        }
    }
    assert(flag_cnt == list_cnt);
}
#endif
