#include "pico/stdlib.h"
#include "magenta.h"
#include <stdio.h>

/*
 * MagentaRTOS Layer 2 Full User-Mode Verification Suite (TEST=L2)
 *
 * ZERO privileged application tasks (no OS_TaskCreatePrivileged!).
 * ZERO direct accesses to currentTCB or kernel RAM.
 * All 7 test tasks execute in Unprivileged Thread Mode (CONTROL = 3, MPU + PSPLIM active)
 * and interact strictly through SVC syscalls (ID 0..32) and opaque IPC handles:
 *
 *   Scenario 1: 3-Level Transitive Priority Inheritance (L=5 -> MidOwn=12 -> H=25)
 *               under an active CPU-bound Disturber (prio 18, busy-spinning t=250..650ms).
 *               Without transitive PI, TaskL (prio 5 or 12) would be starved by Disturb(18)
 *               until t>=650ms. With transitive PI (25 > 18), TaskL & TaskMidOwn preempt
 *               Disturb and TaskH acquires M2 in < 300ms (t ~ 325ms, well before t=650ms)!
 *   Scenario 2: Message Queue (os_fifo "demo_q") full/empty OS_ERR_TIMEOUT, strict FIFO
 *               ordering, plus below-SP negative test (OS_Syscall_ValidateBlockingOut).
 *   Scenario 3: Event Flags ("demo_evt") WAIT_ALL | CLEAR_ON_EXIT + timeout + auto-clear
 *               verification + below-SP negative test on OS_EventWaitRaw.
 */

#define BIT_PI_L_PASS     (1UL << 0)
#define BIT_PI_MID_PASS   (1UL << 1)
#define BIT_PI_H_PASS     (1UL << 2)
#define BIT_Q_PROD_PASS   (1UL << 3)
#define BIT_Q_CONS_PASS   (1UL << 4)
#define BIT_EVT_PASS      (1UL << 5)
#define BIT_ALL_DONE      (BIT_PI_L_PASS | BIT_PI_MID_PASS | BIT_PI_H_PASS | \
                           BIT_Q_PROD_PASS | BIT_Q_CONS_PASS | BIT_EVT_PASS)

#define EVT_DEMO_BIT0     (1UL << 0)
#define EVT_DEMO_BIT1     (1UL << 1)

static os_handle_t ipc_find_retry(const char *name) {
    for (int i = 0; i < 50; i++) {
        os_handle_t h = OS_IpcFind(name);
        if (h > 0) return h;
        OS_Delay(10U);
    }
    return OS_HANDLE_INVALID;
}

/* =========================================================================
 * Scenario 1: 3-Level Transitive Priority Inheritance under CPU-bound Disturber
 * ========================================================================= */

OS_TASK_STACK_DEFINE(TaskL, 512);
OS_TASK_TCB_DEFINE(TaskL);
void TaskL_Func(void) {
    os_handle_t m1   = ipc_find_retry("M1");
    os_handle_t done = ipc_find_retry("done_ev");
    os_task_info_t me;

    os_status_t st_lk = OS_MutexLock(m1, OS_WAIT_FOREVER);
    (void)OS_GetSelfInfo(&me);
    uint8_t p_init = me.priority;
    OS_SafePrintf("[L2-PI] TaskL acquired M1 (prio=%u/%u)\r\n",
                  (unsigned)me.priority, (unsigned)me.base_priority);

    /* Sleep 300ms: during this window MidOwn(12) takes M2 & blocks on M1 (t=100),
     * H(25) blocks on M2 (t=200), and Disturb(18) starts CPU busy-spin (t=250..650).
     * At t=300, TaskL MUST wake at inherited prio 25 > 18 and preempt Disturb! */
    OS_Delay(300U);

    /* Perform real CPU-bound critical section work (~20ms) competing against Disturb(18) */
    os_tick_t work_start = OS_GetTicks();
    while ((OS_GetTicks() - work_start) < 20ULL) {
        __asm volatile ("nop");
    }

    (void)OS_GetSelfInfo(&me);
    uint8_t p_boosted = me.priority;
    OS_SafePrintf("[L2-PI] TaskL preempted Disturb(18), releasing M1 at prio=%u (exp 25)\r\n",
                  (unsigned)p_boosted);

    os_status_t st_un = OS_MutexUnlock(m1);
    (void)OS_GetSelfInfo(&me);
    uint8_t p_after = me.priority;

    bool pass = (st_lk == OS_OK) && (st_un == OS_OK) &&
                (p_init == 5U) && (p_boosted == 25U) && (p_after == 5U);
    OS_SafePrintf("[L2-PI] TaskL result: %s (init=%u boost=%u after=%u)\r\n",
                  pass ? "PASS" : "FAIL",
                  (unsigned)p_init, (unsigned)p_boosted, (unsigned)p_after);
    if (pass && done > 0) {
        (void)OS_EventSet(done, BIT_PI_L_PASS);
    }
}

OS_TASK_STACK_DEFINE(TaskMidOwn, 512);
OS_TASK_TCB_DEFINE(TaskMidOwn);
void TaskMidOwn_Func(void) {
    os_handle_t m1   = ipc_find_retry("M1");
    os_handle_t m2   = ipc_find_retry("M2");
    os_handle_t done = ipc_find_retry("done_ev");
    os_task_info_t me;

    OS_Delay(100U);
    os_status_t st_m2 = OS_MutexLock(m2, OS_WAIT_FOREVER);
    OS_SafePrintf("[L2-PI] TaskMidOwn(12) acquired M2, blocking on M1...\r\n");

    /* Blocks on M1 (raises TaskL to 12); then H(25) blocks on M2 -> MidOwn & TaskL rise to 25! */
    os_status_t st_m1 = OS_MutexLock(m1, 2000U);
    (void)OS_GetSelfInfo(&me);
    uint8_t p_holding_m2 = me.priority;

    os_status_t u_m2 = OS_MutexUnlock(m2);
    (void)OS_GetSelfInfo(&me);
    uint8_t p_after_m2 = me.priority;

    os_status_t u_m1 = OS_MutexUnlock(m1);

    bool pass = (st_m2 == OS_OK) && (st_m1 == OS_OK) &&
                (u_m2 == OS_OK) && (u_m1 == OS_OK) &&
                (p_holding_m2 == 25U) && (p_after_m2 == 12U);
    OS_SafePrintf("[L2-PI] TaskMidOwn result: %s (holdM2=%u afterM2=%u)\r\n",
                  pass ? "PASS" : "FAIL",
                  (unsigned)p_holding_m2, (unsigned)p_after_m2);
    if (pass && done > 0) {
        (void)OS_EventSet(done, BIT_PI_MID_PASS);
    }
}

OS_TASK_STACK_DEFINE(TaskDisturb, 384);
OS_TASK_TCB_DEFINE(TaskDisturb);
void TaskDisturb_Func(void) {
    /* Active CPU-bound disturber at priority 18 from t=250ms to t=650ms (400ms spin).
     * Would starve TaskL(5) & TaskMidOwn(12) without transitive PI (25 > 18)! */
    OS_Delay(250U);
    os_tick_t spin_start = OS_GetTicks();
    while ((OS_GetTicks() - spin_start) < 400ULL) {
        __asm volatile ("nop");
    }
    OS_SafePrintf("[L2-PI] TaskDisturb(18) finished 400ms CPU spin at tick=%lu\r\n",
                  (unsigned long)OS_GetTicks());
}

OS_TASK_STACK_DEFINE(TaskH, 512);
OS_TASK_TCB_DEFINE(TaskH);
void TaskH_Func(void) {
    os_handle_t m2   = ipc_find_retry("M2");
    os_handle_t done = ipc_find_retry("done_ev");

    OS_Delay(200U);
    os_tick_t t_req = OS_GetTicks();
    OS_SafePrintf("[L2-PI] TaskH(25) requesting M2 at tick=%lu (triggers transitive PI)...\r\n",
                  (unsigned long)t_req);
    os_status_t lk = OS_MutexLock(m2, 2000U);
    os_tick_t t_got = OS_GetTicks();
    os_status_t un = (lk == OS_OK) ? OS_MutexUnlock(m2) : lk;

    /* Without transitive PI, Disturb(18) holds CPU until t~650ms (wait >= 450ms).
     * With transitive PI, TaskH must acquire M2 well before Disturb finishes (wait < 300ms)! */
    uint32_t wait_ms = (uint32_t)(t_got - t_req);
    bool pass = (lk == OS_OK) && (un == OS_OK) && (wait_ms < 300U);
    OS_SafePrintf("[L2-PI] TaskH result: %s (lk=%d un=%d wait=%lu ms, exp <300ms)\r\n",
                  pass ? "PASS" : "FAIL", (int)lk, (int)un, (unsigned long)wait_ms);
    if (pass && done > 0) {
        (void)OS_EventSet(done, BIT_PI_H_PASS);
    }
}

/* =========================================================================
 * Scenario 2: Message Queue (os_fifo "demo_q") + Timeout + Below-SP Check
 * ========================================================================= */

OS_TASK_STACK_DEFINE(TaskProd, 512);
OS_TASK_TCB_DEFINE(TaskProd);
void TaskProd_Func(void) {
    os_handle_t q    = ipc_find_retry("demo_q");
    os_handle_t ev   = ipc_find_retry("demo_evt");
    os_handle_t done = ipc_find_retry("done_ev");

    OS_Delay(800U); /* Run cleanly after Disturb(18) finishes at t~650ms */

    bool ok = true;
    for (uint32_t v = 0x101U; v <= 0x104U; v++) {
        if (OS_QueueSend(q, &v, OS_NO_WAIT) != OS_OK) ok = false;
    }
    /* Queue is full (cap=4): 5th send with 50ms timeout MUST fail with OS_ERR_TIMEOUT */
    uint32_t v5 = 0x105U;
    os_status_t r_tmo = OS_QueueSend(q, &v5, 50U);
    if (r_tmo != OS_ERR_TIMEOUT) ok = false;

    /* Blocking send of v5: will be atomically promoted when TaskCons pops 0x101 */
    os_status_t r_blk = OS_QueueSend(q, &v5, 1000U);
    if (r_blk != OS_OK) ok = false;

    OS_SafePrintf("[L2-Q]  TaskProd result: %s (full_tmo=%d blk_send=%d)\r\n",
                  ok ? "PASS" : "FAIL", (int)r_tmo, (int)r_blk);

    /* Trigger first Event Flag bit for Scenario 3 */
    OS_Delay(150U);
    if (ev > 0) (void)OS_EventSet(ev, EVT_DEMO_BIT0);

    if (ok && done > 0) {
        (void)OS_EventSet(done, BIT_Q_PROD_PASS);
    }
}

OS_TASK_STACK_DEFINE(TaskCons, 512);
OS_TASK_TCB_DEFINE(TaskCons);
void TaskCons_Func(void) {
    os_handle_t q    = ipc_find_retry("demo_q");
    os_handle_t ev   = ipc_find_retry("demo_evt");
    os_handle_t done = ipc_find_retry("done_ev");

    OS_Delay(950U); /* Let TaskProd fill queue and observe OS_ERR_TIMEOUT */

    bool ok = true;
    for (uint32_t expected = 0x101U; expected <= 0x105U; expected++) {
        uint32_t got = 0U;
        os_status_t r = OS_QueueRecv(q, &got, 500U);
        if (r != OS_OK || got != expected) ok = false;
    }

    /* Queue is now empty: Recv with 50ms timeout MUST return OS_ERR_TIMEOUT */
    uint32_t dummy = 0U;
    os_status_t r_empty = OS_QueueRecv(q, &dummy, 50U);
    if (r_empty != OS_ERR_TIMEOUT) ok = false;

    /* Negative security test: buffer strictly below current SP MUST return OS_ERR_PARAM */
    uintptr_t cur_sp = 0U;
    __asm volatile ("mov %0, sp" : "=r" (cur_sp));
    os_status_t r_badsp = OS_QueueRecv(q, (void *)(cur_sp - 48U), OS_NO_WAIT);
    if (r_badsp != OS_ERR_PARAM) ok = false;

    OS_SafePrintf("[L2-Q]  TaskCons result: %s (empty_tmo=%d bad_sp=%d)\r\n",
                  ok ? "PASS" : "FAIL", (int)r_empty, (int)r_badsp);

    /* Trigger second Event Flag bit for Scenario 3 */
    OS_Delay(200U);
    if (ev > 0) (void)OS_EventSet(ev, EVT_DEMO_BIT1);

    if (ok && done > 0) {
        (void)OS_EventSet(done, BIT_Q_CONS_PASS);
    }
}

/* =========================================================================
 * Scenario 3: Event Flags (WAIT_ALL | CLEAR_ON_EXIT + Timeout + Summary)
 * ========================================================================= */

OS_TASK_STACK_DEFINE(TaskEvt, 512);
OS_TASK_TCB_DEFINE(TaskEvt);
void TaskEvt_Func(void) {
    os_handle_t ev   = ipc_find_retry("demo_evt");
    os_handle_t done = ipc_find_retry("done_ev");

    OS_Delay(820U);

    /* 1. Timeout check before bits are set */
    uint32_t matched = 0U;
    os_status_t r_tmo = OS_EventWait(ev, EVT_DEMO_BIT0 | EVT_DEMO_BIT1,
                                     OS_EVENT_WAIT_ALL | OS_EVENT_CLEAR_ON_EXIT,
                                     &matched, 50U);

    /* 2. Negative security test: request struct below SP MUST return OS_ERR_PARAM */
    uintptr_t cur_sp = 0U;
    __asm volatile ("mov %0, sp" : "=r" (cur_sp));
    os_status_t r_badsp = OS_EventWaitRaw((os_event_wait_req_t *)(cur_sp - 64U));

    /* 3. Blocking WAIT_ALL | CLEAR_ON_EXIT waiting for both Prod and Cons */
    os_status_t r_wait = OS_EventWait(ev, EVT_DEMO_BIT0 | EVT_DEMO_BIT1,
                                      OS_EVENT_WAIT_ALL | OS_EVENT_CLEAR_ON_EXIT,
                                      &matched, 2000U);

    /* 4. Confirm bits were auto-cleared on exit */
    uint32_t after_bits = 0U;
    os_status_t r_clr = OS_EventWait(ev, EVT_DEMO_BIT0 | EVT_DEMO_BIT1,
                                     OS_EVENT_WAIT_ANY, &after_bits, OS_NO_WAIT);

    bool ok = (r_tmo == OS_ERR_TIMEOUT) &&
              (r_badsp == OS_ERR_PARAM) &&
              (r_wait == OS_OK) &&
              (matched == (EVT_DEMO_BIT0 | EVT_DEMO_BIT1)) &&
              (r_clr == OS_ERR_TIMEOUT);
    OS_SafePrintf("[L2-EV] TaskEvt result: %s (tmo=%d bad_sp=%d wait=%d bits=0x%lX clr=%d)\r\n",
                  ok ? "PASS" : "FAIL",
                  (int)r_tmo, (int)r_badsp, (int)r_wait, (unsigned long)matched, (int)r_clr);
    if (ok && done > 0) {
        (void)OS_EventSet(done, BIT_EVT_PASS);
    }

    /* Wait for all scenarios to finish and print final summary banner */
    uint32_t summary_bits = 0U;
    os_status_t r_all = OS_EventWait(done, BIT_ALL_DONE, OS_EVENT_WAIT_ALL, &summary_bits, 3000U);
    if (r_all == OS_OK && summary_bits == BIT_ALL_DONE) {
        OS_SafePrintf("\r\n[L2-SUMMARY] ALL 6 USER-MODE IPC SCENARIOS PASSED (0 PRIVILEGED APP TASKS)!\r\n");
    } else {
        OS_SafePrintf("\r\n[L2-SUMMARY] FAILED (r=%d bits=0x%02lX exp=0x%02lX)\r\n",
                      (int)r_all, (unsigned long)summary_bits, (unsigned long)BIT_ALL_DONE);
    }

    /* Keep alive quietly so USB CDC stays responsive for picotool */
    while (1) {
        OS_Delay(1000U);
    }
}

int main(void) {
    stdio_init_all();
    sleep_ms(2000);
    printf("\n--- MagentaRTOS Phase 2: TEST=L2 (100%% User Mode IPC & Transitive PI) ---\n");

    OS_Init();

    /* Boot-time kernel IPC objects (creator_id = OS_TASK_ID_KERNEL) */
    (void)OS_Kernel_MutexCreate("M1");
    (void)OS_Kernel_MutexCreate("M2");
    (void)OS_Kernel_QueueCreate("demo_q", sizeof(uint32_t), 4U);
    (void)OS_Kernel_EventCreate("demo_evt");
    (void)OS_Kernel_EventCreate("done_ev");

    /* ALL 7 application tasks run strictly in Unprivileged User Mode! */
    (void)OS_TASK_CREATE_STATIC(TaskL,       TaskL_Func,       512, 5);
    (void)OS_TASK_CREATE_STATIC(TaskMidOwn,  TaskMidOwn_Func,  512, 12);
    (void)OS_TASK_CREATE_STATIC(TaskDisturb, TaskDisturb_Func, 384, 18);
    (void)OS_TASK_CREATE_STATIC(TaskH,       TaskH_Func,       512, 25);
    (void)OS_TASK_CREATE_STATIC(TaskProd,    TaskProd_Func,    512, 10);
    (void)OS_TASK_CREATE_STATIC(TaskCons,    TaskCons_Func,    512, 9);
    (void)OS_TASK_CREATE_STATIC(TaskEvt,     TaskEvt_Func,     512, 11);

    OS_Start();
    return 0;
}
