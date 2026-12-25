/*
 * Host-side Unit Tests for MagentaRTOS Layer 2 IPC & Synchronization
 * Covers:
 *   1. Opaque Handle bit-packing, type check, generation bump (use-after-free), Named Registry, Destroy auth
 *   2. Doubly-linked sleep_list middle/tail removal + wait_ret_slot writeback + no stale re-wake
 *   3. Semaphores: OS_NO_WAIT, finite timeout, FOREVER, FromISR, Destroy + slot reuse, dynamic PI boost while blocked
 *   4. Recursive Mutexes: timeout, MutexDestroy busy/free, circular deadlock (OS_ERR_DEADLOCK),
 *      3-level Transitive Priority Inheritance (L <- Mid <- H) + timeout unwinding chain
 *   5. Message Queues (os_fifo): bounds check, FIFO order, direct handoff, full-block + atomic FIFO promotion on Recv,
 *      timeouts, Destroy waking both send+recv waiters + slot reuse, FromISR
 *   6. Event Flags: WAIT_ANY, WAIT_ALL, CLEAR_ON_EXIT, multi-waiter broadcast, timeout, Destroy + slot reuse, FromISR
 *   7. OS_Ipc_GetInfo enumeration across all 4 kernel pools
 */
#define _GNU_SOURCE
#include "magenta.h"
#include "host_ipc_open.h"
#ifdef MAGENTA_TEST_SYS_ARCH
#include "cyw43/rx_budget.h"
#include "tcp_isn.h"
#endif
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>

extern os_tcb_t *currentTCB;

/* --- Host Port Stubs --- */
static uint32_t g_pendsv_count = 0U;
static uint64_t g_fake_time_us = 0ULL;
static uint8_t  g_fake_flash[1024];
__attribute__((aligned(32))) static uint8_t g_fake_user_domains[256];

void os_host_trigger_pendsv(void) { g_pendsv_count++; }
uint32_t os_host_get_time_us32(void) { return (uint32_t)g_fake_time_us; }
uint64_t os_host_get_time_us64(void) { return g_fake_time_us; }
uintptr_t OS_Port_FlashStart(void) { return (uintptr_t)g_fake_flash; }
uintptr_t OS_Port_FlashEnd(void) { return (uintptr_t)(g_fake_flash + sizeof(g_fake_flash)); }
uintptr_t OS_Port_UserDomainsStart(void) { return (uintptr_t)g_fake_user_domains; }
uintptr_t OS_Port_UserDomainsEnd(void) { return (uintptr_t)(g_fake_user_domains + sizeof(g_fake_user_domains)); }
uint32_t OS_Port_GetFpuScrubCount(void) { return 0U; }

os_stack_t *OS_Port_StackInit(void (*task_func)(void), uintptr_t arg, os_stack_t *stack_top) {
    (void)task_func;
    (void)arg;
    return stack_top - 18;
}
void OS_Port_InitTick(uint32_t tick_ms) { (void)tick_ms; }
uint32_t OS_Port_ConfigureCoprocessors(void) { return 0U; }
void OS_Port_EnableFaultHandlers(void) {}
void OS_Port_Reboot(void) {}
void OS_Port_FaultRecordBootCheck(void) {}
bool OS_Port_GetLastFault(os_fault_record_t *out_record) { (void)out_record; return false; }
bool OS_Port_GetFaultRing(uint32_t index, os_fault_record_t *out_record) {
    (void)index; (void)out_record; return false;
}
void OS_Port_ResetContainGuard(void) {}

static void dummy(void) {}

static void assert_ready_invariants(void) {
    uint32_t bmp = OS_Kernel_GetReadyBitmap();
    assert((bmp & 1U) != 0U);
    for (os_priority_t p = 0; p < OS_MAX_PRIORITIES; p++) {
        os_tcb_t *head = OS_Kernel_GetReadyHead(p);
        assert((((bmp & (1UL << p)) != 0U)) == (head != NULL));
        if (head != NULL) {
            os_tcb_t *it = head;
            uint32_t n = 0U;
            do {
                assert(it->priority == p);
                assert(it->state == OS_TASK_STATE_READY || it->state == OS_TASK_STATE_RUNNING);
                assert(it->ready_next->ready_prev == it);
                it = it->ready_next;
                assert(++n <= 64U);
            } while (it != head);
        }
    }
}

static void test_handles_registry_and_permissions(void) {
    OS_Init();
    __attribute__((aligned(32))) static os_stack_t s1[128], s2[128], sAdm[128];
    __attribute__((aligned(8)))  static os_tcb_t t1, t2, tAdm;

    assert(OS_TaskCreate(&t1, "T1", dummy, s1, sizeof(s1), 10) == OS_OK);
    assert(OS_TaskCreate(&t2, "T2", dummy, s2, sizeof(s2), 10) == OS_OK);
    assert(OS_TaskCreateWithFlags(&tAdm, "Adm", dummy, sAdm, sizeof(sAdm), 10, OS_TASK_FLAG_SYS_ADMIN) == OS_OK);

    /* Boot-created kernel object (currentTCB == NULL -> creator_id = OS_TASK_ID_KERNEL) */
    os_handle_t ksem = OS_Kernel_SemCreate("ksem", 0U, 4U);
    assert(ksem > 0);
    assert(os_handle_type(ksem) == OS_OBJ_SEM);
    assert(OS_Internal_IpcFind("ksem") == ksem);
    /* Duplicate name across different object types must be rejected */
    assert(OS_Internal_MutexCreate("ksem") == (os_handle_t)OS_ERR_EXISTS);
    assert(OS_Internal_QueueCreate("ksem", 4U, 4U) == (os_handle_t)OS_ERR_EXISTS);
    assert(OS_Internal_EventCreate("ksem") == (os_handle_t)OS_ERR_EXISTS);

    /* Normal user T1 cannot destroy kernel-created object, nor another user's object */
    currentTCB = &t1; t1.state = OS_TASK_STATE_RUNNING;
    assert(OS_Internal_SemDestroy(ksem) == OS_ERR_PERM);

    os_handle_t u1_sem = OS_Internal_SemCreate("u1_sem", 1U, 2U);
    assert(u1_sem > 0);

    /* Wrong type handle rejected */
    assert(OS_Internal_MutexLock(u1_sem, OS_NO_WAIT, NULL) == OS_ERR_INVALID_HANDLE);
    assert(OS_Internal_EventSet(u1_sem, 1U) == OS_ERR_INVALID_HANDLE);
    assert(OS_Internal_QueueDestroy(u1_sem) == OS_ERR_INVALID_HANDLE);

    /* T2 cannot destroy T1's object */
    currentTCB = &t2; t2.state = OS_TASK_STATE_RUNNING;
    assert(OS_Internal_SemDestroy(u1_sem) == OS_ERR_PERM);

    /* Unprivileged SYS_ADMIN cannot destroy boot-created kernel object, but CAN destroy other users' objects */
    currentTCB = &tAdm; tAdm.state = OS_TASK_STATE_RUNNING;
    assert(OS_Internal_SemDestroy(ksem) == OS_ERR_PERM);
    assert(OS_Internal_SemDestroy(u1_sem) == OS_OK);

    /* Kernel / Privileged context CAN destroy boot-created kernel object */
    currentTCB = NULL;
    assert(OS_Internal_SemDestroy(ksem) == OS_OK);
    assert(OS_Internal_IpcFind("ksem") == (os_handle_t)OS_ERR_NOT_FOUND);

    currentTCB = &t1; t1.state = OS_TASK_STATE_RUNNING;

    /* Re-creating reuses slot with incremented generation -> old handle MUST fail (use-after-free) */
    os_handle_t u1_sem2 = OS_Internal_SemCreate("u1_sem", 0U, 2U);
    assert(u1_sem2 > 0);
    assert(u1_sem2 != u1_sem);
    assert(os_handle_gen(u1_sem2) != os_handle_gen(u1_sem));
    assert(OS_Internal_SemPost(u1_sem) == OS_ERR_INVALID_HANDLE);
    assert(OS_Internal_SemPost(u1_sem2) == OS_OK);

    /* Exact max name length (15 chars + NUL) succeeds, rejects duplicate, and is findable */
    const char *name15 = "exactly_15chars";
    const char *name16 = "too_long_16chars";
    os_handle_t s15 = OS_Internal_SemCreate(name15, 0U, 1U);
    assert(s15 > 0);
    assert(OS_Internal_IpcFind(name15) == s15);
    assert(OS_Internal_SemCreate(name15, 0U, 1U) == (os_handle_t)OS_ERR_EXISTS);
    assert(OS_Internal_SemDestroy(s15) == OS_OK);

    /* 16-char (or longer) names must be rejected with OS_ERR_PARAM across all 4 Create + IpcFind */
    assert(OS_Internal_SemCreate(name16, 0U, 1U) == (os_handle_t)OS_ERR_PARAM);
    assert(OS_Internal_MutexCreate(name16) == (os_handle_t)OS_ERR_PARAM);
    assert(OS_Internal_QueueCreate(name16, 4U, 4U) == (os_handle_t)OS_ERR_PARAM);
    assert(OS_Internal_EventCreate(name16) == (os_handle_t)OS_ERR_PARAM);
    assert(OS_Internal_IpcFind(name16) == (os_handle_t)OS_ERR_PARAM);

    printf("[PASS] test_handles_registry_and_permissions\n");
}

static void test_sleep_list_middle_removal_and_ret_slot(void) {
    OS_Init();
    __attribute__((aligned(32))) static os_stack_t s1[128], s2[128], s3[128];
    __attribute__((aligned(8)))  static os_tcb_t t1, t2, t3;

    assert(OS_TaskCreate(&t1, "S1", dummy, s1, sizeof(s1), 10) == OS_OK);
    assert(OS_TaskCreate(&t2, "S2", dummy, s2, sizeof(s2), 11) == OS_OK);
    assert(OS_TaskCreate(&t3, "S3", dummy, s3, sizeof(s3), 12) == OS_OK);

    os_handle_t sem = OS_Kernel_SemCreate("mid_sem", 0U, 4U);
    host_open_named_all();
    uint32_t ret1 = 0xDEADBEEFUL, ret2 = 0xDEADBEEFUL, ret3 = 0xDEADBEEFUL;

    /* Put 3 tasks in sleep_list at ticks 10, 20, 30 */
    currentTCB = &t1; t1.state = OS_TASK_STATE_RUNNING;
    assert(OS_Internal_SemWait(sem, 10U, &ret1) == OS_INTERNAL_BLOCKED);
    currentTCB = &t2; t2.state = OS_TASK_STATE_RUNNING;
    assert(OS_Internal_SemWait(sem, 20U, &ret2) == OS_INTERNAL_BLOCKED);
    currentTCB = &t3; t3.state = OS_TASK_STATE_RUNNING;
    assert(OS_Internal_SemWait(sem, 30U, &ret3) == OS_INTERNAL_BLOCKED);
    assert(t1.in_sleep_list && t2.in_sleep_list && t3.in_sleep_list);

    /* Post once -> t3 (highest prio 12, TAIL of sleep_list) wakes with OS_OK */
    currentTCB = OS_Kernel_GetIdleTCB();
    assert(OS_Internal_SemPost(sem) == OS_OK);
    assert(!t3.in_sleep_list && t3.state == OS_TASK_STATE_READY);
    assert(ret3 == (uint32_t)OS_OK && t3.wait_ret_slot == NULL);

    /* Post again -> t2 (prio 11, MIDDLE of original sleep_list) wakes with OS_OK */
    assert(OS_Internal_SemPost(sem) == OS_OK);
    assert(!t2.in_sleep_list && t2.state == OS_TASK_STATE_READY);
    assert(ret2 == (uint32_t)OS_OK && t2.wait_ret_slot == NULL);

    /* Advance 10 ticks -> only t1 times out with OS_ERR_TIMEOUT */
    for (int i = 0; i < 10; i++) (void)OS_Time_Update();
    assert(!t1.in_sleep_list && t1.state == OS_TASK_STATE_READY);
    assert((os_status_t)ret1 == OS_ERR_TIMEOUT && t1.wait_ret_slot == NULL);

    /* Advance past old wake ticks 20 and 30 -> t2 & t3 must NOT be touched again! */
    t2.wait_result = OS_OK;
    t3.wait_result = OS_OK;
    for (int i = 0; i < 25; i++) (void)OS_Time_Update();
    assert(t2.wait_result == OS_OK && t3.wait_result == OS_OK);
    assert_ready_invariants();

    printf("[PASS] test_sleep_list_middle_removal_and_ret_slot\n");
}

static void test_sem_timeout_destroy_and_dynamic_pi_wake(void) {
    OS_Init();
    __attribute__((aligned(32))) static os_stack_t sA[128], sB[128], sH[128];
    __attribute__((aligned(8)))  static os_tcb_t tA, tB, tH;

    assert(OS_TaskCreate(&tA, "A", dummy, sA, sizeof(sA), 6) == OS_OK);
    assert(OS_TaskCreate(&tB, "B", dummy, sB, sizeof(sB), 10) == OS_OK);
    assert(OS_TaskCreate(&tH, "H", dummy, sH, sizeof(sH), 25) == OS_OK);

    os_handle_t sem = OS_Kernel_SemCreate("sem_dyn", 0U, 2U);
    os_handle_t mtx = OS_Kernel_MutexCreate("mtx_dyn");
    host_open_named_all();

    /* OS_NO_WAIT on empty sem returns OS_ERR_TIMEOUT */
    currentTCB = &tA; tA.state = OS_TASK_STATE_RUNNING;
    assert(OS_Internal_SemWait(sem, OS_NO_WAIT, NULL) == OS_ERR_TIMEOUT);

    /* A acquires mtx, then blocks on sem; B (prio 10) also blocks on sem */
    assert(OS_Internal_MutexLock(mtx, OS_WAIT_FOREVER, NULL) == OS_OK);
    assert(OS_Internal_SemWait(sem, OS_WAIT_FOREVER, NULL) == OS_INTERNAL_BLOCKED);
    currentTCB = &tB; tB.state = OS_TASK_STATE_RUNNING;
    assert(OS_Internal_SemWait(sem, OS_WAIT_FOREVER, NULL) == OS_INTERNAL_BLOCKED);

    /* H (prio 25) blocks on mtx -> boosts A (blocked on sem!) from 6 to 25 */
    currentTCB = &tH; tH.state = OS_TASK_STATE_RUNNING;
    assert(OS_Internal_MutexLock(mtx, OS_WAIT_FOREVER, NULL) == OS_INTERNAL_BLOCKED);
    assert(tA.priority == 25U);

    /* Post sem from ISR -> A (dynamic prio 25 > B prio 10) MUST wake first! */
    assert(OS_SemPostFromISR(sem) == OS_OK);
    assert(tA.state == OS_TASK_STATE_READY && tB.state == OS_TASK_STATE_BLOCKED);

    /* Destroy sem while B is blocked (also add a finite-timeout waiter) + reuse slot */
    currentTCB = &tA; tA.state = OS_TASK_STATE_RUNNING;
    assert(OS_Internal_SemWait(sem, 5U, NULL) == OS_INTERNAL_BLOCKED);
    currentTCB = NULL;
    assert(OS_Internal_SemDestroy(sem) == OS_OK);
    assert(tB.state == OS_TASK_STATE_READY && tB.wait_result == OS_ERR_DESTROYED);
    assert(tA.state == OS_TASK_STATE_READY && tA.wait_result == OS_ERR_DESTROYED);
    assert(!tA.in_sleep_list);

    /* Reuse slot immediately before tick 5 expires -> new sem must not be disturbed */
    os_handle_t sem2 = OS_Kernel_SemCreate("sem_dyn", 0U, 2U);
    host_open_named_all();
    assert(sem2 > 0 && sem2 != sem);
    for (int i = 0; i < 10; i++) (void)OS_Time_Update();
    assert_ready_invariants();

    printf("[PASS] test_sem_timeout_destroy_and_dynamic_pi_wake\n");
}

static void test_transitive_pi_deadlock_and_timeout_unwind(void) {
    OS_Init();
    __attribute__((aligned(32))) static os_stack_t sL[128], sMid[128], sH[128], sD[128];
    __attribute__((aligned(8)))  static os_tcb_t tL, tMid, tH, tD;

    assert(OS_TaskCreate(&tL,   "Low",     dummy, sL,   sizeof(sL),   5) == OS_OK);
    assert(OS_TaskCreate(&tMid, "MidOwn",  dummy, sMid, sizeof(sMid), 12) == OS_OK);
    assert(OS_TaskCreate(&tD,   "Disturb", dummy, sD,   sizeof(sD),   18) == OS_OK);
    assert(OS_TaskCreate(&tH,   "High",    dummy, sH,   sizeof(sH),   25) == OS_OK);

    os_handle_t m1 = OS_Kernel_MutexCreate("M1");
    os_handle_t m2 = OS_Kernel_MutexCreate("M2");
    host_open_named_all();

    /* L takes M1 (recursive x2), Mid takes M2 */
    currentTCB = &tL; tL.state = OS_TASK_STATE_RUNNING;
    assert(OS_Internal_MutexLock(m1, OS_WAIT_FOREVER, NULL) == OS_OK);
    assert(OS_Internal_MutexLock(m1, OS_WAIT_FOREVER, NULL) == OS_OK);
    /* Non-creator cannot destroy kernel-owned mutex -> OS_ERR_PERM;
     * kernel/creator trying to destroy a busy mutex -> OS_ERR_RESOURCE_BUSY */
    assert(OS_Internal_MutexDestroy(m1) == OS_ERR_PERM);
    currentTCB = NULL;
    assert(OS_Internal_MutexDestroy(m1) == OS_ERR_RESOURCE_BUSY);
    currentTCB = &tL;

    currentTCB = &tMid; tMid.state = OS_TASK_STATE_RUNNING;
    assert(OS_Internal_MutexLock(m2, OS_WAIT_FOREVER, NULL) == OS_OK);

    /* Mid blocks on M1 -> L rises from 5 to 12 */
    assert(OS_Internal_MutexLock(m1, OS_WAIT_FOREVER, NULL) == OS_INTERNAL_BLOCKED);
    assert(tL.priority == 12U);

    /* Circular deadlock check: if L now tries to lock M2 (owned by Mid blocked on M1), must return OS_ERR_DEADLOCK! */
    currentTCB = &tL; tL.state = OS_TASK_STATE_RUNNING;
    assert(OS_Internal_MutexLock(m2, OS_WAIT_FOREVER, NULL) == OS_ERR_DEADLOCK);
    assert(tL.state == OS_TASK_STATE_RUNNING);

    /* H (prio 25) blocks on M2 with finite timeout 4 -> TRANSITIVE PI: Mid -> 25 AND L -> 25! */
    currentTCB = &tH; tH.state = OS_TASK_STATE_RUNNING;
    uint32_t retH = 0U;
    assert(OS_Internal_MutexLock(m2, 4U, &retH) == OS_INTERNAL_BLOCKED);
    assert(tMid.priority == 25U);
    assert(tL.priority == 25U);
    assert_ready_invariants();

    /* Scheduler must pick L (25) over Disturb (18)! */
    OS_Scheduler();
    assert(currentTCB == &tL);

    /* Timeout H after 4 ticks -> BOTH Mid (back to 12) and L (back to 12, since Mid still waits on M1) unwind! */
    for (int i = 0; i < 4; i++) (void)OS_Time_Update();
    assert(tH.state == OS_TASK_STATE_READY && (os_status_t)retH == OS_ERR_TIMEOUT);
    assert(tMid.priority == 12U);
    assert(tL.priority == 12U);
    assert_ready_invariants();

    /* Now H locks M2 again with FOREVER -> Mid -> 25, L -> 25 */
    currentTCB = &tH; tH.state = OS_TASK_STATE_RUNNING;
    assert(OS_Internal_MutexLock(m2, OS_WAIT_FOREVER, NULL) == OS_INTERNAL_BLOCKED);
    assert(tMid.priority == 25U && tL.priority == 25U);

    /* L unlocks M1 twice (recursive) -> L returns to 5, Mid gets M1 at prio 25 */
    currentTCB = &tL; tL.state = OS_TASK_STATE_RUNNING;
    assert(OS_Internal_MutexUnlock(m1) == OS_OK); /* lock_count 2 -> 1 */
    assert(tL.priority == 25U);
    assert(OS_Internal_MutexUnlock(m1) == OS_OK); /* lock_count 1 -> 0, handoff to Mid */
    assert(tL.priority == 5U);
    assert(tMid.state == OS_TASK_STATE_READY && tMid.priority == 25U);

    /* Mid unlocks M2 (handoff to H) and M1 -> Mid returns to base 12 */
    currentTCB = &tMid; tMid.state = OS_TASK_STATE_RUNNING;
    assert(OS_Internal_MutexUnlock(m2) == OS_OK);
    assert(tMid.priority == 12U);
    assert(tH.state == OS_TASK_STATE_READY && tH.wait_result == OS_OK);
    assert(OS_Internal_MutexUnlock(m1) == OS_OK);

    /* H unlocks M2 -> now both M1 and M2 can be destroyed cleanly */
    currentTCB = &tH; tH.state = OS_TASK_STATE_RUNNING;
    assert(OS_Internal_MutexUnlock(m2) == OS_OK);
    currentTCB = NULL;
    assert(OS_Internal_MutexDestroy(m1) == OS_OK);
    assert(OS_Internal_MutexDestroy(m2) == OS_OK);
    assert_ready_invariants();

    printf("[PASS] test_transitive_pi_deadlock_and_timeout_unwind\n");
}

static void test_message_queues_fifo_handoff_timeout_destroy(void) {
    OS_Init();
    __attribute__((aligned(32))) static os_stack_t sP1[128], sP2[128], sC[128];
    __attribute__((aligned(8)))  static os_tcb_t tP1, tP2, tC;

    assert(OS_TaskCreate(&tP1, "P1", dummy, sP1, sizeof(sP1), 10) == OS_OK);
    assert(OS_TaskCreate(&tP2, "P2", dummy, sP2, sizeof(sP2), 15) == OS_OK);
    assert(OS_TaskCreate(&tC,  "C",  dummy, sC,  sizeof(sC),  12) == OS_OK);

    /* Bounds & overflow validation */
    assert(OS_Kernel_QueueCreate("bad0", 0U, 4U) == (os_handle_t)OS_ERR_PARAM);
    assert(OS_Kernel_QueueCreate("bad1", 4U, 0U) == (os_handle_t)OS_ERR_PARAM);
    assert(OS_Kernel_QueueCreate("bad2", 513U, 1U) == (os_handle_t)OS_ERR_PARAM);
    assert(OS_Kernel_QueueCreate("bad3", 64U, 9U) == (os_handle_t)OS_ERR_PARAM); /* 576 > 512 */

    os_handle_t q = OS_Kernel_QueueCreate("q_test", sizeof(uint32_t), 2U);
    host_open_named_all();
    assert(q > 0);

    /* Empty queue recv with OS_NO_WAIT -> OS_ERR_TIMEOUT */
    uint32_t rx = 0U;
    currentTCB = &tC; tC.state = OS_TASK_STATE_RUNNING;
    assert(OS_Internal_QueueRecv(q, &rx, OS_NO_WAIT, NULL) == OS_ERR_TIMEOUT);

    /* Direct handoff: C blocks on empty queue, P1 sends -> C receives directly */
    uint32_t retC = 0U;
    assert(OS_Internal_QueueRecv(q, &rx, 10U, &retC) == OS_INTERNAL_BLOCKED);
    uint32_t v1 = 0x11111111UL;
    currentTCB = &tP1; tP1.state = OS_TASK_STATE_RUNNING;
    assert(OS_Internal_QueueSend(q, &v1, OS_NO_WAIT, NULL) == OS_OK);
    assert(tC.state == OS_TASK_STATE_READY && retC == (uint32_t)OS_OK && rx == v1);
    assert(!tC.in_sleep_list);

    /* Fill capacity=2 (via normal send + FromISR) */
    uint32_t v2 = 0x22222222UL, v3 = 0x33333333UL, v4 = 0x44444444UL, v5 = 0x55555555UL;
    assert(OS_Internal_QueueSend(q, &v2, OS_NO_WAIT, NULL) == OS_OK);
    assert(OS_QueueSendFromISR(q, &v3) == OS_OK);
    assert(OS_Internal_QueueSend(q, &v4, OS_NO_WAIT, NULL) == OS_ERR_TIMEOUT);

    uint32_t cnt = 0U, spc = 0U;
    assert(OS_Internal_QueueGetStats(q, &cnt, &spc) == OS_OK && cnt == 2U && spc == 0U);

    /* P1 (prio 10) and P2 (prio 15) both block sending on full queue */
    assert(OS_Internal_QueueSend(q, &v4, 5U, NULL) == OS_INTERNAL_BLOCKED);
    currentTCB = &tP2; tP2.state = OS_TASK_STATE_RUNNING;
    assert(OS_Internal_QueueSend(q, &v5, OS_WAIT_FOREVER, NULL) == OS_INTERNAL_BLOCKED);

    /* C receives v2 -> P2 (higher prio 15!) is atomically promoted into ring tail; ring now holds [v3, v5] */
    currentTCB = &tC; tC.state = OS_TASK_STATE_RUNNING;
    assert(OS_Internal_QueueRecv(q, &rx, OS_NO_WAIT, NULL) == OS_OK && rx == v2);
    assert(tP2.state == OS_TASK_STATE_READY && tP2.wait_result == OS_OK);
    assert(tP1.state == OS_TASK_STATE_BLOCKED);

    /* Next two receives must return v3 then v5 (strict FIFO!), and first one promotes P1's v4 */
    assert(OS_Internal_QueueRecv(q, &rx, OS_NO_WAIT, NULL) == OS_OK && rx == v3);
    assert(tP1.state == OS_TASK_STATE_READY && tP1.wait_result == OS_OK);
    assert(OS_Internal_QueueRecv(q, &rx, OS_NO_WAIT, NULL) == OS_OK && rx == v5);
    assert(OS_Internal_QueueRecv(q, &rx, OS_NO_WAIT, NULL) == OS_OK && rx == v4);

    /* QueueDestroy with blocked receiver AND blocked sender + slot reuse */
    assert(OS_Internal_QueueRecv(q, &rx, 6U, NULL) == OS_INTERNAL_BLOCKED);
    currentTCB = NULL;
    assert(OS_Internal_QueueDestroy(q) == OS_OK);
    assert(tC.state == OS_TASK_STATE_READY && tC.wait_result == OS_ERR_DESTROYED);
    assert(!tC.in_sleep_list);

    /* Reuse slot with a full queue and destroy with blocked sender */
    os_handle_t q2 = OS_Kernel_QueueCreate("q_test", sizeof(uint32_t), 1U);
    host_open_named_all();
    assert(q2 > 0 && q2 != q);
    assert(OS_Internal_QueueSend(q2, &v1, OS_NO_WAIT, NULL) == OS_OK);
    currentTCB = &tP1; tP1.state = OS_TASK_STATE_RUNNING;
    assert(OS_Internal_QueueSend(q2, &v2, 6U, NULL) == OS_INTERNAL_BLOCKED);
    currentTCB = NULL;
    assert(OS_Internal_QueueDestroy(q2) == OS_OK);
    assert(tP1.state == OS_TASK_STATE_READY && tP1.wait_result == OS_ERR_DESTROYED);
    for (int i = 0; i < 10; i++) (void)OS_Time_Update();
    assert_ready_invariants();

    printf("[PASS] test_message_queues_fifo_handoff_timeout_destroy\n");
}

static void test_event_flags_broadcast_clear_timeout_destroy(void) {
    OS_Init();
    __attribute__((aligned(32))) static os_stack_t s1[128], s2[128], s3[128];
    __attribute__((aligned(8)))  static os_tcb_t t1, t2, t3;

    assert(OS_TaskCreate(&t1, "E1", dummy, s1, sizeof(s1), 10) == OS_OK);
    assert(OS_TaskCreate(&t2, "E2", dummy, s2, sizeof(s2), 12) == OS_OK);
    assert(OS_TaskCreate(&t3, "E3", dummy, s3, sizeof(s3), 14) == OS_OK);

    os_handle_t ev = OS_Kernel_EventCreate("evt_test");
    host_open_named_all();
    assert(ev > 0);

    uint32_t out1 = 0U, out2 = 0U, out3 = 0U;
    /* mask == 0 -> OS_ERR_PARAM */
    currentTCB = &t1; t1.state = OS_TASK_STATE_RUNNING;
    assert(OS_Internal_EventWait(ev, 0U, OS_EVENT_WAIT_ANY, &out1, OS_NO_WAIT, NULL) == OS_ERR_PARAM);
    assert(OS_Internal_EventWait(ev, 0x3U, OS_EVENT_WAIT_ANY, &out1, OS_NO_WAIT, NULL) == OS_ERR_TIMEOUT);

    /* E1 waits ANY(0x3), E2 waits ALL(0x3)|CLEAR, E3 waits ALL(0x7) with timeout 3 */
    assert(OS_Internal_EventWait(ev, 0x3U, OS_EVENT_WAIT_ANY, &out1, OS_WAIT_FOREVER, NULL) == OS_INTERNAL_BLOCKED);
    currentTCB = &t2; t2.state = OS_TASK_STATE_RUNNING;
    assert(OS_Internal_EventWait(ev, 0x3U, OS_EVENT_WAIT_ALL | OS_EVENT_CLEAR_ON_EXIT, &out2, OS_WAIT_FOREVER, NULL) == OS_INTERNAL_BLOCKED);
    currentTCB = &t3; t3.state = OS_TASK_STATE_RUNNING;
    assert(OS_Internal_EventWait(ev, 0x7U, OS_EVENT_WAIT_ALL, &out3, 3U, NULL) == OS_INTERNAL_BLOCKED);

    /* Set bit 0 via FromISR -> E1 wakes (WAIT_ANY), E2 & E3 remain blocked */
    assert(OS_EventSetFromISR(ev, 0x1U) == OS_OK);
    assert(t1.state == OS_TASK_STATE_READY && out1 == 0x1U);
    assert(t2.state == OS_TASK_STATE_BLOCKED && t3.state == OS_TASK_STATE_BLOCKED);

    /* Set bit 1 -> E2 wakes (WAIT_ALL 0x3) and CLEAR_ON_EXIT clears bits 0x3! */
    assert(OS_Internal_EventSet(ev, 0x2U) == OS_OK);
    assert(t2.state == OS_TASK_STATE_READY && out2 == 0x3U);
    /* Verify bits were cleared: immediate WAIT_ANY on 0x3 must timeout */
    currentTCB = &t1; t1.state = OS_TASK_STATE_RUNNING;
    assert(OS_Internal_EventWait(ev, 0x3U, OS_EVENT_WAIT_ANY, &out1, OS_NO_WAIT, NULL) == OS_ERR_TIMEOUT);

    /* Advance 3 ticks -> E3 times out */
    for (int i = 0; i < 3; i++) (void)OS_Time_Update();
    assert(t3.state == OS_TASK_STATE_READY && t3.wait_result == OS_ERR_TIMEOUT);

    /* Multi-waiter broadcast: both E1 & E2 wait ANY(0x8), single Set(0x8) wakes both */
    currentTCB = &t1; t1.state = OS_TASK_STATE_RUNNING;
    assert(OS_Internal_EventWait(ev, 0x8U, OS_EVENT_WAIT_ANY, &out1, OS_WAIT_FOREVER, NULL) == OS_INTERNAL_BLOCKED);
    currentTCB = &t2; t2.state = OS_TASK_STATE_RUNNING;
    assert(OS_Internal_EventWait(ev, 0x8U, OS_EVENT_WAIT_ANY | OS_EVENT_CLEAR_ON_EXIT, &out2, OS_WAIT_FOREVER, NULL) == OS_INTERNAL_BLOCKED);
    assert(OS_Internal_EventSet(ev, 0x8U) == OS_OK);
    assert(t1.state == OS_TASK_STATE_READY && out1 == 0x8U);
    assert(t2.state == OS_TASK_STATE_READY && out2 == 0x8U);

    /* EventDestroy wakes blocked waiter + slot reuse */
    currentTCB = &t1; t1.state = OS_TASK_STATE_RUNNING;
    assert(OS_Internal_EventWait(ev, 0x1U, OS_EVENT_WAIT_ANY, &out1, 5U, NULL) == OS_INTERNAL_BLOCKED);
    currentTCB = NULL;
    assert(OS_Internal_EventDestroy(ev) == OS_OK);
    assert(t1.state == OS_TASK_STATE_READY && t1.wait_result == OS_ERR_DESTROYED);
    assert(!t1.in_sleep_list);
    os_handle_t ev2 = OS_Kernel_EventCreate("evt_test");
    host_open_named_all();
    assert(ev2 > 0 && ev2 != ev);
    for (int i = 0; i < 8; i++) (void)OS_Time_Update();

    /* Verify OS_Ipc_GetInfo enumerates across all 4 pools */
    os_handle_t s = OS_Kernel_SemCreate("isem", 2U, 5U);
    os_handle_t m = OS_Kernel_MutexCreate("imtx");
    os_handle_t q = OS_Kernel_QueueCreate("ique", 4U, 4U);
    assert(s > 0 && m > 0 && q > 0);
    os_ipc_info_t info;
    uint32_t seen_types = 0U;
    for (uint32_t i = 0U; i < 32U; i++) {
        if (OS_Ipc_GetInfo(i, &info) != OS_OK) break;
        seen_types |= (1UL << info.type);
    }
    assert((seen_types & (1UL << OS_OBJ_SEM)) != 0U);
    assert((seen_types & (1UL << OS_OBJ_MUTEX)) != 0U);
    assert((seen_types & (1UL << OS_OBJ_QUEUE)) != 0U);
    assert((seen_types & (1UL << OS_OBJ_EVENT)) != 0U);
    assert_ready_invariants();

    printf("[PASS] test_event_flags_broadcast_clear_timeout_destroy\n");
}

static void test_pendsv_preemption_semantics(void) {
    OS_Init();
    __attribute__((aligned(32))) static os_stack_t sA[128], sB[128], sL[128], sH[128];
    __attribute__((aligned(8)))  static os_tcb_t tA, tB, tL, tH;

    assert(OS_TaskCreate(&tL, "Low",   dummy, sL, sizeof(sL), 5)  == OS_OK);
    assert(OS_TaskCreate(&tA, "PeerA", dummy, sA, sizeof(sA), 10) == OS_OK);
    assert(OS_TaskCreate(&tB, "PeerB", dummy, sB, sizeof(sB), 10) == OS_OK);
    assert(OS_TaskCreate(&tH, "High",  dummy, sH, sizeof(sH), 20) == OS_OK);

    os_handle_t m   = OS_Kernel_MutexCreate("p_mtx");
    os_handle_t sem = OS_Kernel_SemCreate("p_sem", 0U, 2U);
    os_handle_t q   = OS_Kernel_QueueCreate("p_q", sizeof(uint32_t), 2U);
    os_handle_t ev  = OS_Kernel_EventCreate("p_ev");
    host_open_named_all();

    /* Block High on sem so only Low(5), PeerA(10), PeerB(10) are ready */
    currentTCB = &tH; tH.state = OS_TASK_STATE_RUNNING;
    assert(OS_Internal_SemWait(sem, OS_WAIT_FOREVER, NULL) == OS_INTERNAL_BLOCKED);

    /* 1. Uncontended MutexUnlock with equal-priority peer ready must NOT trigger PendSV (delta == 0) */
    currentTCB = &tA; tA.state = OS_TASK_STATE_RUNNING;
    assert(OS_Internal_MutexLock(m, OS_NO_WAIT, NULL) == OS_OK);
    uint32_t before = g_pendsv_count;
    assert(OS_Internal_MutexUnlock(m) == OS_OK);
    assert(g_pendsv_count == before);

    /* 2. Waking a lower-or-equal priority task via SemPost/EventSet/QueueSend must NOT trigger PendSV */
    currentTCB = &tL; tL.state = OS_TASK_STATE_RUNNING;
    assert(OS_Internal_EventWait(ev, 0x1U, OS_EVENT_WAIT_ANY, NULL, OS_WAIT_FOREVER, NULL) == OS_INTERNAL_BLOCKED);
    currentTCB = &tB; tB.state = OS_TASK_STATE_RUNNING;
    uint32_t dummy_out = 0U;
    assert(OS_Internal_QueueRecv(q, &dummy_out, OS_WAIT_FOREVER, NULL) == OS_INTERNAL_BLOCKED);

    currentTCB = &tA; tA.state = OS_TASK_STATE_RUNNING;
    before = g_pendsv_count;
    assert(OS_Internal_EventSet(ev, 0x1U) == OS_OK); /* wakes tL (5 < 10) */
    assert(g_pendsv_count == before);
    uint32_t val = 77U;
    assert(OS_Internal_QueueSend(q, &val, OS_NO_WAIT, NULL) == OS_OK); /* wakes tB (10 == 10) */
    assert(g_pendsv_count == before);

    /* 3. Waking a strictly higher-priority task via FromISR MUST trigger PendSV (delta >= 1) */
    before = g_pendsv_count;
    assert(OS_SemPostFromISR(sem) == OS_OK); /* wakes tH (20 > 10) */
    assert(g_pendsv_count > before);

    /* Also test QueueSendFromISR & EventSetFromISR waking High (20 > 10) */
    currentTCB = &tH; tH.state = OS_TASK_STATE_RUNNING;
    assert(OS_Internal_QueueRecv(q, &dummy_out, OS_WAIT_FOREVER, NULL) == OS_INTERNAL_BLOCKED);
    currentTCB = &tA; tA.state = OS_TASK_STATE_RUNNING;
    before = g_pendsv_count;
    assert(OS_QueueSendFromISR(q, &val) == OS_OK);
    assert(g_pendsv_count > before);

    currentTCB = &tH; tH.state = OS_TASK_STATE_RUNNING;
    assert(OS_Internal_EventWait(ev, 0x2U, OS_EVENT_WAIT_ANY, NULL, OS_WAIT_FOREVER, NULL) == OS_INTERNAL_BLOCKED);
    currentTCB = &tA; tA.state = OS_TASK_STATE_RUNNING;
    before = g_pendsv_count;
    assert(OS_EventSetFromISR(ev, 0x2U) == OS_OK);
    assert(g_pendsv_count > before);

    /* 4. MutexUnlock that drops boosted Low(20->5) below ready PeerA(10) & High(20) MUST trigger PendSV */
    currentTCB = &tL; tL.state = OS_TASK_STATE_RUNNING;
    assert(OS_Internal_MutexLock(m, OS_NO_WAIT, NULL) == OS_OK);
    currentTCB = &tH; tH.state = OS_TASK_STATE_RUNNING;
    assert(OS_Internal_MutexLock(m, OS_WAIT_FOREVER, NULL) == OS_INTERNAL_BLOCKED);
    assert(tL.priority == 20U);
    currentTCB = &tL; tL.state = OS_TASK_STATE_RUNNING;
    before = g_pendsv_count;
    assert(OS_Internal_MutexUnlock(m) == OS_OK);
    assert(tL.priority == 5U);
    assert(g_pendsv_count > before);

    assert_ready_invariants();
    printf("[PASS] test_pendsv_preemption_semantics\n");
}

static void test_syscall_ipc_dispatch_and_blocking_out(void) {
    OS_Init();

    /* Allocate a 4KB stack strictly below 4GB (MAP_32BIT) so 32-bit ARM SVC frame registers
     * can carry real pointers losslessly on 64-bit x86-64 host under ASan+UBSan! */
    void *low_page = mmap(NULL, 4096U, PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANONYMOUS | MAP_32BIT, -1, 0);
    assert(low_page != MAP_FAILED);
    assert(((uintptr_t)low_page + 4096U) <= 0xFFFFFFFFULL);

    os_stack_t *sU = (os_stack_t *)low_page; /* 1024 words = 4096 bytes */
    __attribute__((aligned(8))) static os_tcb_t tU;
    assert(OS_TaskCreate(&tU, "UserIPC", dummy, sU, 2048U, 10) == OS_OK);
    currentTCB = &tU;
    tU.state = OS_TASK_STATE_RUNNING;

    /* Simulated SVC hardware frame in middle of tU's 2048-byte stack (word 256 = offset 1024) */
    uint32_t *frame = &sU[256];
    memset(frame, 0, 32U);

    /* 1. SYSCALL_SEM_CREATE: valid name, 16-char name rejected, out-of-stack kernel ptr rejected */
    char *u_name = (char *)&sU[320];
    strcpy(u_name, "svc_sem");
    frame[0] = (uint32_t)(uintptr_t)u_name;
    frame[1] = 0U;
    frame[2] = 2U;
    OS_Syscall_Handler(SYSCALL_SEM_CREATE, frame, 0xFFFFFFFDUL);
    os_handle_t sem = (os_handle_t)frame[0];
    assert(sem > 0 && os_handle_type(sem) == OS_OBJ_SEM);

    /* 16-char name (no NUL within OS_IPC_NAME_MAX=16) MUST fail with OS_ERR_PARAM */
    memcpy(u_name, "name_is_16_chars", 16U);
    frame[0] = (uint32_t)(uintptr_t)u_name;
    frame[1] = 0U;
    frame[2] = 2U;
    OS_Syscall_Handler(SYSCALL_SEM_CREATE, frame, 0xFFFFFFFDUL);
    assert((os_status_t)frame[0] == OS_ERR_PARAM);

    /* Out-of-stack address (second half of low_page, outside [sU, sU+2048)) MUST fail on IPC_FIND */
    char *outside_name = (char *)&sU[600];
    strcpy(outside_name, "svc_sem");
    frame[0] = (uint32_t)(uintptr_t)outside_name;
    OS_Syscall_Handler(SYSCALL_IPC_FIND, frame, 0xFFFFFFFDUL);
    assert((os_status_t)frame[0] == OS_ERR_PARAM);

    /* Valid SYSCALL_IPC_FIND succeeds */
    strcpy(u_name, "svc_sem");
    frame[0] = (uint32_t)(uintptr_t)u_name;
    OS_Syscall_Handler(SYSCALL_IPC_FIND, frame, 0xFFFFFFFDUL);
    assert((os_handle_t)frame[0] == sem);

    /* 2. Blocking SYSCALL_SEM_WAIT: frame[0] MUST stay intact while OS_INTERNAL_BLOCKED,
     * and receive OS_OK / OS_ERR_TIMEOUT / OS_ERR_DESTROYED via wait_ret_slot! */
    frame[0] = (uint32_t)sem;
    frame[1] = 10U;
    OS_Syscall_Handler(SYSCALL_SEM_WAIT, frame, 0xFFFFFFFDUL);
    assert(tU.state == OS_TASK_STATE_BLOCKED);
    assert(frame[0] == (uint32_t)sem);
    assert(tU.wait_ret_slot == &frame[0]);

    currentTCB = NULL;
    assert(OS_Internal_SemPost(sem) == OS_OK);
    assert(tU.state == OS_TASK_STATE_READY);
    assert((os_status_t)frame[0] == OS_OK);

    currentTCB = &tU; tU.state = OS_TASK_STATE_RUNNING;
    frame[0] = (uint32_t)sem;
    frame[1] = 3U;
    OS_Syscall_Handler(SYSCALL_SEM_WAIT, frame, 0xFFFFFFFDUL);
    assert(tU.state == OS_TASK_STATE_BLOCKED);
    assert(frame[0] == (uint32_t)sem);
    for (int i = 0; i < 3; i++) (void)OS_Time_Update();
    assert(tU.state == OS_TASK_STATE_READY);
    assert((os_status_t)frame[0] == OS_ERR_TIMEOUT);

    currentTCB = &tU; tU.state = OS_TASK_STATE_RUNNING;
    frame[0] = (uint32_t)sem;
    frame[1] = OS_WAIT_FOREVER;
    OS_Syscall_Handler(SYSCALL_SEM_WAIT, frame, 0xFFFFFFFDUL);
    assert(tU.state == OS_TASK_STATE_BLOCKED);
    currentTCB = NULL;
    assert(OS_Internal_SemDestroy(sem) == OS_OK);
    assert((os_status_t)frame[0] == OS_ERR_DESTROYED);

    /* 3. OS_Syscall_ValidateBlockingOut via SYSCALL_QUEUE_RECV (both 32B basic & 104B FPU frames) */
    currentTCB = &tU; tU.state = OS_TASK_STATE_RUNNING;
    os_handle_t q  = OS_Kernel_QueueCreate("svc_q", sizeof(uint32_t), 2U);
    os_handle_t ev = OS_Kernel_EventCreate("svc_ev");
    host_open_named_all();
    assert(q > 0 && ev > 0);

    /* &sU[240] is inside [stack_base+104, stack_top) BUT below frame (&sU[256]) -> REJECTED! */
    uint32_t *below_sp = &sU[240];
    assert(OS_Syscall_ValidateUserBuffer(&tU, (uintptr_t)below_sp, sizeof(uint32_t), true));
    frame[0] = (uint32_t)q;
    frame[1] = (uint32_t)(uintptr_t)below_sp;
    frame[2] = OS_NO_WAIT;
    OS_Syscall_Handler(SYSCALL_QUEUE_RECV, frame, 0xFFFFFFFDUL);
    assert((os_status_t)frame[0] == OS_ERR_PARAM);

    /* &sU[268] is above 32B frame (&sU[264]) but inside 104B FPU frame (&sU[282]) -> REJECTED for 0xFFFFFFED! */
    uint32_t *inside_fpu_frame = &sU[268];
    frame[0] = (uint32_t)q;
    frame[1] = (uint32_t)(uintptr_t)inside_fpu_frame;
    frame[2] = OS_NO_WAIT;
    OS_Syscall_Handler(SYSCALL_QUEUE_RECV, frame, 0xFFFFFFEDUL);
    assert((os_status_t)frame[0] == OS_ERR_PARAM);

    /* Above FPU frame (&sU[340]) succeeds on QueueSend + QueueRecv + QueueStats */
    uint32_t *safe_in  = &sU[340];
    uint32_t *safe_out = &sU[344];
    *safe_in = 0xCAFE1234UL;
    frame[0] = (uint32_t)q;
    frame[1] = (uint32_t)(uintptr_t)safe_in;
    frame[2] = OS_NO_WAIT;
    OS_Syscall_Handler(SYSCALL_QUEUE_SEND, frame, 0xFFFFFFEDUL);
    assert((os_status_t)frame[0] == OS_OK);

    uint32_t *q_cnt = &sU[348];
    uint32_t *q_spc = &sU[352];
    frame[0] = (uint32_t)q;
    frame[1] = (uint32_t)(uintptr_t)q_cnt;
    frame[2] = (uint32_t)(uintptr_t)q_spc;
    OS_Syscall_Handler(SYSCALL_QUEUE_STATS, frame, 0xFFFFFFFDUL);
    assert((os_status_t)frame[0] == OS_OK && *q_cnt == 1U && *q_spc == 1U);

    frame[0] = (uint32_t)q;
    frame[1] = (uint32_t)(uintptr_t)safe_out;
    frame[2] = OS_NO_WAIT;
    OS_Syscall_Handler(SYSCALL_QUEUE_RECV, frame, 0xFFFFFFEDUL);
    assert((os_status_t)frame[0] == OS_OK && *safe_out == 0xCAFE1234UL);

    /* 4. SYSCALL_EVENT_WAIT: below-SP rejected; above-SP blocks and writes matched_bits on wake */
    frame[0] = (uint32_t)(uintptr_t)&sU[220];
    OS_Syscall_Handler(SYSCALL_EVENT_WAIT, frame, 0xFFFFFFFDUL);
    assert((os_status_t)frame[0] == OS_ERR_PARAM);

    os_event_wait_req_t *req = (os_event_wait_req_t *)(void *)&sU[360];
    req->handle       = ev;
    req->wait_mask    = 0x5U;
    req->options      = OS_EVENT_WAIT_ALL | OS_EVENT_CLEAR_ON_EXIT;
    req->timeout_ms   = OS_WAIT_FOREVER;
    req->matched_bits = 0U;
    frame[0] = (uint32_t)(uintptr_t)req;
    OS_Syscall_Handler(SYSCALL_EVENT_WAIT, frame, 0xFFFFFFFDUL);
    assert(tU.state == OS_TASK_STATE_BLOCKED);

    currentTCB = NULL;
    assert(OS_Internal_EventSet(ev, 0x5U) == OS_OK);
    assert((os_status_t)frame[0] == OS_OK);
    assert(req->matched_bits == 0x5U);

    /* 5. SYSCALL_GET_SELF_INFO & SYSCALL_GET_IPC_INFO */
    currentTCB = &tU; tU.state = OS_TASK_STATE_RUNNING;
    os_task_info_t *self_out = (os_task_info_t *)(void *)&sU[380];
    frame[0] = (uint32_t)(uintptr_t)self_out;
    OS_Syscall_Handler(SYSCALL_GET_SELF_INFO, frame, 0xFFFFFFFDUL);
    assert((os_status_t)frame[0] == OS_OK && self_out->priority == 10U);

    os_ipc_info_t *ipc_out = (os_ipc_info_t *)(void *)&sU[420];
    frame[0] = 0U;
    frame[1] = (uint32_t)(uintptr_t)ipc_out;
    OS_Syscall_Handler(SYSCALL_GET_IPC_INFO, frame, 0xFFFFFFFDUL);
    assert((os_status_t)frame[0] == OS_OK && ipc_out->handle > 0);

    assert(munmap(low_page, 4096U) == 0);
    printf("[PASS] test_syscall_ipc_dispatch_and_blocking_out\n");
}

#ifdef MAGENTA_TEST_SYS_ARCH
#include "arch/sys_arch.h"
typedef uint8_t  u8_t;
typedef uint32_t u32_t;
typedef int8_t   err_t;
typedef void (*lwip_thread_fn)(void *arg);
#define ERR_OK            0
#define ERR_MEM          -1
#define ERR_ARG         -16
#define SYS_ARCH_TIMEOUT 0xFFFFFFFFUL
#define SYS_MBOX_EMPTY   SYS_ARCH_TIMEOUT
void sys_init(void);
u32_t sys_now(void);
sys_prot_t sys_arch_protect(void);
void sys_arch_unprotect(sys_prot_t pval);
err_t sys_sem_new(sys_sem_t *sem, u8_t count);
void sys_sem_free(sys_sem_t *sem);
void sys_sem_signal(sys_sem_t *sem);
u32_t sys_arch_sem_wait(sys_sem_t *sem, u32_t timeout);
err_t sys_mutex_new(sys_mutex_t *mutex);
void sys_mutex_free(sys_mutex_t *mutex);
void sys_mutex_lock(sys_mutex_t *mutex);
void sys_mutex_unlock(sys_mutex_t *mutex);
err_t sys_mbox_new(sys_mbox_t *mbox, int size);
void sys_mbox_free(sys_mbox_t *mbox);
void sys_mbox_post(sys_mbox_t *mbox, void *msg);
err_t sys_mbox_trypost(sys_mbox_t *mbox, void *msg);
err_t sys_mbox_trypost_fromisr(sys_mbox_t *mbox, void *msg);
u32_t sys_arch_mbox_fetch(sys_mbox_t *mbox, void **msg, u32_t timeout);
u32_t sys_arch_mbox_tryfetch(sys_mbox_t *mbox, void **msg);
sys_thread_t sys_thread_new(const char *name, lwip_thread_fn thread, void *arg, int stacksize, int prio);

static void dummy_lwip_fn(void *arg) { (void)arg; }

static void test_lwip_sys_arch_host(void) {
    OS_Init();
    sys_init();
    __attribute__((aligned(32))) static os_stack_t s1[128];
    __attribute__((aligned(8)))  static os_tcb_t t1;
    assert(OS_TaskCreate(&t1, "LwipUser", dummy, s1, sizeof(s1), 10) == OS_OK);
    currentTCB = &t1; t1.state = OS_TASK_STATE_RUNNING;

    /* 1. sys_now & nestable sys_arch_protect/unprotect */
    sys_prot_t p1 = sys_arch_protect();
    sys_prot_t p2 = sys_arch_protect();
    assert(sys_now() == (u32_t)OS_Time_GetTicks());
    sys_arch_unprotect(p2);
    sys_arch_unprotect(p1);

    /* 2. Semaphore: signal, immediate wait, timeout == 0 -> OS_WAIT_FOREVER (blocks without sleep_list!),
     *    and finite timeout -> adds to sleep_list and returns SYS_ARCH_TIMEOUT on host block */
    sys_sem_t sem = SYS_SEM_NULL;
    assert(sys_sem_new(&sem, 0U) == ERR_OK && sys_sem_valid(&sem));
    sys_sem_signal(&sem);
    assert(sys_arch_sem_wait(&sem, 50U) == 0U);
    /* timeout == 0 MUST map to OS_WAIT_FOREVER (NOT OS_NO_WAIT): task blocks with in_sleep_list == 0! */
    (void)sys_arch_sem_wait(&sem, 0U);
    assert(t1.state == OS_TASK_STATE_BLOCKED && !t1.in_sleep_list);
    sys_sem_signal(&sem);
    assert(t1.state == OS_TASK_STATE_READY);
    /* Finite timeout adds to sleep_list */
    currentTCB = &t1; t1.state = OS_TASK_STATE_RUNNING;
    (void)sys_arch_sem_wait(&sem, 5U);
    assert(t1.state == OS_TASK_STATE_BLOCKED && t1.in_sleep_list);
    for (int i = 0; i < 5; i++) (void)OS_Time_Update();
    assert(t1.state == OS_TASK_STATE_READY && t1.wait_result == OS_ERR_TIMEOUT);
    sys_sem_free(&sem);
    assert(!sys_sem_valid(&sem));

    /* 3. Mutex: recursive lock/unlock */
    currentTCB = &t1; t1.state = OS_TASK_STATE_RUNNING;
    sys_mutex_t mtx = SYS_MUTEX_NULL;
    assert(sys_mutex_new(&mtx) == ERR_OK && sys_mutex_valid(&mtx));
    sys_mutex_lock(&mtx);
    sys_mutex_lock(&mtx);
    sys_mutex_unlock(&mtx);
    sys_mutex_unlock(&mtx);
    sys_mutex_free(&mtx);
    assert(!sys_mutex_valid(&mtx));

    /* 4. Mailbox: trypost, trypost_fromisr, full -> ERR_MEM, tryfetch FIFO, empty -> SYS_MBOX_EMPTY,
     *    fetch(timeout=0) -> OS_WAIT_FOREVER */
    sys_mbox_t mbox = SYS_MBOX_NULL;
    assert(sys_mbox_new(&mbox, 2) == ERR_OK && sys_mbox_valid(&mbox));
    void *a = (void *)0x1111, *b = (void *)0x2222, *c = (void *)0x3333, *out = NULL;
    assert(sys_mbox_trypost(&mbox, a) == ERR_OK);
    assert(sys_mbox_trypost_fromisr(&mbox, b) == ERR_OK);
    assert(sys_mbox_trypost(&mbox, c) == ERR_MEM);
    assert(sys_arch_mbox_tryfetch(&mbox, &out) == 0U && out == a);
    assert(sys_arch_mbox_fetch(&mbox, &out, 10U) == 0U && out == b);
    assert(sys_arch_mbox_tryfetch(&mbox, &out) == SYS_MBOX_EMPTY);
    /* timeout == 0 blocks forever (not in sleep_list) */
    (void)sys_arch_mbox_fetch(&mbox, &out, 0U);
    assert(t1.state == OS_TASK_STATE_BLOCKED && !t1.in_sleep_list);
    assert(sys_mbox_trypost_fromisr(&mbox, c) == ERR_OK);
    assert(t1.state == OS_TASK_STATE_READY);
    sys_mbox_free(&mbox);
    assert(!sys_mbox_valid(&mbox));

    /* 5. sys_thread_new creates a Privileged task via OS_TaskCreatePrivilegedWithArg */
    sys_thread_t thr = sys_thread_new("tcpip_test", dummy_lwip_fn, (void *)0x9999, 4096, 12);
    assert(thr != NULL && (thr->flags & OS_TASK_FLAG_PRIVILEGED) != 0U && thr->priority == 12U);

    printf("[PASS] test_lwip_sys_arch_host\n");
}

#include "net_manager.h"

static void test_tcp_isn_host(void) {
    /* Reference vectors of the SipHash authors: key 00..0f, message 00, 01, ... */
    const uint64_t key[2] = { 0x0706050403020100ULL, 0x0f0e0d0c0b0a0908ULL };
    uint8_t msg[15];
    for (uint8_t i = 0U; i < sizeof(msg); i++) {
        msg[i] = i;
    }
    assert(OS_Net_SipHash24(key, msg, 0U)  == 0x726fdb47dd0e0e31ULL);
    assert(OS_Net_SipHash24(key, msg, 8U)  == 0x93f5f5799a932462ULL);
    assert(OS_Net_SipHash24(key, msg, 15U) == 0xa129ca6149be45e5ULL);

    /* Same connection: advances with the 4 us clock. Any other endpoint or key: unrelated value */
    const uint64_t key2[2] = { key[0] ^ 1U, key[1] };
    uint32_t a = OS_Net_TcpIsn(key, 1U, 22U, 2U, 50000U, 4000U);
    assert(OS_Net_TcpIsn(key, 1U, 22U, 2U, 50000U, 8000U) - a == 1000U);
    assert(OS_Net_TcpIsn(key,  1U, 22U, 2U, 50001U, 4000U) != a);
    assert(OS_Net_TcpIsn(key,  1U, 22U, 3U, 50000U, 4000U) != a);
    assert(OS_Net_TcpIsn(key,  1U, 23U, 2U, 50000U, 4000U) != a);
    assert(OS_Net_TcpIsn(key,  9U, 22U, 2U, 50000U, 4000U) != a);
    assert(OS_Net_TcpIsn(key2, 1U, 22U, 2U, 50000U, 4000U) != a);
    printf("[PASS] test_tcp_isn_host\n");
}

static void test_rx_budget_host(void) {
    /* Endless traffic, clock wrap included: the task keeps at most half of the CPU in the long run */
    rx_budget_t b = { 0U, 0U };
    uint32_t now = 0xFFFF0000U, t0 = now, busy = 0U, streak = 0U;
    rx_budget_start(&b, now);
    for (uint32_t i = 0U; i < 100000U; i++) {
        uint32_t cost = 50U + (i * 37U) % 700U;
        now += cost; busy += cost; streak += cost;
        uint32_t rest = rx_budget_charge(&b, now);
        assert(streak < RX_BUDGET_MAX_US + 750U);
        if (rest > 0U) {
            now += rest * 1000U;
            rx_budget_start(&b, now);
            assert(b.level_us == 0U);
            streak = 0U;
        }
        assert(busy <= (now - t0) / 2U + RX_BUDGET_MAX_US + 750U);
    }
    /* Ordinary bursts with pauses at least as long are never slowed down */
    for (uint32_t i = 0U; i < 1000U; i++) {
        now += 4000U;
        rx_budget_start(&b, now);
        now += 3900U;
        assert(rx_budget_charge(&b, now) == 0U);
    }
    printf("[PASS] test_rx_budget_host\n");
}

static void test_wifi_reconnect_fsm_host(void) {
    os_wifi_fsm_t fsm;
    memset(&fsm, 0, sizeof(fsm));

    /* Sequence 1: Initial join -> UP -> disassociation (LINK_DOWN=0) -> rejoin after 10s -> backoff 20s */
    assert(OS_Net_EvalWifiFsm(&fsm, OS_WIFI_LINK_DOWN, 1000ULL) == OS_WIFI_ACT_JOIN);
    assert(OS_Net_EvalWifiFsm(&fsm, OS_WIFI_LINK_UP,   2500ULL) == OS_WIFI_ACT_UP);
    assert(fsm.retry_count == 0U && fsm.was_up);

    /* Link drops to 0 (CYW43_LINK_DOWN): immediate none (backoff starts at t=5000), rejoin at t=15000 */
    assert(OS_Net_EvalWifiFsm(&fsm, OS_WIFI_LINK_DOWN, 5000ULL)  == OS_WIFI_ACT_NONE);
    assert(!fsm.was_up);
    assert(OS_Net_EvalWifiFsm(&fsm, OS_WIFI_LINK_DOWN, 14999ULL) == OS_WIFI_ACT_NONE);
    assert(OS_Net_EvalWifiFsm(&fsm, OS_WIFI_LINK_DOWN, 15000ULL) == OS_WIFI_ACT_JOIN);
    /* Still down -> next backoff is 20s (t=35000) */
    assert(OS_Net_EvalWifiFsm(&fsm, OS_WIFI_LINK_DOWN, 34999ULL) == OS_WIFI_ACT_NONE);
    assert(OS_Net_EvalWifiFsm(&fsm, OS_WIFI_LINK_DOWN, 35000ULL) == OS_WIFI_ACT_JOIN);

    /* Sequence 2: UP -> stuck in LINK_JOIN (1) beyond 30s -> LEAVE, then settle 500 ms -> JOIN */
    assert(OS_Net_EvalWifiFsm(&fsm, OS_WIFI_LINK_UP,   40000ULL) == OS_WIFI_ACT_UP);
    assert(OS_Net_EvalWifiFsm(&fsm, OS_WIFI_LINK_JOIN, 50000ULL) == OS_WIFI_ACT_NONE);
    assert(OS_Net_EvalWifiFsm(&fsm, OS_WIFI_LINK_JOIN, 79999ULL) == OS_WIFI_ACT_NONE);
    assert(OS_Net_EvalWifiFsm(&fsm, OS_WIFI_LINK_JOIN, 80000ULL) == OS_WIFI_ACT_LEAVE);
    assert(OS_Net_EvalWifiFsm(&fsm, OS_WIFI_LINK_DOWN, 80499ULL) == OS_WIFI_ACT_NONE);
    assert(OS_Net_EvalWifiFsm(&fsm, OS_WIFI_LINK_DOWN, 80500ULL) == OS_WIFI_ACT_JOIN);

    /* Sequence 3: BADAUTH (-3) retries with capped exponential backoff (10s -> 20s -> 40s -> 40s) */
    memset(&fsm, 0, sizeof(fsm));
    assert(OS_Net_EvalWifiFsm(&fsm, -3, 0ULL)      == OS_WIFI_ACT_JOIN);
    assert(OS_Net_EvalWifiFsm(&fsm, -3, 10000ULL)  == OS_WIFI_ACT_JOIN); /* retry 1 -> next 20s */
    assert(OS_Net_EvalWifiFsm(&fsm, -3, 30000ULL)  == OS_WIFI_ACT_JOIN); /* retry 2 -> next 40s */
    assert(OS_Net_EvalWifiFsm(&fsm, -3, 69999ULL)  == OS_WIFI_ACT_NONE);
    assert(OS_Net_EvalWifiFsm(&fsm, -3, 70000ULL)  == OS_WIFI_ACT_JOIN); /* retry 3 -> capped 40s */
    assert(OS_Net_EvalWifiFsm(&fsm, -3, 110000ULL) == OS_WIFI_ACT_JOIN);

    printf("[PASS] test_wifi_reconnect_fsm_host\n");
}
#endif

static void test_phase4_acl_quotas_reserve_reclaim_and_owner_dead(void) {
    OS_Init();
    __attribute__((aligned(32))) static os_stack_t sA[128], sB[128], sC[128], sAdm[128], sPriv[128];
    __attribute__((aligned(8)))  static os_tcb_t tA, tB, tC, tAdm, tPriv;

    assert(OS_TaskCreate(&tA, "UserA", dummy, sA, sizeof(sA), 10) == OS_OK);
    assert(OS_TaskCreate(&tB, "UserB", dummy, sB, sizeof(sB), 12) == OS_OK);
    assert(OS_TaskCreate(&tC, "UserC", dummy, sC, sizeof(sC), 14) == OS_OK);
    assert(OS_TaskCreateWithFlags(&tAdm, "UserAdm", dummy, sAdm, sizeof(sAdm), 11,
                                  OS_TASK_FLAG_SYS_ADMIN) == OS_OK);
    assert(OS_TaskCreatePrivileged(&tPriv, "Priv", dummy, sPriv, sizeof(sPriv), 15) == OS_OK);

    /* 1. Per-task IPC quota + OS_CAP_IPC_CREATE / OS_CAP_IPC_LOOKUP enforcement */
    assert(OS_Kernel_SetTaskCaps(&tA, OS_CAP_DEFAULT_USER, OS_GPIO_DEFAULT_USER_MASK, 2U) == OS_OK);
    currentTCB = &tA; tA.state = OS_TASK_STATE_RUNNING;
    os_handle_t a1 = OS_Internal_SemCreate("a_s1", 0U, 2U);
    os_handle_t a2 = OS_Internal_MutexCreate("a_m1");
    assert(a1 > 0 && a2 > 0 && tA.ipc_owned_count == 2U);
    assert(OS_Internal_EventCreate("a_e1") == (os_handle_t)OS_ERR_NO_MEM);
    assert(OS_Internal_SemDestroy(a1) == OS_OK && tA.ipc_owned_count == 1U);
    os_handle_t a3 = OS_Internal_EventCreate("a_e1");
    assert(a3 > 0 && tA.ipc_owned_count == 2U);
    assert(OS_Internal_MutexDestroy(a2) == OS_OK);
    assert(OS_Internal_EventDestroy(a3) == OS_OK);
    assert(tA.ipc_owned_count == 0U);

    assert(OS_Kernel_SetTaskCaps(&tA, OS_CAP_FAULT_VIEW, 0U, 4U) == OS_OK);
    assert(OS_Internal_SemCreate("no_cap", 0U, 1U) == (os_handle_t)OS_ERR_PERM);
    assert(OS_Internal_IpcFind("no_cap") == (os_handle_t)OS_ERR_PERM);
    assert(OS_Kernel_SetTaskCaps(&tA, OS_CAP_DEFAULT_USER, OS_GPIO_DEFAULT_USER_MASK, 16U) == OS_OK);

    /* 2. Privileged pool reserve (OS_IPC_PRIV_RESERVE = 4 on OS_MAX_EVENTS = 8) */
    os_handle_t user_evs[OS_MAX_EVENTS];
    uint32_t user_cap = OS_MAX_EVENTS - OS_IPC_PRIV_RESERVE;
    for (uint32_t i = 0U; i < user_cap; i++) {
        user_evs[i] = OS_Internal_EventCreate(NULL);
        assert(user_evs[i] > 0);
    }
    /* User hits reserve wall; Privileged task can still allocate the reserved slots! */
    assert(OS_Internal_EventCreate(NULL) == (os_handle_t)OS_ERR_NO_MEM);
    currentTCB = &tPriv; tPriv.state = OS_TASK_STATE_RUNNING;
    os_handle_t priv_evs[OS_IPC_PRIV_RESERVE];
    for (uint32_t i = 0U; i < OS_IPC_PRIV_RESERVE; i++) {
        priv_evs[i] = OS_Internal_EventCreate(NULL);
        assert(priv_evs[i] > 0);
    }
    assert(OS_Internal_EventCreate(NULL) == (os_handle_t)OS_ERR_NO_MEM);
    for (uint32_t i = 0U; i < OS_IPC_PRIV_RESERVE; i++) {
        assert(OS_Internal_EventDestroy(priv_evs[i]) == OS_OK);
    }
    currentTCB = &tA; tA.state = OS_TASK_STATE_RUNNING;
    for (uint32_t i = 0U; i < user_cap; i++) {
        assert(OS_Internal_EventDestroy(user_evs[i]) == OS_OK);
    }

    /* 3. Reserved driver prefixes prevent User-Mode name squatting before Privileged init */
    currentTCB = &tA; tA.state = OS_TASK_STATE_RUNNING;
    assert(OS_Internal_MutexCreate("cyw43_mtx") == (os_handle_t)OS_ERR_PERM);
    assert(OS_Internal_EventCreate("cyw43_ev")  == (os_handle_t)OS_ERR_PERM);
    assert(OS_Internal_MutexCreate("ssh_crypto_mtx") == (os_handle_t)OS_ERR_PERM);
    assert(OS_Internal_QueueCreate("lwip_mbox", 4U, 4U) == (os_handle_t)OS_ERR_PERM);
    assert(OS_Internal_SemCreate("kern_lock", 0U, 1U) == (os_handle_t)OS_ERR_PERM);

    /* OS_IPC_FLAG_KERNEL_ONLY: Privileged-created objects are untouchable by User (even Admin!),
     * while FromISR with User currentTCB MUST succeed! */
    currentTCB = &tPriv; tPriv.state = OS_TASK_STATE_RUNNING;
    os_handle_t p_sem = OS_Internal_SemCreate("cyw43_sem", 1U, 4U);
    os_handle_t p_mtx = OS_Internal_MutexCreate("cyw43_mtx");
    os_handle_t p_q   = OS_Internal_QueueCreate("lwip_mbox", sizeof(uint32_t), 4U);
    os_handle_t p_ev  = OS_Internal_EventCreate("cyw43_ev");
    assert(p_sem > 0 && p_mtx > 0 && p_q > 0 && p_ev > 0);

    /* Explicitly shared kernel object IS accessible by User */
    os_handle_t sh_sem = OS_Kernel_SemCreateShared("shared_sem", 1U, 2U);
    assert(sh_sem > 0);

    currentTCB = &tAdm; tAdm.state = OS_TASK_STATE_RUNNING;
    assert(OS_Internal_IpcFind("cyw43_sem") == (os_handle_t)OS_ERR_PERM);
    assert(OS_Internal_IpcFind("cyw43_mtx") == (os_handle_t)OS_ERR_PERM);
    assert(OS_Internal_IpcFind("lwip_mbox") == (os_handle_t)OS_ERR_PERM);
    assert(OS_Internal_IpcFind("cyw43_ev")  == (os_handle_t)OS_ERR_PERM);
    assert(OS_Internal_IpcFind("shared_sem") == sh_sem);

    /* Even with the exact numeric handle, every operation returns OS_ERR_PERM */
    uint32_t tmp_sz = 0U, tmp_cnt = 0U, tmp_spc = 0U, tmp_v = 42U;
    assert(OS_Internal_SemWait(p_sem, OS_NO_WAIT, NULL) == OS_ERR_PERM);
    assert(OS_Internal_SemPost(p_sem) == OS_ERR_PERM);
    assert(OS_Internal_SemDestroy(p_sem) == OS_ERR_PERM);
    assert(OS_Internal_MutexLock(p_mtx, OS_NO_WAIT, NULL) == OS_ERR_PERM);
    assert(OS_Internal_MutexUnlock(p_mtx) == OS_ERR_PERM);
    assert(OS_Internal_MutexDestroy(p_mtx) == OS_ERR_PERM);
    assert(OS_Internal_QueueGetItemSize(p_q, &tmp_sz) == OS_ERR_PERM);
    assert(OS_Internal_QueueGetStats(p_q, &tmp_cnt, &tmp_spc) == OS_ERR_PERM);
    assert(OS_Internal_QueueSend(p_q, &tmp_v, OS_NO_WAIT, NULL) == OS_ERR_PERM);
    assert(OS_Internal_QueueRecv(p_q, &tmp_v, OS_NO_WAIT, NULL) == OS_ERR_PERM);
    assert(OS_Internal_QueueDestroy(p_q) == OS_ERR_PERM);
    assert(OS_Internal_EventSet(p_ev, 0x1U) == OS_ERR_PERM);
    assert(OS_Internal_EventClear(p_ev, 0x1U) == OS_ERR_PERM);
    assert(OS_Internal_EventWait(p_ev, 0x1U, OS_EVENT_WAIT_ANY, NULL, OS_NO_WAIT, NULL) == OS_ERR_PERM);
    assert(OS_Internal_EventDestroy(p_ev) == OS_ERR_PERM);

    /* OS_Ipc_GetInfo masks KERNEL_ONLY handles to 0 for User/Admin, keeps non-zero for Privileged */
    os_ipc_info_t info;
    bool saw_masked = false, saw_shared = false;
    for (uint32_t i = 0U; i < 32U; i++) {
        if (OS_Ipc_GetInfo(i, &info) != OS_OK) break;
        if (strcmp(info.name, "cyw43_mtx") == 0) {
            assert(info.handle == 0);
            saw_masked = true;
        }
        if (strcmp(info.name, "shared_sem") == 0) {
            assert(info.handle == sh_sem);
            saw_shared = true;
        }
    }
    assert(saw_masked && saw_shared);

    currentTCB = &tPriv; tPriv.state = OS_TASK_STATE_RUNNING;
    bool saw_priv_real = false;
    for (uint32_t i = 0U; i < 32U; i++) {
        if (OS_Ipc_GetInfo(i, &info) != OS_OK) break;
        if (strcmp(info.name, "cyw43_mtx") == 0) {
            assert(info.handle == p_mtx);
            saw_priv_real = true;
        }
    }
    assert(saw_priv_real);

    /* FromISR while currentTCB is an Unprivileged User task MUST succeed on KERNEL_ONLY objects! */
    currentTCB = &tA; tA.state = OS_TASK_STATE_RUNNING;
    assert(OS_SemPostFromISR(p_sem) == OS_OK);
    assert(OS_QueueSendFromISR(p_q, &tmp_v) == OS_OK);
    assert(OS_EventSetFromISR(p_ev, 0x1U) == OS_OK);

    /* Cleanup Privileged objects */
    currentTCB = &tPriv; tPriv.state = OS_TASK_STATE_RUNNING;
    assert(OS_Internal_SemDestroy(p_sem) == OS_OK);
    assert(OS_Internal_MutexDestroy(p_mtx) == OS_OK);
    assert(OS_Internal_QueueDestroy(p_q) == OS_OK);
    assert(OS_Internal_EventDestroy(p_ev) == OS_OK);
    assert(OS_Internal_SemDestroy(sh_sem) == OS_OK);

    /* 4. Reclaim on OS_Internal_TaskExit + OS_IPC_FLAG_ORPHANED name reuse + auto-destroy */
    currentTCB = &tA; tA.state = OS_TASK_STATE_RUNNING;
    os_handle_t r_sem  = OS_Internal_SemCreate("r_sem", 0U, 2U);
    os_handle_t r_q    = OS_Internal_QueueCreate("r_q", sizeof(uint32_t), 2U);
    os_handle_t r_ev   = OS_Internal_EventCreate("r_ev");
    os_handle_t r_mfree = OS_Internal_MutexCreate("r_mfree");
    os_handle_t r_mbusy = OS_Internal_MutexCreate("r_mbusy");
    assert(r_sem > 0 && r_q > 0 && r_ev > 0 && r_mfree > 0 && r_mbusy > 0);

    /* User B blocks on r_sem; User C holds r_mbusy */
    currentTCB = &tB; tB.state = OS_TASK_STATE_RUNNING;
    assert(OS_Internal_IpcFind("r_sem") == r_sem);
    assert(OS_Internal_SemWait(r_sem, OS_WAIT_FOREVER, NULL) == OS_INTERNAL_BLOCKED);
    currentTCB = &tC; tC.state = OS_TASK_STATE_RUNNING;
    assert(OS_Internal_IpcFind("r_mbusy") == r_mbusy);
    assert(OS_Internal_MutexLock(r_mbusy, OS_NO_WAIT, NULL) == OS_OK);

    /* User A exits -> reclaims r_sem, r_q, r_ev, r_mfree; orphans r_mbusy and frees its name! */
    currentTCB = &tA; tA.state = OS_TASK_STATE_RUNNING;
    assert(OS_Internal_TaskExit() == OS_OK);
    assert(tA.ipc_owned_count == 0U);
    assert(tB.state == OS_TASK_STATE_READY && tB.wait_result == OS_ERR_DESTROYED);

    currentTCB = &tC; tC.state = OS_TASK_STATE_RUNNING;
    assert(OS_Internal_SemPost(r_sem) == OS_ERR_INVALID_HANDLE);
    assert(OS_Internal_QueueSend(r_q, &tmp_v, OS_NO_WAIT, NULL) == OS_ERR_INVALID_HANDLE);
    assert(OS_Internal_EventSet(r_ev, 1U) == OS_ERR_INVALID_HANDLE);
    assert(OS_Internal_MutexLock(r_mfree, OS_NO_WAIT, NULL) == OS_ERR_INVALID_HANDLE);

    /* Name "r_mbusy" is immediately reusable even while C still holds the orphaned mutex! */
    os_handle_t new_named = OS_Internal_MutexCreate("r_mbusy");
    assert(new_named > 0 && new_named != r_mbusy);
    assert(OS_Internal_MutexDestroy(new_named) == OS_OK);

    /* Once C unlocks orphaned r_mbusy, it auto-destroys immediately */
    assert(OS_Internal_MutexUnlock(r_mbusy) == OS_OK);
    assert(OS_Internal_MutexLock(r_mbusy, OS_NO_WAIT, NULL) == OS_ERR_INVALID_HANDLE);

    /* 5. Robust Mutex OS_ERR_OWNER_DEAD: both WITH waiter and WITHOUT waiter */
    os_handle_t m_with_waiter = OS_Kernel_MutexCreateShared("m_dead_w");
    os_handle_t m_no_waiter   = OS_Kernel_MutexCreateShared("m_dead_nw");
    assert(m_with_waiter > 0 && m_no_waiter > 0);
    host_open_named_all();

    currentTCB = &tC; tC.state = OS_TASK_STATE_RUNNING;
    assert(OS_Internal_MutexLock(m_with_waiter, OS_NO_WAIT, NULL) == OS_OK);
    assert(OS_Internal_MutexLock(m_no_waiter, OS_NO_WAIT, NULL) == OS_OK);

    currentTCB = &tB; tB.state = OS_TASK_STATE_RUNNING;
    uint32_t retB = 0U;
    assert(OS_Internal_MutexLock(m_with_waiter, OS_WAIT_FOREVER, &retB) == OS_INTERNAL_BLOCKED);

    /* Simulate fault of owner tC (from_fault = true) */
    OS_Sync_ReleaseAllOwnedMutexes(&tC, true);

    /* Case A (with waiter): tB wakes with OS_ERR_OWNER_DEAD AND owns m_with_waiter */
    assert(tB.state == OS_TASK_STATE_READY);
    assert((os_status_t)retB == OS_ERR_OWNER_DEAD);
    currentTCB = &tB; tB.state = OS_TASK_STATE_RUNNING;
    assert(OS_Internal_MutexUnlock(m_with_waiter) == OS_OK);
    /* Subsequent lock returns normal OS_OK */
    assert(OS_Internal_MutexLock(m_with_waiter, OS_NO_WAIT, NULL) == OS_OK);
    assert(OS_Internal_MutexUnlock(m_with_waiter) == OS_OK);

    /* Case B (without waiter): OS_IPC_FLAG_OWNER_DEAD persisted -> first MutexLock gets OS_ERR_OWNER_DEAD
     * AND acquires ownership; second lock after unlock gets OS_OK! */
    assert(OS_Internal_MutexLock(m_no_waiter, OS_NO_WAIT, NULL) == OS_ERR_OWNER_DEAD);
    assert(OS_Internal_MutexUnlock(m_no_waiter) == OS_OK);
    assert(OS_Internal_MutexLock(m_no_waiter, OS_NO_WAIT, NULL) == OS_OK);
    assert(OS_Internal_MutexUnlock(m_no_waiter) == OS_OK);

    assert_ready_invariants();
    printf("[PASS] test_phase4_acl_quotas_reserve_reclaim_and_owner_dead\n");
}

int main(void) {
    test_handles_registry_and_permissions();
    test_sleep_list_middle_removal_and_ret_slot();
    test_sem_timeout_destroy_and_dynamic_pi_wake();
    test_transitive_pi_deadlock_and_timeout_unwind();
    test_message_queues_fifo_handoff_timeout_destroy();
    test_event_flags_broadcast_clear_timeout_destroy();
    test_pendsv_preemption_semantics();
    test_syscall_ipc_dispatch_and_blocking_out();
    test_phase4_acl_quotas_reserve_reclaim_and_owner_dead();
#ifdef MAGENTA_TEST_SYS_ARCH
    test_lwip_sys_arch_host();
    test_wifi_reconnect_fsm_host();
    test_tcp_isn_host();
    test_rx_budget_host();
#endif
    printf("ALL IPC HOST TESTS PASSED!\n");
    return 0;
}
