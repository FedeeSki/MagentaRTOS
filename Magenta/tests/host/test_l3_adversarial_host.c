/*
 * MagentaRTOS Layer 3 Host Adversarial, White-Box & Stateful Stress Test Suite (ASan+UBSan)
 *
 * Covers:
 *   1. White-box 100% line/branch verification of os_fault_core.c staged predicates,
 *      FNV-1a checksum, and circular Fault Ring wraparound (0, 1, 7, 8, 9, 16, 17 pushes).
 *   2. Defensive wait_list detachment in OS_Kernel_HandleUserFault & OS_Internal_TaskExit
 *      across all 5 wait types (SEM, MUTEX+PI recalc, QUEUE_SEND, QUEUE_RECV, EVENT).
 *   3. 3-level transitive PI + OS_ERR_OWNER_DEAD & uncontended mutex OWNER_DEAD via HandleUserFault.
 *   4. Handle forging/brute-force & OS_Ipc_GetInfo capability gate (OS_ERR_PERM without IPC_LOOKUP).
 *   5. Simultaneous exhaustion of all 4 IPC pools vs OS_IPC_PRIV_RESERVE + 4-type name-squatting.
 *   6. Full RP2350 9-entry MMIO allowlist vs critical peripherals, MPU adjacency/overlap,
 *      and adversarial syscall pointer validation (incl. OS_Syscall_Handler dispatch).
 *   7. Episodic Stateful Randomized Kernel Fuzzer: >= 100,000 active operations across
 *      200+ episodes (8 tasks/episode, fresh OS_Init per episode) with invariant checks
 *      after EVERY operation and mandatory per-category minimums.
 */
#include "magenta.h"
#include "host_ipc_open.h"
#include "os_fault_core.h"
#include <assert.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern os_tcb_t *currentTCB;

/* Reproducible failure context printed on SIGABRT during stateful fuzzing */
static volatile uint64_t g_fz_active_seed = 0ULL;
static volatile uint32_t g_fz_active_ep   = 0U;
static volatile uint32_t g_fz_active_op   = 0U;

#if defined(__SANITIZE_ADDRESS__)
const char *__asan_default_options(void) {
    return "abort_on_error=1:detect_leaks=1";
}
#endif

static void fz_abort_handler(int sig) {
    (void)sig;
    if (g_fz_active_ep != 0U) {
        fprintf(stderr, "\n[FUZZ-FAIL] episode=%u op=%u ep_seed=0x%016llX\n",
                (unsigned)g_fz_active_ep, (unsigned)g_fz_active_op,
                (unsigned long long)g_fz_active_seed);
        fflush(stderr);
    }
    signal(SIGABRT, SIG_DFL);
    raise(SIGABRT);
}

/* ================= Host Port Stubs ================= */
static uint32_t g_pendsv_count = 0U;
static uint64_t g_fake_time_us = 0ULL;
static uint8_t  g_fake_flash[1024];
__attribute__((aligned(32))) static uint8_t g_fake_user_domains[32768];
static os_fault_record_t g_fake_boot_fault;
static bool g_has_fake_boot_fault = false;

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
bool OS_Port_GetLastFault(os_fault_record_t *out_record) {
    if (!g_has_fake_boot_fault || out_record == NULL) return false;
    *out_record = g_fake_boot_fault;
    return true;
}
bool OS_Port_GetFaultRing(uint32_t index, os_fault_record_t *out_record) {
    return OS_Fault_RingGet(index, out_record);
}
void OS_Port_ResetContainGuard(void) {}

static void dummy_task(void) {}

/* ================= Strict Global Invariant Checker ================= */
static void assert_all_kernel_invariants(void) {
    /* 1. Ready bitmap <-> ready_heads consistency */
    uint32_t bmp = OS_Kernel_GetReadyBitmap();
    assert((bmp & 1U) != 0U); /* Idle ALWAYS ready */
    for (os_priority_t p = 0U; p < OS_MAX_PRIORITIES; p++) {
        os_tcb_t *head = OS_Kernel_GetReadyHead(p);
        bool bit_set = ((bmp & (1UL << p)) != 0U);
        assert(bit_set == (head != NULL));
        if (head != NULL) {
            os_tcb_t *it = head;
            uint32_t safety = 0U;
            do {
                assert(it->priority == p);
                assert(it->state == OS_TASK_STATE_READY || it->state == OS_TASK_STATE_RUNNING);
                assert(it->ready_next != NULL && it->ready_prev != NULL);
                assert(it->ready_next->ready_prev == it);
                assert(it->ready_prev->ready_next == it);
                it = it->ready_next;
                safety++;
                assert(safety <= 64U);
            } while (it != head);
        }
    }

    /* 1b. Reverse ready-queue bijection: every READY/RUNNING task appears ONCE in ready_heads[priority],
     *     and non-ready tasks appear ZERO times across all priority queues. */
    for (const os_tcb_t *t = OS_Kernel_GetTaskListHead(); t != NULL; t = t->all_next) {
        uint32_t total_ready_hits = 0U;
        uint32_t own_prio_hits = 0U;
        for (os_priority_t p = 0U; p < OS_MAX_PRIORITIES; p++) {
            os_tcb_t *head = OS_Kernel_GetReadyHead(p);
            if (head == NULL) continue;
            os_tcb_t *it = head;
            do {
                if (it == t) {
                    total_ready_hits++;
                    if (p == t->priority) own_prio_hits++;
                }
                it = it->ready_next;
            } while (it != head);
        }
        if (t->state == OS_TASK_STATE_READY || t->state == OS_TASK_STATE_RUNNING) {
            assert(total_ready_hits == 1U && own_prio_hits == 1U);
        } else {
            assert(total_ready_hits == 0U);
        }
    }

    /* 2. Full doubly-linked sorted sleep-list traversal & 1-to-1 bijection with in_sleep_list */
    OS_Time_AssertSleepListInvariantsHost();

    /* 3. Full bidirectional IPC wait_list, mutex PI, owner, and quota invariants */
    OS_Ipc_AssertInvariantsHost();
}

/* ================= 1. White-Box Tests for os_fault_core.c (100% L/B) ================= */
static void test_fault_core_whitebox(void) {
    /* OS_Fault_PreGate */
    assert(OS_Fault_PreGate(0U, true, OS_FAULT_MEMMANAGE,     0xFFFFFFFDUL));
    assert(OS_Fault_PreGate(0U, true, OS_FAULT_BUSFAULT,      0xFFFFFFEDUL));
    assert(OS_Fault_PreGate(0U, true, OS_FAULT_USAGEFAULT,    0xFFFFFFFDUL));
    assert(OS_Fault_PreGate(0U, true, OS_FAULT_STACK_CORRUPT, 0xFFFFFFFDUL));
    assert(OS_Fault_PreGate(0U, true, OS_FAULT_DEBUGMON,      0xFFFFFFFDUL));
    assert(OS_Fault_PreGate(0U, true, OS_FAULT_SECUREFAULT,   0xFFFFFFFDUL));
    assert(!OS_Fault_PreGate(1U, true, OS_FAULT_MEMMANAGE,    0xFFFFFFFDUL)); /* reentry */
    assert(!OS_Fault_PreGate(2U, true, OS_FAULT_MEMMANAGE,    0xFFFFFFFDUL));
    assert(!OS_Fault_PreGate(0U, false, OS_FAULT_MEMMANAGE,   0xFFFFFFFDUL)); /* not started */
    assert(!OS_Fault_PreGate(0U, true, OS_FAULT_HARDFAULT,    0xFFFFFFFDUL)); /* hardfault */
    assert(!OS_Fault_PreGate(0U, true, OS_FAULT_MEMMANAGE,    0xFFFFFFF1UL)); /* handler mode (bits 3:2 = 00) */
    assert(!OS_Fault_PreGate(0U, true, OS_FAULT_MEMMANAGE,    0xFFFFFFF9UL)); /* thread MSP (bits 3:2 = 10) */
    assert(!OS_Fault_PreGate(0U, true, OS_FAULT_MEMMANAGE,    0xFFFFFFF5UL)); /* bits 3:2 = 01 */

    /* OS_Fault_CfsrContainable */
    assert(OS_Fault_CfsrContainable(0U));
    assert(OS_Fault_CfsrContainable(0x00000082UL)); /* DACCVIOL | MMARVALID */
    assert(OS_Fault_CfsrContainable(0x00000200UL)); /* PRECISERR */
    assert(!OS_Fault_CfsrContainable(OS_FAULT_CFSR_IMPRECISERR_BIT));
    assert(!OS_Fault_CfsrContainable(0x00000482UL)); /* IMPRECISERR + MMFSR */

    /* OS_Fault_TcbPtrValid */
    const uintptr_t sram_lo = 0x20000000UL;
    const uintptr_t sram_hi = 0x20082000UL;
    const size_t tsz = sizeof(os_tcb_t);
    assert(OS_Fault_TcbPtrValid(sram_lo, sram_lo, sram_hi, tsz));
    assert(OS_Fault_TcbPtrValid(sram_hi - tsz, sram_lo, sram_hi, tsz));
    assert(!OS_Fault_TcbPtrValid(0U, sram_lo, sram_hi, tsz));               /* NULL */
    assert(!OS_Fault_TcbPtrValid(sram_lo + 1U, sram_lo, sram_hi, tsz));     /* unaligned */
    assert(!OS_Fault_TcbPtrValid(sram_lo + 2U, sram_lo, sram_hi, tsz));
    assert(!OS_Fault_TcbPtrValid(sram_lo, sram_lo, sram_hi, 0U));           /* zero size */
    assert(!OS_Fault_TcbPtrValid(sram_lo, sram_hi, sram_lo, tsz));          /* hi < lo */
    assert(!OS_Fault_TcbPtrValid(sram_lo, sram_lo, sram_lo + 16U, tsz));    /* span < tsz */
    assert(!OS_Fault_TcbPtrValid(sram_lo - 4U, sram_lo, sram_hi, tsz));     /* below lo */
    assert(!OS_Fault_TcbPtrValid(sram_hi - tsz + 4U, sram_lo, sram_hi, tsz)); /* above hi - tsz */

    /* OS_Fault_TaskContainable */
    assert(OS_Fault_TaskContainable(false, OS_TASK_FLAG_NONE));
    assert(OS_Fault_TaskContainable(false, OS_TASK_FLAG_RESTARTABLE | OS_TASK_FLAG_SYS_ADMIN));
    assert(!OS_Fault_TaskContainable(true, OS_TASK_FLAG_NONE));
    assert(!OS_Fault_TaskContainable(false, OS_TASK_FLAG_PRIVILEGED));
    assert(!OS_Fault_TaskContainable(true, OS_TASK_FLAG_PRIVILEGED));

    /* OS_Fault_FrameBoundsValid */
    const uintptr_t stk = 0x20010000UL;
    assert(OS_Fault_FrameBoundsValid(OS_FAULT_MEMMANAGE, 0x82U, stk, stk, 256U));
    assert(OS_Fault_FrameBoundsValid(OS_FAULT_MEMMANAGE, 0x82U, stk + 256U - 32U, stk, 256U));
    assert(!OS_Fault_FrameBoundsValid(OS_FAULT_STACK_CORRUPT, 0U, stk, stk, 256U));
    assert(!OS_Fault_FrameBoundsValid(OS_FAULT_MEMMANAGE, OS_FAULT_CFSR_MSTKERR_BIT, stk, stk, 256U));
    assert(!OS_Fault_FrameBoundsValid(OS_FAULT_BUSFAULT,  OS_FAULT_CFSR_STKERR_BIT,  stk, stk, 256U));
    assert(!OS_Fault_FrameBoundsValid(OS_FAULT_USAGEFAULT, OS_FAULT_CFSR_STKOF_BIT,  stk, stk, 256U));
    assert(!OS_Fault_FrameBoundsValid(OS_FAULT_MEMMANAGE, 0U, stk + 2U, stk, 256U));             /* unaligned */
    assert(!OS_Fault_FrameBoundsValid(OS_FAULT_MEMMANAGE, 0U, stk, stk, 28U));                   /* stack < 32 */
    assert(!OS_Fault_FrameBoundsValid(OS_FAULT_MEMMANAGE, 0U, UINTPTR_MAX - 31U, UINTPTR_MAX - 31U, 64U)); /* aligned wrap */
    assert(!OS_Fault_FrameBoundsValid(OS_FAULT_MEMMANAGE, 0U, stk - 4U, stk, 256U));             /* < base */
    assert(!OS_Fault_FrameBoundsValid(OS_FAULT_MEMMANAGE, 0U, stk + 256U - 28U, stk, 256U));  /* < 32B rem */

    /* OS_Fault_RecordChecksum */
    assert(OS_Fault_RecordChecksum(NULL) == 0U);
    os_fault_record_t r1, r2;
    memset(&r1, 0, sizeof(r1));
    r1.magic      = OS_FAULT_RECORD_MAGIC;
    r1.fault_type = OS_FAULT_MEMMANAGE;
    r1.mmfar      = 0x400B0000UL;
    r1.task_id    = 7U;
    r1.checksum   = OS_Fault_RecordChecksum(&r1);
    r2 = r1;
    r2.magic    = 0xDEADBEEFUL;
    r2.checksum = 0x12345678UL;
    /* Checksum MUST ignore bytes 0..7 (magic & checksum) */
    assert(OS_Fault_RecordChecksum(&r2) == r1.checksum);
    /* Any 1-bit flip in bytes 8..end MUST change checksum */
    r2.mmfar ^= 1U;
    assert(OS_Fault_RecordChecksum(&r2) != r1.checksum);

    /* Circular Fault Ring wraparound exact-order test at N = 0, 1, 7, 8, 9, 16, 17 */
    static const uint32_t counts[] = { 0U, 1U, 7U, 8U, 9U, 16U, 17U };
    for (size_t ci = 0U; ci < sizeof(counts) / sizeof(counts[0]); ci++) {
        uint32_t n = counts[ci];
        OS_Fault_RingReset();
        assert(OS_Fault_RingCount() == 0U);
        OS_Fault_RingPush(NULL); /* safe no-op */
        assert(OS_Fault_RingCount() == 0U);

        os_fault_record_t out;
        assert(!OS_Fault_RingGet(0U, NULL));
        assert(!OS_Fault_RingGet(0U, &out));

        for (uint32_t k = 0U; k < n; k++) {
            os_fault_record_t rec;
            memset(&rec, 0, sizeof(rec));
            rec.magic      = OS_FAULT_RECORD_MAGIC;
            rec.fault_type = OS_FAULT_MEMMANAGE;
            rec.cfsr       = 0x00000082UL;
            rec.mmfar      = 0x400B0000UL + 4U * k;
            rec.task_id    = k;
            rec.contained  = 1U;
            rec.checksum   = OS_Fault_RecordChecksum(&rec);
            OS_Fault_RingPush(&rec);
        }

        uint32_t expected_cnt = (n < OS_FAULT_RING_SIZE) ? n : OS_FAULT_RING_SIZE;
        assert(OS_Fault_RingCount() == expected_cnt);
        for (uint32_t i = 0U; i < expected_cnt; i++) {
            uint32_t expected_k = n - 1U - i;
            assert(OS_Fault_RingGet(i, &out));
            assert(out.magic == OS_FAULT_RECORD_MAGIC);
            assert(out.task_id == expected_k);
            assert(out.mmfar == (0x400B0000UL + 4U * expected_k));
            assert(out.checksum == OS_Fault_RecordChecksum(&out));
        }
        assert(!OS_Fault_RingGet(expected_cnt, &out));
        assert(!OS_Fault_RingGet(OS_FAULT_RING_SIZE, &out));
    }

    printf("[PASS] test_fault_core_whitebox (all staged predicates + ring N=0,1,7,8,9,16,17)\n");
}

/* ================= 2. Defensive wait_list Detach on Fault & Exit ================= */
static void test_fault_detach_all_5_wait_lists(void) {
    OS_Init();

    __attribute__((aligned(32))) static os_stack_t stk_own[128], stk_w[128], stk_exit[128];
    __attribute__((aligned(8)))  static os_tcb_t t_own, t_w, t_exit;
    assert(OS_TaskCreate(&t_own,  "owner",  dummy_task, stk_own,  sizeof(stk_own),  4) == OS_OK);
    assert(OS_TaskCreate(&t_w,    "waiter", dummy_task, stk_w,    sizeof(stk_w),   12) == OS_OK);
    assert(OS_TaskCreate(&t_exit, "exiter", dummy_task, stk_exit, sizeof(stk_exit), 8) == OS_OK);
    assert(OS_Kernel_SetTaskRestartPolicy(&t_w, true, 10U) == OS_OK);

    os_handle_t sem = OS_Kernel_SemCreateShared("det_sem", 0U, 2U);
    os_handle_t mtx = OS_Kernel_MutexCreateShared("det_mtx");
    os_handle_t q_f = OS_Kernel_QueueCreateShared("det_qf", sizeof(uint32_t), 1U);
    os_handle_t q_e = OS_Kernel_QueueCreateShared("det_qe", sizeof(uint32_t), 2U);
    os_handle_t ev  = OS_Kernel_EventCreateShared("det_ev");
    assert(sem > 0 && mtx > 0 && q_f > 0 && q_e > 0 && ev > 0);
    host_open_named_all();

    uint32_t item = 0x11223344UL;
    currentTCB = &t_own;
    assert(OS_Internal_QueueSend(q_f, &item, OS_NO_WAIT, NULL) == OS_OK); /* q_f is FULL */
    assert(OS_Internal_MutexLock(mtx, OS_NO_WAIT, NULL) == OS_OK);        /* t_own owns mtx */

    /* Helper macro to run one fault-while-blocked check and advance backoff restart */
    uint32_t ret_slot = 0U;

    /* (a) Blocked on SEM with finite timeout -> HandleUserFault -> zero dangling waiter */
    currentTCB = &t_w;
    assert(OS_Internal_SemWait(sem, 100U, &ret_slot) == OS_INTERNAL_BLOCKED);
    assert(t_w.state == OS_TASK_STATE_BLOCKED && t_w.in_sleep_list);
    assert(OS_Kernel_HandleUserFault(&t_w) == true);
    assert_all_kernel_invariants();
    for (int i = 0; i < 60; i++) (void)OS_Time_Update(); /* backoff 50ms -> READY */
    assert(t_w.state == OS_TASK_STATE_READY);

    /* (b) Blocked on MUTEX (boosts t_own 4 -> 12!) -> HandleUserFault -> PI drops 12 -> 4,
     *     and subsequent Unlock does NOT hand off to t_w! */
    currentTCB = &t_w;
    assert(OS_Internal_MutexLock(mtx, 100U, &ret_slot) == (int32_t)OS_ERR_PERM); /* access lost with the fault */
    host_open_named_as(&t_w); /* a restarted task must find its objects again */
    assert(OS_Internal_MutexLock(mtx, 100U, &ret_slot) == OS_INTERNAL_BLOCKED);
    assert(t_own.priority == 12U);
    assert(OS_Kernel_HandleUserFault(&t_w) == true);
    assert(t_own.priority == 4U); /* PI recalculated immediately! */
    assert_all_kernel_invariants();
    currentTCB = &t_own;
    assert(OS_Internal_MutexUnlock(mtx) == OS_OK);
    assert_all_kernel_invariants();
    assert(OS_Internal_MutexLock(mtx, OS_NO_WAIT, NULL) == OS_OK); /* re-acquire cleanly */
    for (int i = 0; i < 120; i++) (void)OS_Time_Update(); /* backoff 100ms */
    assert(t_w.state == OS_TASK_STATE_READY);

    /* (c) Blocked on QUEUE_SEND (full queue) with finite timeout */
    currentTCB = &t_w;
    host_open_named_as(&t_w); /* a restarted task must find its objects again */
    assert(OS_Internal_QueueSend(q_f, &item, 100U, &ret_slot) == OS_INTERNAL_BLOCKED);
    assert(OS_Kernel_HandleUserFault(&t_w) == true);
    assert_all_kernel_invariants();
    for (int i = 0; i < 170; i++) (void)OS_Time_Update(); /* backoff 150ms */
    assert(t_w.state == OS_TASK_STATE_READY);

    /* (d) Blocked on QUEUE_RECV (empty queue) with finite timeout */
    uint32_t rx = 0U;
    currentTCB = &t_w;
    host_open_named_as(&t_w); /* a restarted task must find its objects again */
    assert(OS_Internal_QueueRecv(q_e, &rx, 100U, &ret_slot) == OS_INTERNAL_BLOCKED);
    assert(OS_Kernel_HandleUserFault(&t_w) == true);
    assert_all_kernel_invariants();
    for (int i = 0; i < 220; i++) (void)OS_Time_Update(); /* backoff 200ms */
    assert(t_w.state == OS_TASK_STATE_READY);

    /* (e) Blocked on EVENT with finite timeout */
    uint32_t ev_bits = 0U;
    currentTCB = &t_w;
    host_open_named_as(&t_w); /* a restarted task must find its objects again */
    assert(OS_Internal_EventWait(ev, 0x01U, OS_EVENT_WAIT_ANY, &ev_bits, 100U, &ret_slot) == OS_INTERNAL_BLOCKED);
    assert(OS_Kernel_HandleUserFault(&t_w) == true);
    assert_all_kernel_invariants();

    /* (f) Defensive OS_Internal_TaskExit while blocked on MUTEX with timeout */
    currentTCB = &t_exit;
    assert(OS_Internal_MutexLock(mtx, 100U, &ret_slot) == OS_INTERNAL_BLOCKED);
    assert(t_own.priority == 8U);
    assert(OS_Internal_TaskExit() == OS_OK);
    assert(t_exit.state == OS_TASK_STATE_TERMINATED);
    assert(t_own.priority == 4U);
    assert_all_kernel_invariants();

    /* Unlock mutex after exiter died -> must stay unlocked & uncorrupted */
    currentTCB = &t_own;
    assert(OS_Internal_MutexUnlock(mtx) == OS_OK);
    assert_all_kernel_invariants();

    /* (g) Highest-priority waiter wake verification across Sem, Mutex & Queue */
    OS_Init();
    __attribute__((aligned(32))) static os_stack_t sp1[128], sp2[128], sp3[128], sp0[128];
    __attribute__((aligned(8)))  static os_tcb_t tp1, tp2, tp3, tp0;
    assert(OS_TaskCreate(&tp0, "own", dummy_task, sp0, sizeof(sp0),  2) == OS_OK);
    assert(OS_TaskCreate(&tp1, "p3",  dummy_task, sp1, sizeof(sp1),  3) == OS_OK);
    assert(OS_TaskCreate(&tp2, "p14", dummy_task, sp2, sizeof(sp2), 14) == OS_OK);
    assert(OS_TaskCreate(&tp3, "p8",  dummy_task, sp3, sizeof(sp3),  8) == OS_OK);
    os_handle_t hsem = OS_Kernel_SemCreateShared("prio_sem", 0U, 4U);
    os_handle_t hmtx = OS_Kernel_MutexCreateShared("prio_mtx");
    os_handle_t hq   = OS_Kernel_QueueCreateShared("prio_q", sizeof(uint32_t), 1U);
    assert(hsem > 0 && hmtx > 0 && hq > 0);
    host_open_named_all();
    uint32_t r1 = 0U, r2 = 0U, r3 = 0U;

    /* Block in non-sorted order: 3, 14, 8 -> MUST wake in strict priority order: 14, 8, 3 */
    currentTCB = &tp1; assert(OS_Internal_SemWait(hsem, OS_WAIT_FOREVER, &r1) == OS_INTERNAL_BLOCKED);
    currentTCB = &tp2; assert(OS_Internal_SemWait(hsem, OS_WAIT_FOREVER, &r2) == OS_INTERNAL_BLOCKED);
    currentTCB = &tp3; assert(OS_Internal_SemWait(hsem, OS_WAIT_FOREVER, &r3) == OS_INTERNAL_BLOCKED);
    currentTCB = &tp0;
    assert(OS_Internal_SemPost(hsem) == OS_OK);
    assert(tp2.state == OS_TASK_STATE_READY && tp3.state == OS_TASK_STATE_BLOCKED && tp1.state == OS_TASK_STATE_BLOCKED);
    assert(OS_Internal_SemPost(hsem) == OS_OK);
    assert(tp3.state == OS_TASK_STATE_READY && tp1.state == OS_TASK_STATE_BLOCKED);
    assert(OS_Internal_SemPost(hsem) == OS_OK);
    assert(tp1.state == OS_TASK_STATE_READY);
    assert_all_kernel_invariants();

    /* Same for Mutex handoff */
    currentTCB = &tp0; assert(OS_Internal_MutexLock(hmtx, OS_NO_WAIT, NULL) == OS_OK);
    currentTCB = &tp1; assert(OS_Internal_MutexLock(hmtx, OS_WAIT_FOREVER, &r1) == OS_INTERNAL_BLOCKED);
    currentTCB = &tp2; assert(OS_Internal_MutexLock(hmtx, OS_WAIT_FOREVER, &r2) == OS_INTERNAL_BLOCKED);
    currentTCB = &tp3; assert(OS_Internal_MutexLock(hmtx, OS_WAIT_FOREVER, &r3) == OS_INTERNAL_BLOCKED);
    currentTCB = &tp0; assert(OS_Internal_MutexUnlock(hmtx) == OS_OK);
    assert(tp2.state == OS_TASK_STATE_READY && tp3.state == OS_TASK_STATE_BLOCKED && tp1.state == OS_TASK_STATE_BLOCKED);
    currentTCB = &tp2; assert(OS_Internal_MutexUnlock(hmtx) == OS_OK);
    assert(tp3.state == OS_TASK_STATE_READY && tp1.state == OS_TASK_STATE_BLOCKED);
    currentTCB = &tp3; assert(OS_Internal_MutexUnlock(hmtx) == OS_OK);
    assert(tp1.state == OS_TASK_STATE_READY);
    currentTCB = &tp1; assert(OS_Internal_MutexUnlock(hmtx) == OS_OK);
    assert_all_kernel_invariants();

    /* Same for Queue Recv handoff */
    uint32_t qv1 = 0U, qv2 = 0U, qv3 = 0U, qtx = 0xAAU;
    currentTCB = &tp1; assert(OS_Internal_QueueRecv(hq, &qv1, OS_WAIT_FOREVER, &r1) == OS_INTERNAL_BLOCKED);
    currentTCB = &tp2; assert(OS_Internal_QueueRecv(hq, &qv2, OS_WAIT_FOREVER, &r2) == OS_INTERNAL_BLOCKED);
    currentTCB = &tp3; assert(OS_Internal_QueueRecv(hq, &qv3, OS_WAIT_FOREVER, &r3) == OS_INTERNAL_BLOCKED);
    currentTCB = &tp0;
    assert(OS_Internal_QueueSend(hq, &qtx, OS_NO_WAIT, NULL) == OS_OK);
    assert(tp2.state == OS_TASK_STATE_READY && qv2 == 0xAAU && tp3.state == OS_TASK_STATE_BLOCKED);
    assert(OS_Internal_QueueSend(hq, &qtx, OS_NO_WAIT, NULL) == OS_OK);
    assert(tp3.state == OS_TASK_STATE_READY && qv3 == 0xAAU && tp1.state == OS_TASK_STATE_BLOCKED);
    assert(OS_Internal_QueueSend(hq, &qtx, OS_NO_WAIT, NULL) == OS_OK);
    assert(tp1.state == OS_TASK_STATE_READY && qv1 == 0xAAU);
    assert_all_kernel_invariants();

    printf("[PASS] test_fault_detach_all_5_wait_lists (SEM/MUTEX+PI/QSEND/QRECV/EVENT + TaskExit + PrioWake)\n");
}

/* ================= 3. 3-Level Transitive PI & Uncontended OWNER_DEAD via Fault ================= */
static void test_transitive_pi_3lvl_and_uncontended_via_fault(void) {
    OS_Init();

    __attribute__((aligned(32))) static os_stack_t sL[128], sM[128], sH[128];
    __attribute__((aligned(8)))  static os_tcb_t tL, tM, tH;
    assert(OS_TaskCreate(&tL, "pi_low",  dummy_task, sL, sizeof(sL),  3) == OS_OK);
    assert(OS_TaskCreate(&tM, "pi_mid",  dummy_task, sM, sizeof(sM),  7) == OS_OK);
    assert(OS_TaskCreate(&tH, "pi_high", dummy_task, sH, sizeof(sH), 15) == OS_OK);

    os_handle_t m1 = OS_Kernel_MutexCreateShared("pi_m1");
    os_handle_t m2 = OS_Kernel_MutexCreateShared("pi_m2");
    os_handle_t mu = OS_Kernel_MutexCreateShared("pi_uncont");
    host_open_named_all();
    assert(m1 > 0 && m2 > 0 && mu > 0);

    /* Low locks m1 + uncontended mu; Mid locks m2 and blocks on m1; High blocks on m2 */
    currentTCB = &tL;
    assert(OS_Internal_MutexLock(m1, OS_NO_WAIT, NULL) == OS_OK);
    assert(OS_Internal_MutexLock(mu, OS_NO_WAIT, NULL) == OS_OK);

    uint32_t retM = 0U, retH = 0U;
    currentTCB = &tM;
    assert(OS_Internal_MutexLock(m2, OS_NO_WAIT, NULL) == OS_OK);
    assert(OS_Internal_MutexLock(m1, OS_WAIT_FOREVER, &retM) == OS_INTERNAL_BLOCKED);
    assert(tL.priority == 7U);

    currentTCB = &tH;
    assert(OS_Internal_MutexLock(m2, OS_WAIT_FOREVER, &retH) == OS_INTERNAL_BLOCKED);
    assert(tM.priority == 15U);
    assert(tL.priority == 15U); /* 3-level transitive PI boost! */
    assert_all_kernel_invariants();

    /* Low faults via OS_Kernel_HandleUserFault -> Mid wakes with OS_ERR_OWNER_DEAD,
     * mu gets OS_IPC_FLAG_OWNER_DEAD persisted without waiters! */
    assert(OS_Kernel_HandleUserFault(&tL) == false);
    assert(tL.state == OS_TASK_STATE_TERMINATED);
    assert(tM.state == OS_TASK_STATE_READY);
    assert((os_status_t)(int32_t)retM == OS_ERR_OWNER_DEAD);
    assert(tM.priority == 15U); /* Still boosted by High waiting on m2 */
    assert_all_kernel_invariants();

    /* Mid unlocks m1 and m2 -> High wakes with OS_OK and Mid drops back to 7 */
    currentTCB = &tM;
    assert(OS_Internal_MutexUnlock(m1) == OS_OK);
    assert(tM.priority == 15U);
    assert(OS_Internal_MutexUnlock(m2) == OS_OK);
    assert(tM.priority == 7U);
    assert(tH.state == OS_TASK_STATE_READY);
    assert((os_status_t)(int32_t)retH == OS_OK);
    assert_all_kernel_invariants();

    /* High unlocks m2, then locks uncontended mu -> MUST observe persisted OS_ERR_OWNER_DEAD! */
    currentTCB = &tH;
    assert(OS_Internal_MutexUnlock(m2) == OS_OK);
    assert(OS_Internal_MutexLock(mu, OS_NO_WAIT, NULL) == OS_ERR_OWNER_DEAD);
    assert(OS_Internal_MutexUnlock(mu) == OS_OK);
    /* Next lock after clean recovery returns OS_OK */
    assert(OS_Internal_MutexLock(mu, OS_NO_WAIT, NULL) == OS_OK);
    assert(OS_Internal_MutexUnlock(mu) == OS_OK);
    assert_all_kernel_invariants();

    printf("[PASS] test_transitive_pi_3lvl_and_uncontended_via_fault\n");
}

/* ================= 4. Handle Forging, Stale Gen & OS_Ipc_GetInfo Gate ================= */
/* The running task holds the exact handles, but every operation on all four types must be refused */
static void assert_all_denied(os_handle_t sem, os_handle_t mtx, os_handle_t q, os_handle_t ev) {
    uint32_t v = 0U, w = 0U;
    assert(OS_Internal_SemWait(sem, OS_NO_WAIT, NULL) == (int32_t)OS_ERR_PERM);
    assert(OS_Internal_SemPost(sem) == OS_ERR_PERM);
    assert(OS_Internal_SemDestroy(sem) == OS_ERR_PERM);
    assert(OS_Internal_MutexLock(mtx, OS_NO_WAIT, NULL) == (int32_t)OS_ERR_PERM);
    assert(OS_Internal_MutexUnlock(mtx) == OS_ERR_PERM);
    assert(OS_Internal_MutexDestroy(mtx) == OS_ERR_PERM);
    assert(OS_Internal_QueueGetItemSize(q, &v) == OS_ERR_PERM);
    assert(OS_Internal_QueueGetStats(q, &v, &w) == OS_ERR_PERM);
    assert(OS_Internal_QueueSend(q, &v, OS_NO_WAIT, NULL) == (int32_t)OS_ERR_PERM);
    assert(OS_Internal_QueueRecv(q, &v, OS_NO_WAIT, NULL) == (int32_t)OS_ERR_PERM);
    assert(OS_Internal_QueueDestroy(q) == OS_ERR_PERM);
    assert(OS_Internal_EventSet(ev, 1U) == OS_ERR_PERM);
    assert(OS_Internal_EventClear(ev, 1U) == OS_ERR_PERM);
    assert(OS_Internal_EventWait(ev, 1U, OS_EVENT_WAIT_ANY, NULL, OS_NO_WAIT, NULL) == (int32_t)OS_ERR_PERM);
    assert(OS_Internal_EventDestroy(ev) == OS_ERR_PERM);
}

static void test_handle_forging_and_discovery_acl(void) {
    OS_Init();

    __attribute__((aligned(32))) static os_stack_t sP[128], sU1[128], sU2[128];
    __attribute__((aligned(8)))  static os_tcb_t tP, tU1, tU2;
    assert(OS_TaskCreatePrivileged(&tP, "priv", dummy_task, sP, sizeof(sP), 10) == OS_OK);
    assert(OS_TaskCreate(&tU1, "user_lookup", dummy_task, sU1, sizeof(sU1), 6) == OS_OK);
    assert(OS_TaskCreate(&tU2, "user_nolook", dummy_task, sU2, sizeof(sU2), 6) == OS_OK);
    /* Strip OS_CAP_IPC_LOOKUP from tU2 */
    assert(OS_Kernel_SetTaskCaps(&tU2, OS_CAP_IPC_CREATE | OS_CAP_GPIO, OS_GPIO_DEFAULT_USER_MASK, 4U) == OS_OK);

    /* Privileged creates KERNEL_ONLY objects of all 4 types */
    currentTCB = &tP;
    os_handle_t k_sem = OS_Internal_SemCreate("kern_s", 1U, 2U);
    os_handle_t k_mtx = OS_Internal_MutexCreate("kern_m");
    os_handle_t k_q   = OS_Internal_QueueCreate("kern_q", sizeof(uint32_t), 2U);
    os_handle_t k_ev  = OS_Internal_EventCreate("kern_e");
    assert(k_sem > 0 && k_mtx > 0 && k_q > 0 && k_ev > 0);

    /* User tU1 creates one User object of each type + tests stale gen via destroy+recreate */
    currentTCB = &tU1;
    os_handle_t u_sem_old = OS_Internal_SemCreate("u_sem", 1U, 2U);
    assert(u_sem_old > 0);
    assert(OS_Internal_SemDestroy(u_sem_old) == OS_OK);
    os_handle_t u_sem = OS_Internal_SemCreate("u_sem", 1U, 2U);
    assert(u_sem > 0 && u_sem != u_sem_old); /* gen incremented! */

    /* 1. Discovery gate: tU2 (no IPC_LOOKUP) MUST get OS_ERR_PERM on Find AND OS_Ipc_GetInfo */
    currentTCB = &tU2;
    assert(OS_Internal_IpcFind("u_sem")  == (os_handle_t)OS_ERR_PERM);
    assert(OS_Internal_IpcFind("kern_s") == (os_handle_t)OS_ERR_PERM);
    os_ipc_info_t info;
    assert(OS_Ipc_GetInfo(0U, &info) == OS_ERR_PERM);

    /* 2. tU1 (has IPC_LOOKUP) sees KERNEL_ONLY handles masked to 0 and User handles unmasked */
    currentTCB = &tU1;
    uint32_t seen_k_masked = 0U, seen_u_unmasked = 0U;
    for (uint32_t i = 0U; OS_Ipc_GetInfo(i, &info) == OS_OK; i++) {
        if (strncmp(info.name, "kern_", 5) == 0) {
            assert(info.handle == 0);
            seen_k_masked++;
        } else if (strcmp(info.name, "u_sem") == 0) {
            assert(info.handle == u_sem);
            seen_u_unmasked++;
        }
    }
    assert(seen_k_masked == 4U && seen_u_unmasked == 1U);

    /* 3. Exhaustive handle forging from tU2 against KERNEL_ONLY + stale + invalid handles */
    currentTCB = &tU2;
    uint32_t dummy_u32 = 0U;
    /* Exact KERNEL_ONLY handles MUST fail with OS_ERR_PERM on every operation */
    assert(OS_Internal_SemWait(k_sem, OS_NO_WAIT, NULL) == OS_ERR_PERM);
    assert(OS_Internal_SemPost(k_sem)                   == OS_ERR_PERM);
    assert(OS_Internal_SemDestroy(k_sem)                == OS_ERR_PERM);
    assert(OS_Internal_MutexLock(k_mtx, OS_NO_WAIT, NULL) == OS_ERR_PERM);
    assert(OS_Internal_MutexUnlock(k_mtx)               == OS_ERR_PERM);
    assert(OS_Internal_MutexDestroy(k_mtx)              == OS_ERR_PERM);
    assert(OS_Internal_QueueSend(k_q, &dummy_u32, OS_NO_WAIT, NULL) == OS_ERR_PERM);
    assert(OS_Internal_QueueRecv(k_q, &dummy_u32, OS_NO_WAIT, NULL) == OS_ERR_PERM);
    assert(OS_Internal_QueueGetStats(k_q, &dummy_u32, &dummy_u32)   == OS_ERR_PERM);
    assert(OS_Internal_QueueDestroy(k_q)                == OS_ERR_PERM);
    assert(OS_Internal_EventSet(k_ev, 1U)               == OS_ERR_PERM);
    assert(OS_Internal_EventClear(k_ev, 1U)             == OS_ERR_PERM);
    assert(OS_Internal_EventWait(k_ev, 1U, 0U, &dummy_u32, OS_NO_WAIT, NULL) == OS_ERR_PERM);
    assert(OS_Internal_EventDestroy(k_ev)               == OS_ERR_PERM);

    /* Stale generation, zero, negative, INT32_MAX, wrong type, out-of-bounds index */
    static const os_handle_t bad_handles[] = {
        0, -1, -100, INT32_MAX,
        (os_handle_t)((0UL << OS_HANDLE_TYPE_SHIFT) | (1UL << OS_HANDLE_GEN_SHIFT) | 0UL),
        (os_handle_t)((5UL << OS_HANDLE_TYPE_SHIFT) | (1UL << OS_HANDLE_GEN_SHIFT) | 0UL),
        (os_handle_t)((OS_OBJ_SEM << OS_HANDLE_TYPE_SHIFT) | (1UL << OS_HANDLE_GEN_SHIFT) | 250UL),
        (os_handle_t)((OS_OBJ_SEM << OS_HANDLE_TYPE_SHIFT) | (0UL << OS_HANDLE_GEN_SHIFT) | 0UL),
        (os_handle_t)((OS_OBJ_SEM << OS_HANDLE_TYPE_SHIFT) | (0xFFFFFUL << OS_HANDLE_GEN_SHIFT) | 0UL),
    };
    assert(OS_Internal_SemWait(u_sem_old, OS_NO_WAIT, NULL) == OS_ERR_INVALID_HANDLE);
    for (size_t i = 0U; i < sizeof(bad_handles) / sizeof(bad_handles[0]); i++) {
        assert(OS_Internal_SemWait(bad_handles[i], OS_NO_WAIT, NULL) == OS_ERR_INVALID_HANDLE);
        assert(OS_Internal_MutexLock(bad_handles[i], OS_NO_WAIT, NULL) == OS_ERR_INVALID_HANDLE);
        assert(OS_Internal_QueueRecv(bad_handles[i], &dummy_u32, OS_NO_WAIT, NULL) == OS_ERR_INVALID_HANDLE);
        assert(OS_Internal_EventSet(bad_handles[i], 1U) == OS_ERR_INVALID_HANDLE);
    }

    /* Cross-type confusion: passing valid k_mtx handle to SemWait -> OS_ERR_INVALID_HANDLE */
    assert(OS_Internal_SemWait(k_mtx, OS_NO_WAIT, NULL) == OS_ERR_INVALID_HANDLE);
    assert(OS_Internal_MutexLock(k_sem, OS_NO_WAIT, NULL) == OS_ERR_INVALID_HANDLE);

    /* 4. Guessed handles: the exact handle of another User task's object is well-formed and points to a
     * live object, but does not authorize the caller. Fresh slots have gen=1, so guessing is trivial. */
    currentTCB = &tU1;
    os_handle_t u_mtx = OS_Internal_MutexCreate("u_coop_m");
    os_handle_t u_q   = OS_Internal_QueueCreate("u_q", sizeof(uint32_t), 2U);
    os_handle_t u_ev  = OS_Internal_EventCreate("u_ev");
    uint32_t secret = 1234U;
    assert(u_mtx > 0 && u_q > 0 && u_ev > 0);
    assert(OS_Internal_QueueSend(u_q, &secret, OS_NO_WAIT, NULL) == OS_OK);
    assert(os_handle_make(OS_OBJ_MUTEX, 1U, os_handle_idx(u_mtx)) == u_mtx);

    currentTCB = &tU2;
    assert_all_denied(u_sem, u_mtx, u_q, u_ev);
    currentTCB = &tU1; /* The attempts left no trace */
    uint32_t cnt = 0U, spc = 0U;
    assert(OS_Internal_QueueGetStats(u_q, &cnt, &spc) == OS_OK && cnt == 1U && spc == 1U);
    assert(OS_Internal_SemWait(u_sem, OS_NO_WAIT, NULL) == OS_OK);
    assert(OS_Internal_SemWait(u_sem, OS_NO_WAIT, NULL) == OS_ERR_TIMEOUT);
    assert(OS_Internal_EventWait(u_ev, 1U, OS_EVENT_WAIT_ANY, NULL, OS_NO_WAIT, NULL) == OS_ERR_TIMEOUT);

    /* Not even SYS_ADMIN, which can list the handles, may use them without a lookup */
    __attribute__((aligned(32))) static os_stack_t sAdm[128], sU3[128];
    __attribute__((aligned(8)))  static os_tcb_t tAdm, tU3;
    assert(OS_TaskCreateWithFlags(&tAdm, "adm", dummy_task, sAdm, sizeof(sAdm), 6, OS_TASK_FLAG_SYS_ADMIN) == OS_OK);
    currentTCB = &tAdm;
    assert(OS_Internal_MutexLock(u_mtx, OS_NO_WAIT, NULL) == (int32_t)OS_ERR_PERM);

    /* 5. The lookup by name grants exactly the object found, to exactly the task that found it */
    assert(OS_TaskCreate(&tU3, "user_find", dummy_task, sU3, sizeof(sU3), 6) == OS_OK);
    currentTCB = &tU3;
    assert_all_denied(u_sem, u_mtx, u_q, u_ev);
    assert(OS_Internal_IpcFind("u_coop_m") == u_mtx);
    assert(OS_Internal_MutexLock(u_mtx, OS_NO_WAIT, NULL) == OS_OK);
    assert(OS_Internal_MutexUnlock(u_mtx) == OS_OK);
    assert(OS_Internal_MutexDestroy(u_mtx) == OS_ERR_PERM); /* Destroy still needs the creator */
    assert(OS_Internal_SemPost(u_sem) == OS_ERR_PERM);
    assert(OS_Internal_QueueRecv(u_q, &secret, OS_NO_WAIT, NULL) == (int32_t)OS_ERR_PERM);
    assert(OS_Internal_EventSet(u_ev, 1U) == OS_ERR_PERM);
    assert(OS_Internal_IpcFind("u_sem") == u_sem && OS_Internal_IpcFind("u_q") == u_q && OS_Internal_IpcFind("u_ev") == u_ev);
    assert(OS_Internal_SemPost(u_sem) == OS_OK);
    assert(OS_Internal_QueueRecv(u_q, &secret, OS_NO_WAIT, NULL) == OS_OK && secret == 1234U);
    assert(OS_Internal_EventSet(u_ev, 1U) == OS_OK);

    /* 6. Access does not survive the object: whoever reuses its slot does not inherit the old users */
    currentTCB = &tU1;
    assert(OS_Internal_SemDestroy(u_sem) == OS_OK && OS_Internal_MutexDestroy(u_mtx) == OS_OK);
    assert(OS_Internal_QueueDestroy(u_q) == OS_OK && OS_Internal_EventDestroy(u_ev) == OS_OK);
    currentTCB = &tU2;
    os_handle_t n_sem = OS_Internal_SemCreate(NULL, 0U, 2U);
    os_handle_t n_mtx = OS_Internal_MutexCreate(NULL);
    os_handle_t n_q   = OS_Internal_QueueCreate(NULL, sizeof(uint32_t), 2U);
    os_handle_t n_ev  = OS_Internal_EventCreate(NULL);
    assert(n_sem > 0 && n_mtx > 0 && n_q > 0 && n_ev > 0);
    assert(os_handle_idx(n_sem) == os_handle_idx(u_sem) && os_handle_idx(n_mtx) == os_handle_idx(u_mtx));
    assert(os_handle_idx(n_q) == os_handle_idx(u_q) && os_handle_idx(n_ev) == os_handle_idx(u_ev));
    currentTCB = &tU1;
    assert_all_denied(n_sem, n_mtx, n_q, n_ev);
    currentTCB = &tU3;
    assert_all_denied(n_sem, n_mtx, n_q, n_ev);
    currentTCB = &tU2;
    assert(OS_Internal_SemPost(n_sem) == OS_OK && OS_Internal_EventSet(n_ev, 1U) == OS_OK);

    /* 7. Kernel context and ISRs are not subject to the list, whoever is running */
    currentTCB = &tU3;
    assert(OS_SemPostFromISR(n_sem) == OS_OK && OS_EventSetFromISR(n_ev, 2U) == OS_OK);
    currentTCB = &tP;
    assert(OS_Internal_MutexLock(n_mtx, OS_NO_WAIT, NULL) == OS_OK && OS_Internal_MutexUnlock(n_mtx) == OS_OK);

    assert_all_kernel_invariants();
    printf("[PASS] test_handle_forging_and_discovery_acl (KERNEL_ONLY ACL + guessed handles + access list)\n");
}

/* ================= 5. Simultaneous 4-Pool Exhaustion vs OS_IPC_PRIV_RESERVE ================= */
static void test_4pool_simultaneous_exhaustion_vs_reserve(void) {
    OS_Init();

    __attribute__((aligned(32))) static os_stack_t sP[128], sU[128];
    __attribute__((aligned(8)))  static os_tcb_t tP, tU;
    assert(OS_TaskCreatePrivileged(&tP, "priv_drv", dummy_task, sP, sizeof(sP), 10) == OS_OK);
    assert(OS_TaskCreate(&tU, "user_hog", dummy_task, sU, sizeof(sU), 5) == OS_OK);
    /* High per-task quota so pool reserve (OS_IPC_PRIV_RESERVE = 4) is the active limit */
    assert(OS_Kernel_SetTaskCaps(&tU, OS_CAP_DEFAULT_USER, OS_GPIO_DEFAULT_USER_MASK, 64U) == OS_OK);

    currentTCB = &tU;

    /* 1. Name-squatting blocked on all 4 types */
    assert(OS_Internal_SemCreate("cyw43_sq", 0U, 1U)     == (os_handle_t)OS_ERR_PERM);
    assert(OS_Internal_MutexCreate("lwip_sq")            == (os_handle_t)OS_ERR_PERM);
    assert(OS_Internal_QueueCreate("ssh_sq", 4U, 2U)     == (os_handle_t)OS_ERR_PERM);
    assert(OS_Internal_EventCreate("kern_sq")            == (os_handle_t)OS_ERR_PERM);

    /* 2. Saturate ALL 4 pools up to (MAX - OS_IPC_PRIV_RESERVE) from User Mode */
    char nm[OS_IPC_NAME_MAX];
    for (uint32_t i = 0U; i < OS_MAX_SEMS - OS_IPC_PRIV_RESERVE; i++) {
        snprintf(nm, sizeof(nm), "us_%lu", (unsigned long)i);
        assert(OS_Internal_SemCreate(nm, 0U, 1U) > 0);
    }
    assert(OS_Internal_SemCreate("us_over", 0U, 1U) == (os_handle_t)OS_ERR_NO_MEM);

    for (uint32_t i = 0U; i < OS_MAX_MUTEXES - OS_IPC_PRIV_RESERVE; i++) {
        snprintf(nm, sizeof(nm), "um_%lu", (unsigned long)i);
        assert(OS_Internal_MutexCreate(nm) > 0);
    }
    assert(OS_Internal_MutexCreate("um_over") == (os_handle_t)OS_ERR_NO_MEM);

    for (uint32_t i = 0U; i < OS_MAX_QUEUES - OS_IPC_PRIV_RESERVE; i++) {
        snprintf(nm, sizeof(nm), "uq_%lu", (unsigned long)i);
        assert(OS_Internal_QueueCreate(nm, sizeof(uint32_t), 2U) > 0);
    }
    assert(OS_Internal_QueueCreate("uq_over", sizeof(uint32_t), 2U) == (os_handle_t)OS_ERR_NO_MEM);

    for (uint32_t i = 0U; i < OS_MAX_EVENTS - OS_IPC_PRIV_RESERVE; i++) {
        snprintf(nm, sizeof(nm), "ue_%lu", (unsigned long)i);
        assert(OS_Internal_EventCreate(nm) > 0);
    }
    assert(OS_Internal_EventCreate("ue_over") == (os_handle_t)OS_ERR_NO_MEM);

    /* 3. Privileged drivers MUST still allocate all OS_IPC_PRIV_RESERVE (4) slots in ALL 4 pools! */
    currentTCB = &tP;
    for (uint32_t i = 0U; i < OS_IPC_PRIV_RESERVE; i++) {
        snprintf(nm, sizeof(nm), "cyw43_s%lu", (unsigned long)i);
        assert(OS_Internal_SemCreate(nm, 0U, 1U) > 0);
        snprintf(nm, sizeof(nm), "lwip_m%lu", (unsigned long)i);
        assert(OS_Internal_MutexCreate(nm) > 0);
        snprintf(nm, sizeof(nm), "ssh_q%lu", (unsigned long)i);
        assert(OS_Internal_QueueCreate(nm, sizeof(uint32_t), 2U) > 0);
        snprintf(nm, sizeof(nm), "kern_e%lu", (unsigned long)i);
        assert(OS_Internal_EventCreate(nm) > 0);
    }
    /* Next Privileged create on each full pool returns OS_ERR_NO_MEM */
    assert(OS_Internal_SemCreate("cyw43_s_full", 0U, 1U)     == (os_handle_t)OS_ERR_NO_MEM);
    assert(OS_Internal_MutexCreate("lwip_m_full")            == (os_handle_t)OS_ERR_NO_MEM);
    assert(OS_Internal_QueueCreate("ssh_q_full", 4U, 2U)     == (os_handle_t)OS_ERR_NO_MEM);
    assert(OS_Internal_EventCreate("kern_e_full")            == (os_handle_t)OS_ERR_NO_MEM);

    assert_all_kernel_invariants();
    printf("[PASS] test_4pool_simultaneous_exhaustion_vs_reserve (4x reserve intact + 4x name-squat blocked)\n");
}

/* ================= 6. Full RP2350 MMIO Matrix, MPU Adjacency & Syscall Probes ================= */
static void test_mpu_full_mmio_and_adjacency_matrix(void) {
    OS_Init();

    __attribute__((aligned(32))) static os_stack_t sA[128], sB[128], sC[128], sUnreg[128];
    __attribute__((aligned(8)))  static os_tcb_t tA, tB, tC, tUnreg;
    memset(&tUnreg, 0, sizeof(tUnreg));
    (void)sUnreg;
    assert(OS_TaskCreate(&tA, "mpu_a", dummy_task, sA, sizeof(sA), 5) == OS_OK);
    assert(OS_TaskCreate(&tB, "mpu_b", dummy_task, sB, sizeof(sB), 5) == OS_OK);
    assert(OS_TaskCreate(&tC, "mpu_c", dummy_task, sC, sizeof(sC), 5) == OS_OK);

    uintptr_t ud = OS_Port_UserDomainsStart();

    /* 1. All 9 RP2350 allowlisted MMIO bases accepted for 4 KB, rejected if +32 B overrun or 4128 B */
    static const uint32_t allow_mmio[] = {
        0x40070000UL, 0x40078000UL, 0x40080000UL, 0x40088000UL,
        0x40090000UL, 0x40098000UL, 0x400A0000UL, 0x400A8000UL, 0x400B8000UL
    };
    for (size_t i = 0U; i < sizeof(allow_mmio) / sizeof(allow_mmio[0]); i++) {
        /* Use fresh Init per group of 3 so we don't hit 4-region cap */
        if (i % 3U == 0U && i > 0U) {
            OS_Init();
            assert(OS_TaskCreate(&tA, "mpu_a", dummy_task, sA, sizeof(sA), 5) == OS_OK);
        }
        assert(OS_MPU_AddTaskRegion(&tA, allow_mmio[i] + 32U, 4096U, OS_MPU_ATTR_USER_DEVICE_MMIO, false) == OS_ERR_PERM);
        assert(OS_MPU_AddTaskRegion(&tA, allow_mmio[i],       4128U, OS_MPU_ATTR_USER_DEVICE_MMIO, false) == OS_ERR_PERM);
        assert(OS_MPU_AddTaskRegion(&tA, allow_mmio[i],       4096U, OS_MPU_ATTR_USER_DEVICE_MMIO, false) == OS_OK);
    }

    /* 2. Critical RP2350 peripherals ALL rejected with OS_ERR_PERM */
    OS_Init();
    assert(OS_TaskCreate(&tA, "mpu_a", dummy_task, sA, sizeof(sA), 5) == OS_OK);
    assert(OS_TaskCreate(&tB, "mpu_b", dummy_task, sB, sizeof(sB), 5) == OS_OK);
    assert(OS_TaskCreate(&tC, "mpu_c", dummy_task, sC, sizeof(sC), 5) == OS_OK);

    static const uint32_t deny_mmio[] = {
        0x400B0000UL, /* TIMER0 */
        0x40020000UL, /* RESETS */
        0x400D8000UL, /* WATCHDOG */
        0x50000000UL, /* DMA */
        0x40060000UL, /* ACCESSCTRL */
        0x40120000UL, /* OTP */
        0xD0000000UL, /* SIO */
        0xE000E000UL, /* PPB/SCB/MPU/NVIC */
        0x40028000UL, /* IO_BANK0 */
        0x40038000UL, /* PADS_BANK0 */
        0x400F8000UL, /* SHA256 */
        0x400F0000UL  /* TRNG */
    };
    for (size_t i = 0U; i < sizeof(deny_mmio) / sizeof(deny_mmio[0]); i++) {
        assert(OS_MPU_AddTaskRegion(&tA, deny_mmio[i], 4096U, OS_MPU_ATTR_USER_DEVICE_MMIO, false) == OS_ERR_PERM);
    }

    /* 3. Error & boundary matrix for OS_MPU_AddTaskRegion */
    assert(OS_MPU_AddTaskRegion(NULL, ud, 256U, OS_MPU_ATTR_USER_RW_DATA, false) == OS_ERR_PARAM);
    assert(OS_MPU_AddTaskRegion(OS_Kernel_GetIdleTCB(), ud, 256U, OS_MPU_ATTR_USER_RW_DATA, false) == OS_ERR_PARAM);
    assert(OS_MPU_AddTaskRegion(&tUnreg, ud, 256U, OS_MPU_ATTR_USER_RW_DATA, false) == OS_ERR_NOT_FOUND);
    assert(OS_MPU_AddTaskRegion(&tA, ud, 0U, OS_MPU_ATTR_USER_RW_DATA, false) == OS_ERR_PARAM);
    assert(OS_MPU_AddTaskRegion(&tA, ud + 1U, 256U, OS_MPU_ATTR_USER_RW_DATA, false) == OS_ERR_PARAM);
    assert(OS_MPU_AddTaskRegion(&tA, ud, 257U, OS_MPU_ATTR_USER_RW_DATA, false) == OS_ERR_PARAM);
    assert(OS_MPU_AddTaskRegion(&tA, UINTPTR_MAX - 31U, 64U, OS_MPU_ATTR_USER_RW_DATA, false) == OS_ERR_PARAM);
    assert(OS_MPU_AddTaskRegion(&tA, ud, 256U, 99U, false) == OS_ERR_PARAM);
    assert(OS_MPU_AddTaskRegion(&tA, (uintptr_t)sA, 256U, OS_MPU_ATTR_USER_RW_DATA, false) == OS_ERR_PERM); /* outside domains */
    assert(OS_MPU_AddTaskRegion(&tA, ud, OS_MPU_MAX_USER_DOMAIN_BYTES + 32U, OS_MPU_ATTR_USER_RW_DATA, false) == OS_ERR_PARAM);

    /* Exact adjacency (base+size == other_base) ALLOWED; 32B overlap REJECTED */
    assert(OS_MPU_AddTaskRegion(&tA, ud + 0U,   256U, OS_MPU_ATTR_USER_RW_DATA, false) == OS_OK);
    assert(OS_MPU_AddTaskRegion(&tA, ud + 256U, 256U, OS_MPU_ATTR_USER_RW_DATA, true)  == OS_OK); /* adjacent! */
    assert(OS_MPU_AddTaskRegion(&tA, ud + 224U, 64U,  OS_MPU_ATTR_USER_RW_DATA, false) == OS_ERR_PERM); /* own overlap */
    assert(OS_MPU_AddTaskRegion(&tA, 0x400B8000UL, 4096U, OS_MPU_ATTR_USER_DEVICE_MMIO, false) == OS_OK);
    assert(OS_MPU_AddTaskRegion(&tA, ud + 512U, 256U, OS_MPU_ATTR_USER_RO_DATA, true)  == OS_OK);
    /* 5th region rejected with OS_ERR_NO_MEM */
    assert(OS_MPU_AddTaskRegion(&tA, ud + 768U, 256U, OS_MPU_ATTR_USER_RW_DATA, false) == OS_ERR_NO_MEM);

    /* Cross-task asymmetric sharing & private protection */
    assert(OS_MPU_AddTaskRegion(&tB, ud + 256U, 256U, OS_MPU_ATTR_USER_RO_DATA, true)  == OS_OK);   /* shared OK */
    assert(OS_MPU_AddTaskRegion(&tB, ud + 256U, 256U, OS_MPU_ATTR_USER_RW_DATA, false) == OS_ERR_PERM); /* own overlap */
    assert(OS_MPU_AddTaskRegion(&tC, ud + 0U,   256U, OS_MPU_ATTR_USER_RW_DATA, true)  == OS_ERR_PERM); /* overlaps A priv */
    assert(OS_MPU_AddTaskRegion(&tC, ud + 256U, 256U, OS_MPU_ATTR_USER_RW_DATA, false) == OS_ERR_PERM); /* non-shared vs shared */
    assert(OS_MPU_AddTaskRegion(&tC, ud + 768U, 256U, OS_MPU_ATTR_USER_RW_DATA, false) == OS_OK);

    /* Stack-vs-domain overlap defense (own stack & cross-task stack inside user domains) */
    __attribute__((aligned(8))) static os_tcb_t tStkInDom;
    os_stack_t *dom_stk = (os_stack_t *)(void *)(ud + 4096U);
    assert(OS_TaskCreate(&tStkInDom, "stk_dom", dummy_task, dom_stk, 512U, 5) == OS_OK);
    assert(OS_MPU_AddTaskRegion(&tStkInDom, ud + 4096U, 256U, OS_MPU_ATTR_USER_RW_DATA, false) == OS_ERR_PERM); /* own stack */
    assert(OS_MPU_AddTaskRegion(&tC,        ud + 4096U, 256U, OS_MPU_ATTR_USER_RW_DATA, false) == OS_ERR_PERM); /* other stack */
    OS_MPU_Switch(&tA);

    /* 4. Adversarial syscall pointer validation (read, write, blocking out) */
    const uint32_t *stk_frame_a = (const uint32_t *)&sA[80];
    const uint32_t *stk_frame_b = (const uint32_t *)&sB[80];
    assert(!OS_Syscall_ValidateUserBuffer(NULL, ud, 4U, false));
    assert(OS_Syscall_ValidateUserBuffer(&tA, 0U, 0U, true)); /* len==0 always true */
    /* Privileged caller bypass + wraparound guard */
    __attribute__((aligned(32))) static os_stack_t sPriv[128];
    __attribute__((aligned(8)))  static os_tcb_t tPriv;
    assert(OS_TaskCreatePrivileged(&tPriv, "mpu_priv", dummy_task, sPriv, sizeof(sPriv), 10) == OS_OK);
    assert(OS_Syscall_ValidateUserBuffer(&tPriv, ud, 16U, true));
    assert(!OS_Syscall_ValidateUserBuffer(&tPriv, UINTPTR_MAX - 8U, 32U, true));
    /* ValidateBlockingOut edge cases: NULL tcb, len==0, NULL frame, frame wraparound, basic vs FPU frame overlap */
    assert(!OS_Syscall_ValidateBlockingOut(NULL, stk_frame_a, 0xFFFFFFFDUL, ud, 16U));
    assert(OS_Syscall_ValidateBlockingOut(&tA, stk_frame_a, 0xFFFFFFFDUL, 0U, 0U));
    assert(!OS_Syscall_ValidateBlockingOut(&tA, NULL, 0xFFFFFFFDUL, (uintptr_t)&sA[96], 16U));
    assert(!OS_Syscall_ValidateBlockingOut(&tA, (const uint32_t *)(UINTPTR_MAX - 16U), 0xFFFFFFFDUL, (uintptr_t)&sA[96], 16U));
    assert(!OS_Syscall_ValidateBlockingOut(&tA, stk_frame_a, 0xFFFFFFFDUL, (uintptr_t)&sA[78], 16U)); /* overlaps basic frame */
    assert(OS_Syscall_ValidateBlockingOut(&tA, stk_frame_a, 0xFFFFFFFDUL, (uintptr_t)&sA[90], 16U));  /* >= frame + 32 (basic OK) */
    assert(!OS_Syscall_ValidateBlockingOut(&tA, stk_frame_a, 0xFFFFFFEDUL, (uintptr_t)&sA[90], 16U)); /* < frame + 104 (FPU reject!) */
    /* Own private RW domain (incl. unaligned valid pointer) */
    assert(OS_Syscall_ValidateUserBuffer(&tA, ud + 3U, 16U, true));
    assert(OS_Syscall_ValidateBlockingOut(&tA, stk_frame_a, 0xFFFFFFFDUL, ud + 3U, 16U));
    /* Own SHARED RW domain: allowed for synchronous write, FORBIDDEN for blocking out! */
    assert(OS_Syscall_ValidateUserBuffer(&tA, ud + 256U, 16U, true));
    assert(!OS_Syscall_ValidateBlockingOut(&tA, stk_frame_a, 0xFFFFFFFDUL, ud + 256U, 16U));
    /* Own MMIO domain: FORBIDDEN for both read and write syscalls */
    assert(!OS_Syscall_ValidateUserBuffer(&tA, 0x400B8000UL, 4U, false));
    assert(!OS_Syscall_ValidateUserBuffer(&tA, 0x400B8000UL, 4U, true));
    assert(!OS_Syscall_ValidateBlockingOut(&tA, stk_frame_a, 0xFFFFFFFDUL, 0x400B8000UL, 4U));
    /* USER_RO_DATA: read allowed, write & blocking out FORBIDDEN */
    assert(OS_Syscall_ValidateUserBuffer(&tB, ud + 256U, 16U, false));
    assert(!OS_Syscall_ValidateUserBuffer(&tB, ud + 256U, 16U, true));
    assert(!OS_Syscall_ValidateBlockingOut(&tB, stk_frame_b, 0xFFFFFFFDUL, ud + 256U, 16U));
    /* Cross-task private domain (tA reading/writing tC's private domain) -> FORBIDDEN */
    assert(!OS_Syscall_ValidateUserBuffer(&tA, ud + 768U, 4U, false));
    assert(!OS_Syscall_ValidateUserBuffer(&tA, ud + 768U, 4U, true));
    /* Boundary straddling & wraparound */
    assert(!OS_Syscall_ValidateUserBuffer(&tA, ud + 254U, 4U, true));
    assert(!OS_Syscall_ValidateUserBuffer(&tA, UINTPTR_MAX - 15U, 32U, false));
    assert(!OS_Syscall_ValidateUserBuffer(&tA, UINTPTR_MAX - 15U, 32U, true));
    assert(!OS_Syscall_ValidateBlockingOut(&tA, stk_frame_a, 0xFFFFFFFDUL, UINTPTR_MAX - 15U, 32U));

    /* 5. Direct OS_Syscall_Handler dispatch checks (core syscalls, capability & pointer rejection) */
    uint32_t frame[8];
    memset(frame, 0, sizeof(frame));
    /* NULL frame safe return */
    OS_Syscall_Handler(SYSCALL_YIELD, NULL, 0xFFFFFFFDUL);
    currentTCB = &tA;
    /* Core scheduling & time syscalls */
    OS_Syscall_Handler(SYSCALL_YIELD, frame, 0xFFFFFFFDUL);
    assert((os_status_t)(int32_t)frame[0] == OS_OK);
    frame[0] = 5U;
    OS_Syscall_Handler(SYSCALL_DELAY, frame, 0xFFFFFFFDUL);
    assert((os_status_t)(int32_t)frame[0] == OS_OK);
    for (int i = 0; i < 6; i++) (void)OS_Time_Update();
    currentTCB = &tA;
    frame[0] = (uint32_t)0x400B8000UL; frame[1] = 10U;
    OS_Syscall_Handler(SYSCALL_DELAY_UNTIL, frame, 0xFFFFFFFDUL);
    assert((os_status_t)(int32_t)frame[0] == OS_ERR_PARAM);
    OS_Syscall_Handler(SYSCALL_GET_TICKS, frame, 0xFFFFFFFDUL);
    assert(frame[0] >= 6U);

    /* Non-SSH task calling SYSCALL_CONSOLE_SESSION -> OS_ERR_PERM; invalid ptr on GET_IPC_INFO/SELF_INFO */
    frame[0] = OS_CONSOLE_SESSION_OP_POLL; frame[1] = 0U;
    OS_Syscall_Handler(SYSCALL_CONSOLE_SESSION, frame, 0xFFFFFFFDUL);
    assert((os_status_t)(int32_t)frame[0] == OS_ERR_PERM);
    frame[0] = 0U; frame[1] = (uint32_t)0x400B8000UL;
    OS_Syscall_Handler(SYSCALL_GET_IPC_INFO, frame, 0xFFFFFFFDUL);
    assert((os_status_t)(int32_t)frame[0] == OS_ERR_PARAM);
    frame[0] = (uint32_t)0x400B8000UL;
    OS_Syscall_Handler(SYSCALL_GET_SELF_INFO, frame, 0xFFFFFFFDUL);
    assert((os_status_t)(int32_t)frame[0] == OS_ERR_PARAM);
    /* OS_Kernel_GetNetInfo NULL param guard */
    assert(OS_Kernel_GetNetInfo(NULL) == OS_ERR_PARAM);
    /* Console SSH helpers NULL/empty edge guards */
    assert(OS_Console_SshRxPush(NULL, 4U) == 0U);
    assert(OS_Console_SshTxPop(NULL, 4U) == 0U);

    /* Unknown syscall ID -> OS_ERR_PARAM */
    OS_Syscall_Handler(999U, frame, 0xFFFFFFFDUL);
    assert((os_status_t)(int32_t)frame[0] == OS_ERR_PARAM);

    /* SYSCALL_GET_TASK_CAPS / GET_FAULT_RING / GET_NET_INFO without cap -> OS_ERR_PERM */
    frame[0] = 0U; frame[1] = (uint32_t)0x400B8000UL;
    OS_Syscall_Handler(SYSCALL_GET_TASK_CAPS, frame, 0xFFFFFFFDUL);
    assert((os_status_t)(int32_t)frame[0] == OS_ERR_PERM);

    frame[0] = 0U; frame[1] = (uint32_t)0x400B8000UL;
    OS_Syscall_Handler(SYSCALL_GET_FAULT_RING, frame, 0xFFFFFFFDUL);
    assert((os_status_t)(int32_t)frame[0] == OS_ERR_PERM);

    frame[0] = (uint32_t)0x400B8000UL;
    OS_Syscall_Handler(SYSCALL_GET_NET_INFO, frame, 0xFFFFFFFDUL);
    assert((os_status_t)(int32_t)frame[0] == OS_ERR_PERM);

    /* With OS_CAP_FAULT_VIEW granted, MMIO pointer MUST be rejected with OS_ERR_PARAM */
    assert(OS_Kernel_SetTaskCaps(&tC, OS_CAP_DEFAULT_USER | OS_CAP_FAULT_VIEW | OS_CAP_NET_INFO,
                                 OS_GPIO_DEFAULT_USER_MASK, 4U) == OS_OK);
    currentTCB = &tC;
    frame[0] = 0U; frame[1] = (uint32_t)0x400B8000UL;
    OS_Syscall_Handler(SYSCALL_GET_TASK_CAPS, frame, 0xFFFFFFFDUL);
    assert((os_status_t)(int32_t)frame[0] == OS_ERR_PARAM);

    frame[0] = 0U; frame[1] = (uint32_t)0x400B8000UL;
    OS_Syscall_Handler(SYSCALL_GET_FAULT_RING, frame, 0xFFFFFFFDUL);
    assert((os_status_t)(int32_t)frame[0] == OS_ERR_PARAM);

    frame[0] = (uint32_t)0x400B8000UL;
    OS_Syscall_Handler(SYSCALL_GET_NET_INFO, frame, 0xFFFFFFFDUL);
    assert((os_status_t)(int32_t)frame[0] == OS_ERR_PARAM);

    /* Also verify SSH console channel SYSCALL_CONSOLE_SESSION bad op -> OS_ERR_PARAM */
    tC.console_channel = OS_CONSOLE_CH_SSH;
    frame[0] = 99U;
    OS_Syscall_Handler(SYSCALL_CONSOLE_SESSION, frame, 0xFFFFFFFDUL);
    assert((os_status_t)(int32_t)frame[0] == OS_ERR_PARAM);
    frame[0] = OS_CONSOLE_SESSION_OP_POLL; frame[1] = (uint32_t)0x400B8000UL;
    OS_Syscall_Handler(SYSCALL_CONSOLE_SESSION, frame, 0xFFFFFFFDUL);
    assert((os_status_t)(int32_t)frame[0] == OS_ERR_PARAM);
    frame[0] = OS_CONSOLE_SESSION_OP_DONE; frame[1] = 0U; frame[2] = 0U;
    OS_Syscall_Handler(SYSCALL_CONSOLE_SESSION, frame, 0xFFFFFFFDUL);
    assert((os_status_t)(int32_t)frame[0] == OS_ERR_DESTROYED);

    printf("[PASS] test_mpu_full_mmio_and_adjacency_matrix (9 MMIO allow + 12 critical deny + adjacency + probes)\n");
}

/* ================= 7. Episodic Stateful Randomized Kernel Fuzzer (100,000+ ops) ================= */
static uint64_t fz_rng_next(uint64_t *st) {
    uint64_t x = *st;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    *st = x;
    return x * 2685821657736338717ULL;
}

static uint32_t fz_u32(uint64_t *st) { return (uint32_t)(fz_rng_next(st) >> 32); }

/* Independent model of the access list: the handles each task created or found since its last fault */
#define FZ_OPEN_MAX 1024U
static os_handle_t g_fz_open[8][FZ_OPEN_MAX];
static uint32_t    g_fz_n_open[8];
static uint32_t    g_fz_denied;

static bool fz_is_open(uint32_t t, os_handle_t h) {
    for (uint32_t i = 0U; i < g_fz_n_open[t]; i++) {
        if (g_fz_open[t][i] == h) return true;
    }
    return false;
}

static void fz_note_open(uint32_t t, os_handle_t h) {
    if (h > 0 && !fz_is_open(t, h)) {
        assert(g_fz_n_open[t] < FZ_OPEN_MAX);
        g_fz_open[t][g_fz_n_open[t]++] = h;
    }
}

static void fz_find_all(uint32_t t) {
    os_ipc_info_t info;
    for (uint32_t i = 0U; OS_Ipc_GetInfo(i, &info) == OS_OK; i++) {
        if (info.name[0] != '\0') fz_note_open(t, OS_Internal_IpcFind(info.name));
    }
}

/* `r` is the outcome of an operation of task `t` on `h`: live object -> refused if and only if not open */
static int32_t fz_check(uint32_t t, os_handle_t h, int32_t r) {
    if (t < 6U && r != (int32_t)OS_ERR_INVALID_HANDLE) {
        assert((r == (int32_t)OS_ERR_PERM) == !fz_is_open(t, h));
        if (r == (int32_t)OS_ERR_PERM) g_fz_denied++;
    }
    return r;
}

static void test_stateful_kernel_fuzzer_100k(void) {
    uint64_t base_seed = 0x4D4147344B524E4CULL; /* "MAG4KRNL" */
    const char *env_seed = getenv("FUZZ_SEED");
    if (env_seed != NULL && env_seed[0] != '\0') {
        uint64_t parsed = strtoull(env_seed, NULL, 0);
        if (parsed != 0ULL) base_seed = parsed;
    }
    const uint32_t target_ops = 100000U;
    const uint32_t ops_per_ep = 500U;

    uint32_t total_ops = 0U;
    uint32_t episodes  = 0U;

    /* Mandatory per-category telemetry counters */
    uint32_t cnt_sem_block    = 0U;
    uint32_t cnt_mtx_block    = 0U;
    uint32_t cnt_qsend_block  = 0U;
    uint32_t cnt_qrecv_block  = 0U;
    uint32_t cnt_evt_block    = 0U;
    uint32_t cnt_timeouts     = 0U;
    uint32_t cnt_owner_dead   = 0U;
    uint32_t cnt_restarts     = 0U;
    uint32_t cnt_quarantines  = 0U;
    uint32_t cnt_orphans      = 0U;
    uint32_t cnt_pi_multilvl  = 0U;
    uint32_t cnt_exits        = 0U;
    uint32_t cnt_destroys     = 0U;

    signal(SIGABRT, fz_abort_handler);

    __attribute__((aligned(32))) static os_stack_t stacks[8][128];
    __attribute__((aligned(8)))  static os_tcb_t   tcbs[8];
    static uint32_t ret_slots[8];
    static uint32_t io_bufs[8];

    while (total_ops < target_ops) {
        uint64_t ep_seed = base_seed ^ ((uint64_t)(episodes + 1U) * 0x9E3779B97F4A7C15ULL);
        uint64_t rng = ep_seed;
        episodes++;

        /* Update reproducible failure context BEFORE OS_Init() and every operation */
        g_fz_active_seed = ep_seed;
        g_fz_active_ep   = episodes;
        g_fz_active_op   = 0U;

        OS_Init();

        os_handle_t sems[4] = {0}, mtxs[4] = {0}, qs[3] = {0}, evs[3] = {0};
        uint32_t n_sems = 0U, n_mtxs = 0U, n_qs = 0U, n_evs = 0U;

        /* Create 8 diverse tasks: 6 User (4 restartable, 2 non-restartable) + 2 Privileged */
        static const os_priority_t prios[8] = { 2, 4, 6, 9, 12, 16, 18, 22 };
        for (int i = 0; i < 8; i++) {
            char tname[16];
            snprintf(tname, sizeof(tname), "fz_t%d", i);
            if (i >= 6) {
                assert(OS_TaskCreatePrivileged(&tcbs[i], tname, dummy_task, stacks[i], sizeof(stacks[i]), prios[i]) == OS_OK);
            } else {
                assert(OS_TaskCreate(&tcbs[i], tname, dummy_task, stacks[i], sizeof(stacks[i]), prios[i]) == OS_OK);
                if (i < 4) {
                    assert(OS_Kernel_SetTaskRestartPolicy(&tcbs[i], true, (uint8_t)(2U + (i & 1))) == OS_OK);
                }
            }
            ret_slots[i] = 0U;
            io_bufs[i] = 0U;
        }

        /* Seed 1 shared object per type so blocking & PI start immediately */
        sems[n_sems++] = OS_Kernel_SemCreateShared("fz_s0", 0U, 4U);
        mtxs[n_mtxs++] = OS_Kernel_MutexCreateShared("fz_m0");
        mtxs[n_mtxs++] = OS_Kernel_MutexCreateShared("fz_m1");
        qs[n_qs++]     = OS_Kernel_QueueCreateShared("fz_q0", sizeof(uint32_t), 2U);
        evs[n_evs++]   = OS_Kernel_EventCreateShared("fz_e0");

        memset(g_fz_n_open, 0, sizeof(g_fz_n_open));
        uint32_t ep_ops = 0U;
        uint32_t obj_seq = 1U;

        while (ep_ops < ops_per_ep && total_ops < target_ops) {
            g_fz_active_op = ep_ops;
            /* Count live User tasks; end episode early if < 3 remain so stress stays dense */
            uint32_t alive_user = 0U;
            uint32_t ready_idx[8];
            uint32_t n_ready = 0U;
            uint32_t alive_user_idx[6];
            uint32_t n_alive_user = 0U;
            for (int i = 0; i < 8; i++) {
                if (tcbs[i].state != OS_TASK_STATE_TERMINATED) {
                    if (i < 6) {
                        alive_user++;
                        alive_user_idx[n_alive_user++] = (uint32_t)i;
                    }
                    if (tcbs[i].state == OS_TASK_STATE_READY || tcbs[i].state == OS_TASK_STATE_RUNNING) {
                        ready_idx[n_ready++] = (uint32_t)i;
                    }
                }
            }
            if (alive_user < 3U) {
                break;
            }

            /* Pick an active actor (or advance time if all non-idle tasks are sleeping/blocked) */
            uint32_t op = fz_u32(&rng) % 100U;
            if (n_ready == 0U || op < 12U) {
                /* Advance RTOS ticks (fires timeouts + backoff restarts!) */
                uint32_t ticks = 1U + (fz_u32(&rng) % 25U);
                for (uint32_t t = 0U; t < ticks; t++) {
                    /* Track tasks waking from sleep_list as timeouts */
                    uint32_t blocked_before = 0U;
                    for (int i = 0; i < 8; i++) {
                        if (tcbs[i].state == OS_TASK_STATE_BLOCKED && tcbs[i].in_sleep_list) blocked_before++;
                    }
                    (void)OS_Time_Update();
                    uint32_t blocked_after = 0U;
                    for (int i = 0; i < 8; i++) {
                        if (tcbs[i].state == OS_TASK_STATE_BLOCKED && tcbs[i].in_sleep_list) blocked_after++;
                    }
                    if (blocked_before > blocked_after) {
                        cnt_timeouts += (blocked_before - blocked_after);
                    }
                }
            } else {
                uint32_t actor = ready_idx[fz_u32(&rng) % n_ready];
                currentTCB = &tcbs[actor];
                /* Mostly behave like firmware tasks (find, then use); sometimes just try the raw handle */
                if (op < 74U && (fz_u32(&rng) % 8U) != 0U) {
                    fz_find_all(actor);
                }

                if (op < 22U) {
                    /* Sem Wait / Post / PostFromISR */
                    os_handle_t h = sems[fz_u32(&rng) % n_sems];
                    uint32_t sub = fz_u32(&rng) % 3U;
                    if (sub == 0U) {
                        uint32_t to = (fz_u32(&rng) & 1U) ? (1U + (fz_u32(&rng) % 30U)) : OS_NO_WAIT;
                        if (fz_check(actor, h, OS_Internal_SemWait(h, to, &ret_slots[actor])) == OS_INTERNAL_BLOCKED) {
                            cnt_sem_block++;
                        }
                    } else if (sub == 1U) {
                        (void)fz_check(actor, h, (int32_t)OS_Internal_SemPost(h));
                    } else {
                        (void)OS_SemPostFromISR(h);
                    }
                } else if (op < 44U) {
                    /* Mutex Lock / Unlock (drives multi-level PI & OWNER_DEAD!) */
                    os_handle_t h = mtxs[fz_u32(&rng) % n_mtxs];
                    if ((fz_u32(&rng) % 10U) < 6U) {
                        uint32_t to = (fz_u32(&rng) % 3U == 0U) ? OS_NO_WAIT : (1U + (fz_u32(&rng) % 40U));
                        int32_t r = fz_check(actor, h, OS_Internal_MutexLock(h, to, &ret_slots[actor]));
                        if (r == OS_INTERNAL_BLOCKED) {
                            cnt_mtx_block++;
                            /* Check if a 2+ level PI boost occurred (owner priority > base AND owns >=1) */
                            for (int k = 0; k < 8; k++) {
                                if (tcbs[k].owned_mutexes != NULL &&
                                    tcbs[k].priority > tcbs[k].base_priority &&
                                    tcbs[k].blocked_mutex != NULL) {
                                    cnt_pi_multilvl++;
                                    break;
                                }
                            }
                        } else if (r == (int32_t)OS_ERR_OWNER_DEAD) {
                            cnt_owner_dead++;
                        }
                    } else {
                        (void)OS_Internal_MutexUnlock(h);
                    }
                } else if (op < 60U) {
                    /* Queue Send / Recv / SendFromISR */
                    os_handle_t h = qs[fz_u32(&rng) % n_qs];
                    uint32_t sub = fz_u32(&rng) % 3U;
                    uint32_t to = (fz_u32(&rng) & 1U) ? (1U + (fz_u32(&rng) % 25U)) : OS_NO_WAIT;
                    if (sub == 0U) {
                        io_bufs[actor] = total_ops;
                        if (fz_check(actor, h, OS_Internal_QueueSend(h, &io_bufs[actor], to, &ret_slots[actor])) == OS_INTERNAL_BLOCKED) {
                            cnt_qsend_block++;
                        }
                    } else if (sub == 1U) {
                        if (fz_check(actor, h, OS_Internal_QueueRecv(h, &io_bufs[actor], to, &ret_slots[actor])) == OS_INTERNAL_BLOCKED) {
                            cnt_qrecv_block++;
                        }
                    } else {
                        uint32_t v = total_ops;
                        (void)OS_QueueSendFromISR(h, &v);
                    }
                } else if (op < 74U) {
                    /* Event Wait / Set / Clear / SetFromISR */
                    os_handle_t h = evs[fz_u32(&rng) % n_evs];
                    uint32_t sub = fz_u32(&rng) % 4U;
                    uint32_t mask = 1UL << (fz_u32(&rng) & 3U);
                    if (sub == 0U) {
                        uint32_t opts = (fz_u32(&rng) & 1U) ? OS_EVENT_WAIT_ALL : OS_EVENT_WAIT_ANY;
                        if (fz_u32(&rng) & 2U) opts |= OS_EVENT_CLEAR_ON_EXIT;
                        uint32_t to = 1U + (fz_u32(&rng) % 25U);
                        if (fz_check(actor, h, OS_Internal_EventWait(h, mask, opts, &io_bufs[actor], to, &ret_slots[actor])) == OS_INTERNAL_BLOCKED) {
                            cnt_evt_block++;
                        }
                    } else if (sub == 1U) {
                        (void)fz_check(actor, h, (int32_t)OS_Internal_EventSet(h, mask));
                    } else if (sub == 2U) {
                        (void)fz_check(actor, h, (int32_t)OS_Internal_EventClear(h, mask));
                    } else {
                        (void)OS_EventSetFromISR(h, mask);
                    }
                } else if (op < 84U) {
                    /* Dynamic Create / Destroy (exercises quota, orphan mutexes, generation wrap) */
                    char nm[16];
                    snprintf(nm, sizeof(nm), "d_%lu", (unsigned long)(obj_seq++));
                    uint32_t sub = fz_u32(&rng) % 8U;
                    if (sub == 0U && n_sems < 4U) {
                        os_handle_t nh = OS_Internal_SemCreate(nm, 0U, 2U);
                        if (nh > 0) sems[n_sems++] = nh;
                        fz_note_open(actor, nh);
                    } else if (sub == 1U && n_mtxs < 4U) {
                        os_handle_t nh = OS_Internal_MutexCreate(nm);
                        if (nh > 0) mtxs[n_mtxs++] = nh;
                        fz_note_open(actor, nh);
                    } else if (sub == 2U && n_qs < 3U) {
                        os_handle_t nh = OS_Internal_QueueCreate(nm, sizeof(uint32_t), 2U);
                        if (nh > 0) qs[n_qs++] = nh;
                        fz_note_open(actor, nh);
                    } else if (sub == 3U && n_evs < 3U) {
                        os_handle_t nh = OS_Internal_EventCreate(nm);
                        if (nh > 0) evs[n_evs++] = nh;
                        fz_note_open(actor, nh);
                    } else if (sub == 4U && n_sems > 1U) {
                        if (OS_Internal_SemDestroy(sems[1U + (fz_u32(&rng) % (n_sems - 1U))]) == OS_OK) cnt_destroys++;
                    } else if (sub == 5U && n_mtxs > 2U) {
                        if (OS_Internal_MutexDestroy(mtxs[2U + (fz_u32(&rng) % (n_mtxs - 2U))]) == OS_OK) cnt_destroys++;
                    } else if (sub == 6U && n_qs > 1U) {
                        if (OS_Internal_QueueDestroy(qs[1U + (fz_u32(&rng) % (n_qs - 1U))]) == OS_OK) cnt_destroys++;
                    } else if (sub == 7U && n_evs > 1U) {
                        if (OS_Internal_EventDestroy(evs[1U + (fz_u32(&rng) % (n_evs - 1U))]) == OS_OK) cnt_destroys++;
                    }
                } else if (op < 92U) {
                    /* User Fault Containment (including blocked & mutex-owning tasks!) */
                    uint32_t victim = alive_user_idx[fz_u32(&rng) % n_alive_user];
                    uint32_t orphans_before = OS_Ipc_CountOrphanedMutexesHost();
                    bool was_blocked_mtx[8];
                    for (int k = 0; k < 8; k++) {
                        was_blocked_mtx[k] = (tcbs[k].state == OS_TASK_STATE_BLOCKED &&
                                              tcbs[k].wait_obj_type == OS_WAIT_MUTEX);
                    }
                    bool rst = OS_Kernel_HandleUserFault(&tcbs[victim]);
                    g_fz_n_open[victim] = 0U;
                    if (rst) cnt_restarts++;
                    else     cnt_quarantines++;
                    for (int k = 0; k < 8; k++) {
                        if (was_blocked_mtx[k] &&
                            tcbs[k].state == OS_TASK_STATE_READY &&
                            tcbs[k].wait_result == OS_ERR_OWNER_DEAD) {
                            cnt_owner_dead++;
                        }
                    }
                    uint32_t orphans_after = OS_Ipc_CountOrphanedMutexesHost();
                    if (orphans_after > orphans_before) {
                        cnt_orphans += (orphans_after - orphans_before);
                    }
                } else if (op < 96U && alive_user > 4U && actor < 6U) {
                    /* Clean OS_Internal_TaskExit */
                    if (OS_Internal_TaskExit() == OS_OK) cnt_exits++;
                    g_fz_n_open[actor] = 0U;
                } else {
                    /* Scheduler tick */
                    OS_Scheduler();
                }
            }

            assert_all_kernel_invariants();
            ep_ops++;
            total_ops++;
        }
    }

    g_fz_active_ep = 0U;
    signal(SIGABRT, SIG_DFL);

    printf("[FUZZ-KERNEL] Seed=0x%016llX | episodes=%u (avg=%.1f ops/ep) ops=%u | "
           "blocks(sem=%u mtx=%u qs=%u qr=%u ev=%u) to=%u odead=%u rst=%u quar=%u orph=%u pi2+=%u exit=%u dst=%u denied=%u\n",
           (unsigned long long)base_seed, episodes, (double)total_ops / (double)episodes, total_ops,
           cnt_sem_block, cnt_mtx_block, cnt_qsend_block, cnt_qrecv_block, cnt_evt_block,
           cnt_timeouts, cnt_owner_dead, cnt_restarts, cnt_quarantines, cnt_orphans, cnt_pi_multilvl,
           cnt_exits, cnt_destroys, g_fz_denied);

    /* Mandatory per-category stress minimums ensuring dense state exploration */
    assert(total_ops       >= 100000U);
    assert(episodes        >= 200U);
    assert(cnt_sem_block   >= 200U);
    assert(cnt_mtx_block   >= 200U);
    assert(cnt_qsend_block >= 100U);
    assert(cnt_qrecv_block >= 100U);
    assert(cnt_evt_block   >= 200U);
    assert(cnt_timeouts    >= 500U);
    assert(cnt_owner_dead  >= 100U);
    assert(cnt_restarts    >= 200U);
    assert(cnt_quarantines >= 50U);
    assert(cnt_orphans     >= 50U);
    assert(cnt_pi_multilvl >= 50U);
    assert(cnt_exits       >= 50U);
    assert(cnt_destroys    >= 100U);
    assert(g_fz_denied     >= 500U);

    printf("[PASS] test_stateful_kernel_fuzzer_100k\n");
}

int main(void) {
    printf("=== Running MagentaRTOS Layer 3 Adversarial & Stress Host Suite ===\n");
    test_fault_core_whitebox();
    test_fault_detach_all_5_wait_lists();
    test_transitive_pi_3lvl_and_uncontended_via_fault();
    test_handle_forging_and_discovery_acl();
    test_4pool_simultaneous_exhaustion_vs_reserve();
    test_mpu_full_mmio_and_adjacency_matrix();
    test_stateful_kernel_fuzzer_100k();
    printf("=== ALL LAYER 3 ADVERSARIAL & STRESS HOST TESTS PASSED ===\n");
    return 0;
}
