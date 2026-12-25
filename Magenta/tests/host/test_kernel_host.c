/*
 * Host-side Unit Tests for MagentaRTOS Phase 1 Kernel Logic
 * Compile & run:
 *   gcc -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -DMAGENTA_HOST_TEST \
 *       -IMagenta/rtos/inc -IMagenta/rtos/port \
 *       Magenta/rtos/src/os_kernel.c Magenta/rtos/src/os_time.c \
 *       Magenta/rtos/src/os_sync.c Magenta/rtos/src/os_fmt.c \
 *       Magenta/rtos/src/os_syscall.c Magenta/rtos/src/os_mpu.c \
 *       Magenta/tests/host/test_kernel_host.c -o /tmp/test_kernel_host && /tmp/test_kernel_host
 */
#define _GNU_SOURCE
#include "magenta.h"
#include "host_ipc_open.h"
#include <assert.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>

extern os_tcb_t *currentTCB;

/* --- Host Port Stubs --- */
static uint32_t g_pendsv_count = 0U;
static uint64_t g_fake_time_us = 0ULL;
static uint8_t  g_fake_flash[1024];
__attribute__((aligned(32))) static uint8_t g_fake_user_domains[8192];
static os_fault_record_t g_fake_fault;
static bool g_has_fake_fault = false;
static os_fault_record_t g_fake_ring;
static bool g_has_fake_ring = false;
static uintptr_t g_last_stack_init_arg = 0U;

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
    g_last_stack_init_arg = arg;
    return stack_top - 18;
}
void OS_Port_InitTick(uint32_t tick_ms) { (void)tick_ms; }
uint32_t OS_Port_ConfigureCoprocessors(void) { return 0U; }
void OS_Port_EnableFaultHandlers(void) {}
void OS_Port_Reboot(void) {}
void OS_Port_FaultRecordBootCheck(void) {}
bool OS_Port_GetLastFault(os_fault_record_t *out_record) {
    if (!g_has_fake_fault || out_record == NULL) return false;
    *out_record = g_fake_fault;
    return true;
}
bool OS_Port_GetFaultRing(uint32_t index, os_fault_record_t *out_record) {
    if (!g_has_fake_ring || index > 0U || out_record == NULL) return false;
    *out_record = g_fake_ring;
    return true;
}
void OS_Port_ResetContainGuard(void) {}

static void dummy_task(void) {}
static void dummy_task_arg(uintptr_t arg) { (void)arg; }

/* --- Strict Invariant Checker: ready_bitmap <-> ready_heads[0..31] --- */
static void assert_ready_invariants(void) {
    uint32_t bmp = OS_Kernel_GetReadyBitmap();
    assert((bmp & 1U) != 0U); /* Idle must ALWAYS be ready */

    for (os_priority_t p = 0; p < OS_MAX_PRIORITIES; p++) {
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
}

static void test_task_create_validation(void) {
    OS_Init();
    assert_ready_invariants();

    __attribute__((aligned(32))) static os_stack_t stk_ok[128];
    __attribute__((aligned(32))) static os_stack_t stk_small[32]; /* 128 B < 256 B */
    __attribute__((aligned(8)))  static os_tcb_t tcb1;

    /* Invalid priority 0 (reserved for Idle) and >= 32 */
    assert(OS_TaskCreate(&tcb1, "bad0", dummy_task, stk_ok, sizeof(stk_ok), 0) == OS_ERR_PARAM);
    assert(OS_TaskCreate(&tcb1, "bad32", dummy_task, stk_ok, sizeof(stk_ok), 32) == OS_ERR_PARAM);
    assert(OS_TaskCreate(&tcb1, "bad255", dummy_task, stk_ok, sizeof(stk_ok), 255) == OS_ERR_PARAM);

    /* Unaligned stack base */
    assert(OS_TaskCreate(&tcb1, "unalign", dummy_task, &stk_ok[1], 256U, 5) == OS_ERR_PARAM);

    /* Stack too small or non-multiple of 32 */
    assert(OS_TaskCreate(&tcb1, "small", dummy_task, stk_small, sizeof(stk_small), 5) == OS_ERR_PARAM);
    assert(OS_TaskCreate(&tcb1, "non32", dummy_task, stk_ok, 260U, 5) == OS_ERR_PARAM);

    /* Valid creation */
    assert(OS_TaskCreate(&tcb1, "valid", dummy_task, stk_ok, sizeof(stk_ok), 5) == OS_OK);
    assert((tcb1.flags & OS_TASK_FLAG_PRIVILEGED) == 0U);
    assert_ready_invariants();

    /* Duplicate TCB registration must fail */
    assert(OS_TaskCreate(&tcb1, "dup", dummy_task, stk_ok, sizeof(stk_ok), 5) == OS_ERR_PARAM);

    /* OS_TaskCreateWithFlags must strip PRIVILEGED bit */
    __attribute__((aligned(32))) static os_stack_t stk_flag[128];
    __attribute__((aligned(8)))  static os_tcb_t tcb_flag;
    assert(OS_TaskCreateWithFlags(&tcb_flag, "adm", dummy_task, stk_flag, sizeof(stk_flag), 6,
                                  OS_TASK_FLAG_PRIVILEGED | OS_TASK_FLAG_SYS_ADMIN) == OS_OK);
    assert((tcb_flag.flags & OS_TASK_FLAG_PRIVILEGED) == 0U);
    assert((tcb_flag.flags & OS_TASK_FLAG_SYS_ADMIN) != 0U);

    /* OS_TaskCreateWithArg passes uintptr_t arg to OS_Port_StackInit & strips PRIVILEGED */
    __attribute__((aligned(32))) static os_stack_t stk_arg[128];
    __attribute__((aligned(8)))  static os_tcb_t tcb_arg;
    assert(OS_TaskCreateWithArg(&tcb_arg, "witharg", dummy_task_arg, (uintptr_t)0xCAFEBABEUL,
                                stk_arg, sizeof(stk_arg), 7, OS_TASK_FLAG_PRIVILEGED) == OS_OK);
    assert(g_last_stack_init_arg == (uintptr_t)0xCAFEBABEUL);
    assert((tcb_arg.flags & OS_TASK_FLAG_PRIVILEGED) == 0U);

    /* Stack watermark check: stack painted with 0xA5A5A5A5 -> 0 bytes touched initially in stub */
    assert(OS_Kernel_ComputeStackHwm(&tcb1) == 0U);
    stk_ok[10] = 0x12345678UL; /* simulate deep usage down to word 10 */
    assert(OS_Kernel_ComputeStackHwm(&tcb1) == (128U - 10U) * 4U);

    /* Verify OS_TaskCreateWithArg strips PRIVILEGED while OS_TaskCreatePrivilegedWithArg preserves it */
    __attribute__((aligned(32))) static os_stack_t sArgU[128], sArgP[128];
    __attribute__((aligned(8)))  static os_tcb_t tArgU, tArgP;
    assert(OS_TaskCreateWithArg(&tArgU, "ArgU", dummy_task_arg, 0x1234U, sArgU, sizeof(sArgU), 10,
                                OS_TASK_FLAG_PRIVILEGED | OS_TASK_FLAG_SYS_ADMIN) == OS_OK);
    assert((tArgU.flags & OS_TASK_FLAG_PRIVILEGED) == 0U);
    assert((tArgU.flags & OS_TASK_FLAG_SYS_ADMIN) != 0U);
    assert(g_last_stack_init_arg == 0x1234U);
    assert(OS_TaskCreatePrivilegedWithArg(&tArgP, "ArgP", dummy_task_arg, 0x5678U, sArgP, sizeof(sArgP), 12) == OS_OK);
    assert((tArgP.flags & OS_TASK_FLAG_PRIVILEGED) != 0U);
    assert(tArgP.priority == 12U);
    assert(g_last_stack_init_arg == 0x5678U);

    printf("[PASS] test_task_create_validation\n");
}

static void test_scheduler_o1_rr_and_preemption(void) {
    OS_Init();
    g_fake_time_us = 1000ULL;

    __attribute__((aligned(32))) static os_stack_t sA[128], sB[128], sH[128];
    __attribute__((aligned(8)))  static os_tcb_t tA, tB, tH;

    assert(OS_TaskCreate(&tA, "A", dummy_task, sA, sizeof(sA), 10) == OS_OK);
    assert(OS_TaskCreate(&tB, "B", dummy_task, sB, sizeof(sB), 10) == OS_OK);
    assert(OS_TaskCreate(&tH, "H", dummy_task, sH, sizeof(sH), 20) == OS_OK);
    assert_ready_invariants();

    /* First switch selects highest priority (H, prio 20) */
    OS_Scheduler();
    assert(currentTCB == &tH);
    assert(tH.state == OS_TASK_STATE_RUNNING);
    assert_ready_invariants();

    /* H sleeps for 3 ticks -> A (prio 10) runs */
    g_fake_time_us += 500ULL;
    OS_Internal_Delay(3U);
    OS_Scheduler();
    assert(currentTCB == &tA);
    assert(tH.state == OS_TASK_STATE_SLEEPING);
    assert(tH.cpu_time_us == 500ULL);
    assert_ready_invariants();

    /* Tick 1: A & B are both prio 10 -> Round-Robin switches to B */
    g_fake_time_us += 1000ULL;
    assert(OS_Time_Update() == true);
    OS_Scheduler();
    assert(currentTCB == &tB);
    assert(tA.state == OS_TASK_STATE_READY);
    assert(tB.state == OS_TASK_STATE_RUNNING);
    assert(tA.cpu_time_us == 1000ULL);
    assert_ready_invariants();

    /* Tick 2: RR switches back to A */
    g_fake_time_us += 1000ULL;
    assert(OS_Time_Update() == true);
    OS_Scheduler();
    assert(currentTCB == &tA);
    assert_ready_invariants();

    /* Tick 3: H wakes up and preempts A! */
    g_fake_time_us += 1000ULL;
    assert(OS_Time_Update() == true);
    OS_Scheduler();
    assert(currentTCB == &tH);
    assert_ready_invariants();

    printf("[PASS] test_scheduler_o1_rr_and_preemption\n");
}

/* H wakes up `phase` us after every tick and runs for 100 us: A and B must still share the rest */
static void test_rr_turn_accounting(void) {
    __attribute__((aligned(32))) static os_stack_t sA[128], sB[128], sH[128];
    __attribute__((aligned(8)))  static os_tcb_t tA, tB, tH;
    static const uint32_t phases[] = {0U, 100U, 300U, 500U, 700U, 850U};

    for (uint32_t k = 0U; k < sizeof(phases) / sizeof(phases[0]); k++) {
        g_fake_time_us = 0ULL;
        OS_Init();
        assert(OS_TaskCreate(&tA, "A", dummy_task, sA, sizeof(sA), 10) == OS_OK);
        assert(OS_TaskCreate(&tB, "B", dummy_task, sB, sizeof(sB), 10) == OS_OK);
        assert(OS_TaskCreate(&tH, "H", dummy_task, sH, sizeof(sH), 20) == OS_OK);
        OS_Scheduler();
        assert(currentTCB == &tH);
        for (uint32_t t = 0U; t < 2000U; t++) {
            OS_Kernel_ReadyRemove(&tH);
            tH.state = OS_TASK_STATE_BLOCKED;
            OS_Scheduler();
            g_fake_time_us += 900U - phases[k];
            if (OS_Time_Update()) OS_Scheduler();
            g_fake_time_us += phases[k];
            const os_tcb_t *preempted = currentTCB;
            OS_Kernel_WakeTask(&tH, OS_OK);
            OS_Scheduler();
            assert(currentTCB == &tH);
            if (preempted->slice_us != 0U && preempted->slice_us < 900U && phases[k] == 100U) {
                assert(OS_Kernel_GetReadyHead(10) == preempted); /* Keeps the rest of its turn */
            }
            g_fake_time_us += 100U;
        }
        uint64_t a = tA.cpu_time_us, b = tB.cpu_time_us;
        uint64_t diff = (a > b) ? (a - b) : (b - a);
        assert(diff * 50U <= a + b); /* Within 51/49 */
        assert_ready_invariants();
    }

    /* A turn measured slightly short because of tick jitter still ends at the tick */
    g_fake_time_us = 0ULL;
    OS_Init();
    assert(OS_TaskCreate(&tA, "A", dummy_task, sA, sizeof(sA), 10) == OS_OK);
    assert(OS_TaskCreate(&tB, "B", dummy_task, sB, sizeof(sB), 10) == OS_OK);
    OS_Scheduler();
    assert(currentTCB == &tA);
    g_fake_time_us += 999U;
    OS_Scheduler();
    assert(currentTCB == &tB);

    /* Voluntary yields rotate at once: OS_Yield and OS_Delay(0) */
    g_fake_time_us += 10U;
    uint32_t frame[8] = {0U};
    OS_Syscall_Handler(SYSCALL_YIELD, frame, 0xFFFFFFFDU);
    OS_Scheduler();
    assert(currentTCB == &tA && tB.slice_us == 0U);
    g_fake_time_us += 10U;
    OS_Internal_Delay(0U);
    OS_Scheduler();
    assert(currentTCB == &tB);

    /* A long run without peers leaves at most one quantum of debt */
    OS_Kernel_ReadyRemove(&tA);
    g_fake_time_us += 5000000U;
    OS_Kernel_ReadyInsert(&tA);
    OS_Scheduler();
    assert(currentTCB == &tA && tB.slice_us <= OS_RR_QUANTUM_US);

    printf("[PASS] test_rr_turn_accounting\n");
}

static void test_delay_until_and_overrun(void) {
    OS_Init();
    __attribute__((aligned(32))) static os_stack_t sP[128];
    __attribute__((aligned(8)))  static os_tcb_t tP;
    assert(OS_TaskCreate(&tP, "Per", dummy_task, sP, sizeof(sP), 12) == OS_OK);

    OS_Scheduler();
    assert(currentTCB == &tP);

    os_tick_t last = OS_Time_GetTicks();
    assert(last == 0ULL);

    /* Invalid period 0 */
    assert(OS_Internal_DelayUntil(&last, 0U) == OS_ERR_PARAM);

    /* Normal periodic delay of 5 ticks */
    assert(OS_Internal_DelayUntil(&last, 5U) == OS_OK);
    assert(last == 5ULL);
    assert(tP.state == OS_TASK_STATE_SLEEPING);
    OS_Scheduler();
    assert(currentTCB == OS_Kernel_GetIdleTCB());

    /* Advance 4 ticks: still sleeping */
    for (int i = 0; i < 4; i++) {
        (void)OS_Time_Update();
        assert(tP.state == OS_TASK_STATE_SLEEPING);
    }
    /* Tick 5: wakes up! */
    assert(OS_Time_Update() == true);
    assert(tP.state == OS_TASK_STATE_READY);
    OS_Scheduler();
    assert(currentTCB == &tP);

    /* Simulate overrun: 12 ticks pass while task is busy */
    for (int i = 0; i < 12; i++) {
        (void)OS_Time_Update();
    }
    assert(OS_Time_GetTicks() == 17ULL);
    /* Target = 5 + 5 = 10 <= 17 -> OS_ERR_OVERRUN, last advances to 10, does not sleep */
    assert(OS_Internal_DelayUntil(&last, 5U) == OS_ERR_OVERRUN);
    assert(last == 10ULL);
    assert(tP.state == OS_TASK_STATE_RUNNING);
    assert_ready_invariants();

    printf("[PASS] test_delay_until_and_overrun\n");
}

static void test_priority_inheritance_and_task_exit(void) {
    OS_Init();
    __attribute__((aligned(32))) static os_stack_t sL[128], sM[128], sH[128];
    __attribute__((aligned(8)))  static os_tcb_t tL, tM, tH;

    os_handle_t mtx = OS_Internal_MutexCreate("mtx_pi");
    assert(mtx > 0);
    assert(OS_TaskCreate(&tL, "L", dummy_task, sL, sizeof(sL), 5) == OS_OK);
    assert(OS_TaskCreate(&tM, "M", dummy_task, sM, sizeof(sM), 15) == OS_OK);
    assert(OS_TaskCreate(&tH, "H", dummy_task, sH, sizeof(sH), 25) == OS_OK);
    host_open_named_all();

    /* Start H, make H sleep 2 ticks; M sleeps 2 ticks; L runs and takes mutex */
    OS_Scheduler(); assert(currentTCB == &tH);
    OS_Internal_Delay(2U);
    OS_Scheduler(); assert(currentTCB == &tM);
    OS_Internal_Delay(2U);
    OS_Scheduler(); assert(currentTCB == &tL);

    assert(OS_Internal_MutexLock(mtx, OS_WAIT_FOREVER, NULL) == OS_OK);

    /* L sleeps 5 ticks while holding mutex -> test PI when owner is SLEEPING! */
    OS_Internal_Delay(5U);
    OS_Scheduler(); assert(currentTCB == OS_Kernel_GetIdleTCB());

    /* Tick 2: H & M wake up; H runs and blocks on mutex -> L inherits prio 25 while SLEEPING! */
    (void)OS_Time_Update();
    (void)OS_Time_Update();
    OS_Scheduler(); assert(currentTCB == &tH);
    assert(OS_Internal_MutexLock(mtx, OS_WAIT_FOREVER, NULL) == OS_INTERNAL_BLOCKED);
    assert(tH.state == OS_TASK_STATE_BLOCKED);
    assert(tL.priority == 25U);
    assert(tL.state == OS_TASK_STATE_SLEEPING);
    assert_ready_invariants();

    /* Tick 5: L wakes up at inherited prio 25 -> preempts M (prio 15)! */
    for (int i = 0; i < 3; i++) (void)OS_Time_Update();
    OS_Scheduler();
    assert(currentTCB == &tL);
    assert(tL.priority == 25U);
    assert_ready_invariants();

    /* Verify OS_Kernel_GetSelfInfo reflects inherited priority */
    os_task_info_t self_info;
    assert(OS_Kernel_GetSelfInfo(&self_info) == OS_OK);
    assert(self_info.priority == 25U && self_info.base_priority == 5U);

    /* Now test OS_Internal_TaskExit while owning mutex -> H must inherit mutex and wake up! */
    assert(OS_Internal_TaskExit() == OS_OK);
    assert(tL.state == OS_TASK_STATE_TERMINATED);
    assert(tH.state == OS_TASK_STATE_READY);
    assert(tH.wait_result == OS_OK);
    assert_ready_invariants();

    OS_Scheduler();
    assert(currentTCB == &tH);

    /* Idle must never be allowed to exit */
    currentTCB = OS_Kernel_GetIdleTCB();
    assert(OS_Internal_TaskExit() == OS_ERR_PERM);
    assert_ready_invariants();

    /* SetTaskPriority range validation */
    assert(OS_Kernel_SetTaskPriority(&tM, 0) == OS_ERR_PARAM);
    assert(OS_Kernel_SetTaskPriority(&tM, 32) == OS_ERR_PARAM);
    assert(OS_Kernel_SetTaskPriority(OS_Kernel_GetIdleTCB(), 5) == OS_ERR_PARAM);

    /* Test OS_Internal_MutexUnlock with nested mutexes (priority drops step-by-step) and Semaphores */
    OS_Init();
    __attribute__((aligned(32))) static os_stack_t sn1[128], sn2[128], sn3[128];
    __attribute__((aligned(8)))  static os_tcb_t tn1, tn2, tn3;
    os_handle_t m1 = OS_Internal_MutexCreate("m1");
    os_handle_t m2 = OS_Internal_MutexCreate("m2");
    os_handle_t sem = OS_Internal_SemCreate("s1", 1U, 2U);
    assert(m1 > 0 && m2 > 0 && sem > 0);

    assert(OS_TaskCreate(&tn1, "N1", dummy_task, sn1, sizeof(sn1), 5) == OS_OK);
    assert(OS_TaskCreate(&tn2, "N2", dummy_task, sn2, sizeof(sn2), 15) == OS_OK);
    assert(OS_TaskCreate(&tn3, "N3", dummy_task, sn3, sizeof(sn3), 25) == OS_OK);
    host_open_named_all();

    /* Let N1 acquire m1 & m2 */
    currentTCB = &tn1; tn1.state = OS_TASK_STATE_RUNNING;
    assert(OS_Internal_MutexLock(m1, OS_WAIT_FOREVER, NULL) == OS_OK);
    assert(OS_Internal_MutexLock(m2, OS_WAIT_FOREVER, NULL) == OS_OK);
    /* N2 blocks on m1 -> N1 rises to 15 */
    currentTCB = &tn2; tn2.state = OS_TASK_STATE_RUNNING;
    assert(OS_Internal_MutexLock(m1, OS_WAIT_FOREVER, NULL) == OS_INTERNAL_BLOCKED);
    assert(tn1.priority == 15U);
    /* N3 blocks on m2 -> N1 rises to 25 */
    currentTCB = &tn3; tn3.state = OS_TASK_STATE_RUNNING;
    assert(OS_Internal_MutexLock(m2, OS_WAIT_FOREVER, NULL) == OS_INTERNAL_BLOCKED);
    assert(tn1.priority == 25U);
    /* N1 unlocks m2 -> drops to 15 (still holds m1 with N2 waiting!), N3 gets m2 */
    currentTCB = &tn1; tn1.state = OS_TASK_STATE_RUNNING;
    assert(OS_Internal_MutexUnlock(m2) == OS_OK);
    assert(tn1.priority == 15U);
    assert(tn3.state == OS_TASK_STATE_READY && tn3.wait_result == OS_OK);
    /* N1 unlocks m1 -> drops back to base_priority 5, N2 gets m1 */
    assert(OS_Internal_MutexUnlock(m1) == OS_OK);
    assert(tn1.priority == 5U);
    assert(tn2.state == OS_TASK_STATE_READY && tn2.wait_result == OS_OK);
    assert_ready_invariants();

    /* Semaphore acquire, block, post */
    assert(OS_Internal_SemWait(sem, OS_WAIT_FOREVER, NULL) == OS_OK);
    assert(OS_Internal_SemWait(sem, OS_WAIT_FOREVER, NULL) == OS_INTERNAL_BLOCKED);
    assert(tn1.state == OS_TASK_STATE_BLOCKED);
    assert(OS_Internal_SemPost(sem) == OS_OK);
    assert(tn1.state == OS_TASK_STATE_READY && tn1.wait_result == OS_OK);
    assert_ready_invariants();

    printf("[PASS] test_priority_inheritance_and_task_exit\n");
}

static void test_fmt_edge_cases(void) {
    char buf[64];
    uint32_t rem = 0U;

    /* os_u64_divmod checks */
    assert(os_u64_divmod(0ULL, 10U, &rem) == 0ULL && rem == 0U);
    assert(os_u64_divmod(123456789012345ULL, 1000U, &rem) == 123456789012ULL && rem == 345U);
    assert(os_u64_divmod(UINT64_MAX, 10U, &rem) == 1844674407370955161ULL && rem == 5U);
    assert(os_u64_divmod(42ULL, 0U, &rem) == 0ULL && rem == 0U);

    /* INT32_MIN, INT64_MIN, UINT64_MAX */
    os_snprintf(buf, sizeof(buf), "%d", INT32_MIN);
    assert(strcmp(buf, "-2147483648") == 0);

    os_snprintf(buf, sizeof(buf), "%lld", (long long)INT64_MIN);
    assert(strcmp(buf, "-9223372036854775808") == 0);

    os_snprintf(buf, sizeof(buf), "%llu", (unsigned long long)UINT64_MAX);
    assert(strcmp(buf, "18446744073709551615") == 0);

    /* Width, left-align, zero-pad, hex, null string */
    os_snprintf(buf, sizeof(buf), "%-6s %04X %s", "hi", 0xABU, (const char *)NULL);
    assert(strcmp(buf, "hi     00AB (null)") == 0);

    /* Truncation & NUL termination */
    size_t would = os_snprintf(buf, 5, "abcdef");
    assert(would == 6U);
    assert(strcmp(buf, "abcd") == 0);

    printf("[PASS] test_fmt_edge_cases\n");
}

static void test_syscall_validator_and_dispatch(void) {
    OS_Init();
    __attribute__((aligned(32))) static os_stack_t sU[128]; /* 512 bytes */
    __attribute__((aligned(8)))  static os_tcb_t tU;
    static uint8_t kernel_secret[64];

    assert(OS_TaskCreate(&tU, "User", dummy_task, sU, sizeof(sU), 8) == OS_OK);
    OS_Scheduler();
    assert(currentTCB == &tU);

    uintptr_t base = (uintptr_t)sU;
    uintptr_t top  = base + sizeof(sU);

    /* Valid write inside [base + 104, top) */
    assert(OS_Syscall_ValidateUserBuffer(&tU, base + OS_CTX_SW_FRAME_MAX, 32U, true) == true);
    /* Rejected write inside PSPLIM guard [base, base + 104) */
    assert(OS_Syscall_ValidateUserBuffer(&tU, base, 32U, true) == false);
    assert(OS_Syscall_ValidateUserBuffer(&tU, base + 100U, 8U, true) == false);
    /* Rejected write past stack top or wraparound */
    assert(OS_Syscall_ValidateUserBuffer(&tU, top - 4U, 8U, true) == false);
    assert(OS_Syscall_ValidateUserBuffer(&tU, ~(uintptr_t)0U - 4U, 16U, true) == false);
    /* Rejected NULL and kernel RAM */
    assert(OS_Syscall_ValidateUserBuffer(&tU, 0U, 4U, false) == false);
    assert(OS_Syscall_ValidateUserBuffer(&tU, (uintptr_t)kernel_secret, 16U, false) == false);
    /* Valid read in Flash, rejected write in Flash, rejected read past FlashEnd */
    assert(OS_Syscall_ValidateUserBuffer(&tU, (uintptr_t)g_fake_flash, 32U, false) == true);
    assert(OS_Syscall_ValidateUserBuffer(&tU, (uintptr_t)g_fake_flash, 32U, true) == false);
    assert(OS_Syscall_ValidateUserBuffer(&tU, (uintptr_t)g_fake_flash + sizeof(g_fake_flash) - 4U, 8U, false) == false);

    /* Syscall permission checks: REBOOT denied without SYS_ADMIN, GPIO denied on non-whitelist pin */
    uint32_t frame[8] = {0};
    OS_Syscall_Handler(SYSCALL_REBOOT, frame, 0xFFFFFFFDUL);
    assert((os_status_t)frame[0] == OS_ERR_PERM);

    frame[0] = 23U; /* CYW43 REG_ON pin! */
    frame[1] = 1U;
    OS_Syscall_Handler(SYSCALL_GPIO_SET, frame, 0xFFFFFFFDUL);
    assert((os_status_t)frame[0] == OS_ERR_PERM);

    frame[0] = 15U; /* Whitelisted BLUE_LED */
    frame[1] = 1U;
    OS_Syscall_Handler(SYSCALL_GPIO_SET, frame, 0xFFFFFFFDUL);
    assert((os_status_t)frame[0] == OS_OK);

    /* CONSOLE_WRITE > OS_CONSOLE_MAX_WRITE rejected */
    frame[0] = (uint32_t)(uintptr_t)g_fake_flash;
    frame[1] = OS_CONSOLE_MAX_WRITE + 1U;
    frame[2] = 0U;
    OS_Syscall_Handler(SYSCALL_CONSOLE_WRITE, frame, 0xFFFFFFFDUL);
    assert((os_status_t)frame[0] == OS_ERR_PARAM);

    /* CONSOLE_GETC when RX empty returns -1 */
    OS_Syscall_Handler(SYSCALL_CONSOLE_GETC, frame, 0xFFFFFFFDUL);
    assert((int32_t)frame[0] == -1);

    /* ValidateBlockingOut: reject output pointer below or inside SVC hardware frame */
    const uint32_t *fake_frame = (const uint32_t *)(void *)&sU[64]; /* mid-stack */
    assert(OS_Syscall_ValidateBlockingOut(&tU, fake_frame, 0xFFFFFFFDUL,
                                          (uintptr_t)&sU[64] + 32U, 16U) == true);
    assert(OS_Syscall_ValidateBlockingOut(&tU, fake_frame, 0xFFFFFFFDUL,
                                          (uintptr_t)&sU[64] - 16U, 16U) == false);
    assert(OS_Syscall_ValidateBlockingOut(&tU, fake_frame, 0xFFFFFFFDUL,
                                          (uintptr_t)&sU[64] + 16U, 16U) == false);
    /* With FP frame (EXC_RETURN=0xFFFFFFED, hw_frame=104), +32 is inside FP frame -> rejected, +104 accepted */
    assert(OS_Syscall_ValidateBlockingOut(&tU, fake_frame, 0xFFFFFFEDUL,
                                          (uintptr_t)&sU[64] + 32U, 16U) == false);
    assert(OS_Syscall_ValidateBlockingOut(&tU, fake_frame, 0xFFFFFFEDUL,
                                          (uintptr_t)&sU[64] + 104U, 16U) == true);

    /* Verify TX ring buffer saturation & FINAL dropped counter (1023-byte capacity) */
    extern int32_t OS_Syscall_HostConsoleTxEnqueue(const uint8_t *src, uint32_t len, uint32_t flags);
    uint8_t chunk[128];
    memset(chunk, 'A', sizeof(chunk));
    for (int i = 0; i < 7; i++) {
        assert(OS_Syscall_HostConsoleTxEnqueue(chunk, 128U, 0U) == 128);
    }
    /* 7 * 128 = 896 bytes used -> 127 bytes free. Non-FINAL write accepts 127, drops 0 */
    assert(OS_Syscall_HostConsoleTxEnqueue(chunk, 128U, 0U) == 127);
    os_mem_info_t mi;
    OS_Kernel_GetMemInfo(&mi);
    assert(mi.console_tx_dropped == 0U);
    /* Buffer now full (1023/1023): FINAL write accepts 0 and increments console_tx_dropped by 16 */
    assert(OS_Syscall_HostConsoleTxEnqueue(chunk, 16U, OS_CONSOLE_WRITE_FINAL) == 0);
    OS_Kernel_GetMemInfo(&mi);
    assert(mi.console_tx_dropped == 16U);

    /* Phase 3 T1: SYSCALL_GET_NET_INFO & SYSCALL_CONSOLE_SESSION (acked_gen, POLL/DONE, rapid reconnect) */
    void *low_page = mmap(NULL, 4096U, PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANONYMOUS | MAP_32BIT, -1, 0);
    assert(low_page != MAP_FAILED && ((uintptr_t)low_page + 4096U) <= 0xFFFFFFFFULL);
    os_stack_t *sSh = (os_stack_t *)low_page;
    __attribute__((aligned(8))) static os_tcb_t tSh;
    assert(OS_TaskCreateWithFlags(&tSh, "SshShell", dummy_task, sSh, 2048U, 5,
                                  OS_TASK_FLAG_SYS_ADMIN) == OS_OK);

    /* Channel 0 task MUST be denied SYSCALL_CONSOLE_SESSION with OS_ERR_PERM */
    currentTCB = &tSh; tSh.state = OS_TASK_STATE_RUNNING;
    uint32_t sframe[8] = {0};
    os_ssh_session_ev_t *u_ev = (os_ssh_session_ev_t *)(void *)&sSh[256];
    sframe[0] = OS_CONSOLE_SESSION_OP_POLL;
    sframe[1] = (uint32_t)(uintptr_t)u_ev;
    OS_Syscall_Handler(SYSCALL_CONSOLE_SESSION, sframe, 0xFFFFFFFDUL);
    assert((os_status_t)sframe[0] == OS_ERR_PERM);

    /* SYSCALL_GET_NET_INFO returns OS_NET_DISABLED on default weak hook */
    os_net_info_t *u_net = (os_net_info_t *)(void *)&sSh[300];
    sframe[0] = (uint32_t)(uintptr_t)u_net;
    OS_Syscall_Handler(SYSCALL_GET_NET_INFO, sframe, 0xFFFFFFFDUL);
    assert((os_status_t)sframe[0] == OS_OK && u_net->state == OS_NET_DISABLED);

    /* Move tSh to channel 1 (SSH PTY) */
    OS_Kernel_SetTaskConsoleChannel(&tSh, OS_CONSOLE_CH_SSH);

    /* Write BEFORE session starts -> OS_ERR_DESTROYED */
    char *u_msg = (char *)&sSh[200];
    strcpy(u_msg, "hello");
    sframe[0] = (uint32_t)(uintptr_t)u_msg;
    sframe[1] = 5U;
    sframe[2] = 0U;
    OS_Syscall_Handler(SYSCALL_CONSOLE_WRITE, sframe, 0xFFFFFFFDUL);
    assert((os_status_t)sframe[0] == OS_ERR_DESTROYED);

    /* Start session gen1 (EXEC "uptime"): before POLL, acked_gen != gen1 so write STILL fails! */
    uint32_t gen1 = OS_Console_SshStartSession(OS_SSH_MODE_EXEC, "uptime");
    sframe[0] = (uint32_t)(uintptr_t)u_msg;
    sframe[1] = 5U;
    sframe[2] = 0U;
    OS_Syscall_Handler(SYSCALL_CONSOLE_WRITE, sframe, 0xFFFFFFFDUL);
    assert((os_status_t)sframe[0] == OS_ERR_DESTROYED);

    /* POLL acknowledges gen1 -> now writes & RX reads succeed */
    sframe[0] = OS_CONSOLE_SESSION_OP_POLL;
    sframe[1] = (uint32_t)(uintptr_t)u_ev;
    OS_Syscall_Handler(SYSCALL_CONSOLE_SESSION, sframe, 0xFFFFFFFDUL);
    assert((os_status_t)sframe[0] == OS_OK && u_ev->active == 1U && u_ev->gen == gen1 &&
           u_ev->mode == OS_SSH_MODE_EXEC && strcmp(u_ev->exec_cmd, "uptime") == 0);

    sframe[0] = (uint32_t)(uintptr_t)u_msg;
    sframe[1] = 5U;
    sframe[2] = 0U;
    OS_Syscall_Handler(SYSCALL_CONSOLE_WRITE, sframe, 0xFFFFFFFDUL);
    assert((int32_t)sframe[0] == 5);
    uint8_t out_pop[16] = {0};
    assert(OS_Console_SshTxPop(out_pop, sizeof(out_pop)) == 5U && memcmp(out_pop, "hello", 5U) == 0);

    /* Rapid reconnect while old shell hasn't polled gen2 yet: gen1 writes & DONE MUST be rejected/ignored! */
    uint32_t gen2 = OS_Console_SshStartSession(OS_SSH_MODE_SHELL, NULL);
    assert(gen2 != gen1);
    sframe[0] = (uint32_t)(uintptr_t)u_msg;
    sframe[1] = 5U;
    sframe[2] = 0U;
    OS_Syscall_Handler(SYSCALL_CONSOLE_WRITE, sframe, 0xFFFFFFFDUL);
    assert((os_status_t)sframe[0] == OS_ERR_DESTROYED);
    sframe[0] = OS_CONSOLE_SESSION_OP_DONE;
    sframe[1] = gen1;
    sframe[2] = 42U;
    OS_Syscall_Handler(SYSCALL_CONSOLE_SESSION, sframe, 0xFFFFFFFDUL);
    assert(!OS_Console_SshIsDone(gen2, NULL));

    /* Poll gen2, push RX bytes, verify exact accepted count & read via SYSCALL_CONSOLE_GETC */
    sframe[0] = OS_CONSOLE_SESSION_OP_POLL;
    sframe[1] = (uint32_t)(uintptr_t)u_ev;
    OS_Syscall_Handler(SYSCALL_CONSOLE_SESSION, sframe, 0xFFFFFFFDUL);
    assert(u_ev->gen == gen2 && u_ev->mode == OS_SSH_MODE_SHELL);
    for (size_t i = 0U; i < OS_SSH_EXEC_CMD_MAX; i++) {
        assert(u_ev->exec_cmd[i] == '\0'); /* Nothing left of the previous "uptime" */
    }
    const uint8_t rx_in[3] = { 'p', 's', '\r' };
    assert(OS_Console_SshRxPush(rx_in, 3U) == 3U);
    OS_Syscall_Handler(SYSCALL_CONSOLE_GETC, sframe, 0xFFFFFFFDUL);
    assert((int32_t)sframe[0] == 'p');

    /* Valid DONE(gen2, 0) sets done flag */
    sframe[0] = OS_CONSOLE_SESSION_OP_DONE;
    sframe[1] = gen2;
    sframe[2] = 0U;
    OS_Syscall_Handler(SYSCALL_CONSOLE_SESSION, sframe, 0xFFFFFFFDUL);
    int32_t exit_st = -1;
    assert(OS_Console_SshIsDone(gen2, &exit_st) && exit_st == 0);

    /* EXEC command length bounds (63 chars accepted, 64 chars rejected without truncation) */
    char cmd63[64], cmd64[65];
    memset(cmd63, 'a', 63U); cmd63[63] = '\0';
    memset(cmd64, 'b', 64U); cmd64[64] = '\0';
    assert(OS_Console_SshStartSession(OS_SSH_MODE_EXEC, cmd64) == 0U);
    assert(OS_Console_SshStartSession(OS_SSH_MODE_EXEC, NULL) == 0U);
    uint32_t gen3 = OS_Console_SshStartSession(OS_SSH_MODE_EXEC, cmd63);
    assert(gen3 > 0U);
    sframe[0] = OS_CONSOLE_SESSION_OP_POLL;
    sframe[1] = (uint32_t)(uintptr_t)u_ev;
    OS_Syscall_Handler(SYSCALL_CONSOLE_SESSION, sframe, 0xFFFFFFFDUL);
    assert(u_ev->gen == gen3 && strcmp(u_ev->exec_cmd, cmd63) == 0);

    /* A shorter command leaves no tail of the longer one, a closed session leaves no command at all */
    assert(OS_Console_SshStartSession(OS_SSH_MODE_EXEC, "ps") > 0U);
    for (uint32_t pass = 0U; pass < 2U; pass++) {
        sframe[0] = OS_CONSOLE_SESSION_OP_POLL;
        sframe[1] = (uint32_t)(uintptr_t)u_ev;
        OS_Syscall_Handler(SYSCALL_CONSOLE_SESSION, sframe, 0xFFFFFFFDUL);
        assert((os_status_t)sframe[0] == OS_OK && strcmp(u_ev->exec_cmd, (pass == 0U) ? "ps" : "") == 0);
        for (size_t i = strlen(u_ev->exec_cmd); i < OS_SSH_EXEC_CMD_MAX; i++) {
            assert(u_ev->exec_cmd[i] == '\0');
        }
        OS_Console_SshEndSession();
    }
    gen3 = OS_Console_SshStartSession(OS_SSH_MODE_EXEC, cmd63);
    sframe[0] = OS_CONSOLE_SESSION_OP_POLL;
    sframe[1] = (uint32_t)(uintptr_t)u_ev;
    OS_Syscall_Handler(SYSCALL_CONSOLE_SESSION, sframe, 0xFFFFFFFDUL);
    assert(u_ev->gen == gen3);

    /* SSH TX ring saturation returns OS_ERR_RESOURCE_BUSY (flags=0) to enable long backpressure
     * ONLY on channel 1, and tracks ssh_tx_dropped separately on FINAL write! */
    char *u_big = (char *)&sSh[128];
    memset(u_big, 'X', 128U);
    uint32_t pushed = 0U;
    for (int i = 0; i < 20; i++) {
        sframe[0] = (uint32_t)(uintptr_t)u_big;
        sframe[1] = 128U;
        sframe[2] = 0U;
        OS_Syscall_Handler(SYSCALL_CONSOLE_WRITE, sframe, 0xFFFFFFFDUL);
        int32_t w = (int32_t)sframe[0];
        if (w == (int32_t)OS_ERR_RESOURCE_BUSY) {
            break;
        }
        assert(w > 0);
        pushed += (uint32_t)w;
    }
    assert(pushed == 2047U); /* 2048-byte ring holds 2047 bytes */
    /* Next write with flags=0 MUST return OS_ERR_RESOURCE_BUSY (not 0 as USB channel 0 does) */
    sframe[0] = (uint32_t)(uintptr_t)u_big;
    sframe[1] = 16U;
    sframe[2] = 0U;
    OS_Syscall_Handler(SYSCALL_CONSOLE_WRITE, sframe, 0xFFFFFFFDUL);
    assert((os_status_t)sframe[0] == OS_ERR_RESOURCE_BUSY);
    assert(OS_Console_GetSshTxDropped() == 0U);
    /* FINAL write on full SSH TX ring returns 0 and increments ssh_tx_dropped by 16 */
    sframe[0] = (uint32_t)(uintptr_t)u_big;
    sframe[1] = 16U;
    sframe[2] = OS_CONSOLE_WRITE_FINAL;
    OS_Syscall_Handler(SYSCALL_CONSOLE_WRITE, sframe, 0xFFFFFFFDUL);
    assert((int32_t)sframe[0] == 0);
    assert(OS_Console_GetSshTxDropped() == 16U);

    OS_Console_SshEndSession();
    OS_Syscall_Handler(SYSCALL_CONSOLE_GETC, sframe, 0xFFFFFFFDUL);
    assert((os_status_t)sframe[0] == OS_ERR_DESTROYED);
    assert(munmap(low_page, 4096U) == 0);

    printf("[PASS] test_syscall_validator_and_dispatch\n");
}

static void test_capabilities_and_gpio_acl(void) {
    OS_Init();

    void *low_page = mmap(NULL, 4096U, PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANONYMOUS | MAP_32BIT, -1, 0);
    assert(low_page != MAP_FAILED && ((uintptr_t)low_page + 4096U) <= 0xFFFFFFFFULL);
    os_stack_t *sU = (os_stack_t *)low_page;
    __attribute__((aligned(32))) static os_stack_t sAdm[128], sPriv[128];
    __attribute__((aligned(8)))  static os_tcb_t tU, tAdm, tPriv;

    assert(OS_TaskCreate(&tU, "CapU", dummy_task, sU, 2048U, 10) == OS_OK);
    assert(OS_TaskCreateWithFlags(&tAdm, "CapAdm", dummy_task, sAdm, sizeof(sAdm), 10,
                                  OS_TASK_FLAG_SYS_ADMIN) == OS_OK);
    assert(OS_TaskCreatePrivileged(&tPriv, "CapPrv", dummy_task, sPriv, sizeof(sPriv), 10) == OS_OK);

    /* Derived capabilities */
    assert(tU.caps == OS_CAP_DEFAULT_USER);
    assert(tU.ipc_quota == OS_IPC_DEFAULT_USER_QUOTA);
    assert(tU.allowed_gpio_mask == OS_GPIO_DEFAULT_USER_MASK);

    assert(tAdm.caps == (OS_CAP_DEFAULT_USER | OS_CAP_SYS_ADMIN_SET));
    assert((tAdm.caps & (OS_CAP_REBOOT | OS_CAP_IPC_ADMIN | OS_CAP_NET_INFO | OS_CAP_FAULT_VIEW)) ==
           OS_CAP_SYS_ADMIN_SET);
    assert(tPriv.caps == OS_CAP_ALL);
    assert(tPriv.ipc_quota == OS_IPC_QUOTA_UNLIMITED);

    /* Single source of truth: stripping OS_CAP_REBOOT from SYS_ADMIN denies SYSCALL_REBOOT! */
    assert(OS_Kernel_SetTaskCaps(&tAdm, OS_CAP_DEFAULT_USER, (1UL << 14), 2U) == OS_OK);
    assert(tAdm.caps == OS_CAP_DEFAULT_USER);
    assert(tAdm.allowed_gpio_mask == (1UL << 14));
    assert(tAdm.ipc_quota == 2U);

    uint32_t frame[8] = {0};
    currentTCB = &tAdm; tAdm.state = OS_TASK_STATE_RUNNING;
    OS_Syscall_Handler(SYSCALL_REBOOT, frame, 0xFFFFFFFDUL);
    assert((os_status_t)frame[0] == OS_ERR_PERM);

    /* GPIO per-task mask: pin 14 allowed, pin 15 denied, pin 32 denied safely */
    frame[0] = 14U; frame[1] = 1U;
    OS_Syscall_Handler(SYSCALL_GPIO_SET, frame, 0xFFFFFFFDUL);
    assert((os_status_t)frame[0] == OS_OK);

    frame[0] = 15U; frame[1] = 1U;
    OS_Syscall_Handler(SYSCALL_GPIO_SET, frame, 0xFFFFFFFDUL);
    assert((os_status_t)frame[0] == OS_ERR_PERM);

    frame[0] = 32U; frame[1] = 1U;
    OS_Syscall_Handler(SYSCALL_GPIO_SET, frame, 0xFFFFFFFDUL);
    assert((os_status_t)frame[0] == OS_ERR_PERM);

    /* Strip OS_CAP_GPIO, OS_CAP_NET_INFO, OS_CAP_FAULT_VIEW from tU -> syscalls denied */
    assert(OS_Kernel_SetTaskCaps(&tU, OS_CAP_IPC_CREATE | OS_CAP_IPC_LOOKUP,
                                 OS_GPIO_DEFAULT_USER_MASK, 3U) == OS_OK);
    currentTCB = &tU; tU.state = OS_TASK_STATE_RUNNING;

    frame[0] = 14U; frame[1] = 1U;
    OS_Syscall_Handler(SYSCALL_GPIO_SET, frame, 0xFFFFFFFDUL);
    assert((os_status_t)frame[0] == OS_ERR_PERM);

    os_net_info_t *u_net = (os_net_info_t *)(void *)&sU[256];
    frame[0] = (uint32_t)(uintptr_t)u_net;
    OS_Syscall_Handler(SYSCALL_GET_NET_INFO, frame, 0xFFFFFFFDUL);
    assert((os_status_t)frame[0] == OS_ERR_PERM);

    os_fault_record_t *u_flt = (os_fault_record_t *)(void *)&sU[300];
    frame[0] = (uint32_t)(uintptr_t)u_flt;
    OS_Syscall_Handler(SYSCALL_GET_LAST_FAULT, frame, 0xFFFFFFFDUL);
    assert((os_status_t)frame[0] == OS_ERR_PERM);

    os_task_caps_info_t *u_caps = (os_task_caps_info_t *)(void *)&sU[340];
    frame[0] = 0U;
    frame[1] = (uint32_t)(uintptr_t)u_caps;
    OS_Syscall_Handler(SYSCALL_GET_TASK_CAPS, frame, 0xFFFFFFFDUL);
    assert((os_status_t)frame[0] == OS_ERR_PERM);

    /* Grant OS_CAP_FAULT_VIEW to tU -> SYSCALL_GET_TASK_CAPS succeeds and reports tAdm's caps */
    assert(OS_Kernel_SetTaskCaps(&tU, OS_CAP_DEFAULT_USER | OS_CAP_FAULT_VIEW,
                                 OS_GPIO_DEFAULT_USER_MASK, 3U) == OS_OK);
    frame[0] = tAdm.task_id;
    frame[1] = (uint32_t)(uintptr_t)u_caps;
    OS_Syscall_Handler(SYSCALL_GET_TASK_CAPS, frame, 0xFFFFFFFDUL);
    assert((os_status_t)frame[0] == OS_OK);
    assert(u_caps->task_id == tAdm.task_id);
    assert(u_caps->caps == OS_CAP_DEFAULT_USER);
    assert(u_caps->allowed_gpio_mask == (1UL << 14));
    assert(u_caps->ipc_quota == 2U);

    /* Restart policy setter */
    assert(OS_Kernel_SetTaskRestartPolicy(&tU, true, 2U) == OS_OK);
    assert((tU.flags & OS_TASK_FLAG_RESTARTABLE) != 0U && tU.max_restarts == 2U);
    assert(OS_Kernel_SetTaskRestartPolicy(&tU, false, 0U) == OS_OK);
    assert((tU.flags & OS_TASK_FLAG_RESTARTABLE) == 0U && tU.max_restarts == 0U);
    /* Idle cannot be modified */
    assert(OS_Kernel_SetTaskCaps(OS_Kernel_GetIdleTCB(), 0U, 0U, 0U) == OS_ERR_PARAM);
    assert(OS_Kernel_SetTaskRestartPolicy(OS_Kernel_GetIdleTCB(), true, 3U) == OS_ERR_PARAM);

    /* Post-OS_Start() freeze: both pre-boot setters MUST return OS_ERR_PERM once started */
    extern void OS_Kernel_HostSetStarted(bool started);
    OS_Kernel_HostSetStarted(true);
    assert(OS_Kernel_IsStarted());
    assert(OS_Kernel_SetTaskCaps(&tU, OS_CAP_ALL, 0xFFFFFFFFUL, 0xFFU) == OS_ERR_PERM);
    assert(OS_Kernel_SetTaskRestartPolicy(&tU, true, 3U) == OS_ERR_PERM);
    OS_Kernel_HostSetStarted(false);

    assert(munmap(low_page, 4096U) == 0);
    printf("[PASS] test_capabilities_and_gpio_acl\n");
}

static void test_mpu_domains_and_mmio_allowlist(void) {
    OS_Init();

    __attribute__((aligned(32))) static os_stack_t sA[128], sB[128];
    __attribute__((aligned(8)))  static os_tcb_t tA, tB, tUnreg;
    __attribute__((aligned(32))) static uint8_t kernel_ram[128];

    assert(OS_TaskCreate(&tA, "DomA", dummy_task, sA, sizeof(sA), 10) == OS_OK);
    assert(OS_TaskCreate(&tB, "DomB", dummy_task, sB, sizeof(sB), 10) == OS_OK);

    uintptr_t d_base = (uintptr_t)g_fake_user_domains;

    /* Invalid params: NULL, Idle, unregistered, size=0, unaligned base/size, bad attr, wraparound */
    assert(OS_MPU_AddTaskRegion(NULL, d_base, 64U, OS_MPU_ATTR_USER_RW_DATA, false) == OS_ERR_PARAM);
    assert(OS_MPU_AddTaskRegion(OS_Kernel_GetIdleTCB(), d_base, 64U, OS_MPU_ATTR_USER_RW_DATA, false) == OS_ERR_PARAM);
    assert(OS_MPU_AddTaskRegion(&tUnreg, d_base, 64U, OS_MPU_ATTR_USER_RW_DATA, false) == OS_ERR_NOT_FOUND);
    assert(OS_MPU_AddTaskRegion(&tA, d_base, 0U, OS_MPU_ATTR_USER_RW_DATA, false) == OS_ERR_PARAM);
    assert(OS_MPU_AddTaskRegion(&tA, d_base + 4U, 64U, OS_MPU_ATTR_USER_RW_DATA, false) == OS_ERR_PARAM);
    assert(OS_MPU_AddTaskRegion(&tA, d_base, 48U, OS_MPU_ATTR_USER_RW_DATA, false) == OS_ERR_PARAM);
    assert(OS_MPU_AddTaskRegion(&tA, d_base, 64U, 99U, false) == OS_ERR_PARAM);
    assert(OS_MPU_AddTaskRegion(&tA, ~(uintptr_t)0x1FU, 64U, OS_MPU_ATTR_USER_RW_DATA, false) == OS_ERR_PARAM);

    /* Reject kernel RAM, own/other task stacks, and oversized private RW (> 4096 B) */
    assert(OS_MPU_AddTaskRegion(&tA, (uintptr_t)kernel_ram, 64U, OS_MPU_ATTR_USER_RW_DATA, false) == OS_ERR_PERM);
    assert(OS_MPU_AddTaskRegion(&tA, (uintptr_t)sA, 64U, OS_MPU_ATTR_USER_RW_DATA, false) == OS_ERR_PERM);
    assert(OS_MPU_AddTaskRegion(&tA, (uintptr_t)sB, 64U, OS_MPU_ATTR_USER_RW_DATA, false) == OS_ERR_PERM);
    assert(OS_MPU_AddTaskRegion(&tA, d_base, 4096U + 32U, OS_MPU_ATTR_USER_RW_DATA, false) == OS_ERR_PARAM);

    /* Valid private RW (0..256), private RO (256..512), shared RW (512..768) on tA */
    assert(OS_MPU_AddTaskRegion(&tA, d_base + 0U,   256U, OS_MPU_ATTR_USER_RW_DATA, false) == OS_OK);
    assert(OS_MPU_AddTaskRegion(&tA, d_base + 256U, 256U, OS_MPU_ATTR_USER_RO_DATA, false) == OS_OK);
    assert(OS_MPU_AddTaskRegion(&tA, d_base + 512U, 256U, OS_MPU_ATTR_USER_RW_DATA, true)  == OS_OK);

    /* Self-overlap MUST fail even with allow_shared=true */
    assert(OS_MPU_AddTaskRegion(&tA, d_base + 512U, 64U, OS_MPU_ATTR_USER_RW_DATA, true) == OS_ERR_PERM);

    /* Cross-task overlap: private domain rejected even if tB asks allow_shared=true;
     * shared domain rejected if tB asks allow_shared=false, ACCEPTED if both allow_shared=true! */
    assert(OS_MPU_AddTaskRegion(&tB, d_base + 0U,   64U, OS_MPU_ATTR_USER_RW_DATA, false) == OS_ERR_PERM);
    assert(OS_MPU_AddTaskRegion(&tB, d_base + 0U,   64U, OS_MPU_ATTR_USER_RW_DATA, true)  == OS_ERR_PERM);
    assert(OS_MPU_AddTaskRegion(&tB, d_base + 512U, 256U, OS_MPU_ATTR_USER_RW_DATA, false) == OS_ERR_PERM);
    assert(OS_MPU_AddTaskRegion(&tB, d_base + 512U, 256U, OS_MPU_ATTR_USER_RW_DATA, true)  == OS_OK);

    /* MMIO allowlist: TIMER1 & UART0 allowed (<= 4 KB); crossing past 4 KB or critical regs rejected */
    assert(OS_MPU_AddTaskRegion(&tA, 0x400B8000UL, 4096U, OS_MPU_ATTR_USER_DEVICE_MMIO, false) == OS_OK);
    /* tA now has 4 regions -> 5th MUST return OS_ERR_NO_MEM */
    assert(OS_MPU_AddTaskRegion(&tA, d_base + 1024U, 64U, OS_MPU_ATTR_USER_RW_DATA, false) == OS_ERR_NO_MEM);

    /* Critical peripherals strictly forbidden for User Mode */
    assert(OS_MPU_AddTaskRegion(&tB, 0x400B0000UL, 4096U, OS_MPU_ATTR_USER_DEVICE_MMIO, false) == OS_ERR_PERM); /* TIMER0 */
    assert(OS_MPU_AddTaskRegion(&tB, 0x40020000UL, 4096U, OS_MPU_ATTR_USER_DEVICE_MMIO, false) == OS_ERR_PERM); /* RESETS */
    assert(OS_MPU_AddTaskRegion(&tB, 0x400D8000UL, 4096U, OS_MPU_ATTR_USER_DEVICE_MMIO, false) == OS_ERR_PERM); /* WATCHDOG */
    assert(OS_MPU_AddTaskRegion(&tB, 0x50000000UL, 4096U, OS_MPU_ATTR_USER_DEVICE_MMIO, false) == OS_ERR_PERM); /* DMA */
    assert(OS_MPU_AddTaskRegion(&tB, 0xD0000000UL, 4096U, OS_MPU_ATTR_USER_DEVICE_MMIO, false) == OS_ERR_PERM); /* SIO */
    assert(OS_MPU_AddTaskRegion(&tB, 0xE000E000UL, 4096U, OS_MPU_ATTR_USER_DEVICE_MMIO, false) == OS_ERR_PERM); /* PPB */
    assert(OS_MPU_AddTaskRegion(&tB, 0x40070000UL, 4096U + 32U, OS_MPU_ATTR_USER_DEVICE_MMIO, false) == OS_ERR_PERM);
    assert(OS_MPU_AddTaskRegion(&tB, 0x40070000UL, 256U, OS_MPU_ATTR_USER_DEVICE_MMIO, false) == OS_OK); /* UART0 */

    /* Post-OS_Start() freeze */
    extern void OS_Kernel_HostSetStarted(bool started);
    OS_Kernel_HostSetStarted(true);
    assert(OS_MPU_AddTaskRegion(&tB, d_base + 1024U, 64U, OS_MPU_ATTR_USER_RW_DATA, false) == OS_ERR_PERM);
    OS_Kernel_HostSetStarted(false);

    /* Syscall buffer validator & ValidateBlockingOut on MPU domains */
    const uint32_t *fake_frame = (const uint32_t *)(void *)&sA[64];
    /* Private USER_RW_DATA: read, write, AND deferred blocking-out all allowed */
    assert(OS_Syscall_ValidateUserBuffer(&tA, d_base + 0U, 64U, false) == true);
    assert(OS_Syscall_ValidateUserBuffer(&tA, d_base + 0U, 64U, true)  == true);
    assert(OS_Syscall_ValidateBlockingOut(&tA, fake_frame, 0xFFFFFFFDUL, d_base + 0U, 64U) == true);
    /* SHARED USER_RW_DATA: synchronous read/write allowed, deferred blocking-out REJECTED
     * (prevents Handler-Mode MemManage when a peer maps the same domain as USER_RO_DATA) */
    assert(OS_Syscall_ValidateUserBuffer(&tA, d_base + 512U, 64U, false) == true);
    assert(OS_Syscall_ValidateUserBuffer(&tA, d_base + 512U, 64U, true)  == true);
    assert(OS_Syscall_ValidateBlockingOut(&tA, fake_frame, 0xFFFFFFFDUL, d_base + 512U, 64U) == false);
    /* Crossing domain boundary rejected */
    assert(OS_Syscall_ValidateUserBuffer(&tA, d_base + 224U, 64U, true) == false);
    /* USER_RO_DATA: read allowed, write & blocking-out REJECTED */
    assert(OS_Syscall_ValidateUserBuffer(&tA, d_base + 256U, 64U, false) == true);
    assert(OS_Syscall_ValidateUserBuffer(&tA, d_base + 256U, 64U, true)  == false);
    assert(OS_Syscall_ValidateBlockingOut(&tA, fake_frame, 0xFFFFFFFDUL, d_base + 256U, 64U) == false);
    /* USER_DEVICE_MMIO: BOTH read and write REJECTED in syscall validator */
    assert(OS_Syscall_ValidateUserBuffer(&tA, 0x400B8000UL, 32U, false) == false);
    assert(OS_Syscall_ValidateUserBuffer(&tA, 0x400B8000UL, 32U, true)  == false);

    /* OS_Kernel_GetTaskCapsInfo reports exact mpu_region_count */
    os_task_caps_info_t ci;
    assert(OS_Kernel_GetTaskCapsInfo(tA.task_id, &ci) == OS_OK && ci.mpu_region_count == 4U);
    assert(OS_Kernel_GetTaskCapsInfo(tB.task_id, &ci) == OS_OK && ci.mpu_region_count == 2U);

    printf("[PASS] test_mpu_domains_and_mmio_allowlist\n");
}

static void test_fault_containment_recovery_and_ssh_abort(void) {
    OS_Init();

    void *low_page = mmap(NULL, 4096U, PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANONYMOUS | MAP_32BIT, -1, 0);
    assert(low_page != MAP_FAILED && ((uintptr_t)low_page + 4096U) <= 0xFFFFFFFFULL);
    os_stack_t *sSsh = (os_stack_t *)low_page;
    __attribute__((aligned(32))) static os_stack_t sNoRst[128], sRst[128], sWin[128], sWait[128], sPriv[128];
    __attribute__((aligned(8)))  static os_tcb_t tNoRst, tRst, tWin, tWait, tPriv, tSsh;

    assert(OS_TaskCreate(&tNoRst, "NoRst", dummy_task, sNoRst, sizeof(sNoRst), 10) == OS_OK);
    assert(OS_TaskCreateWithArg(&tRst, "Rst", dummy_task_arg, 0xABCD1234UL,
                                sRst, sizeof(sRst), 10, 0U) == OS_OK);
    assert(OS_TaskCreate(&tWin,   "Win",   dummy_task, sWin,   sizeof(sWin),   10) == OS_OK);
    assert(OS_TaskCreate(&tWait,  "Wait",  dummy_task, sWait,  sizeof(sWait),  12) == OS_OK);
    assert(OS_TaskCreatePrivileged(&tPriv, "Priv", dummy_task, sPriv, sizeof(sPriv), 15) == OS_OK);
    assert(OS_TaskCreateWithFlags(&tSsh, "SshSh", dummy_task, sSsh, 2048U, 5,
                                  OS_TASK_FLAG_SYS_ADMIN) == OS_OK);
    OS_Kernel_SetTaskConsoleChannel(&tSsh, OS_CONSOLE_CH_SSH);

    assert(OS_Kernel_SetTaskRestartPolicy(&tRst, true, 2U) == OS_OK);
    assert(OS_Kernel_SetTaskRestartPolicy(&tWin, true, 2U) == OS_OK);
    assert(OS_Kernel_SetTaskRestartPolicy(&tSsh, true, 3U) == OS_OK);

    /* Attach private RW domain (0..128) & SHARED RW domain (128..256) to tRst */
    uintptr_t d_base = (uintptr_t)g_fake_user_domains;
    assert(OS_MPU_AddTaskRegion(&tRst, d_base + 0U,   128U, OS_MPU_ATTR_USER_RW_DATA, false) == OS_OK);
    assert(OS_MPU_AddTaskRegion(&tRst, d_base + 128U, 128U, OS_MPU_ATTR_USER_RW_DATA, true)  == OS_OK);

    /* 1. Privileged & Idle must NEVER be handled by User Fault Containment */
    assert(OS_Kernel_HandleUserFault(&tPriv) == false);
    assert(OS_Kernel_HandleUserFault(OS_Kernel_GetIdleTCB()) == false);
    assert(tPriv.state == OS_TASK_STATE_READY);

    /* 2. Non-restartable task faults while holding mutex + owning a sem -> quarantined & OS_ERR_OWNER_DEAD */
    os_handle_t sh_mtx = OS_Kernel_MutexCreateShared("flt_mtx");
    host_open_named_all();
    currentTCB = &tNoRst; tNoRst.state = OS_TASK_STATE_RUNNING;
    os_handle_t u_sem = OS_Internal_SemCreate("flt_sem", 0U, 1U);
    assert(u_sem > 0 && tNoRst.ipc_owned_count == 1U);
    assert(OS_Internal_MutexLock(sh_mtx, OS_NO_WAIT, NULL) == OS_OK);

    currentTCB = &tWait; tWait.state = OS_TASK_STATE_RUNNING;
    uint32_t retWait = 0U;
    assert(OS_Internal_MutexLock(sh_mtx, OS_WAIT_FOREVER, &retWait) == OS_INTERNAL_BLOCKED);

    currentTCB = &tNoRst; tNoRst.state = OS_TASK_STATE_RUNNING;
    assert(OS_Kernel_HandleUserFault(&tNoRst) == false);
    assert(tNoRst.state == OS_TASK_STATE_TERMINATED && tNoRst.stackPtr == NULL);
    assert(tNoRst.ipc_owned_count == 0U && tNoRst.fault_total == 1U);
    assert(tWait.state == OS_TASK_STATE_READY && (os_status_t)retWait == OS_ERR_OWNER_DEAD);
    currentTCB = &tWait; tWait.state = OS_TASK_STATE_RUNNING;
    assert(OS_Internal_MutexUnlock(sh_mtx) == OS_OK);
    assert(OS_Internal_SemPost(u_sem) == OS_ERR_INVALID_HANDLE);

    /* 3. RESTARTABLE task: private RW scrubbed, SHARED RW preserved, backoff 50ms -> 100ms -> quarantine */
    memset((void *)(d_base + 0U),   0xDD, 128U);
    memset((void *)(d_base + 128U), 0xEE, 128U);
    g_last_stack_init_arg = 0U;
    currentTCB = &tRst; tRst.state = OS_TASK_STATE_RUNNING;
    assert(OS_Kernel_HandleUserFault(&tRst) == true);
    assert(tRst.state == OS_TASK_STATE_SLEEPING && tRst.in_sleep_list);
    assert(tRst.crash_burst_count == 1U && tRst.fault_total == 1U);
    assert(g_last_stack_init_arg == 0xABCD1234UL);
    /* Private RW zeroed, SHARED RW preserved! */
    for (size_t i = 0U; i < 128U; i++) {
        assert(((uint8_t *)(d_base + 0U))[i] == 0x00U);
        assert(((uint8_t *)(d_base + 128U))[i] == 0xEEU);
    }
    for (int i = 0; i < 49; i++) (void)OS_Time_Update();
    assert(tRst.state == OS_TASK_STATE_SLEEPING);
    (void)OS_Time_Update(); /* tick 50 */
    assert(tRst.state == OS_TASK_STATE_READY);

    /* Fault #2 within 10s -> burst=2, backoff=100ms */
    assert(OS_Kernel_HandleUserFault(&tRst) == true);
    assert(tRst.crash_burst_count == 2U && tRst.state == OS_TASK_STATE_SLEEPING);
    for (int i = 0; i < 100; i++) (void)OS_Time_Update();
    assert(tRst.state == OS_TASK_STATE_READY);

    /* Fault #3 within 10s (3 > max_restarts=2) -> QUARANTINED! */
    assert(OS_Kernel_HandleUserFault(&tRst) == false);
    assert(tRst.state == OS_TASK_STATE_TERMINATED && tRst.crash_burst_count == 3U && tRst.fault_total == 3U);

    /* 4. Sliding 10-second restart window reset */
    assert(OS_Kernel_HandleUserFault(&tWin) == true);
    assert(tWin.crash_burst_count == 1U);
    for (uint32_t i = 0U; i < 10000U; i++) (void)OS_Time_Update();
    assert(tWin.state == OS_TASK_STATE_READY);
    assert(OS_Kernel_HandleUserFault(&tWin) == true);
    assert(tWin.crash_burst_count == 1U && tWin.fault_total == 2U); /* burst reset! */

    /* 5. SSH session abort on User Fault during EXEC (prevents re-execution before SshEndSession) */
    uint32_t gen1 = OS_Console_SshStartSession(OS_SSH_MODE_EXEC, "villain timer");
    assert(gen1 > 0U);
    currentTCB = &tSsh; tSsh.state = OS_TASK_STATE_RUNNING;
    uint32_t sframe[8] = {0};
    os_ssh_session_ev_t *u_ev = (os_ssh_session_ev_t *)(void *)&sSsh[256];
    sframe[0] = OS_CONSOLE_SESSION_OP_POLL;
    sframe[1] = (uint32_t)(uintptr_t)u_ev;
    OS_Syscall_Handler(SYSCALL_CONSOLE_SESSION, sframe, 0xFFFFFFFDUL);
    assert((os_status_t)sframe[0] == OS_OK && u_ev->active == 1U && u_ev->gen == gen1);

    /* Task_SshShell faults during exec! */
    assert(OS_Kernel_HandleUserFault(&tSsh) == true);
    int32_t exit_rc = 0;
    assert(OS_Console_SshIsDone(gen1, &exit_rc) && exit_rc == 139);

    /* Before magenta_sshd calls SshEndSession, restarted Task_SshShell polls -> MUST see active=0! */
    sframe[0] = OS_CONSOLE_SESSION_OP_POLL;
    sframe[1] = (uint32_t)(uintptr_t)u_ev;
    OS_Syscall_Handler(SYSCALL_CONSOLE_SESSION, sframe, 0xFFFFFFFDUL);
    assert((os_status_t)sframe[0] == OS_OK && u_ev->active == 0U);

    /* New session gen2 starts cleanly */
    OS_Console_SshEndSession();
    uint32_t gen2 = OS_Console_SshStartSession(OS_SSH_MODE_EXEC, "uptime");
    sframe[0] = OS_CONSOLE_SESSION_OP_POLL;
    sframe[1] = (uint32_t)(uintptr_t)u_ev;
    OS_Syscall_Handler(SYSCALL_CONSOLE_SESSION, sframe, 0xFFFFFFFDUL);
    assert((os_status_t)sframe[0] == OS_OK && u_ev->active == 1U && u_ev->gen == gen2);
    OS_Console_SshEndSession();

    /* Quarantine Task_SshShell (max_restarts=3 -> 3 more rapid faults => burst=4 -> TERMINATED):
     * OS_Console_SshStartSession MUST immediately return 0 so SSH clients fail fast instead of hanging! */
    assert(OS_Kernel_HandleUserFault(&tSsh) == true);  /* burst=2 */
    assert(OS_Kernel_HandleUserFault(&tSsh) == true);  /* burst=3 */
    assert(OS_Kernel_HandleUserFault(&tSsh) == false); /* burst=4 -> QUARANTINED */
    assert(tSsh.state == OS_TASK_STATE_TERMINATED);
    assert(!OS_Kernel_IsConsoleChannelAlive(OS_CONSOLE_CH_SSH));
    assert(OS_Console_SshStartSession(OS_SSH_MODE_SHELL, NULL) == 0U);
    assert(OS_Console_SshStartSession(OS_SSH_MODE_EXEC, "uptime") == 0U);

    /* 6. SYSCALL_GET_FAULT_RING enforces OS_CAP_FAULT_VIEW */
    memset(&g_fake_ring, 0, sizeof(g_fake_ring));
    g_fake_ring.fault_type = OS_FAULT_MEMMANAGE;
    g_fake_ring.contained  = 1U;
    g_fake_ring.contain_us = 17U;
    g_has_fake_ring = true;

    os_fault_record_t *u_rec = (os_fault_record_t *)(void *)&sSsh[320];
    sframe[0] = 0U;
    sframe[1] = (uint32_t)(uintptr_t)u_rec;
    OS_Syscall_Handler(SYSCALL_GET_FAULT_RING, sframe, 0xFFFFFFFDUL);
    assert((os_status_t)sframe[0] == OS_OK && u_rec->fault_type == OS_FAULT_MEMMANAGE && u_rec->contain_us == 17U);

    currentTCB = &tWait; tWait.state = OS_TASK_STATE_RUNNING; /* lacks OS_CAP_FAULT_VIEW */
    sframe[0] = 0U;
    sframe[1] = (uint32_t)(uintptr_t)u_rec;
    OS_Syscall_Handler(SYSCALL_GET_FAULT_RING, sframe, 0xFFFFFFFDUL);
    assert((os_status_t)sframe[0] == OS_ERR_PERM);
    g_has_fake_ring = false;

    assert_ready_invariants();
    assert(munmap(low_page, 4096U) == 0);
    printf("[PASS] test_fault_containment_recovery_and_ssh_abort\n");
}

int main(void) {
    test_task_create_validation();
    test_scheduler_o1_rr_and_preemption();
    test_rr_turn_accounting();
    test_delay_until_and_overrun();
    test_priority_inheritance_and_task_exit();
    test_fmt_edge_cases();
    test_syscall_validator_and_dispatch();
    test_capabilities_and_gpio_acl();
    test_mpu_domains_and_mmio_allowlist();
    test_fault_containment_recovery_and_ssh_abort();
    printf("ALL HOST TESTS PASSED!\n");
    return 0;
}
