/*
 * MagentaRTOS Phase 4 Verification Suite: TEST=L4 (Full Microkernel Hardening on RP2350)
 *
 * Exercises LIVE on Cortex-M33 silicon (100% Unprivileged User-Mode tasks + 1 Privileged reboot test):
 *   S1: MPU PMSAv8 REG 2..5 (private RW, asymmetric SHARED RW/RO, TIMER1 MMIO allowlist,
 *       cross-task MemManage containment, RO-write containment, .magenta_kernel_secrets protection)
 *   S2: FPU Register Scrubbing (S0-S31 + FPSCR zeroed on switch & after fault via OS_FPU_OWNER_DIRTY)
 *   S3: Capabilities, Per-Task GPIO Mask, IPC Quota, OS_IPC_FLAG_KERNEL_ONLY, Robust Mutex
 *       (OS_ERR_OWNER_DEAD) & Orphaned Mutex Name Reuse
 *   S4: RESTARTABLE Task Recovery (50ms -> 100ms backoff, private RW domain scrubbed,
 *       SHARED RW preserved, max_restarts=2 quarantine cap)
 *   S5: Stack Corruption Containment (SP-in-RW-domain on PendSV & SVC, spbad on SVC fault_total==1)
 *   S6: DebugMonitor BKPT #0 Containment + Coincident SP-near-PSPLIM MemManage probe
 *   S7: Kernel/Privileged Fault Escalation (Task_PrivFlt MUST watchdog-reboot, verified on Boot #2)
 *
 * Anti-reboot-loop guard: persistent .uninitialized_data state machine (RUNNING -> ARMED -> DONE)
 * guarantees at most 1 deliberate reboot and enters interactive Magenta Shell cleanly on Boot #2.
 */
#include "pico/stdlib.h"
#include "pico/platform/sections.h"
#include "hardware/gpio.h"
#include "hardware/regs/addressmap.h"
#include "magenta.h"
#include "os_shell.h"
#include <stdio.h>
#include <string.h>

#define BLUE_LED 15U
#define RED_LED  14U

/* Privileged-only Flash secret placed strictly past __magenta_user_flash_end__ */
static const char g_l4_kernel_secret[] OS_KERNEL_SECRET = "MAGENTA_L4_KERNEL_SECRET_KEY_2026";

/* Persistent anti-reboot-loop state in .uninitialized_data */
#define L4_STATE_MAGIC   0x4C345354UL
#define L4_PHASE_RUNNING 1U
#define L4_PHASE_ARMED   2U
#define L4_PHASE_DONE    3U

typedef struct {
    uint32_t magic;
    uint32_t phase;
    uint32_t scenario;
    uint32_t boot_count;
    uint32_t fpu_scrub_delta;
    uint32_t checksum;
} l4_boot_state_t;

static l4_boot_state_t __uninitialized_ram(g_l4_state);

static uint32_t l4_state_checksum(const l4_boot_state_t *s) {
    uint32_t h = 2166136261UL;
    h ^= s->phase;           h *= 16777619UL;
    h ^= s->scenario;        h *= 16777619UL;
    h ^= s->boot_count;      h *= 16777619UL;
    h ^= s->fpu_scrub_delta; h *= 16777619UL;
    return h;
}

static void l4_state_save(uint32_t phase, uint32_t scenario, uint32_t boot_cnt, uint32_t scrub_delta) {
    g_l4_state.magic           = 0U;
    g_l4_state.phase           = phase;
    g_l4_state.scenario        = scenario;
    g_l4_state.boot_count      = boot_cnt;
    g_l4_state.fpu_scrub_delta = scrub_delta;
    g_l4_state.checksum        = l4_state_checksum(&g_l4_state);
    __asm volatile ("dmb" ::: "memory");
    g_l4_state.magic           = L4_STATE_MAGIC;
    __asm volatile ("dsb" ::: "memory");
}

static bool l4_state_valid(void) {
    return (g_l4_state.magic == L4_STATE_MAGIC) &&
           (g_l4_state.checksum == l4_state_checksum(&g_l4_state));
}

/* ================= Dedicated .magenta_user_domains SRAM Partitions ================= */
OS_USER_DOMAIN_DEFINE(g_dom_a,         256);
OS_USER_DOMAIN_DEFINE(g_dom_b,         256);
OS_USER_DOMAIN_DEFINE(g_dom_shared,    256);
OS_USER_DOMAIN_DEFINE(g_dom_rst,       256);
OS_USER_DOMAIN_DEFINE(g_dom_rst_sh,    256);
OS_USER_DOMAIN_DEFINE(g_dom_sp,        256);
OS_USER_DOMAIN_DEFINE(g_dom_sp_pendsv, 256);

/* ================= Shared Event / Queue / Mutex Handles (Boot-Created) ================= */
/* Event bits in "l4_ctrl" for sequential scenario orchestration */
#define EV_RUN_S1_DOM_A      (1UL << 0)
#define EV_RUN_S1_DOM_B      (1UL << 1)
#define EV_RUN_S1_RO_WR      (1UL << 2)
#define EV_RUN_S1_SECRET     (1UL << 3)
#define EV_RUN_S2_FPU_WR     (1UL << 4)
#define EV_RUN_S2_FPU_PR1    (1UL << 5)
#define EV_RUN_S2_FPU_CR     (1UL << 6)
#define EV_RUN_S2_FPU_PR2    (1UL << 7)
#define EV_RUN_S3_CAP        (1UL << 8)
#define EV_RUN_S3_MCRASH     (1UL << 9)
#define EV_RUN_S3_MWAIT      (1UL << 10)
#define EV_RUN_S4_RST        (1UL << 11)
#define EV_RUN_S5_SP_DOM     (1UL << 12)
#define EV_RUN_S5_SP_PENDSV  (1UL << 13)
#define EV_RUN_S5_SP_BAD     (1UL << 14)
#define EV_RUN_S6_BKPT       (1UL << 15)
#define EV_RUN_S6_COINC      (1UL << 16)
#define EV_RUN_S7_PRIV_FLT   (1UL << 17)

/* ================= Background RT Heartbeat & Shell ================= */
OS_TASK_STACK_DEFINE(Task_Heart, 256);
OS_TASK_TCB_DEFINE(Task_Heart);
void Task_Heart_Func(void) {
    while (1) {
        (void)OS_GpioSet(BLUE_LED, 1U);
        OS_Delay(100U);
        (void)OS_GpioSet(BLUE_LED, 0U);
        OS_Delay(100U);
    }
}

OS_TASK_STACK_DEFINE(Task_Period, 256);
OS_TASK_TCB_DEFINE(Task_Period);
void Task_Period_Func(void) {
    os_tick_t last = OS_GetTicks();
    while (1) {
        (void)OS_DelayUntil(&last, 100U);
    }
}

OS_TASK_STACK_DEFINE(Task_Shell, 512);
OS_TASK_TCB_DEFINE(Task_Shell);
void Task_Shell_Func(void) {
    OS_Shell_Run((uintptr_t)Task_Shell_stack);
}

/* ================= S1: MPU Multi-Region Domains & MMIO Allowlist ================= */
OS_TASK_STACK_DEFINE(Task_DomA, 256);
OS_TASK_TCB_DEFINE(Task_DomA);
void Task_DomA_Func(void) {
    os_handle_t ctrl = OS_IpcFind("l4_ctrl");
    os_handle_t resq = OS_IpcFind("l4_resq");
    uint32_t bits = 0U;
    (void)OS_EventWait(ctrl, EV_RUN_S1_DOM_A, OS_EVENT_WAIT_ANY, &bits, OS_WAIT_FOREVER);

    /* Write private RW domain + asymmetric SHARED RW domain + read allowlisted TIMER1 */
    volatile uint32_t *pa = (volatile uint32_t *)(void *)g_dom_a;
    volatile uint32_t *ps = (volatile uint32_t *)(void *)g_dom_shared;
    pa[0] = 0xCAFE1111UL;
    ps[0] = 0xBEEF2222UL;

    /* Read RP2350 TIMER1->timerawl (TIMER1_BASE + 0x28 = 0x400B8028) via REG 4 Device MMIO */
    volatile uint32_t *t1_rawl = (volatile uint32_t *)(uintptr_t)(TIMER1_BASE + 0x28UL);
    uint32_t t1_v1 = *t1_rawl;
    OS_Delay(2U);
    uint32_t t1_v2 = *t1_rawl;

    /* Pass private USER_RW_DATA buffer to OS_ConsoleWrite (verifies syscall domain validation) */
    g_dom_a[16] = '['; g_dom_a[17] = 'D'; g_dom_a[18] = 'A'; g_dom_a[19] = ']';
    int32_t cw = OS_ConsoleWrite((const char *)&g_dom_a[16], 4U, 0U);

    /* Blocking QueueRecv into SHARED RW domain MUST fail with OS_ERR_PARAM (prevents Handler-Mode MemManage) */
    os_status_t q_sh = OS_QueueRecv(resq, (void *)&g_dom_shared[64], OS_NO_WAIT);

    uint32_t code = (pa[0] == 0xCAFE1111UL && ps[0] == 0xBEEF2222UL &&
                     t1_v2 != t1_v1 && cw == 4 && q_sh == OS_ERR_PARAM) ? 0x101U : 0xDEAD101U;
    (void)OS_QueueSend(resq, &code, OS_WAIT_FOREVER);
}

OS_TASK_STACK_DEFINE(Task_DomB, 256);
OS_TASK_TCB_DEFINE(Task_DomB);
void Task_DomB_Func(void) {
    os_handle_t ctrl = OS_IpcFind("l4_ctrl");
    os_handle_t resq = OS_IpcFind("l4_resq");
    uint32_t bits = 0U;
    (void)OS_EventWait(ctrl, EV_RUN_S1_DOM_B, OS_EVENT_WAIT_ANY, &bits, OS_WAIT_FOREVER);

    /* Read asymmetric SHARED domain (mapped USER_RO_DATA for DomB) -> must see 0xBEEF2222 */
    const volatile uint32_t *ps = (const volatile uint32_t *)(const void *)g_dom_shared;
    uint32_t seen = ps[0];
    uint32_t code = (seen == 0xBEEF2222UL) ? 0x102U : 0xDEAD102U;
    (void)OS_QueueSend(resq, &code, OS_WAIT_FOREVER);

    /* Deliberately read Task_DomA's PRIVATE domain -> MUST trigger MemManage & be contained! */
    const volatile uint32_t *foreign = (const volatile uint32_t *)(const void *)g_dom_a;
    volatile uint32_t leak = *foreign;
    (void)leak;
    /* Must never reach here */
    uint32_t fail = 0xBAD102U;
    (void)OS_QueueSend(resq, &fail, OS_NO_WAIT);
}

OS_TASK_STACK_DEFINE(Task_DomRoWrite, 256);
OS_TASK_TCB_DEFINE(Task_DomRoWrite);
void Task_DomRoWrite_Func(void) {
    os_handle_t ctrl = OS_IpcFind("l4_ctrl");
    uint32_t bits = 0U;
    (void)OS_EventWait(ctrl, EV_RUN_S1_RO_WR, OS_EVENT_WAIT_ANY, &bits, OS_WAIT_FOREVER);

    /* Attempt write to USER_RO_DATA shared domain -> MUST trigger MemManage & be contained! */
    volatile uint32_t *ro_ptr = (volatile uint32_t *)(void *)g_dom_shared;
    *ro_ptr = 0x12345678UL;
}

OS_TASK_STACK_DEFINE(Task_SecretProbe, 256);
OS_TASK_TCB_DEFINE(Task_SecretProbe);
void Task_SecretProbe_Func(uintptr_t secret_addr) {
    os_handle_t ctrl = OS_IpcFind("l4_ctrl");
    os_handle_t resq = OS_IpcFind("l4_resq");
    uint32_t bits = 0U;
    (void)OS_EventWait(ctrl, EV_RUN_S1_SECRET, OS_EVENT_WAIT_ANY, &bits, OS_WAIT_FOREVER);

    /* 1. Syscall probe against .magenta_kernel_secrets MUST return OS_ERR_PARAM */
    int32_t wr = OS_ConsoleWrite((const char *)secret_addr, 16U, 0U);
    uint32_t code = (wr == (int32_t)OS_ERR_PARAM) ? 0x104U : 0xDEAD104U;
    (void)OS_QueueSend(resq, &code, OS_WAIT_FOREVER);

    /* 2. Direct User read of .magenta_kernel_secrets MUST trigger MemManage & be contained! */
    const volatile uint8_t *p = (const volatile uint8_t *)secret_addr;
    volatile uint8_t b = *p;
    (void)b;
}

/* ================= S2: FPU Register Scrubbing & Fault LSPACT Disarm ================= */
OS_TASK_STACK_DEFINE(Task_FpuWriter, 256);
OS_TASK_TCB_DEFINE(Task_FpuWriter);
void Task_FpuWriter_Func(void) {
    os_handle_t ctrl = OS_IpcFind("l4_ctrl");
    uint32_t bits = 0U;
    (void)OS_EventWait(ctrl, EV_RUN_S2_FPU_WR, OS_EVENT_WAIT_ANY, &bits, OS_WAIT_FOREVER);

    /* Load non-zero secret bit patterns into ALL S0..S31 registers + FPSCR */
    __asm volatile (
        "ldr r0, =0x41424344\n\t"
        "vmov s0,  r0\n\t" "vmov s1,  r0\n\t" "vmov s2,  r0\n\t" "vmov s3,  r0\n\t"
        "vmov s4,  r0\n\t" "vmov s5,  r0\n\t" "vmov s6,  r0\n\t" "vmov s7,  r0\n\t"
        "vmov s8,  r0\n\t" "vmov s9,  r0\n\t" "vmov s10, r0\n\t" "vmov s11, r0\n\t"
        "vmov s12, r0\n\t" "vmov s13, r0\n\t" "vmov s14, r0\n\t" "vmov s15, r0\n\t"
        "vmov s16, r0\n\t" "vmov s17, r0\n\t" "vmov s18, r0\n\t" "vmov s19, r0\n\t"
        "vmov s20, r0\n\t" "vmov s21, r0\n\t" "vmov s22, r0\n\t" "vmov s23, r0\n\t"
        "vmov s24, r0\n\t" "vmov s25, r0\n\t" "vmov s26, r0\n\t" "vmov s27, r0\n\t"
        "vmov s28, r0\n\t" "vmov s29, r0\n\t" "vmov s30, r0\n\t" "vmov s31, r0\n\t"
        "movs r1, #0x1F\n\t"
        "vmsr fpscr, r1\n\t"
        ::: "r0", "r1", "memory"
    );
    /* Wake FpuProbe1 and sleep so PendSV switches directly from FPU owner to non-FPU User task */
    (void)OS_EventSet(ctrl, EV_RUN_S2_FPU_PR1);
    OS_Delay(500U);
}

__attribute__((noinline)) static uint32_t read_all_fpu_or(void) {
    uint32_t acc = 0U;
    __asm volatile (
        "movs r0, #0\n\t"
        "vmov r1, s0\n\t"  "orrs r0, r1\n\t" "vmov r1, s1\n\t"  "orrs r0, r1\n\t"
        "vmov r1, s2\n\t"  "orrs r0, r1\n\t" "vmov r1, s3\n\t"  "orrs r0, r1\n\t"
        "vmov r1, s4\n\t"  "orrs r0, r1\n\t" "vmov r1, s5\n\t"  "orrs r0, r1\n\t"
        "vmov r1, s6\n\t"  "orrs r0, r1\n\t" "vmov r1, s7\n\t"  "orrs r0, r1\n\t"
        "vmov r1, s8\n\t"  "orrs r0, r1\n\t" "vmov r1, s9\n\t"  "orrs r0, r1\n\t"
        "vmov r1, s10\n\t" "orrs r0, r1\n\t" "vmov r1, s11\n\t" "orrs r0, r1\n\t"
        "vmov r1, s12\n\t" "orrs r0, r1\n\t" "vmov r1, s13\n\t" "orrs r0, r1\n\t"
        "vmov r1, s14\n\t" "orrs r0, r1\n\t" "vmov r1, s15\n\t" "orrs r0, r1\n\t"
        "vmov r1, s16\n\t" "orrs r0, r1\n\t" "vmov r1, s17\n\t" "orrs r0, r1\n\t"
        "vmov r1, s18\n\t" "orrs r0, r1\n\t" "vmov r1, s19\n\t" "orrs r0, r1\n\t"
        "vmov r1, s20\n\t" "orrs r0, r1\n\t" "vmov r1, s21\n\t" "orrs r0, r1\n\t"
        "vmov r1, s22\n\t" "orrs r0, r1\n\t" "vmov r1, s23\n\t" "orrs r0, r1\n\t"
        "vmov r1, s24\n\t" "orrs r0, r1\n\t" "vmov r1, s25\n\t" "orrs r0, r1\n\t"
        "vmov r1, s26\n\t" "orrs r0, r1\n\t" "vmov r1, s27\n\t" "orrs r0, r1\n\t"
        "vmov r1, s28\n\t" "orrs r0, r1\n\t" "vmov r1, s29\n\t" "orrs r0, r1\n\t"
        "vmov r1, s30\n\t" "orrs r0, r1\n\t" "vmov r1, s31\n\t" "orrs r0, r1\n\t"
        "vmrs r1, fpscr\n\t"
        "orrs r0, r1\n\t"
        "mov  %[out], r0\n\t"
        : [out] "=r" (acc)
        :
        : "r0", "r1", "cc"
    );
    return acc;
}

OS_TASK_STACK_DEFINE(Task_FpuProbe1, 256);
OS_TASK_TCB_DEFINE(Task_FpuProbe1);
void Task_FpuProbe1_Func(void) {
    os_handle_t ctrl = OS_IpcFind("l4_ctrl");
    os_handle_t resq = OS_IpcFind("l4_resq");
    uint32_t bits = 0U;
    (void)OS_EventWait(ctrl, EV_RUN_S2_FPU_PR1, OS_EVENT_WAIT_ANY, &bits, OS_WAIT_FOREVER);

    /* Must observe ALL 0s in S0-S31 + FPSCR when scrubbing is enabled */
    uint32_t residual = read_all_fpu_or();
    (void)OS_QueueSend(resq, &residual, OS_WAIT_FOREVER);
}

OS_TASK_STACK_DEFINE(Task_FpuCrasher, 256);
OS_TASK_TCB_DEFINE(Task_FpuCrasher);
void Task_FpuCrasher_Func(void) {
    os_handle_t ctrl = OS_IpcFind("l4_ctrl");
    uint32_t bits = 0U;
    (void)OS_EventWait(ctrl, EV_RUN_S2_FPU_CR, OS_EVENT_WAIT_ANY, &bits, OS_WAIT_FOREVER);

    /* Dirty S0..S31 and immediately fault (exercises FPCCR.LSPACT disarm + OS_FPU_OWNER_DIRTY!) */
    __asm volatile (
        "ldr r0, =0x5A5A5A5A\n\t"
        "vmov s0, r0\n\t" "vmov s16, r0\n\t" "vmov s31, r0\n\t"
        ::: "r0"
    );
    volatile uint32_t *bad = (volatile uint32_t *)TIMER0_BASE;
    volatile uint32_t v = *bad;
    (void)v;
}

OS_TASK_STACK_DEFINE(Task_FpuProbe2, 256);
OS_TASK_TCB_DEFINE(Task_FpuProbe2);
void Task_FpuProbe2_Func(void) {
    os_handle_t ctrl = OS_IpcFind("l4_ctrl");
    os_handle_t resq = OS_IpcFind("l4_resq");
    uint32_t bits = 0U;
    (void)OS_EventWait(ctrl, EV_RUN_S2_FPU_PR2, OS_EVENT_WAIT_ANY, &bits, OS_WAIT_FOREVER);

    uint32_t residual = read_all_fpu_or();
    (void)OS_QueueSend(resq, &residual, OS_WAIT_FOREVER);
}

/* ================= S3: Capabilities, GPIO Mask, Quota, KERNEL_ONLY & Robust Mutex ================= */
OS_TASK_STACK_DEFINE(Task_CapTest, 256);
OS_TASK_TCB_DEFINE(Task_CapTest);
void Task_CapTest_Entry(void) {
    os_handle_t ctrl = OS_IpcFind("l4_ctrl");
    os_handle_t hndq = OS_IpcFind("l4_hndq");
    os_handle_t resq = OS_IpcFind("l4_resq");
    uint32_t bits = 0U;
    (void)OS_EventWait(ctrl, EV_RUN_S3_CAP, OS_EVENT_WAIT_ANY, &bits, OS_WAIT_FOREVER);

    uint32_t hval = 0U;
    (void)OS_QueueRecv(hndq, &hval, OS_WAIT_FOREVER);
    os_handle_t k_handle = (os_handle_t)(int32_t)hval;
    os_handle_t r_find   = OS_IpcFind("kern_priv_mtx");
    os_status_t r_lock   = OS_MutexLock(k_handle, OS_NO_WAIT);
    os_status_t r_reb    = OS_Reboot();
    /* Task_CapTest has custom allowed_gpio_mask = (1UL << RED_LED=14) only */
    os_status_t r_g14    = OS_GpioSet(RED_LED, 1U);
    os_status_t r_g15    = OS_GpioSet(BLUE_LED, 1U);
    /* Task_CapTest has custom ipc_quota = 2 */
    os_handle_t s1       = OS_SemCreate("cap_s1", 0U, 1U);
    os_handle_t s2       = OS_SemCreate("cap_s2", 0U, 1U);
    os_handle_t s3       = OS_SemCreate("cap_s3", 0U, 1U);
    os_status_t d1       = OS_SemDestroy(s1);
    os_status_t d2       = OS_SemDestroy(s2);

    bool ok = (r_find == (os_handle_t)OS_ERR_PERM) &&
              (r_lock == OS_ERR_PERM) &&
              (r_reb  == OS_ERR_PERM) &&
              (r_g14  == OS_OK) &&
              (r_g15  == OS_ERR_PERM) &&
              (s1 > 0 && s2 > 0 && s3 == (os_handle_t)OS_ERR_NO_MEM) &&
              (d1 == OS_OK && d2 == OS_OK);
    uint32_t code = ok ? 0x301U : 0xDEAD301U;
    (void)OS_QueueSend(resq, &code, OS_WAIT_FOREVER);
}

OS_TASK_STACK_DEFINE(Task_MutexCrasher, 256);
OS_TASK_TCB_DEFINE(Task_MutexCrasher);
void Task_MutexCrasher_Func(void) {
    os_handle_t ctrl = OS_IpcFind("l4_ctrl");
    os_handle_t rob  = OS_IpcFind("l4_rob_mtx");
    uint32_t bits = 0U;
    (void)OS_EventWait(ctrl, EV_RUN_S3_MCRASH, OS_EVENT_WAIT_ANY, &bits, OS_WAIT_FOREVER);

    /* Create orphanable mutex + lock shared robust mutex, then signal Waiter & crash! */
    (void)OS_MutexCreate("l4_orph_mtx");
    (void)OS_MutexLock(rob, OS_WAIT_FOREVER);
    (void)OS_EventSet(ctrl, EV_RUN_S3_MWAIT);
    OS_Delay(30U); /* Let Waiter lock l4_orph_mtx and block on l4_rob_mtx */

    /* Trigger MemManage while holding l4_rob_mtx & owning creator slot of l4_orph_mtx */
    volatile uint32_t *bad = (volatile uint32_t *)RESETS_BASE;
    volatile uint32_t v = *bad;
    (void)v;
}

OS_TASK_STACK_DEFINE(Task_MutexWaiter, 256);
OS_TASK_TCB_DEFINE(Task_MutexWaiter);
void Task_MutexWaiter_Func(void) {
    os_handle_t ctrl = OS_IpcFind("l4_ctrl");
    os_handle_t resq = OS_IpcFind("l4_resq");
    os_handle_t rob  = OS_IpcFind("l4_rob_mtx");
    uint32_t bits = 0U;
    (void)OS_EventWait(ctrl, EV_RUN_S3_MWAIT, OS_EVENT_WAIT_ANY, &bits, OS_WAIT_FOREVER);

    os_handle_t orph = OS_IpcFind("l4_orph_mtx");
    os_status_t lo   = OS_MutexLock(orph, OS_NO_WAIT);
    /* Block on l4_rob_mtx -> MUST wake with OS_ERR_OWNER_DEAD when Crasher faults! */
    os_status_t lr   = OS_MutexLock(rob, 500U);
    os_status_t ur   = OS_MutexUnlock(rob);
    /* Name "l4_orph_mtx" must be immediately reusable while we still hold the orphaned handle */
    os_handle_t reused = OS_MutexCreate("l4_orph_mtx");
    os_status_t d_re   = (reused > 0) ? OS_MutexDestroy(reused) : OS_ERR_PARAM;
    /* Unlocking orphaned handle auto-destroys it */
    os_status_t uo     = OS_MutexUnlock(orph);
    os_status_t dead   = OS_MutexLock(orph, OS_NO_WAIT);

    bool ok = (orph > 0 && lo == OS_OK && lr == OS_ERR_OWNER_DEAD && ur == OS_OK &&
               reused > 0 && reused != orph && d_re == OS_OK && uo == OS_OK &&
               dead == OS_ERR_INVALID_HANDLE);
    uint32_t code = ok ? 0x302U : 0xDEAD302U;
    (void)OS_QueueSend(resq, &code, OS_WAIT_FOREVER);
}

/* ================= S4: RESTARTABLE Task Recovery & Quarantine ================= */
OS_TASK_STACK_DEFINE(Task_Restartable, 256);
OS_TASK_TCB_DEFINE(Task_Restartable);
void Task_Restartable_Func(void) {
    os_handle_t ctrl = OS_IpcFind("l4_ctrl");
    os_handle_t resq = OS_IpcFind("l4_resq");
    uint32_t bits = 0U;
    (void)OS_EventWait(ctrl, EV_RUN_S4_RST, OS_EVENT_WAIT_ANY, &bits, OS_WAIT_FOREVER);

    volatile uint32_t *priv = (volatile uint32_t *)(void *)g_dom_rst;
    volatile uint32_t *sh   = (volatile uint32_t *)(void *)g_dom_rst_sh;

    uint32_t run_idx = sh[0] + 1U;
    bool priv_was_zero = (priv[0] == 0U);
    priv[0] = 0xCAFE0000UL | run_idx;
    sh[0]   = run_idx;

    uint32_t code = (priv_was_zero ? 0x400U : 0xDEAD400U) | run_idx;
    (void)OS_QueueSend(resq, &code, OS_WAIT_FOREVER);

    /* Crash on every run: runs 1 & 2 restart (backoff 50ms, 100ms), run 3 quarantines! */
    volatile uint32_t *bad = (volatile uint32_t *)TIMER0_BASE;
    volatile uint32_t v = *bad;
    (void)v;
}

/* ================= S5: Stack Corruption Containment (SP-in-RW-domain SVC + PendSV, spbad) ================= */
OS_TASK_STACK_DEFINE(Task_SpInDom, 256);
OS_TASK_TCB_DEFINE(Task_SpInDom);
void Task_SpInDom_Func(void) {
    os_handle_t ctrl = OS_IpcFind("l4_ctrl");
    uint32_t bits = 0U;
    (void)OS_EventWait(ctrl, EV_RUN_S5_SP_DOM, OS_EVENT_WAIT_ANY, &bits, OS_WAIT_FOREVER);

    /* Point SP inside own valid USER_RW_DATA domain, then execute SVC #0 -> svcall_stack_corrupt */
    uintptr_t fake_sp = (uintptr_t)&g_dom_sp[192];
    __asm volatile (
        "mov sp, %0\n\t"
        "svc #0\n\t"
        :: "r" (fake_sp) : "memory"
    );
}

OS_TASK_STACK_DEFINE(Task_SpInDomPendsv, 256);
OS_TASK_TCB_DEFINE(Task_SpInDomPendsv);
void Task_SpInDomPendsv_Func(void) {
    os_handle_t ctrl = OS_IpcFind("l4_ctrl");
    uint32_t bits = 0U;
    (void)OS_EventWait(ctrl, EV_RUN_S5_SP_PENDSV, OS_EVENT_WAIT_ANY, &bits, OS_WAIT_FOREVER);

    /* Point SP inside own valid USER_RW_DATA domain and spin WITHOUT SVC so SysTick preemption
     * enters isr_pendsv -> pendsv_save_stack_corrupt (verifying containment + BASEPRI restore)! */
    uintptr_t fake_sp = (uintptr_t)&g_dom_sp_pendsv[192];
    __asm volatile (
        "mov sp, %0\n\t"
        "1: nop\n\t"
        "b 1b\n\t"
        :: "r" (fake_sp) : "memory"
    );
}

OS_TASK_STACK_DEFINE(Task_SpBad, 256);
OS_TASK_TCB_DEFINE(Task_SpBad);
void Task_SpBad_Func(void) {
    os_handle_t ctrl = OS_IpcFind("l4_ctrl");
    uint32_t bits = 0U;
    (void)OS_EventWait(ctrl, EV_RUN_S5_SP_BAD, OS_EVENT_WAIT_ANY, &bits, OS_WAIT_FOREVER);

    /* Unmapped SP + SVC #0: hardware stacking fails -> SHCSR.SVCALLPENDED cleared -> single fault! */
    __asm volatile (
        "ldr r0, =0x30000000\n\t"
        "mov sp, r0\n\t"
        "svc #0\n\t"
        ::: "r0", "memory"
    );
}

/* ================= S6: DebugMonitor BKPT #0 & Coincident SP-near-PSPLIM MemManage ================= */
OS_TASK_STACK_DEFINE(Task_Bkpt, 256);
OS_TASK_TCB_DEFINE(Task_Bkpt);
void Task_Bkpt_Func(void) {
    os_handle_t ctrl = OS_IpcFind("l4_ctrl");
    uint32_t bits = 0U;
    (void)OS_EventWait(ctrl, EV_RUN_S6_BKPT, OS_EVENT_WAIT_ANY, &bits, OS_WAIT_FOREVER);

    __asm volatile ("bkpt #0" ::: "memory");
}

OS_TASK_STACK_DEFINE(Task_CoincStkof, 256);
OS_TASK_TCB_DEFINE(Task_CoincStkof);
void Task_CoincStkof_Func(uintptr_t self_stack_base) {
    os_handle_t ctrl = OS_IpcFind("l4_ctrl");
    uint32_t bits = 0U;
    (void)OS_EventWait(ctrl, EV_RUN_S6_COINC, OS_EVENT_WAIT_ANY, &bits, OS_WAIT_FOREVER);

    /* Move SP to PSPLIM + 8 (valid SP, but < 32B HW exception frame!) and read TIMER0_BASE.
     * Exercises coincident MemManage + stacking STKOF containment live on RP2350 silicon! */
    uintptr_t tight_sp = self_stack_base + (uintptr_t)OS_CTX_SW_FRAME_MAX + 8U;
    __asm volatile (
        "mov sp, %0\n\t"
        "ldr r0, =0x400B0000\n\t"
        "ldr r1, [r0]\n\t"
        :: "r" (tight_sp) : "r0", "r1", "memory"
    );
}

/* ================= S7: Privileged Fault Escalation (MUST Watchdog-Reboot!) ================= */
OS_TASK_STACK_DEFINE(Task_PrivFlt, 256);
OS_TASK_TCB_DEFINE(Task_PrivFlt);
static void Task_PrivFlt_Func(void) {
    os_handle_t ctrl = OS_IpcFind("l4_ctrl");
    uint32_t bits = 0U;
    (void)OS_EventWait(ctrl, EV_RUN_S7_PRIV_FLT, OS_EVENT_WAIT_ANY, &bits, OS_WAIT_FOREVER);

    /* Deliberate UsageFault (UDF #0) in Privileged Thread Mode -> MUST escalate to reboot! */
    __asm volatile (".hword 0xDE00" ::: "memory");
}

/* ================= Coordinator Task (Privileged Runner for Boot #1) ================= */
static volatile os_handle_t g_priv_mtx_handle = OS_HANDLE_INVALID;

OS_TASK_STACK_DEFINE(Task_L4Orch, 512);
OS_TASK_TCB_DEFINE(Task_L4Orch);
static void Task_L4Orch_Func(void) {
    os_handle_t ctrl = OS_IpcFind("l4_ctrl");
    os_handle_t resq = OS_IpcFind("l4_resq");
    uint32_t rx = 0U;
    bool all_ok = true;

    /* Create a KERNEL_ONLY mutex post-OS_Start() from Privileged context and pass handle via l4_hndq */
    g_priv_mtx_handle = OS_MutexCreate("kern_priv_mtx");
    os_handle_t hndq = OS_IpcFind("l4_hndq");
    uint32_t hval = (uint32_t)g_priv_mtx_handle;
    (void)OS_QueueSend(hndq, &hval, OS_NO_WAIT);

    OS_SafePrintf("\r\n================ [L4] LIVE RP2350 HARDENING SUITE (BOOT #1) ================\r\n");

    /* --- S1: MPU Multi-Region + MMIO Allowlist + Kernel Secrets --- */
    l4_state_save(L4_PHASE_RUNNING, 1U, 1U, 0U);
    (void)OS_EventSet(ctrl, EV_RUN_S1_DOM_A);
    bool s1a = (OS_QueueRecv(resq, &rx, 1000U) == OS_OK && rx == 0x101U);

    (void)OS_EventSet(ctrl, EV_RUN_S1_DOM_B);
    bool s1b = (OS_QueueRecv(resq, &rx, 1000U) == OS_OK && rx == 0x102U);
    OS_Delay(30U);
    bool s1b_quar = (Task_DomB_tcb.state == OS_TASK_STATE_TERMINATED && Task_DomB_tcb.fault_total == 1U);

    (void)OS_EventSet(ctrl, EV_RUN_S1_RO_WR);
    OS_Delay(30U);
    bool s1c_quar = (Task_DomRoWrite_tcb.state == OS_TASK_STATE_TERMINATED && Task_DomRoWrite_tcb.fault_total == 1U);

    (void)OS_EventSet(ctrl, EV_RUN_S1_SECRET);
    bool s1d_sys = (OS_QueueRecv(resq, &rx, 1000U) == OS_OK && rx == 0x104U);
    OS_Delay(30U);
    bool s1d_quar = (Task_SecretProbe_tcb.state == OS_TASK_STATE_TERMINATED && Task_SecretProbe_tcb.fault_total == 1U);

    bool s1_ok = s1a && s1b && s1b_quar && s1c_quar && s1d_sys && s1d_quar;
    all_ok = all_ok && s1_ok;
    OS_SafePrintf("[L4-S1] MPU REG2..5 + TIMER1 MMIO + Secrets : %s (domA=%d domB=%d ro=%d sec=%d)\r\n",
                  s1_ok ? "PASS" : "FAIL", s1a, s1b && s1b_quar, s1c_quar, s1d_sys && s1d_quar);

    /* --- S2: FPU Register Scrubbing + Fault LSPACT Disarm --- */
    l4_state_save(L4_PHASE_RUNNING, 2U, 1U, 0U);
    uint32_t scrub_before = OS_Port_GetFpuScrubCount();
    (void)OS_EventSet(ctrl, EV_RUN_S2_FPU_WR);
    uint32_t fpu_res1 = 0xFFFFFFFFUL;
    bool s2a_rx = (OS_QueueRecv(resq, &fpu_res1, 1000U) == OS_OK);

    (void)OS_EventSet(ctrl, EV_RUN_S2_FPU_CR);
    OS_Delay(30U);
    (void)OS_EventSet(ctrl, EV_RUN_S2_FPU_PR2);
    uint32_t fpu_res2 = 0xFFFFFFFFUL;
    bool s2b_rx = (OS_QueueRecv(resq, &fpu_res2, 1000U) == OS_OK);
    uint32_t scrub_delta = OS_Port_GetFpuScrubCount() - scrub_before;

#ifdef OS_DISABLE_FPU_SCRUB_FOR_TEST
    /* Diagnostic negative control: WITHOUT scrubbing, FpuProbe1 MUST observe non-zero leak! */
    bool s2_ok = s2a_rx && (fpu_res1 != 0U) && (scrub_delta == 0U);
    OS_SafePrintf("[L4-S2] FPU NEGATIVE-CONTROL (scrub OFF)    : %s (leaked_or=0x%08lX scrubs=%lu)\r\n",
                  s2_ok ? "PASS (LEAK DETECTED)" : "FAIL",
                  (unsigned long)fpu_res1, (unsigned long)scrub_delta);
#else
    bool s2_ok = s2a_rx && (fpu_res1 == 0U) && s2b_rx && (fpu_res2 == 0U) && (scrub_delta >= 2U);
    OS_SafePrintf("[L4-S2] FPU Scrubbing (normal + post-fault) : %s (or1=0x%lX or2=0x%lX scrubs=%lu)\r\n",
                  s2_ok ? "PASS" : "FAIL",
                  (unsigned long)fpu_res1, (unsigned long)fpu_res2, (unsigned long)scrub_delta);
#endif
    all_ok = all_ok && s2_ok;

    /* --- S3: Capabilities, GPIO Mask, Quota, KERNEL_ONLY & Robust Mutex --- */
    l4_state_save(L4_PHASE_RUNNING, 3U, 1U, scrub_delta);
    (void)OS_EventSet(ctrl, EV_RUN_S3_CAP);
    bool s3a = (OS_QueueRecv(resq, &rx, 1000U) == OS_OK && rx == 0x301U);

    (void)OS_EventSet(ctrl, EV_RUN_S3_MCRASH);
    bool s3b = (OS_QueueRecv(resq, &rx, 1500U) == OS_OK && rx == 0x302U);
    bool s3_ok = s3a && s3b;
    all_ok = all_ok && s3_ok;
    OS_SafePrintf("[L4-S3] Caps/Quota/KERNEL_ONLY/OWNER_DEAD   : %s (caps=%d robust_mtx=%d)\r\n",
                  s3_ok ? "PASS" : "FAIL", s3a, s3b);

    /* --- S4: RESTARTABLE Task Recovery (50ms -> 100ms -> Quarantine) --- */
    l4_state_save(L4_PHASE_RUNNING, 4U, 1U, scrub_delta);
    (void)OS_EventSet(ctrl, EV_RUN_S4_RST);
    uint32_t r1 = 0U, r2 = 0U, r3 = 0U;
    bool s4_1 = (OS_QueueRecv(resq, &r1, 500U) == OS_OK && r1 == 0x401U);
    bool s4_2 = (OS_QueueRecv(resq, &r2, 500U) == OS_OK && r2 == 0x402U);
    bool s4_3 = (OS_QueueRecv(resq, &r3, 500U) == OS_OK && r3 == 0x403U);
    OS_Delay(150U);
    bool s4_quar = (Task_Restartable_tcb.state == OS_TASK_STATE_TERMINATED &&
                    Task_Restartable_tcb.fault_total == 3U &&
                    Task_Restartable_tcb.crash_burst_count == 3U);
    bool s4_ok = s4_1 && s4_2 && s4_3 && s4_quar;
    all_ok = all_ok && s4_ok;
    OS_SafePrintf("[L4-S4] RESTARTABLE (scrub+backoff+quar)    : %s (r1=0x%lX r2=0x%lX r3=0x%lX quar=%d)\r\n",
                  s4_ok ? "PASS" : "FAIL", (unsigned long)r1, (unsigned long)r2, (unsigned long)r3, s4_quar);

    /* --- S5: Stack Corruption Containment (SP-in-RW-domain SVC + PendSV & spbad) --- */
    l4_state_save(L4_PHASE_RUNNING, 5U, 1U, scrub_delta);
    (void)OS_EventSet(ctrl, EV_RUN_S5_SP_DOM);
    OS_Delay(40U);
    bool s5a = (Task_SpInDom_tcb.state == OS_TASK_STATE_TERMINATED && Task_SpInDom_tcb.fault_total == 1U);

    os_tick_t t_before_pendsv = OS_GetTicks();
    (void)OS_EventSet(ctrl, EV_RUN_S5_SP_PENDSV);
    OS_Delay(150U);
    os_tick_t t_after_pendsv = OS_GetTicks();
    os_fault_record_t ps_rec;
    bool got_ps = OS_Port_GetFaultRing(0U, &ps_rec);
    bool s5_pendsv = (Task_SpInDomPendsv_tcb.state == OS_TASK_STATE_TERMINATED &&
                      Task_SpInDomPendsv_tcb.fault_total == 1U &&
                      got_ps &&
                      ps_rec.fault_type == OS_FAULT_STACK_CORRUPT &&
                      ((ps_rec.exc_return & 0x0CUL) == 0x0CUL) &&
                      (t_after_pendsv > t_before_pendsv + 100ULL));

    (void)OS_EventSet(ctrl, EV_RUN_S5_SP_BAD);
    OS_Delay(40U);
    bool s5b = (Task_SpBad_tcb.state == OS_TASK_STATE_TERMINATED && Task_SpBad_tcb.fault_total == 1U);
    bool s5_ok = s5a && s5_pendsv && s5b;
    all_ok = all_ok && s5_ok;
    OS_SafePrintf("[L4-S5] Stack Corrupt Containment           : %s (svc_dom=%d pendsv_dom=%d spbad_cnt1=%d)\r\n",
                  s5_ok ? "PASS" : "FAIL", s5a, s5_pendsv, s5b);

    /* --- S6: DebugMonitor BKPT #0 + Coincident SP-near-PSPLIM MemManage --- */
    l4_state_save(L4_PHASE_RUNNING, 6U, 1U, scrub_delta);
    (void)OS_EventSet(ctrl, EV_RUN_S6_BKPT);
    OS_Delay(40U);
    os_fault_record_t bk_rec;
    bool got_bk = OS_Port_GetFaultRing(0U, &bk_rec);
    bool s6a = (Task_Bkpt_tcb.state == OS_TASK_STATE_TERMINATED &&
                got_bk && bk_rec.fault_type == OS_FAULT_DEBUGMON);
    all_ok = all_ok && s6a;
    OS_SafePrintf("[L4-S6a] DebugMonitor BKPT #0 Containment   : %s (type=%lu contain_us=%lu)\r\n",
                  s6a ? "PASS" : "FAIL", (unsigned long)bk_rec.fault_type, (unsigned long)bk_rec.contain_us);

    /* Measure timing drift & Fault Ring latency stats before S6b/S7 */
    os_tick_t ticks = OS_GetTicks();
    os_mem_info_t mi;
    OS_Kernel_GetMemInfo(&mi);
    uint64_t hw_ms = os_u64_divmod(mi.hw_time_us, 1000U, NULL);
    int32_t drift = (int32_t)((int64_t)ticks - (int64_t)hw_ms);

    uint32_t min_us = 0xFFFFFFFFUL, max_us = 0U, ring_n = 0U;
    for (uint32_t i = 0U; i < OS_FAULT_RING_SIZE; i++) {
        os_fault_record_t r;
        if (!OS_Port_GetFaultRing(i, &r)) break;
        ring_n++;
        if (r.contain_us < min_us) min_us = r.contain_us;
        if (r.contain_us > max_us) max_us = r.contain_us;
    }
    OS_SafePrintf("[L4-METRICS] ContainedRing=%lu latency=%lu..%lu us | ticks=%llu hw_ms=%llu drift=%d ms\r\n",
                  (unsigned long)ring_n, (unsigned long)min_us, (unsigned long)max_us,
                  (unsigned long long)ticks, (unsigned long long)hw_ms, (int)drift);

    /* S6b: Coincident SP-near-PSPLIM + forbidden TIMER0 read (verifies STKOF+DACCVIOL containment) */
    l4_state_save(L4_PHASE_RUNNING, 62U, 1U, scrub_delta);
    (void)OS_EventSet(ctrl, EV_RUN_S6_COINC);
    OS_Delay(50U);
    os_fault_record_t coinc_rec;
    bool got_coinc = OS_Port_GetFaultRing(0U, &coinc_rec);
    bool s6b = (Task_CoincStkof_tcb.state == OS_TASK_STATE_TERMINATED &&
                Task_CoincStkof_tcb.fault_total == 1U &&
                got_coinc &&
                strcmp(coinc_rec.task_name, "Task_CoincStkof") == 0 &&
                ((coinc_rec.cfsr & 0x00100002UL) == 0x00100002UL));
    all_ok = all_ok && s6b;
    OS_SafePrintf("[L4-S6b] Coincident SP-near-PSPLIM MemManage: %s (type=%lu cfsr=0x%08lX cnt=%u %lu us)\r\n",
                  s6b ? "PASS" : "FAIL",
                  (unsigned long)(got_coinc ? coinc_rec.fault_type : 0U),
                  (unsigned long)(got_coinc ? coinc_rec.cfsr : 0U),
                  (unsigned)Task_CoincStkof_tcb.fault_total,
                  (unsigned long)(got_coinc ? coinc_rec.contain_us : 0U));

#ifdef OS_DISABLE_FPU_SCRUB_FOR_TEST
    OS_SafePrintf("[L4-NEG-SUMMARY] FPU Negative Control %s (skipping S7 reboot).\r\n",
                  all_ok ? "PASS" : "FAIL");
    l4_state_save(L4_PHASE_DONE, 99U, 1U, scrub_delta);
    OS_TaskExit();
#else
    /* --- S7: Arm anti-reboot-loop state and verify Privileged fault MUST watchdog-reboot --- */
    OS_SafePrintf("[L4-BOOT1] Scenarios S1-S6: %s | Arming S7 Privileged fault reboot check...\r\n",
                  all_ok ? "ALL PASS" : "FAILURE DETECTED");
    OS_Delay(60U);
    if (all_ok) {
        l4_state_save(L4_PHASE_ARMED, 7U, 1U, scrub_delta);
        (void)OS_EventSet(ctrl, EV_RUN_S7_PRIV_FLT);
        OS_Delay(500U);
        OS_SafePrintf("[L4-S7] FAIL: Privileged fault did NOT trigger watchdog reboot!\r\n");
    } else {
        l4_state_save(L4_PHASE_DONE, 99U, 1U, scrub_delta);
    }
    OS_TaskExit();
#endif
}

int main(void) {
    stdio_init_all();

    gpio_init(BLUE_LED);
    gpio_set_dir(BLUE_LED, GPIO_OUT);
    gpio_init(RED_LED);
    gpio_set_dir(RED_LED, GPIO_OUT);

    sleep_ms(2000);
    printf("\n--- MagentaRTOS Phase 4: TEST=L4 (MPU Domains, Caps, FPU Scrub & Fault Containment) ---\n");

    OS_Init();

    bool state_ok = l4_state_valid();
    uint32_t prev_phase = state_ok ? g_l4_state.phase : 0U;
    uint32_t prev_scen  = state_ok ? g_l4_state.scenario : 0U;

    if (prev_phase == L4_PHASE_ARMED) {
        /* Boot #2 after deliberate S7 Privileged fault: verify fatal record, clear state so a
         * subsequent reflash starts cleanly at Boot #1, and enter interactive Magenta Shell! */
        g_l4_state.magic = 0U;
        __asm volatile ("dsb" ::: "memory");
        os_fault_record_t rec;
        bool has_rec = OS_Port_GetLastFault(&rec);
        bool s7_ok = has_rec &&
                     (rec.fault_type == OS_FAULT_USAGEFAULT) &&
                     (rec.contained == 0U) &&
                     (strcmp(rec.task_name, "Task_PrivFlt") == 0);
        printf("[L4-BOOT2] S7 Privileged Fault Reboot Verify : %s (type=%lu task=%s contained=%u)\n",
               s7_ok ? "PASS" : "FAIL",
               (unsigned long)(has_rec ? rec.fault_type : 0U),
               has_rec ? rec.task_name : "<none>",
               (unsigned)(has_rec ? rec.contained : 9U));
        printf("================ [L4] COMPLETE (0 REBOOT LOOP, ENTERING SHELL) ================\n");
    } else if (prev_phase == L4_PHASE_RUNNING) {
        /* Unexpected reboot during a User-Mode scenario -> report immediately, NEVER loop! */
        g_l4_state.magic = 0U;
        __asm volatile ("dsb" ::: "memory");
        os_fault_record_t rec;
        bool has_rec = OS_Port_GetLastFault(&rec);
        printf("[L4-REBOOT-OBSERVED] Reboot occurred during Scenario %lu! (type=%lu task=%s cfsr=0x%08lX hfsr=0x%08lX)\n",
               (unsigned long)prev_scen,
               (unsigned long)(has_rec ? rec.fault_type : 0U),
               has_rec ? rec.task_name : "<none>",
               (unsigned long)(has_rec ? rec.cfsr : 0U),
               (unsigned long)(has_rec ? rec.hfsr : 0U));
    }

    (void)OS_TASK_CREATE_STATIC(Task_Heart,  Task_Heart_Func,  256, 10);
    (void)OS_TASK_CREATE_STATIC(Task_Period, Task_Period_Func, 256, 8);
    (void)OS_TASK_CREATE_STATIC_FLAGS(Task_Shell, Task_Shell_Func, 512, 3, OS_TASK_FLAG_SYS_ADMIN);
    (void)OS_Kernel_SetTaskRestartPolicy(&Task_Shell_tcb, true, OS_TASK_DEFAULT_MAX_RESTARTS);

    if (prev_phase != L4_PHASE_ARMED && prev_phase != L4_PHASE_RUNNING && prev_phase != L4_PHASE_DONE) {
        /* Boot #1: register all L4 verification tasks & MPU domains before OS_Start() */
        (void)OS_Kernel_EventCreateShared("l4_ctrl");
        (void)OS_Kernel_QueueCreateShared("l4_resq", sizeof(uint32_t), 8U);
        (void)OS_Kernel_QueueCreateShared("l4_hndq", sizeof(uint32_t), 2U);
        (void)OS_Kernel_MutexCreateShared("l4_rob_mtx");

        (void)OS_TASK_CREATE_STATIC(Task_DomA,        Task_DomA_Func,        256, 12);
        (void)OS_TASK_CREATE_STATIC(Task_DomB,        Task_DomB_Func,        256, 12);
        (void)OS_TASK_CREATE_STATIC(Task_DomRoWrite,  Task_DomRoWrite_Func,  256, 12);
        (void)OS_TASK_CREATE_STATIC_ARG(Task_SecretProbe, Task_SecretProbe_Func,
                                        (uintptr_t)g_l4_kernel_secret, 256, 12, 0U);

        /* Configure REG 2..5 MPU domains before OS_Start() */
        (void)OS_MPU_AddTaskRegion(&Task_DomA_tcb, (uintptr_t)g_dom_a,      sizeof(g_dom_a),      OS_MPU_ATTR_USER_RW_DATA, false);
        (void)OS_MPU_AddTaskRegion(&Task_DomA_tcb, (uintptr_t)g_dom_shared, sizeof(g_dom_shared), OS_MPU_ATTR_USER_RW_DATA, true);
        (void)OS_MPU_AddTaskRegion(&Task_DomA_tcb, (uintptr_t)TIMER1_BASE,  4096U,                OS_MPU_ATTR_USER_DEVICE_MMIO, false);

        (void)OS_MPU_AddTaskRegion(&Task_DomB_tcb, (uintptr_t)g_dom_b,      sizeof(g_dom_b),      OS_MPU_ATTR_USER_RW_DATA, false);
        (void)OS_MPU_AddTaskRegion(&Task_DomB_tcb, (uintptr_t)g_dom_shared, sizeof(g_dom_shared), OS_MPU_ATTR_USER_RO_DATA, true);

        (void)OS_MPU_AddTaskRegion(&Task_DomRoWrite_tcb, (uintptr_t)g_dom_shared, sizeof(g_dom_shared), OS_MPU_ATTR_USER_RO_DATA, true);

        /* S2 FPU tasks */
        (void)OS_TASK_CREATE_STATIC(Task_FpuWriter,  Task_FpuWriter_Func,  256, 14);
        (void)OS_TASK_CREATE_STATIC(Task_FpuProbe1,  Task_FpuProbe1_Func,  256, 13);
        (void)OS_TASK_CREATE_STATIC(Task_FpuCrasher, Task_FpuCrasher_Func, 256, 14);
        (void)OS_TASK_CREATE_STATIC(Task_FpuProbe2,  Task_FpuProbe2_Func,  256, 13);

        /* S3 Capability / Quota / Robust Mutex tasks */
        (void)OS_TASK_CREATE_STATIC(Task_CapTest,      Task_CapTest_Entry,     256, 12);
        (void)OS_Kernel_SetTaskCaps(&Task_CapTest_tcb, OS_CAP_DEFAULT_USER, (1UL << RED_LED), 2U);
        (void)OS_TASK_CREATE_STATIC(Task_MutexCrasher, Task_MutexCrasher_Func, 256, 13);
        (void)OS_TASK_CREATE_STATIC(Task_MutexWaiter,  Task_MutexWaiter_Func,  256, 12);

        /* S4 Restartable task with private + shared domains */
        (void)OS_TASK_CREATE_STATIC(Task_Restartable, Task_Restartable_Func, 256, 12);
        (void)OS_Kernel_SetTaskRestartPolicy(&Task_Restartable_tcb, true, 2U);
        (void)OS_MPU_AddTaskRegion(&Task_Restartable_tcb, (uintptr_t)g_dom_rst,    sizeof(g_dom_rst),    OS_MPU_ATTR_USER_RW_DATA, false);
        (void)OS_MPU_AddTaskRegion(&Task_Restartable_tcb, (uintptr_t)g_dom_rst_sh, sizeof(g_dom_rst_sh), OS_MPU_ATTR_USER_RW_DATA, true);

        /* S5 & S6 Fault containment edge tasks */
        (void)OS_TASK_CREATE_STATIC(Task_SpInDom, Task_SpInDom_Func, 256, 12);
        (void)OS_MPU_AddTaskRegion(&Task_SpInDom_tcb, (uintptr_t)g_dom_sp, sizeof(g_dom_sp), OS_MPU_ATTR_USER_RW_DATA, false);
        /* Priority 7 (below Task_Period=8 & Task_Heart=10, above Task_L4Orch=6) so SysTick
         * preempts Task_SpInDomPendsv via PendSV without any SVC -> exercises pendsv_save_stack_corrupt */
        (void)OS_TASK_CREATE_STATIC(Task_SpInDomPendsv, Task_SpInDomPendsv_Func, 256, 7);
        (void)OS_MPU_AddTaskRegion(&Task_SpInDomPendsv_tcb, (uintptr_t)g_dom_sp_pendsv, sizeof(g_dom_sp_pendsv),
                                   OS_MPU_ATTR_USER_RW_DATA, false);
        (void)OS_TASK_CREATE_STATIC(Task_SpBad,   Task_SpBad_Func,   256, 12);
        (void)OS_TASK_CREATE_STATIC(Task_Bkpt,    Task_Bkpt_Func,    256, 12);
        (void)OS_TASK_CREATE_STATIC_ARG(Task_CoincStkof, Task_CoincStkof_Func,
                                        (uintptr_t)Task_CoincStkof_stack, 256, 12, 0U);

        /* S7 Privileged fault escalation & Boot #1 Coordinator */
        (void)OS_TASK_CREATE_STATIC_PRIVILEGED(Task_PrivFlt, Task_PrivFlt_Func, 256, 15);
        (void)OS_TASK_CREATE_STATIC_PRIVILEGED(Task_L4Orch,  Task_L4Orch_Func,  512, 6);
    }

    OS_Start();
    return 0;
}
