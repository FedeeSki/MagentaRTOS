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
#include "os_fault_core.h"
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

#define L4_FLAG_NEG_CTRL (1UL << 0)
#define L4_FLAG_PASSED   (1UL << 1)

typedef struct {
    uint32_t magic;
    uint32_t phase;
    uint32_t scenario;
    uint32_t boot_count;
    uint32_t fpu_scrub_delta;
    uint32_t failed_mask;
    uint32_t state_flags;
    uint32_t checksum;
} l4_boot_state_t;

static l4_boot_state_t __uninitialized_ram(g_l4_state);

static uint32_t l4_state_checksum(const l4_boot_state_t *s) {
    uint32_t h = 2166136261UL;
    h ^= s->phase;           h *= 16777619UL;
    h ^= s->scenario;        h *= 16777619UL;
    h ^= s->boot_count;      h *= 16777619UL;
    h ^= s->fpu_scrub_delta; h *= 16777619UL;
    h ^= s->failed_mask;     h *= 16777619UL;
    h ^= s->state_flags;     h *= 16777619UL;
    return h;
}

static void l4_state_save(uint32_t phase, uint32_t scenario, uint32_t boot_cnt,
                          uint32_t scrub_delta, uint32_t failed_mask, uint32_t state_flags) {
    g_l4_state.magic           = 0U;
    g_l4_state.phase           = phase;
    g_l4_state.scenario        = scenario;
    g_l4_state.boot_count      = boot_cnt;
    g_l4_state.fpu_scrub_delta = scrub_delta;
    g_l4_state.failed_mask     = failed_mask;
    g_l4_state.state_flags     = state_flags;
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
/* S9: 4x4 KB = 16 KB private RW domains (fills all 4 task MPU slots REG 2..5) */
OS_USER_DOMAIN_DEFINE(g_dom_big0,     4096);
OS_USER_DOMAIN_DEFINE(g_dom_big1,     4096);
OS_USER_DOMAIN_DEFINE(g_dom_big2,     4096);
OS_USER_DOMAIN_DEFINE(g_dom_big3,     4096);
/* S10: SHARED index counter for 10 unique MMFAR faults; S11c: private RW for syscall probes */
OS_USER_DOMAIN_DEFINE(g_dom_ring_idx,   32);
OS_USER_DOMAIN_DEFINE(g_dom_sys_rw,    256);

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
#define EV_RUN_S8_NULL_R     (1UL << 18)
#define EV_RUN_S8_NULL_W     (1UL << 19)
#define EV_RUN_S9_BIG        (1UL << 20)
#define EV_S9_PATTERN_READY  (1UL << 21)
#define EV_S9_ARM_TIMER      (1UL << 22)
#define EV_RUN_S10_RING      (1UL << 23)
#define EV_RUN_S11_PI_LOW    (1UL << 24)
#define EV_RUN_S11_PI_MID    (1UL << 25)
#define EV_RUN_S11_PI_HIGH   (1UL << 26)
#define EV_RUN_S11_SYSPROBE  (1UL << 27)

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

    /* Guess the handles of boot-created mutexes (gen = 1): live ones must all be denied */
    uint32_t n_denied = 0U;
    bool guess_ok = true;
    volatile uint32_t gen = 1U; /* As a constant, the handle 0x20000100 looks like an SRAM pointer to the ELF check */
    for (uint32_t i = 0U; i < OS_MAX_MUTEXES; i++) {
        os_status_t r = OS_MutexLock(os_handle_make(OS_OBJ_MUTEX, gen, (uint8_t)i), OS_NO_WAIT);
        if (r == OS_ERR_PERM) {
            n_denied++;
        } else if (r != OS_ERR_INVALID_HANDLE) {
            guess_ok = false;
        }
    }

    bool ok = (r_find == (os_handle_t)OS_ERR_PERM) &&
              (r_lock == OS_ERR_PERM) &&
              (r_reb  == OS_ERR_PERM) &&
              (r_g14  == OS_OK) &&
              (r_g15  == OS_ERR_PERM) &&
              (s1 > 0 && s2 > 0 && s3 == (os_handle_t)OS_ERR_NO_MEM) &&
              (d1 == OS_OK && d2 == OS_OK) &&
              guess_ok && (n_denied >= 2U);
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

/* ================= S8: NULL Dereference Read & Write (Inline ASM, no compiler UDF) ================= */
OS_TASK_STACK_DEFINE(Task_NullRead, 256);
OS_TASK_TCB_DEFINE(Task_NullRead);
void Task_NullRead_Func(void) {
    os_handle_t ctrl = OS_IpcFind("l4_ctrl");
    uint32_t bits = 0U;
    (void)OS_EventWait(ctrl, EV_RUN_S8_NULL_R, OS_EVENT_WAIT_ANY, &bits, OS_WAIT_FOREVER);

    /* Opaque inline asm NULL read -> guaranteed MemManage DACCVIOL + MMARVALID (mmfar==0) */
    __asm volatile (
        "movs r0, #0\n\t"
        "ldr  r1, [r0]\n\t"
        ::: "r0", "r1", "memory"
    );
}

OS_TASK_STACK_DEFINE(Task_NullWrite, 256);
OS_TASK_TCB_DEFINE(Task_NullWrite);
void Task_NullWrite_Func(void) {
    os_handle_t ctrl = OS_IpcFind("l4_ctrl");
    uint32_t bits = 0U;
    (void)OS_EventWait(ctrl, EV_RUN_S8_NULL_W, OS_EVENT_WAIT_ANY, &bits, OS_WAIT_FOREVER);

    /* Opaque inline asm NULL write -> guaranteed MemManage DACCVIOL + MMARVALID (mmfar==0) */
    __asm volatile (
        "movs r0, #0\n\t"
        "ldr  r1, =0x12345678\n\t"
        "str  r1, [r0]\n\t"
        ::: "r0", "r1", "memory"
    );
}

/* ================= S9: 16 KB Private Domain Scrub & End-to-End Latency (N=3 samples) ================= */
static volatile uint32_t g_s9_fault_t0_us = 0U;

OS_TASK_STACK_DEFINE(Task_S9Timer, 256);
OS_TASK_TCB_DEFINE(Task_S9Timer);
static void Task_S9Timer_Func(void) {
    os_handle_t ctrl = OS_IpcFind("l4_ctrl");
    uint32_t bits = 0U;
    for (uint32_t i = 0U; i < 3U; i++) {
        (void)OS_EventWait(ctrl, EV_S9_ARM_TIMER, OS_EVENT_WAIT_ANY | OS_EVENT_CLEAR_ON_EXIT,
                           &bits, OS_WAIT_FOREVER);
        /* Runs at prio 14 > Task_BigScrub (12): timestamps exact pre-fault HW timer right before fault */
        g_s9_fault_t0_us = OS_Port_GetTimeUs32();
    }
    OS_TaskExit();
}

OS_TASK_STACK_DEFINE(Task_BigScrub, 256);
OS_TASK_TCB_DEFINE(Task_BigScrub);
void Task_BigScrub_Func(void) {
    os_handle_t ctrl = OS_IpcFind("l4_ctrl");
    os_handle_t resq = OS_IpcFind("l4_resq");
    uint32_t bits = 0U;
    uint8_t *doms[4] = { g_dom_big0, g_dom_big1, g_dom_big2, g_dom_big3 };

    /* Post-restart path: EV_S9_PATTERN_READY is already set -> verify all 16 KB scrubbed to 0x00! */
    uint32_t pat_bits = 0U;
    if (OS_EventWait(ctrl, EV_S9_PATTERN_READY, OS_EVENT_WAIT_ANY | OS_EVENT_CLEAR_ON_EXIT,
                     &pat_bits, OS_NO_WAIT) == OS_OK) {
        bool all_zero = true;
        for (int d = 0; d < 4; d++) {
            for (uint32_t i = 0U; i < 4096U; i++) {
                if (((volatile uint8_t *)doms[d])[i] != 0U) {
                    all_zero = false;
                    break;
                }
            }
        }
        uint32_t zcode = all_zero ? 0x902U : 0xDEAD902U;
        (void)OS_QueueSend(resq, &zcode, OS_WAIT_FOREVER);
        if (!all_zero) {
            OS_TaskExit();
        }
    }

    /* Wait for orchestrator to trigger sample (CLEAR_ON_EXIT prevents race with restart backoff) */
    (void)OS_EventWait(ctrl, EV_RUN_S9_BIG, OS_EVENT_WAIT_ANY | OS_EVENT_CLEAR_ON_EXIT,
                       &bits, OS_WAIT_FOREVER);

    /* Fill all 4x4 KB = 16384 B with 0xA5 and read back to prove physical write */
    bool pat_ok = true;
    for (int d = 0; d < 4; d++) {
        volatile uint8_t *p = (volatile uint8_t *)doms[d];
        for (uint32_t i = 0U; i < 4096U; i++) {
            p[i] = 0xA5U;
        }
        for (uint32_t i = 0U; i < 4096U; i++) {
            if (p[i] != 0xA5U) {
                pat_ok = false;
                break;
            }
        }
    }
    uint32_t pcode = pat_ok ? 0x901U : 0xDEAD901U;
    (void)OS_EventSet(ctrl, EV_S9_PATTERN_READY);
    (void)OS_QueueSend(resq, &pcode, OS_WAIT_FOREVER);
    /* Wake higher-prio Privileged Task_S9Timer (prio 14) to timestamp t0 right before fault */
    (void)OS_EventSet(ctrl, EV_S9_ARM_TIMER);

    /* Immediately trigger MemManage -> 16 KB scrub + PendSV resume to Task_L4Orch! */
    __asm volatile (
        "ldr r0, =0x400B0000\n\t"
        "ldr r1, [r0]\n\t"
        ::: "r0", "r1", "memory"
    );
}

/* ================= S10: Fault Ring Wraparound with Unique MMFAR (N=10 > 8) ================= */
OS_TASK_STACK_DEFINE(Task_RingFlood, 256);
OS_TASK_TCB_DEFINE(Task_RingFlood);
void Task_RingFlood_Func(void) {
    os_handle_t ctrl = OS_IpcFind("l4_ctrl");
    os_handle_t resq = OS_IpcFind("l4_resq");
    uint32_t bits = 0U;
    (void)OS_EventWait(ctrl, EV_RUN_S10_RING, OS_EVENT_WAIT_ANY, &bits, OS_WAIT_FOREVER);

    volatile uint32_t *idx_ptr = (volatile uint32_t *)(void *)g_dom_ring_idx;
    uint32_t k = idx_ptr[0];
    if (k >= 10U) {
        uint32_t done = 0xA00U;
        (void)OS_QueueSend(resq, &done, OS_WAIT_FOREVER);
        return; /* clean OS_TaskExit */
    }
    idx_ptr[0] = k + 1U;
    /* Unique MMFAR signature per fault: TIMER0_BASE + 4 * k */
    uint32_t target_addr = TIMER0_BASE + (4U * k);
    __asm volatile (
        "ldr r1, [%0]\n\t"
        :: "r" (target_addr) : "r1", "memory"
    );
}

/* ================= S11: Uncontended OWNER_DEAD + 3-Level Transitive PI + Syscall Probes ================= */
OS_TASK_STACK_DEFINE(Task_PiLow, 256);
OS_TASK_TCB_DEFINE(Task_PiLow);
void Task_PiLow_Func(void) {
    os_handle_t ctrl = OS_IpcFind("l4_ctrl");
    os_handle_t resq = OS_IpcFind("l4_resq");
    os_handle_t m1   = OS_IpcFind("l4_pi_m1");
    os_handle_t mu   = OS_IpcFind("l4_uncont_mtx");
    uint32_t bits = 0U;
    (void)OS_EventWait(ctrl, EV_RUN_S11_PI_LOW, OS_EVENT_WAIT_ANY, &bits, OS_WAIT_FOREVER);

    /* Lock both uncontended mutex (no waiter!) and m1 (3-level PI root), then wake Mid */
    (void)OS_MutexLock(mu, OS_WAIT_FOREVER);
    (void)OS_MutexLock(m1, OS_WAIT_FOREVER);
    (void)OS_EventSet(ctrl, EV_RUN_S11_PI_MID);
    OS_Delay(40U); /* Let Mid block on m1 and High block on m2 -> Low boosted 9 -> 13! */

    os_task_info_t self;
    bool boosted = (OS_GetSelfInfo(&self) == OS_OK && self.priority == 13U);
    uint32_t code = boosted ? 0xB01U : 0xDEADB01U;
    (void)OS_QueueSend(resq, &code, OS_WAIT_FOREVER);

    /* Fault while holding both m1 and uncontended mu */
    __asm volatile (
        "ldr r0, =0x40020000\n\t"
        "ldr r1, [r0]\n\t"
        ::: "r0", "r1", "memory"
    );
}

OS_TASK_STACK_DEFINE(Task_PiMid, 256);
OS_TASK_TCB_DEFINE(Task_PiMid);
void Task_PiMid_Func(void) {
    os_handle_t ctrl = OS_IpcFind("l4_ctrl");
    os_handle_t resq = OS_IpcFind("l4_resq");
    os_handle_t m1   = OS_IpcFind("l4_pi_m1");
    os_handle_t m2   = OS_IpcFind("l4_pi_m2");
    uint32_t bits = 0U;
    (void)OS_EventWait(ctrl, EV_RUN_S11_PI_MID, OS_EVENT_WAIT_ANY, &bits, OS_WAIT_FOREVER);

    (void)OS_MutexLock(m2, OS_WAIT_FOREVER);
    (void)OS_EventSet(ctrl, EV_RUN_S11_PI_HIGH);
    /* Block on m1 -> wakes with OS_ERR_OWNER_DEAD when PiLow faults! */
    os_status_t r1 = OS_MutexLock(m1, 500U);
    os_task_info_t s_mid_held;
    bool still_boosted = (OS_GetSelfInfo(&s_mid_held) == OS_OK && s_mid_held.priority == 13U);
    os_status_t u1 = OS_MutexUnlock(m1);
    os_status_t u2 = OS_MutexUnlock(m2);
    os_task_info_t s_mid_after;
    bool restored = (OS_GetSelfInfo(&s_mid_after) == OS_OK && s_mid_after.priority == 11U);

    uint32_t code = (r1 == OS_ERR_OWNER_DEAD && still_boosted && u1 == OS_OK && u2 == OS_OK && restored)
                        ? 0xB02U : 0xDEADB02U;
    (void)OS_QueueSend(resq, &code, OS_WAIT_FOREVER);
}

OS_TASK_STACK_DEFINE(Task_PiHigh, 256);
OS_TASK_TCB_DEFINE(Task_PiHigh);
void Task_PiHigh_Func(void) {
    os_handle_t ctrl = OS_IpcFind("l4_ctrl");
    os_handle_t resq = OS_IpcFind("l4_resq");
    os_handle_t m2   = OS_IpcFind("l4_pi_m2");
    os_handle_t mu   = OS_IpcFind("l4_uncont_mtx");
    uint32_t bits = 0U;
    (void)OS_EventWait(ctrl, EV_RUN_S11_PI_HIGH, OS_EVENT_WAIT_ANY, &bits, OS_WAIT_FOREVER);

    OS_Delay(15U); /* Ensure PiMid is blocked on m1 before blocking on m2 */
    os_status_t r2 = OS_MutexLock(m2, 500U);
    os_status_t u2 = OS_MutexUnlock(m2);
    /* Now acquire previously uncontended mutex -> MUST receive persisted OS_ERR_OWNER_DEAD! */
    os_status_t ru = OS_MutexLock(mu, OS_NO_WAIT);
    os_status_t uu = OS_MutexUnlock(mu);

    uint32_t code = (r2 == OS_OK && u2 == OS_OK && ru == OS_ERR_OWNER_DEAD && uu == OS_OK)
                        ? 0xB03U : 0xDEADB03U;
    (void)OS_QueueSend(resq, &code, OS_WAIT_FOREVER);
}

OS_TASK_STACK_DEFINE(Task_SysProbe, 256);
OS_TASK_TCB_DEFINE(Task_SysProbe);
void Task_SysProbe_Func(void) {
    os_handle_t ctrl = OS_IpcFind("l4_ctrl");
    os_handle_t resq = OS_IpcFind("l4_resq");
    uint32_t bits = 0U;
    (void)OS_EventWait(ctrl, EV_RUN_S11_SYSPROBE, OS_EVENT_WAIT_ANY, &bits, OS_WAIT_FOREVER);

    /* Positive controls proving all 3 MPU regions (private RW, SHARED RO, UART1 MMIO) are mapped! */
    g_dom_sys_rw[0] = '['; g_dom_sys_rw[1] = 'S'; g_dom_sys_rw[2] = 'P'; g_dom_sys_rw[3] = ']';
    int32_t pos_rw = OS_ConsoleWrite((const char *)g_dom_sys_rw, 4U, 0U);
    int32_t pos_ro = OS_ConsoleWrite((const char *)g_dom_shared, 4U, 0U);
    volatile uint32_t uart1_fr = *(const volatile uint32_t *)(uintptr_t)(UART1_BASE + 0x18UL);
    (void)uart1_fr;

    /* 5 adversarial syscall pointer probes from User Mode (ALL must return OS_ERR_PARAM!) */
    int32_t p_mmio   = OS_ConsoleWrite((const char *)(uintptr_t)UART1_BASE, 4U, 0U);
    os_status_t p_ro = OS_QueueRecv(resq, (void *)g_dom_shared, OS_NO_WAIT);
    int32_t p_other  = OS_ConsoleWrite((const char *)g_dom_a, 4U, 0U);
    int32_t p_strad  = OS_ConsoleWrite((const char *)&g_dom_sys_rw[254], 4U, 0U);
    int32_t p_wrap   = OS_ConsoleWrite((const char *)(uintptr_t)0xFFFFFFF0UL, 32U, 0U);

    bool ok = (pos_rw  == 4) &&
              (pos_ro  == 4) &&
              (p_mmio  == (int32_t)OS_ERR_PARAM) &&
              (p_ro    == OS_ERR_PARAM) &&
              (p_other == (int32_t)OS_ERR_PARAM) &&
              (p_strad == (int32_t)OS_ERR_PARAM) &&
              (p_wrap  == (int32_t)OS_ERR_PARAM);
    uint32_t code = ok ? 0xB04U : 0xDEADB04U;
    (void)OS_QueueSend(resq, &code, OS_WAIT_FOREVER);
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
static volatile bool        g_l4_mpu_setup_ok = true;

OS_TASK_STACK_DEFINE(Task_L4Orch, 512);
OS_TASK_TCB_DEFINE(Task_L4Orch);
static void Task_L4Orch_Func(void) {
    os_handle_t ctrl = OS_IpcFind("l4_ctrl");
    os_handle_t resq = OS_IpcFind("l4_resq");
    uint32_t rx = 0U;
    bool all_ok = true;
    uint32_t failed_mask = 0U;

    /* Create a KERNEL_ONLY mutex post-OS_Start() from Privileged context and pass handle via l4_hndq */
    g_priv_mtx_handle = OS_MutexCreate("kern_priv_mtx");
    os_handle_t hndq = OS_IpcFind("l4_hndq");
    uint32_t hval = (uint32_t)g_priv_mtx_handle;
    (void)OS_QueueSend(hndq, &hval, OS_NO_WAIT);

    OS_SafePrintf("\r\n================ [L4] LIVE RP2350 HARDENING SUITE (BOOT #1) ================\r\n");

    /* --- S1: MPU Multi-Region + MMIO Allowlist + Kernel Secrets --- */
    l4_state_save(L4_PHASE_RUNNING, 1U, 1U, 0U, failed_mask, 0U);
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
    if (!s1_ok) failed_mask |= (1UL << 1);
    all_ok = all_ok && s1_ok;
    OS_SafePrintf("[L4-S1] MPU REG2..5 + TIMER1 MMIO + Secrets : %s (domA=%d domB=%d ro=%d sec=%d)\r\n",
                  s1_ok ? "PASS" : "FAIL", s1a, s1b && s1b_quar, s1c_quar, s1d_sys && s1d_quar);

    /* --- S2: FPU Register Scrubbing + Fault LSPACT Disarm --- */
    l4_state_save(L4_PHASE_RUNNING, 2U, 1U, 0U, failed_mask, 0U);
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
    (void)s2b_rx;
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
    if (!s2_ok) failed_mask |= (1UL << 2);
    all_ok = all_ok && s2_ok;

    /* --- S3: Capabilities, GPIO Mask, Quota, KERNEL_ONLY & Robust Mutex --- */
    l4_state_save(L4_PHASE_RUNNING, 3U, 1U, scrub_delta, failed_mask, 0U);
    (void)OS_EventSet(ctrl, EV_RUN_S3_CAP);
    bool s3a = (OS_QueueRecv(resq, &rx, 1000U) == OS_OK && rx == 0x301U);

    (void)OS_EventSet(ctrl, EV_RUN_S3_MCRASH);
    bool s3b = (OS_QueueRecv(resq, &rx, 1500U) == OS_OK && rx == 0x302U);
    bool s3_ok = s3a && s3b;
    if (!s3_ok) failed_mask |= (1UL << 3);
    all_ok = all_ok && s3_ok;
    OS_SafePrintf("[L4-S3] Caps/Quota/KERNEL_ONLY/OWNER_DEAD   : %s (caps=%d robust_mtx=%d)\r\n",
                  s3_ok ? "PASS" : "FAIL", s3a, s3b);

    /* --- S4: RESTARTABLE Task Recovery (50ms -> 100ms -> Quarantine) --- */
    l4_state_save(L4_PHASE_RUNNING, 4U, 1U, scrub_delta, failed_mask, 0U);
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
    if (!s4_ok) failed_mask |= (1UL << 4);
    all_ok = all_ok && s4_ok;
    OS_SafePrintf("[L4-S4] RESTARTABLE (scrub+backoff+quar)    : %s (r1=0x%lX r2=0x%lX r3=0x%lX quar=%d)\r\n",
                  s4_ok ? "PASS" : "FAIL", (unsigned long)r1, (unsigned long)r2, (unsigned long)r3, s4_quar);

    /* --- S5: Stack Corruption Containment (SP-in-RW-domain SVC + PendSV & spbad) --- */
    l4_state_save(L4_PHASE_RUNNING, 5U, 1U, scrub_delta, failed_mask, 0U);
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
    if (!s5_ok) failed_mask |= (1UL << 5);
    all_ok = all_ok && s5_ok;
    OS_SafePrintf("[L4-S5] Stack Corrupt Containment           : %s (svc_dom=%d pendsv_dom=%d spbad_cnt1=%d)\r\n",
                  s5_ok ? "PASS" : "FAIL", s5a, s5_pendsv, s5b);

    /* --- S6: DebugMonitor BKPT #0 + Coincident SP-near-PSPLIM MemManage --- */
    l4_state_save(L4_PHASE_RUNNING, 6U, 1U, scrub_delta, failed_mask, 0U);
    (void)OS_EventSet(ctrl, EV_RUN_S6_BKPT);
    OS_Delay(40U);
    os_fault_record_t bk_rec;
    bool got_bk = OS_Port_GetFaultRing(0U, &bk_rec);
    bool s6a = (Task_Bkpt_tcb.state == OS_TASK_STATE_TERMINATED &&
                got_bk && bk_rec.fault_type == OS_FAULT_DEBUGMON);
    if (!s6a) failed_mask |= (1UL << 6);
    all_ok = all_ok && s6a;
    OS_SafePrintf("[L4-S6a] DebugMonitor BKPT #0 Containment   : %s (type=%lu contain_us=%lu)\r\n",
                  s6a ? "PASS" : "FAIL", (unsigned long)bk_rec.fault_type, (unsigned long)bk_rec.contain_us);

    /* S6b: Coincident SP-near-PSPLIM + forbidden TIMER0 read (verifies STKOF+DACCVIOL containment) */
    l4_state_save(L4_PHASE_RUNNING, 62U, 1U, scrub_delta, failed_mask, 0U);
    (void)OS_EventSet(ctrl, EV_RUN_S6_COINC);
    OS_Delay(50U);
    os_fault_record_t coinc_rec;
    bool got_coinc = OS_Port_GetFaultRing(0U, &coinc_rec);
    bool s6b = (Task_CoincStkof_tcb.state == OS_TASK_STATE_TERMINATED &&
                Task_CoincStkof_tcb.fault_total == 1U &&
                got_coinc &&
                strcmp(coinc_rec.task_name, "Task_CoincStkof") == 0 &&
                ((coinc_rec.cfsr & 0x00100002UL) == 0x00100002UL));
    if (!s6b) failed_mask |= (1UL << 7);
    all_ok = all_ok && s6b;
    OS_SafePrintf("[L4-S6b] Coincident SP-near-PSPLIM MemManage: %s (type=%lu cfsr=0x%08lX cnt=%u %lu us)\r\n",
                  s6b ? "PASS" : "FAIL",
                  (unsigned long)(got_coinc ? coinc_rec.fault_type : 0U),
                  (unsigned long)(got_coinc ? coinc_rec.cfsr : 0U),
                  (unsigned)Task_CoincStkof_tcb.fault_total,
                  (unsigned long)(got_coinc ? coinc_rec.contain_us : 0U));

    /* --- S8: NULL Dereference Read & Write (0x00000000 via inline ASM) --- */
    l4_state_save(L4_PHASE_RUNNING, 8U, 1U, scrub_delta, failed_mask, 0U);
    (void)OS_EventSet(ctrl, EV_RUN_S8_NULL_R);
    OS_Delay(40U);
    os_fault_record_t nr_rec;
    bool got_nr = OS_Port_GetFaultRing(0U, &nr_rec);
    bool s8_r = (Task_NullRead_tcb.state == OS_TASK_STATE_TERMINATED &&
                 got_nr &&
                 nr_rec.fault_type == OS_FAULT_MEMMANAGE &&
                 ((nr_rec.cfsr & 0x82UL) == 0x82UL) &&
                 nr_rec.mmfar == 0x00000000UL &&
                 nr_rec.checksum == OS_Fault_RecordChecksum(&nr_rec));

    (void)OS_EventSet(ctrl, EV_RUN_S8_NULL_W);
    OS_Delay(40U);
    os_fault_record_t nw_rec;
    bool got_nw = OS_Port_GetFaultRing(0U, &nw_rec);
    bool s8_w = (Task_NullWrite_tcb.state == OS_TASK_STATE_TERMINATED &&
                 got_nw &&
                 nw_rec.fault_type == OS_FAULT_MEMMANAGE &&
                 ((nw_rec.cfsr & 0x82UL) == 0x82UL) &&
                 nw_rec.mmfar == 0x00000000UL &&
                 nw_rec.checksum == OS_Fault_RecordChecksum(&nw_rec));
    bool s8_ok = s8_r && s8_w;
    if (!s8_ok) failed_mask |= (1UL << 8);
    all_ok = all_ok && s8_ok;
    OS_SafePrintf("[L4-S8] NULL Deref R/W (0x00000000 ASM)     : %s (rd=%d/%luus wr=%d/%luus mmfar=0x%lX)\r\n",
                  s8_ok ? "PASS" : "FAIL",
                  s8_r, (unsigned long)(got_nr ? nr_rec.contain_us : 0U),
                  s8_w, (unsigned long)(got_nw ? nw_rec.contain_us : 0U),
                  (unsigned long)(got_nw ? nw_rec.mmfar : 0xDEADUL));

    /* --- S9: 16 KB (4x4 KB) Private Domain Scrub & Dual Latency (N=3 samples) --- */
    l4_state_save(L4_PHASE_RUNNING, 9U, 1U, scrub_delta, failed_mask, 0U);
    uint32_t s9_c_min = 0xFFFFFFFFUL, s9_c_max = 0U;
    uint32_t s9_e2e_min = 0xFFFFFFFFUL, s9_e2e_max = 0U;
    bool s9_ok = true;
    for (uint32_t samp = 0U; samp < 3U; samp++) {
        (void)OS_EventSet(ctrl, EV_RUN_S9_BIG);
        /* Task_BigScrub (prio 12 > 6) preempted immediately, filled 16 KB, armed Task_S9Timer (prio 14)
         * and faulted; PendSV returned directly here after 16 KB scrub + fault containment! */
        uint32_t t1_resume = OS_Port_GetTimeUs32();
        uint32_t e2e_us = (uint32_t)(t1_resume - g_s9_fault_t0_us);

        uint32_t code_p = 0U;
        bool got_p = (OS_QueueRecv(resq, &code_p, 1000U) == OS_OK && code_p == 0x901U);

        os_fault_record_t b_rec;
        bool got_b = OS_Port_GetFaultRing(0U, &b_rec);
        uint32_t c_us = got_b ? b_rec.contain_us : 0U;
        if (c_us < s9_c_min) s9_c_min = c_us;
        if (c_us > s9_c_max) s9_c_max = c_us;
        if (e2e_us < s9_e2e_min) s9_e2e_min = e2e_us;
        if (e2e_us > s9_e2e_max) s9_e2e_max = e2e_us;

        /* Independent Privileged inspection: ALL 16384 bytes MUST be zero immediately after fault! */
        bool priv_zero = true;
        const uint8_t *doms[4] = { g_dom_big0, g_dom_big1, g_dom_big2, g_dom_big3 };
        for (int d = 0; d < 4 && priv_zero; d++) {
            for (uint32_t i = 0U; i < 4096U; i++) {
                if (doms[d][i] != 0U) { priv_zero = false; break; }
            }
        }

        uint32_t code_z = 0U;
        bool got_z = (OS_QueueRecv(resq, &code_z, 1000U) == OS_OK && code_z == 0x902U);
        if (!(got_p && got_b && priv_zero && got_z)) {
            s9_ok = false;
            break;
        }
    }
    s9_ok = s9_ok && (Task_BigScrub_tcb.fault_total == 3U);
    if (!s9_ok) failed_mask |= (1UL << 9);
    all_ok = all_ok && s9_ok;
    OS_SafePrintf("[L4-S9] 16KB Scrub (N=3, 4x4KB Priv RW)     : %s (cleanup=%lu..%lu us, e2e=%lu..%lu us, flt=%u)\r\n",
                  s9_ok ? "PASS" : "FAIL",
                  (unsigned long)s9_c_min, (unsigned long)s9_c_max,
                  (unsigned long)s9_e2e_min, (unsigned long)s9_e2e_max,
                  (unsigned)Task_BigScrub_tcb.fault_total);

    /* --- S10: Fault Ring Wraparound with Unique MMFAR Signatures (N=10 > 8) --- */
    l4_state_save(L4_PHASE_RUNNING, 10U, 1U, scrub_delta, failed_mask, 0U);
    (void)OS_EventSet(ctrl, EV_RUN_S10_RING);
    bool s10_done = (OS_QueueRecv(resq, &rx, 5000U) == OS_OK && rx == 0xA00U);
    uint32_t exact_slots = 0U;
    for (uint32_t i = 0U; i < OS_FAULT_RING_SIZE; i++) {
        os_fault_record_t rr;
        uint32_t exp_mmfar = TIMER0_BASE + (4U * (9U - i));
        if (OS_Port_GetFaultRing(i, &rr) &&
            rr.fault_type == OS_FAULT_MEMMANAGE &&
            ((rr.cfsr & 0x82UL) == 0x82UL) &&
            rr.mmfar == exp_mmfar &&
            rr.checksum == OS_Fault_RecordChecksum(&rr)) {
            exact_slots++;
        }
    }
    os_fault_record_t oob_rec;
    bool oob_got = OS_Port_GetFaultRing(OS_FAULT_RING_SIZE, &oob_rec);
    bool s10_ring_ok = s10_done && (Task_RingFlood_tcb.fault_total == 10U) &&
                       (exact_slots == OS_FAULT_RING_SIZE) && !oob_got;
    if (!s10_ring_ok) failed_mask |= (1UL << 10);
    all_ok = all_ok && s10_ring_ok;
    OS_SafePrintf("[L4-S10] Fault Ring Wraparound (N=10 MMFAR) : %s (flts=%u slots=%lu/%u exact oob=%s)\r\n",
                  s10_ring_ok ? "PASS" : "FAIL",
                  (unsigned)Task_RingFlood_tcb.fault_total,
                  (unsigned long)exact_slots, (unsigned)OS_FAULT_RING_SIZE,
                  oob_got ? "true" : "false");

    /* --- S11: Uncontended OWNER_DEAD + 3-Level Transitive PI Fault + Syscall Probes --- */
    l4_state_save(L4_PHASE_RUNNING, 11U, 1U, scrub_delta, failed_mask, 0U);
    (void)OS_EventSet(ctrl, EV_RUN_S11_PI_LOW);
    uint32_t b1 = 0U, b2 = 0U, b3 = 0U, b4 = 0U;
    bool got_b1 = (OS_QueueRecv(resq, &b1, 1000U) == OS_OK);
    bool got_b2 = (OS_QueueRecv(resq, &b2, 1000U) == OS_OK);
    bool got_b3 = (OS_QueueRecv(resq, &b3, 1000U) == OS_OK);
    /* Order of B02/B03 may interleave depending on prio 13 vs 11 -> match as set {0xB01, 0xB02, 0xB03} */
    uint32_t pi_mask = 0U;
    uint32_t bs[3] = { b1, b2, b3 };
    for (int i = 0; i < 3; i++) {
        if (bs[i] == 0xB01U) pi_mask |= 1U;
        if (bs[i] == 0xB02U) pi_mask |= 2U;
        if (bs[i] == 0xB03U) pi_mask |= 4U;
    }
    bool s11_pi = got_b1 && got_b2 && got_b3 && (pi_mask == 7U);

    (void)OS_EventSet(ctrl, EV_RUN_S11_SYSPROBE);
    bool s11_sys = (OS_QueueRecv(resq, &b4, 1000U) == OS_OK && b4 == 0xB04U);
    bool s11_ok = s11_pi && s11_sys && g_l4_mpu_setup_ok;
    if (!s11_ok) failed_mask |= (1UL << 11);
    all_ok = all_ok && s11_ok;
    OS_SafePrintf("[L4-S11] 3-Lvl PI + Uncont OWNER_DEAD + Sys : %s (pi_mask=0x%lX sys_probes=%d mpu_cfg=%d)\r\n",
                  s11_ok ? "PASS" : "FAIL", (unsigned long)pi_mask, s11_sys, (int)g_l4_mpu_setup_ok);

    /* Final timing drift & Fault Ring summary after ALL S1..S11 contained faults */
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
    bool drift_ok = (drift == 0);
    if (!drift_ok) failed_mask |= (1UL << 12);
    all_ok = all_ok && drift_ok;
    OS_SafePrintf("[L4-METRICS] ContainedRing=%lu latency=%lu..%lu us | ticks=%llu hw_ms=%llu drift=%d ms\r\n",
                  (unsigned long)ring_n, (unsigned long)min_us, (unsigned long)max_us,
                  (unsigned long long)ticks, (unsigned long long)hw_ms, (int)drift);

#ifdef OS_DISABLE_FPU_SCRUB_FOR_TEST
    OS_SafePrintf("[L4-NEG-SUMMARY] FPU Negative Control %s (skipping S7 reboot).\r\n",
                  all_ok ? "PASS" : "FAIL");
    l4_state_save(L4_PHASE_DONE, 99U, 1U, scrub_delta, failed_mask,
                  L4_FLAG_NEG_CTRL | (all_ok ? L4_FLAG_PASSED : 0U));
    OS_TaskExit();
#else
    /* --- S7: Arm anti-reboot-loop state and verify Privileged fault MUST watchdog-reboot --- */
    OS_SafePrintf("[L4-BOOT1] Scenarios S1-S11: %s (failed_mask=0x%08lX) | Arming S7 Privileged fault reboot check...\r\n",
                  all_ok ? "ALL PASS" : "FAILURE DETECTED", (unsigned long)failed_mask);
    OS_Delay(60U);
    if (all_ok) {
        l4_state_save(L4_PHASE_ARMED, 7U, 1U, scrub_delta, 0U, L4_FLAG_PASSED);
        (void)OS_EventSet(ctrl, EV_RUN_S7_PRIV_FLT);
        OS_Delay(500U);
        OS_SafePrintf("[L4-S7] FAIL: Privileged fault did NOT trigger watchdog reboot!\r\n");
    } else {
        l4_state_save(L4_PHASE_DONE, 99U, 1U, scrub_delta, failed_mask, 0U);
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
        /* Boot #2 after deliberate S7 Privileged fault: verify fatal record (incl. frame_valid, PC, LR),
         * clear persistent state so a subsequent reset starts cleanly at Boot #1, and enter Shell! */
        g_l4_state.magic = 0U;
        __asm volatile ("dsb" ::: "memory");
        os_fault_record_t rec;
        bool has_rec = OS_Port_GetLastFault(&rec);
        uintptr_t fl_lo = OS_Port_FlashStart();
        uintptr_t fl_hi = OS_Port_FlashEnd();
        uintptr_t fn_addr = ((uintptr_t)&Task_PrivFlt_Func) & ~(uintptr_t)1U;
        bool s7_ok = has_rec &&
                     (rec.fault_type == OS_FAULT_USAGEFAULT) &&
                     (rec.contained == 0U) &&
                     (strcmp(rec.task_name, "Task_PrivFlt") == 0) &&
                     (rec.frame_valid == 1U) &&
                     (rec.pc >= fn_addr && rec.pc < (fn_addr + 128U)) &&
                     (rec.lr >= fl_lo && rec.lr < fl_hi);
        printf("[L4-BOOT2] S7 Privileged Fault Reboot Verify : %s (type=%lu task=%s contained=%u fv=%u PC=0x%08lX LR=0x%08lX)\n",
               s7_ok ? "PASS" : "FAIL",
               (unsigned long)(has_rec ? rec.fault_type : 0U),
               has_rec ? rec.task_name : "<none>",
               (unsigned)(has_rec ? rec.contained : 9U),
               (unsigned)(has_rec ? rec.frame_valid : 0U),
               (unsigned long)(has_rec ? rec.pc : 0U),
               (unsigned long)(has_rec ? rec.lr : 0U));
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
    } else if (prev_phase == L4_PHASE_DONE) {
        /* Previous Boot #1 ended in FAILED or NEG-CONTROL -> report accurately & clear magic for next reset! */
        uint32_t prev_fail  = g_l4_state.failed_mask;
        uint32_t prev_flags = g_l4_state.state_flags;
        g_l4_state.magic = 0U;
        __asm volatile ("dsb" ::: "memory");
        if ((prev_flags & L4_FLAG_NEG_CTRL) != 0U) {
            printf("[L4-PREV-RUN] NEG-CONTROL %s (failed_mask=0x%08lX); state cleared for next reset.\n",
                   (prev_flags & L4_FLAG_PASSED) ? "PASS" : "FAIL",
                   (unsigned long)prev_fail);
        } else {
            printf("[L4-PREV-RUN] FAILED scenarios=0x%08lX; state cleared for next reset.\n",
                   (unsigned long)prev_fail);
        }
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

        /* Configure REG 2..5 MPU domains before OS_Start() and verify EVERY call == OS_OK! */
        bool mpu_ok = true;
        mpu_ok = mpu_ok && (OS_MPU_AddTaskRegion(&Task_DomA_tcb, (uintptr_t)g_dom_a,      sizeof(g_dom_a),      OS_MPU_ATTR_USER_RW_DATA, false) == OS_OK);
        mpu_ok = mpu_ok && (OS_MPU_AddTaskRegion(&Task_DomA_tcb, (uintptr_t)g_dom_shared, sizeof(g_dom_shared), OS_MPU_ATTR_USER_RW_DATA, true)  == OS_OK);
        /* S1 preserves a strictly PRIVATE (allow_shared=false) MMIO region on TIMER1 */
        mpu_ok = mpu_ok && (OS_MPU_AddTaskRegion(&Task_DomA_tcb, (uintptr_t)TIMER1_BASE,  4096U,                OS_MPU_ATTR_USER_DEVICE_MMIO, false) == OS_OK);

        mpu_ok = mpu_ok && (OS_MPU_AddTaskRegion(&Task_DomB_tcb, (uintptr_t)g_dom_b,      sizeof(g_dom_b),      OS_MPU_ATTR_USER_RW_DATA, false) == OS_OK);
        mpu_ok = mpu_ok && (OS_MPU_AddTaskRegion(&Task_DomB_tcb, (uintptr_t)g_dom_shared, sizeof(g_dom_shared), OS_MPU_ATTR_USER_RO_DATA, true)  == OS_OK);

        mpu_ok = mpu_ok && (OS_MPU_AddTaskRegion(&Task_DomRoWrite_tcb, (uintptr_t)g_dom_shared, sizeof(g_dom_shared), OS_MPU_ATTR_USER_RO_DATA, true) == OS_OK);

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
        mpu_ok = mpu_ok && (OS_MPU_AddTaskRegion(&Task_Restartable_tcb, (uintptr_t)g_dom_rst,    sizeof(g_dom_rst),    OS_MPU_ATTR_USER_RW_DATA, false) == OS_OK);
        mpu_ok = mpu_ok && (OS_MPU_AddTaskRegion(&Task_Restartable_tcb, (uintptr_t)g_dom_rst_sh, sizeof(g_dom_rst_sh), OS_MPU_ATTR_USER_RW_DATA, true)  == OS_OK);

        /* S5 & S6 Fault containment edge tasks */
        (void)OS_TASK_CREATE_STATIC(Task_SpInDom, Task_SpInDom_Func, 256, 12);
        mpu_ok = mpu_ok && (OS_MPU_AddTaskRegion(&Task_SpInDom_tcb, (uintptr_t)g_dom_sp, sizeof(g_dom_sp), OS_MPU_ATTR_USER_RW_DATA, false) == OS_OK);
        /* Priority 7 (below Task_Period=8 & Task_Heart=10, above Task_L4Orch=6) so SysTick
         * preempts Task_SpInDomPendsv via PendSV without any SVC -> exercises pendsv_save_stack_corrupt */
        (void)OS_TASK_CREATE_STATIC(Task_SpInDomPendsv, Task_SpInDomPendsv_Func, 256, 7);
        mpu_ok = mpu_ok && (OS_MPU_AddTaskRegion(&Task_SpInDomPendsv_tcb, (uintptr_t)g_dom_sp_pendsv, sizeof(g_dom_sp_pendsv),
                                                 OS_MPU_ATTR_USER_RW_DATA, false) == OS_OK);
        (void)OS_TASK_CREATE_STATIC(Task_SpBad,   Task_SpBad_Func,   256, 12);
        (void)OS_TASK_CREATE_STATIC(Task_Bkpt,    Task_Bkpt_Func,    256, 12);
        (void)OS_TASK_CREATE_STATIC_ARG(Task_CoincStkof, Task_CoincStkof_Func,
                                        (uintptr_t)Task_CoincStkof_stack, 256, 12, 0U);

        /* S7 Privileged fault escalation & S8-S11 red-team tasks */
        (void)OS_Kernel_MutexCreateShared("l4_uncont_mtx");
        (void)OS_Kernel_MutexCreateShared("l4_pi_m1");
        (void)OS_Kernel_MutexCreateShared("l4_pi_m2");

        (void)OS_TASK_CREATE_STATIC(Task_NullRead,  Task_NullRead_Func,  256, 12);
        (void)OS_TASK_CREATE_STATIC(Task_NullWrite, Task_NullWrite_Func, 256, 12);

        (void)OS_TASK_CREATE_STATIC_PRIVILEGED(Task_S9Timer, Task_S9Timer_Func, 256, 14);
        (void)OS_TASK_CREATE_STATIC(Task_BigScrub, Task_BigScrub_Func, 256, 12);
        (void)OS_Kernel_SetTaskRestartPolicy(&Task_BigScrub_tcb, true, 3U);
        mpu_ok = mpu_ok && (OS_MPU_AddTaskRegion(&Task_BigScrub_tcb, (uintptr_t)g_dom_big0, sizeof(g_dom_big0), OS_MPU_ATTR_USER_RW_DATA, false) == OS_OK);
        mpu_ok = mpu_ok && (OS_MPU_AddTaskRegion(&Task_BigScrub_tcb, (uintptr_t)g_dom_big1, sizeof(g_dom_big1), OS_MPU_ATTR_USER_RW_DATA, false) == OS_OK);
        mpu_ok = mpu_ok && (OS_MPU_AddTaskRegion(&Task_BigScrub_tcb, (uintptr_t)g_dom_big2, sizeof(g_dom_big2), OS_MPU_ATTR_USER_RW_DATA, false) == OS_OK);
        mpu_ok = mpu_ok && (OS_MPU_AddTaskRegion(&Task_BigScrub_tcb, (uintptr_t)g_dom_big3, sizeof(g_dom_big3), OS_MPU_ATTR_USER_RW_DATA, false) == OS_OK);

        (void)OS_TASK_CREATE_STATIC(Task_RingFlood, Task_RingFlood_Func, 256, 12);
        (void)OS_Kernel_SetTaskRestartPolicy(&Task_RingFlood_tcb, true, 10U);
        mpu_ok = mpu_ok && (OS_MPU_AddTaskRegion(&Task_RingFlood_tcb, (uintptr_t)g_dom_ring_idx, sizeof(g_dom_ring_idx),
                                                 OS_MPU_ATTR_USER_RW_DATA, true) == OS_OK);

        (void)OS_TASK_CREATE_STATIC(Task_PiLow,  Task_PiLow_Func,  256,  9);
        (void)OS_TASK_CREATE_STATIC(Task_PiMid,  Task_PiMid_Func,  256, 11);
        (void)OS_TASK_CREATE_STATIC(Task_PiHigh, Task_PiHigh_Func, 256, 13);

        (void)OS_TASK_CREATE_STATIC(Task_SysProbe, Task_SysProbe_Func, 256, 12);
        mpu_ok = mpu_ok && (OS_MPU_AddTaskRegion(&Task_SysProbe_tcb, (uintptr_t)g_dom_sys_rw, sizeof(g_dom_sys_rw), OS_MPU_ATTR_USER_RW_DATA, false) == OS_OK);
        mpu_ok = mpu_ok && (OS_MPU_AddTaskRegion(&Task_SysProbe_tcb, (uintptr_t)g_dom_shared, sizeof(g_dom_shared), OS_MPU_ATTR_USER_RO_DATA, true)  == OS_OK);
        /* Dedicated private MMIO window on UART1 (distinct from S1's private TIMER1) */
        mpu_ok = mpu_ok && (OS_MPU_AddTaskRegion(&Task_SysProbe_tcb, (uintptr_t)UART1_BASE,   4096U,                OS_MPU_ATTR_USER_DEVICE_MMIO, false) == OS_OK);
        g_l4_mpu_setup_ok = mpu_ok;

        (void)OS_TASK_CREATE_STATIC_PRIVILEGED(Task_PrivFlt, Task_PrivFlt_Func, 256, 15);
        (void)OS_TASK_CREATE_STATIC_PRIVILEGED(Task_L4Orch,  Task_L4Orch_Func,  512, 6);
    }

    OS_Start();
    return 0;
}
