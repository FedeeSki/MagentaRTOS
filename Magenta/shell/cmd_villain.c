#include "shell_internal.h"

/* Deliberate violations that prove MPU, CPACR, PSPLIM and syscall checks work on real silicon */

#ifndef MAGENTA_HOST_TEST
#include "hardware/regs/addressmap.h"

/* Isolated negative test helper for CP0 GPIO coprocessor bypass (expected UsageFault NOCP) */
__attribute__((noinline)) static void villain_trigger_cp0_fault(void) {
    __asm volatile (
        "movs r0, #15\n\t"
        "movs r1, #1\n\t"
        "mcrr p0, #4, r0, r1, c0\n\t"
        ::: "r0", "r1", "memory"
    );
}

/*
 * Worst-case FPU stack-edge test:
 *   1. Activates FPU (CONTROL.FPCA = 1) and loads known patterns into R4-R11 and S16-S31.
 *   2. Temporarily moves SP to self_stack_base + OS_CTX_SW_FRAME_MAX(104) + 104 (exact room
 *      for 104B HW FPU frame down to PSPLIM, plus 104B SW FPU frame down to stack_base!).
 *   3. Executes svc #0 (OS_Yield) -> triggers PendSV context save at exact stack_base edge.
 *   4. Restores original SP and verifies all R4-R11 and S16-S31 patterns survived intact.
 */
__attribute__((noinline)) static uint32_t villain_run_stkedge_fpu(uintptr_t edge_sp) {
    uint32_t ok = 0U;
    __asm volatile (
        /* Save callee-saved core + FPU regs on real stack */
        "push   {r4-r11, lr}\n\t"
        "vpush  {s16-s31}\n\t"
        /* Save current SP in r12 (preserved across nothing, so stash on edge_sp? No, save in r3?
         * Better: store original SP at [edge_sp] right above the HW frame!
         * We pass edge_sp = stack_base + 216 (8-byte aligned), store orig SP at [edge_sp - 8],
         * then set SP = edge_sp - 8 = stack_base + 208 (exact 104 + 104)! */
        "mov    r2, %[esp]\n\t"
        "mov    r3, sp\n\t"
        "str    r3, [r2, #0]\n\t"
        "mov    sp, r2\n\t"

        /* Load deterministic distinct patterns into R4-R11 and S16-S31 (activates FPU) */
        "ldr    r4,  =0x44444444\n\t"
        "ldr    r5,  =0x55555555\n\t"
        "ldr    r6,  =0x66666666\n\t"
        "ldr    r7,  =0x77777777\n\t"
        "ldr    r8,  =0x88888888\n\t"
        "ldr    r9,  =0x99999999\n\t"
        "ldr    r10, =0xAAAAAAAA\n\t"
        "ldr    r11, =0xBBBBBBBB\n\t"
        "vmov   s16, r4\n\t"  "vmov   s17, r5\n\t"  "vmov   s18, r6\n\t"  "vmov   s19, r7\n\t"
        "vmov   s20, r8\n\t"  "vmov   s21, r9\n\t"  "vmov   s22, r10\n\t" "vmov   s23, r11\n\t"
        "vmov   s24, r4\n\t"  "vmov   s25, r5\n\t"  "vmov   s26, r6\n\t"  "vmov   s27, r7\n\t"
        "vmov   s28, r8\n\t"  "vmov   s29, r9\n\t"  "vmov   s30, r10\n\t" "vmov   s31, r11\n\t"

        /* Trigger SVC #0 (Yield -> PendSV saves 104B HW + 104B SW right down to stack_base!) */
        "svc    #0\n\t"

        /* Verify ALL R4-R11 and S16-S31 survived round-trip context switch */
        "movs   r0, #1\n\t"
        "ldr    r1, =0x44444444\n\t" "cmp r4, r1\n\t"  "it ne\n\t" "movne r0, #0\n\t"
        "ldr    r1, =0x55555555\n\t" "cmp r5, r1\n\t"  "it ne\n\t" "movne r0, #0\n\t"
        "ldr    r1, =0x66666666\n\t" "cmp r6, r1\n\t"  "it ne\n\t" "movne r0, #0\n\t"
        "ldr    r1, =0x77777777\n\t" "cmp r7, r1\n\t"  "it ne\n\t" "movne r0, #0\n\t"
        "ldr    r1, =0x88888888\n\t" "cmp r8, r1\n\t"  "it ne\n\t" "movne r0, #0\n\t"
        "ldr    r1, =0x99999999\n\t" "cmp r9, r1\n\t"  "it ne\n\t" "movne r0, #0\n\t"
        "ldr    r1, =0xAAAAAAAA\n\t" "cmp r10, r1\n\t" "it ne\n\t" "movne r0, #0\n\t"
        "ldr    r1, =0xBBBBBBBB\n\t" "cmp r11, r1\n\t" "it ne\n\t" "movne r0, #0\n\t"
        "vmov   r2, s16\n\t" "cmp r2, r4\n\t"  "it ne\n\t" "movne r0, #0\n\t"
        "vmov   r2, s17\n\t" "cmp r2, r5\n\t"  "it ne\n\t" "movne r0, #0\n\t"
        "vmov   r2, s18\n\t" "cmp r2, r6\n\t"  "it ne\n\t" "movne r0, #0\n\t"
        "vmov   r2, s19\n\t" "cmp r2, r7\n\t"  "it ne\n\t" "movne r0, #0\n\t"
        "vmov   r2, s20\n\t" "cmp r2, r8\n\t"  "it ne\n\t" "movne r0, #0\n\t"
        "vmov   r2, s21\n\t" "cmp r2, r9\n\t"  "it ne\n\t" "movne r0, #0\n\t"
        "vmov   r2, s22\n\t" "cmp r2, r10\n\t" "it ne\n\t" "movne r0, #0\n\t"
        "vmov   r2, s23\n\t" "cmp r2, r11\n\t" "it ne\n\t" "movne r0, #0\n\t"
        "vmov   r2, s24\n\t" "cmp r2, r4\n\t"  "it ne\n\t" "movne r0, #0\n\t"
        "vmov   r2, s25\n\t" "cmp r2, r5\n\t"  "it ne\n\t" "movne r0, #0\n\t"
        "vmov   r2, s26\n\t" "cmp r2, r6\n\t"  "it ne\n\t" "movne r0, #0\n\t"
        "vmov   r2, s27\n\t" "cmp r2, r7\n\t"  "it ne\n\t" "movne r0, #0\n\t"
        "vmov   r2, s28\n\t" "cmp r2, r8\n\t"  "it ne\n\t" "movne r0, #0\n\t"
        "vmov   r2, s29\n\t" "cmp r2, r9\n\t"  "it ne\n\t" "movne r0, #0\n\t"
        "vmov   r2, s30\n\t" "cmp r2, r10\n\t" "it ne\n\t" "movne r0, #0\n\t"
        "vmov   r2, s31\n\t" "cmp r2, r11\n\t" "it ne\n\t" "movne r0, #0\n\t"

        /* Restore original SP and saved registers */
        "ldr    r3, [sp, #0]\n\t"
        "mov    sp, r3\n\t"
        "vpop   {s16-s31}\n\t"
        "pop    {r4-r11, lr}\n\t"
        "mov    %[res], r0\n\t"
        : [res] "=r" (ok)
        : [esp] "r" (edge_sp)
        : "r0", "r1", "r2", "r3", "memory", "cc"
    );
    return ok;
}

SHELL_COMMAND(villain) {
    uintptr_t self_stack_base = sh->stack_base;
    if (shell_streq(args, "timer")) {
        OS_SafePrintf("[VILLAIN] Reading forbidden TIMER0_BASE (0x400B0000)...\r\n");
        OS_Delay(30U);
        volatile uint32_t *p = (volatile uint32_t *)TIMER0_BASE;
        uint32_t v = *p;
        OS_SafePrintf("[FAIL] MPU did NOT block TIMER0! val=0x%08lX\r\n", (unsigned long)v);
    } else if (shell_streq(args, "resets")) {
        OS_SafePrintf("[VILLAIN] Reading forbidden RESETS_BASE (0x40020000)...\r\n");
        OS_Delay(30U);
        volatile uint32_t *p = (volatile uint32_t *)RESETS_BASE;
        uint32_t v = *p;
        OS_SafePrintf("[FAIL] MPU did NOT block RESETS! val=0x%08lX\r\n", (unsigned long)v);
    } else if (shell_streq(args, "gpio")) {
        OS_SafePrintf("[VILLAIN] Attempting CP0 GPIO coprocessor bypass (MCRR p0)...\r\n");
        OS_Delay(30U);
        villain_trigger_cp0_fault();
        OS_SafePrintf("[FAIL] CPACR did NOT block CP0!\r\n");
    } else if (shell_streq(args, "stkof")) {
        OS_SafePrintf("[VILLAIN] Forcing SP below PSPLIM (expect UsageFault STKOF)...\r\n");
        OS_Delay(30U);
        __asm volatile (
            "sub sp, sp, #4096\n\t"
            "push {r0}\n\t"
            ::: "memory"
        );
        OS_SafePrintf("[FAIL] PSPLIM did NOT trigger STKOF!\r\n");
    } else if (shell_streq(args, "stkedge")) {
        if (self_stack_base == 0U) {
            OS_SafePrintf("[VILLAIN] stkedge unavailable (no stack_base)\r\n");
            return 1;
        }
        /* Exact worst-case FPU edge: stack_base + 104(SW) + 104(HW) = stack_base + 208 (8-byte aligned) */
        uintptr_t edge_sp = self_stack_base + (uintptr_t)OS_CTX_SW_FRAME_MAX + 104U;
        OS_SafePrintf("[VILLAIN] Running FPU stkedge at SP=0x%08lX (base+208)...\r\n",
                      (unsigned long)edge_sp);
        uint32_t ok = villain_run_stkedge_fpu(edge_sp);
        OS_SafePrintf("[VILLAIN] stkedge result: %s\r\n",
                      ok ? "PASS (all R4-R11 & S16-S31 preserved)" : "FAIL (register mismatch!)");
    } else if (shell_streq(args, "spbad")) {
        OS_SafePrintf("[VILLAIN] Setting SP=0x30000000 (unmapped) + SVC (expect User Fault Containment)...\r\n");
        OS_Delay(30U);
        __asm volatile (
            "ldr r0, =0x30000000\n\t"
            "mov sp, r0\n\t"
            "svc #0\n\t"
            ::: "r0", "memory"
        );
    } else if (shell_streq(args, "bkpt")) {
        OS_SafePrintf("[VILLAIN] Executing BKPT #0 (expect DebugMonitor User Fault Containment)...\r\n");
        OS_Delay(30U);
        __asm volatile ("bkpt #0" ::: "memory");
        OS_SafePrintf("[FAIL] BKPT did NOT trigger DebugMonitor!\r\n");
    } else if (shell_streq(args, "syscall")) {
        int32_t r1 = OS_ConsoleWrite(NULL, 16U, 0U);
        int32_t r2 = OS_ConsoleWrite((const char *)0xFFFFFFF0UL, 32U, 0U);
        int32_t r3 = OS_ConsoleWrite((const char *)SRAM_BASE, 16U, 0U);
        os_status_t r4 = OS_GetTaskInfo(0U, (os_task_info_t *)SRAM_BASE);
        /* Unaligned stack pointer for OS_DelayUntil (valid inside stack, must NOT fault!) */
        uint8_t raw[16];
        for (size_t i = 0U; i < sizeof(raw); i++) raw[i] = 0U;
        os_status_t r5 = OS_DelayUntil((os_tick_t *)(void *)(&raw[1]), 1U);
        os_status_t r6 = OS_GpioSet(23U, 1U); /* CYW43 REG_ON pin must be denied! */

        bool all_ok = (r1 == OS_ERR_PARAM) &&
                      (r2 == OS_ERR_PARAM) &&
                      (r3 == OS_ERR_PARAM) &&
                      (r4 == OS_ERR_PARAM) &&
                      (r5 == OS_OK || r5 == OS_ERR_OVERRUN) &&
                      (r6 == OS_ERR_PERM);
        OS_SafePrintf("[VILLAIN] syscall checks: %s (null=%ld ovf=%ld kram=%ld out=%d unalign=%d gpio23=%d)\r\n",
                      all_ok ? "PASS" : "FAIL",
                      (long)r1, (long)r2, (long)r3, (int)r4, (int)r5, (int)r6);
    } else if (shell_streq(args, "ipc_sp")) {
        /* Negative test: pass stack pointers strictly BELOW current SP to blocking IPC syscalls.
         * Must be rejected by OS_Syscall_ValidateBlockingOut with OS_ERR_PARAM (no EXC_RETURN corruption). */
        os_handle_t q  = OS_QueueCreate(NULL, sizeof(uint32_t), 2U);
        os_handle_t ev = OS_EventCreate(NULL);
        uintptr_t cur_sp = 0U;
        __asm volatile ("mov %0, sp" : "=r" (cur_sp));
        os_status_t r_q  = OS_QueueRecv(q, (void *)(cur_sp - 48U), OS_NO_WAIT);
        os_status_t r_ev = OS_EventWaitRaw((os_event_wait_req_t *)(cur_sp - 64U));
        os_status_t dq   = OS_QueueDestroy(q);
        os_status_t dev  = OS_EventDestroy(ev);
        bool ok = (q > 0) && (ev > 0) &&
                  (r_q == OS_ERR_PARAM) && (r_ev == OS_ERR_PARAM) &&
                  (dq == OS_OK) && (dev == OS_OK);
        OS_SafePrintf("[VILLAIN] ipc_sp checks: %s (q_recv=%d ev_wait=%d)\r\n",
                      ok ? "PASS" : "FAIL", (int)r_q, (int)r_ev);
    } else {
        return SHELL_RC_USAGE;
    }
    return 0;
}
#else
SHELL_COMMAND(villain) {
    (void)sh;
    (void)args;
    OS_SafePrintf("[VILLAIN] unavailable on host build\r\n");
    return 0;
}
#endif
