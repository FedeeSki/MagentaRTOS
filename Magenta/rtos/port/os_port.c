#include "os_kernel.h"
#include "os_port.h"
#include "os_time.h"
#include "os_syscall.h"

#include "pico/stdlib.h"
#include "pico/platform/sections.h"
#include "hardware/clocks.h"
#include "hardware/exception.h"
#include "hardware/watchdog.h"
#include "hardware/structs/m33.h"
#include <stdio.h>
#include <string.h>

/* Linker symbols verified from Pico SDK RP2350 linker script + Magenta linker overrides */
extern uint8_t __magenta_user_flash_end__;
extern uint8_t __magenta_user_domains_start__;
extern uint8_t __magenta_user_domains_end__;
extern uint8_t __flash_binary_end;
extern uint8_t __bss_start__;
extern uint8_t __bss_end__;
extern uint8_t __StackBottom;
extern uint8_t __StackTop;

extern os_tcb_t *currentTCB;

/* Selective FPU register scrubbing state (shared with os_port_asm.s isr_pendsv) */
os_tcb_t       *g_fpu_last_owner  = NULL;
uint32_t        g_fpu_scrub_count = 0U;
const uint32_t  g_fpu_zeros[16] __attribute__((aligned(8))) = {0U};
#ifdef OS_DISABLE_FPU_SCRUB_FOR_TEST
const uint32_t  g_fpu_scrub_enabled = 0U;
#else
const uint32_t  g_fpu_scrub_enabled = 1U;
#endif

/* Crash record preserved across watchdog reset (.uninitialized_data NOLOAD section) */
static os_fault_record_t __uninitialized_ram(g_boot_fault_record);

/* Boot-time snapshot of previous fault (consumed from .uninitialized_data) */
static os_fault_record_t g_last_fault_copy;
static bool g_has_last_fault = false;

/* Live Fault Ring for contained User-Mode faults (newest indexed at 0 via OS_Port_GetFaultRing) */
static os_fault_record_t g_fault_ring[OS_FAULT_RING_SIZE];
static uint32_t          g_fault_ring_head  = 0U; /* Next write slot */
static uint32_t          g_fault_ring_count = 0U; /* Valid entries <= OS_FAULT_RING_SIZE */

/* Idempotent containment reentry guard (max 1 entry before OS_Scheduler resets to 0) */
static volatile uint32_t g_contain_reentry_count = 0U;

/*
 * Safe SRAM scratch frame & skip-save flag for ARMv8-M fault containment exit.
 * Setting PSP = 0 before BX LR causes MMFSR.MUNSTKERR on Cortex-M33 if hardware performs
 * exception-return unstacking instead of tail-chain skip-unstack. Pointing PSP to this
 * valid 8-word frame (read via Privileged PRIVDEFENA) guarantees zero MUNSTKERR/STKOF,
 * while g_pendsv_skip_save tells isr_pendsv to skip saving the dead task's context.
 */
volatile uint32_t g_pendsv_skip_save = 0U;
uint32_t g_fault_dummy_frame[16] __attribute__((aligned(8)));

static void fault_park_stub(void) {
    while (1) {
        __asm volatile ("wfi");
    }
}

void OS_Port_ResetContainGuard(void) {
    g_contain_reentry_count = 0U;
}

static uint32_t fault_record_checksum(const os_fault_record_t *rec) {
    const uint8_t *p = (const uint8_t *)rec;
    uint32_t h = 2166136261UL; /* FNV-1a */
    /* Skip magic (0..3) and checksum (4..7) */
    for (size_t i = 8; i < sizeof(os_fault_record_t); i++) {
        h ^= p[i];
        h *= 16777619UL;
    }
    return h;
}

static const char *fault_type_str(uint32_t ft) {
    switch (ft) {
        case OS_FAULT_HARDFAULT:     return "HardFault";
        case OS_FAULT_MEMMANAGE:     return "MemManage";
        case OS_FAULT_BUSFAULT:      return "BusFault";
        case OS_FAULT_USAGEFAULT:    return "UsageFault";
        case OS_FAULT_STACK_CORRUPT: return "StackCorrupt";
        case OS_FAULT_DEBUGMON:      return "DebugMon";
        case OS_FAULT_SECUREFAULT:   return "SecureFault";
        default:                     return "Unknown";
    }
}

/*
 * Attempt live User-Mode Fault Containment (called from containable fault trampolines
 * and svcall/pendsv corrupt-PSP guards BEFORE pivoting to emergency watchdog reboot).
 *
 * Returns:
 *   1U -> Fault safely contained: caller sets PSP=0 and tail-chains into PendSV (NO reboot!).
 *   0U -> Kernel/Privileged/Imprecise/Re-entrant fault: caller escalates to OS_Fault_Handler (reboot).
 */
uint32_t OS_Fault_TryContainUserFault(uint32_t fault_type, uint32_t frame_ptr, uint32_t exc_return) {
    uint32_t t0_us = OS_Port_GetTimeUs32();

    /* Strict containment eligibility checks (fail-closed -> Kernel reboot) */
    if (g_contain_reentry_count >= 1U) {
        return 0U;
    }
    if (!OS_Kernel_IsStarted()) {
        return 0U;
    }
    if (fault_type == OS_FAULT_HARDFAULT) {
        return 0U;
    }
    /* Bits [3:2] of EXC_RETURN must be 0b11 (return to Thread Mode using PSP) */
    if ((exc_return & 0x0CUL) != 0x0CUL) {
        return 0U;
    }

    /* Synchronize any pending async bus writes before checking IMPRECISERR and clearing faults */
    __asm volatile ("dsb\n\tisb\n" ::: "memory");
    uint32_t cfsr  = scb_hw->cfsr;
    uint32_t hfsr  = scb_hw->hfsr;
    uint32_t mmfar = scb_hw->mmfar;
    uint32_t bfar  = scb_hw->bfar;

    /* Imprecise BusFault (IMPRECISERR) cannot be safely attributed -> escalate to reboot */
    if ((cfsr & M33_CFSR_BFSR_IMPRECISERR_BITS) != 0U) {
        return 0U;
    }

    /* Validate currentTCB is a live, Unprivileged, non-Idle task inside SRAM */
    os_tcb_t *tcb = currentTCB;
    uintptr_t tcb_addr = (uintptr_t)tcb;
    uintptr_t sram_lo  = (uintptr_t)SRAM_BASE;
    uintptr_t sram_hi  = (uintptr_t)SRAM_END;
    if (tcb == NULL ||
        (tcb_addr & 3U) != 0U ||
        tcb_addr < sram_lo ||
        tcb_addr > (sram_hi - sizeof(os_tcb_t))) {
        return 0U;
    }
    if (tcb == OS_Kernel_GetIdleTCB() ||
        (tcb->flags & OS_TASK_FLAG_PRIVILEGED) != 0U) {
        return 0U;
    }

    /* Re-check CFSR after DSB before touching SHCSR (in case IMPRECISERR surfaced late) */
    __asm volatile ("dsb\n\tisb\n" ::: "memory");
    uint32_t cfsr_post = scb_hw->cfsr;
    if ((cfsr_post & M33_CFSR_BFSR_IMPRECISERR_BITS) != 0U) {
        return 0U;
    }
    cfsr |= cfsr_post;

    /* Guaranteed Unprivileged User-Mode fault -> engage containment */
    g_contain_reentry_count++;

    /* 1. Clear sticky hardware fault status registers (W1C), secondary pended faults, & lazy FPU */
    if (cfsr != 0U) {
        scb_hw->cfsr = cfsr;
    }
    uint32_t dfsr = m33_hw->dfsr;
    if (dfsr != 0U) {
        m33_hw->dfsr = dfsr;
    }
    uint32_t sfsr = m33_hw->sfsr;
    if (sfsr != 0U) {
        m33_hw->sfsr = sfsr;
    }
    /* Clear SVCall + secondary User-originated pended faults (never clear HARDFAULTPENDED)
     * so no coincident derived fault (e.g. MemManage + STKOF) preempts PendSV tail-chaining. */
    scb_hw->shcsr  &= ~(M33_SHCSR_SVCALLPENDED_BITS      |
                        M33_SHCSR_MEMFAULTPENDED_BITS    |
                        M33_SHCSR_BUSFAULTPENDED_BITS    |
                        M33_SHCSR_USGFAULTPENDED_BITS    |
                        M33_SHCSR_SECUREFAULTPENDED_BITS);
    m33_hw->fpccr  &= ~M33_FPCCR_LSPACT_BITS;
    g_fpu_last_owner = OS_FPU_OWNER_DIRTY;
    __asm volatile ("dsb\n\tisb\n" ::: "memory");

    /* 2. Build diagnostic fault record before task stack is reset */
    os_fault_record_t rec;
    memset(&rec, 0, sizeof(rec));
    rec.magic      = OS_FAULT_RECORD_MAGIC;
    rec.fault_type = fault_type;
    rec.cfsr       = cfsr;
    rec.hfsr       = hfsr;
    rec.mmfar      = mmfar;
    rec.bfar       = bfar;
    rec.exc_return = exc_return;
    rec.frame_ptr  = frame_ptr;
    rec.task_id    = tcb->task_id;
    rec.contained  = 1U;
    for (size_t i = 0U; i < OS_TASK_NAME_MAX - 1U; i++) {
        char c = tcb->name[i];
        rec.task_name[i] = c;
        if (c == '\0') break;
    }
    rec.task_name[OS_TASK_NAME_MAX - 1U] = '\0';

    const uint32_t bad_stack_bits = (1UL << 4)  /* MMFSR.MSTKERR */
                                  | (1UL << 12) /* BFSR.STKERR   */
                                  | (1UL << 20);/* UFSR.STKOF    */
    if ((fault_type != OS_FAULT_STACK_CORRUPT) &&
        ((cfsr & bad_stack_bits) == 0U) &&
        ((frame_ptr & 3U) == 0U)) {
        uintptr_t lo = (uintptr_t)tcb->stack_base;
        uintptr_t hi = lo + (uintptr_t)tcb->stack_size_bytes;
        if (hi > lo && frame_ptr >= lo && frame_ptr <= hi && ((hi - frame_ptr) >= 32U)) {
            const volatile uint32_t *frame = (const volatile uint32_t *)(uintptr_t)frame_ptr;
            rec.lr          = frame[5];
            rec.pc          = frame[6];
            rec.psr         = frame[7];
            rec.frame_valid = 1U;
        }
    }

    /* 3. Release mutexes (OS_ERR_OWNER_DEAD), reclaim IPC, abort SSH if needed, restart or quarantine */
    bool restarted = OS_Kernel_HandleUserFault(tcb);
    rec.restarted  = restarted ? 1U : 0U;
    rec.contain_us = (uint32_t)(OS_Port_GetTimeUs32() - t0_us);
    rec.checksum   = fault_record_checksum(&rec);

    /* 4. Record in live circular Fault Ring */
    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();
    g_fault_ring[g_fault_ring_head] = rec;
    g_fault_ring_head = (g_fault_ring_head + 1U) % OS_FAULT_RING_SIZE;
    if (g_fault_ring_count < OS_FAULT_RING_SIZE) {
        g_fault_ring_count++;
    }
    OS_EXIT_CRITICAL();

    /* 5. Non-blocking diagnostic log */
    OS_LogPrintfNonBlocking(
        "[FAULT-CONTAINED] %s Task=%s(id=%lu) CFSR=0x%08lX PC=0x%08lX -> %s (%lu us)\r\n",
        fault_type_str(fault_type),
        rec.task_name[0] ? rec.task_name : "?",
        (unsigned long)rec.task_id,
        (unsigned long)cfsr,
        (unsigned long)rec.pc,
        restarted ? "RESTARTED" : "QUARANTINED",
        (unsigned long)rec.contain_us);

    /* 6. Prepare safe dummy PSP frame & trigger PendSV (skip if already inside PendSV IPSR=14) */
    uint32_t ipsr;
    __asm volatile ("mrs %0, ipsr" : "=r" (ipsr));
    if (ipsr != 14U) {
        /* Valid basic 8-word exception frame at &g_fault_dummy_frame[8] (words 8..15) */
        for (uint32_t i = 0U; i < 8U; i++) {
            g_fault_dummy_frame[8U + i] = 0U;
        }
        g_fault_dummy_frame[8U + 5U] = (uint32_t)(uintptr_t)fault_park_stub; /* LR   */
        g_fault_dummy_frame[8U + 6U] = (uint32_t)(uintptr_t)fault_park_stub; /* PC   */
        g_fault_dummy_frame[8U + 7U] = 0x01000000UL;                         /* xPSR */
        g_pendsv_skip_save = 1U;
        OS_TRIGGER_PENDSV();
    }
    return 1U;
}

bool OS_Port_GetFaultRing(uint32_t index, os_fault_record_t *out_record) {
    if (out_record == NULL) {
        return false;
    }
    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();
    if (index >= g_fault_ring_count) {
        OS_EXIT_CRITICAL();
        return false;
    }
    /* index 0 = most recent contained fault */
    uint32_t slot = (g_fault_ring_head + OS_FAULT_RING_SIZE - 1U - index) % OS_FAULT_RING_SIZE;
    *out_record = g_fault_ring[slot];
    OS_EXIT_CRITICAL();
    return true;
}

/*
 * Common Fault Handler (invoked on dedicated emergency fault stack by os_port_asm.s).
 * Strict anti-lockup order:
 *   1. Arm watchdog_reboot(0, 0, 50) FIRST so no secondary fault can permanently lock up the board.
 *   2. Save CFSR, HFSR, MMFAR, BFAR, exc_return, frame_ptr and task identity.
 *   3. Dereference frame_ptr ONLY if no stacking/overflow fault occurred AND frame_ptr lies
 *      within the valid stack bounds (otherwise frame_valid = 0).
 *   4. Compute checksum and commit magic with DMB, then wait for watchdog reset.
 */
void OS_Fault_Handler(uint32_t fault_type, uint32_t frame_ptr, uint32_t exc_return) {
    /* 1. Arm watchdog immediately */
    watchdog_reboot(0, 0, 50);

    /* Read hardware fault status registers */
    uint32_t cfsr  = scb_hw->cfsr;
    uint32_t hfsr  = scb_hw->hfsr;
    uint32_t mmfar = scb_hw->mmfar;
    uint32_t bfar  = scb_hw->bfar;

    /* 2. Populate crash record */
    g_boot_fault_record.magic       = 0U;
    g_boot_fault_record.fault_type  = fault_type;
    g_boot_fault_record.cfsr        = cfsr;
    g_boot_fault_record.hfsr        = hfsr;
    g_boot_fault_record.mmfar       = mmfar;
    g_boot_fault_record.bfar        = bfar;
    g_boot_fault_record.exc_return  = exc_return;
    g_boot_fault_record.frame_ptr   = frame_ptr;
    g_boot_fault_record.pc          = 0U;
    g_boot_fault_record.lr          = 0U;
    g_boot_fault_record.psr         = 0U;
    g_boot_fault_record.task_id     = OS_TASK_ID_KERNEL;
    g_boot_fault_record.frame_valid = 0U;
    g_boot_fault_record.contained   = 0U;
    g_boot_fault_record.restarted   = 0U;
    g_boot_fault_record.reserved    = 0U;
    g_boot_fault_record.contain_us  = 0U;
    for (size_t i = 0; i < OS_TASK_NAME_MAX; i++) {
        g_boot_fault_record.task_name[i] = '\0';
    }

    /* Validate currentTCB pointer is within SRAM before dereferencing */
    os_tcb_t *tcb = currentTCB;
    uintptr_t tcb_addr = (uintptr_t)tcb;
    uintptr_t sram_lo = (uintptr_t)SRAM_BASE;
    uintptr_t sram_hi = (uintptr_t)SRAM_END;
    bool tcb_valid = (tcb != NULL) &&
                     ((tcb_addr & 3U) == 0U) &&
                     (tcb_addr >= sram_lo) &&
                     (tcb_addr <= sram_hi - sizeof(os_tcb_t));

    if (tcb_valid) {
        g_boot_fault_record.task_id = tcb->task_id;
        for (size_t i = 0; i < OS_TASK_NAME_MAX - 1U; i++) {
            char c = tcb->name[i];
            g_boot_fault_record.task_name[i] = c;
            if (c == '\0') break;
        }
        g_boot_fault_record.task_name[OS_TASK_NAME_MAX - 1U] = '\0';
    }

    /* 3. Read stacked PC/LR/xPSR ONLY if stacking succeeded and frame_ptr is inside valid stack */
    const uint32_t bad_stack_bits = (1UL << 4)  /* MMFSR.MSTKERR */
                                  | (1UL << 12) /* BFSR.STKERR   */
                                  | (1UL << 20);/* UFSR.STKOF    */

    if ((fault_type != OS_FAULT_STACK_CORRUPT) &&
        ((cfsr & bad_stack_bits) == 0U) &&
        ((frame_ptr & 3U) == 0U)) {
        uintptr_t lo = 0U;
        uintptr_t hi = 0U;
        if ((exc_return & 4U) != 0U) {
            if (tcb_valid) {
                lo = (uintptr_t)tcb->stack_base;
                hi = lo + tcb->stack_size_bytes;
            }
        } else {
            lo = (uintptr_t)&__StackBottom;
            hi = (uintptr_t)&__StackTop;
        }

        if ((hi > lo) &&
            (frame_ptr >= lo) &&
            (frame_ptr <= hi) &&
            ((hi - frame_ptr) >= 32U)) {
            const volatile uint32_t *frame = (const volatile uint32_t *)(uintptr_t)frame_ptr;
            g_boot_fault_record.lr          = frame[5];
            g_boot_fault_record.pc          = frame[6];
            g_boot_fault_record.psr         = frame[7];
            g_boot_fault_record.frame_valid = 1U;
        }
    }

    /* 4. Finalize checksum & commit magic atomically */
    g_boot_fault_record.checksum = fault_record_checksum(&g_boot_fault_record);
    __asm volatile ("dmb" ::: "memory");
    g_boot_fault_record.magic = OS_FAULT_RECORD_MAGIC;
    __asm volatile ("dsb" ::: "memory");

    while (1) {
        __asm volatile ("wfi");
    }
}

void OS_Port_FaultRecordBootCheck(void) {
    g_has_last_fault = false;
    memset(&g_last_fault_copy, 0, sizeof(g_last_fault_copy));

    if (g_boot_fault_record.magic == OS_FAULT_RECORD_MAGIC) {
        uint32_t expected = fault_record_checksum(&g_boot_fault_record);
        /* Always invalidate .uninitialized_data magic immediately so next normal reboot is clean */
        g_boot_fault_record.magic = 0U;
        __asm volatile ("dmb" ::: "memory");

        if (expected == g_boot_fault_record.checksum) {
            memcpy(&g_last_fault_copy, &g_boot_fault_record, sizeof(g_last_fault_copy));
            g_last_fault_copy.magic = OS_FAULT_RECORD_MAGIC;
            g_has_last_fault = true;

            printf("[FAULT-PREV] Type=%s Task=%s(id=%lu) CFSR=0x%08lX HFSR=0x%08lX MMFAR=0x%08lX BFAR=0x%08lX frame_valid=%u",
                   fault_type_str(g_last_fault_copy.fault_type),
                   g_last_fault_copy.task_name[0] ? g_last_fault_copy.task_name : "?",
                   (unsigned long)g_last_fault_copy.task_id,
                   (unsigned long)g_last_fault_copy.cfsr,
                   (unsigned long)g_last_fault_copy.hfsr,
                   (unsigned long)g_last_fault_copy.mmfar,
                   (unsigned long)g_last_fault_copy.bfar,
                   (unsigned)g_last_fault_copy.frame_valid);
            if (g_last_fault_copy.frame_valid) {
                printf(" PC=0x%08lX LR=0x%08lX",
                       (unsigned long)g_last_fault_copy.pc,
                       (unsigned long)g_last_fault_copy.lr);
            }
            printf("\n");
        }
    }
}

bool OS_Port_GetLastFault(os_fault_record_t *out_record) {
    if (!g_has_last_fault || out_record == NULL) {
        return false;
    }
    memcpy(out_record, &g_last_fault_copy, sizeof(os_fault_record_t));
    return true;
}

/* Constants for initial Cortex-M33 stack frame */
#define INITIAL_XPSR 0x01000000UL
#define INITIAL_LR   0xFFFFFFFDUL /* Thread Mode, PSP, Basic (non-FP) frame */

/* Initialize task stack with synthetic context; R0 receives arg and LR points to OS_TaskExit */
os_stack_t *OS_Port_StackInit(void (*task_func)(void), uintptr_t arg, os_stack_t *stack_top) {
    stack_top = (os_stack_t *)(((uintptr_t)stack_top) & ~(uintptr_t)0x7U);

    /* Hardware Stack Frame (8 words = 32 bytes) */
    stack_top--; *stack_top = INITIAL_XPSR;
    stack_top--; *stack_top = (os_stack_t)(uintptr_t)task_func;
    stack_top--; *stack_top = (os_stack_t)(uintptr_t)OS_TaskExit; /* LR: clean exit */
    stack_top--; *stack_top = 0x12121212UL; /* R12 */
    stack_top--; *stack_top = 0x03030303UL; /* R3  */
    stack_top--; *stack_top = 0x02020202UL; /* R2  */
    stack_top--; *stack_top = 0x01010101UL; /* R1  */
    stack_top--; *stack_top = (os_stack_t)arg; /* R0: optional task argument */

    /* Software Stack Frame (10 words = 40 bytes, keeps 8-byte AAPCS alignment) */
    stack_top--; *stack_top = INITIAL_LR;   /* EXC_RETURN */
    stack_top--; *stack_top = 0x00000000UL; /* R12 pad    */
    stack_top--; *stack_top = 0x11111111UL; /* R11 */
    stack_top--; *stack_top = 0x10101010UL; /* R10 */
    stack_top--; *stack_top = 0x09090909UL; /* R9  */
    stack_top--; *stack_top = 0x08080808UL; /* R8  */
    stack_top--; *stack_top = 0x07070707UL; /* R7  */
    stack_top--; *stack_top = 0x06060606UL; /* R6  */
    stack_top--; *stack_top = 0x05050505UL; /* R5  */
    stack_top--; *stack_top = 0x04040404UL; /* R4  */

    return stack_top;
}

void OS_Port_InitTick(uint32_t tick_ms) {
    /* Strict NVIC hierarchy (multiples of 0x20, safe on 3-bit and 4-bit fields):
     *   SVCall  = 0xA0 (highest among RTOS exceptions)
     *   SysTick = 0xC0
     *   PendSV  = 0xE0 (strictly lowest)
     */
    exception_set_priority(SVCALL_EXCEPTION,  OS_PRIO_SVCALL);
    exception_set_priority(SYSTICK_EXCEPTION, OS_PRIO_SYSTICK);
    exception_set_priority(PENDSV_EXCEPTION,  OS_PRIO_PENDSV);

    uint32_t cpu_freq = clock_get_hz(clk_sys);
    uint32_t ticks = (cpu_freq / 1000U) * tick_ms;

    systick_hw->csr = 0U;          /* Disable during setup */
    systick_hw->rvr = ticks - 1U;  /* Reload value */
    systick_hw->cvr = 0U;          /* Clear current counter before enabling */
    systick_hw->csr = M33_SYST_CSR_CLKSOURCE_BITS |
                      M33_SYST_CSR_TICKINT_BITS   |
                      M33_SYST_CSR_ENABLE_BITS;
}

void isr_systick(void) {
    /* Strictly ISR-safe: NO printf, O(1) common case */
    if (OS_Time_Update()) {
        OS_TRIGGER_PENDSV();
    }
}

/*
 * Explicit CPACR configuration:
 *   CP10 / CP11 = 0b11 (Full Access: single-precision FPU for Kernel + User, Lazy Stacked)
 *   CP0         = 0b01 (Privileged Only: RP2350 GPIO coprocessor - closes MPU bypass!)
 *   CP4         = 0b01 (Privileged Only: RP2350 double coprocessor - not context-switched)
 *   CP7         = 0b01 (Privileged Only: RP2350 RCP - prevents User rcp_panic core stall)
 *   All others  = 0b00 (Access Denied)
 * Returns the raw CPACR value observed at entry for boot diagnostics.
 */
uint32_t OS_Port_ConfigureCoprocessors(void) {
    uint32_t initial_cpacr = scb_hw->cpacr;

    uint32_t new_cpacr = (3UL << M33_CPACR_CP11_LSB) |
                         (3UL << M33_CPACR_CP10_LSB) |
                         (1UL << M33_CPACR_CP7_LSB)  |
                         (1UL << M33_CPACR_CP4_LSB)  |
                         (1UL << M33_CPACR_CP0_LSB);

    scb_hw->cpacr = new_cpacr;
    /* Enable ARMv8-M FPCCR.CLRONRET (0x10000000) to clear caller-saved FP regs on exception return */
    m33_hw->fpccr |= M33_FPCCR_CLRONRET_BITS;
    __asm volatile ("dsb\n\tisb\n" ::: "memory");
    return initial_cpacr;
}

uint32_t OS_Port_GetFpuScrubCount(void) {
    return g_fpu_scrub_count;
}

void OS_Port_EnableFaultHandlers(void) {
    scb_hw->shcsr |= M33_SHCSR_MEMFAULTENA_BITS    |
                     M33_SHCSR_BUSFAULTENA_BITS    |
                     M33_SHCSR_USGFAULTENA_BITS    |
                     M33_SHCSR_SECUREFAULTENA_BITS;
    /* Enable DebugMonitor so User-Mode BKPT #0 routes to isr_debugmonitor when no debugger halts */
    m33_hw->demcr |= M33_DEMCR_MON_EN_BITS;
    __asm volatile ("dsb\n\tisb\n" ::: "memory");

    uint32_t demcr = m33_hw->demcr;
    printf("[FAULT] Handlers active (SHCSR=0x%08lX DEMCR=0x%08lX SDME=%u)\n",
           (unsigned long)scb_hw->shcsr,
           (unsigned long)demcr,
           (unsigned)((demcr & M33_DEMCR_SDME_BITS) != 0U));
}

void OS_Port_Reboot(void) {
    watchdog_reboot(0, 0, 20);
    while (1) {
        __asm volatile ("wfi");
    }
}

uintptr_t OS_Port_FlashStart(void) {
    return (uintptr_t)XIP_BASE;
}

uintptr_t OS_Port_FlashEnd(void) {
    /* Strictly stops before .magenta_kernel_secrets */
    return (uintptr_t)&__magenta_user_flash_end__;
}

uintptr_t OS_Port_UserDomainsStart(void) {
    return (uintptr_t)&__magenta_user_domains_start__;
}

uintptr_t OS_Port_UserDomainsEnd(void) {
    return (uintptr_t)&__magenta_user_domains_end__;
}
