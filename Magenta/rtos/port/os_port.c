#include "os_kernel.h"
#include "os_port.h"
#include "os_time.h"
#include "os_syscall.h"

#include "pico/stdlib.h"
#include "pico/platform/sections.h"
#include "hardware/clocks.h"
#include "hardware/exception.h"
#include "hardware/watchdog.h"
#include <stdio.h>
#include <string.h>

/* Linker symbols verified from Pico SDK RP2350 linker script */
extern uint8_t __flash_binary_end;
extern uint8_t __bss_start__;
extern uint8_t __bss_end__;
extern uint8_t __StackBottom;
extern uint8_t __StackTop;

extern os_tcb_t *currentTCB;

/* Crash record preserved across watchdog reset (.uninitialized_data NOLOAD section) */
static os_fault_record_t __uninitialized_ram(g_boot_fault_record);

/* Boot-time snapshot of previous fault (consumed from .uninitialized_data) */
static os_fault_record_t g_last_fault_copy;
static bool g_has_last_fault = false;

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
        default:                     return "Unknown";
    }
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
    g_boot_fault_record.reserved[0] = 0U;
    g_boot_fault_record.reserved[1] = 0U;
    g_boot_fault_record.reserved[2] = 0U;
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
    __asm volatile ("dsb\n\tisb\n" ::: "memory");
    return initial_cpacr;
}

void OS_Port_EnableFaultHandlers(void) {
    scb_hw->shcsr |= M33_SHCSR_MEMFAULTENA_BITS |
                     M33_SHCSR_BUSFAULTENA_BITS |
                     M33_SHCSR_USGFAULTENA_BITS;
    __asm volatile ("dsb\n\tisb\n" ::: "memory");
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
    return (uintptr_t)&__flash_binary_end;
}
