#include "os_mpu.h"
#include "os_kernel.h"
#include "os_port.h"
#include <stddef.h>

#ifndef MAGENTA_HOST_TEST
#include "hardware/regs/addressmap.h"
#include "hardware/regs/m33.h"
#include "hardware/structs/mpu.h"
#include "hardware/structs/scb.h"
#include <stdio.h>
#endif

/*
 * RP2350 Non-Critical Peripheral MMIO Allowlist (verified against hardware/regs/addressmap.h).
 * Each entry grants at most a single 4 KB peripheral register block.
 * Explicitly EXCLUDES: TIMER0 (RTOS timebase), RESETS, WATCHDOG, DMA, ACCESSCTRL, OTP,
 * SIO, PPB/SCB/MPU/NVIC, IO_BANK0/PADS_BANK0 (protects CYW43 SPI/IRQ pins), SHA256, TRNG.
 */
#define OS_MMIO_WIN_SIZE 4096UL

static const uint32_t g_mmio_allowlist[] = {
    0x40070000UL, /* UART0_BASE  */
    0x40078000UL, /* UART1_BASE  */
    0x40080000UL, /* SPI0_BASE   */
    0x40088000UL, /* SPI1_BASE   */
    0x40090000UL, /* I2C0_BASE   */
    0x40098000UL, /* I2C1_BASE   */
    0x400A0000UL, /* ADC_BASE    */
    0x400A8000UL, /* PWM_BASE    */
    0x400B8000UL, /* TIMER1_BASE */
};

#ifndef MAGENTA_HOST_TEST
_Static_assert(UART0_BASE  == 0x40070000UL, "UART0_BASE mismatch");
_Static_assert(UART1_BASE  == 0x40078000UL, "UART1_BASE mismatch");
_Static_assert(SPI0_BASE   == 0x40080000UL, "SPI0_BASE mismatch");
_Static_assert(SPI1_BASE   == 0x40088000UL, "SPI1_BASE mismatch");
_Static_assert(I2C0_BASE   == 0x40090000UL, "I2C0_BASE mismatch");
_Static_assert(I2C1_BASE   == 0x40098000UL, "I2C1_BASE mismatch");
_Static_assert(ADC_BASE    == 0x400A0000UL, "ADC_BASE mismatch");
_Static_assert(PWM_BASE    == 0x400A8000UL, "PWM_BASE mismatch");
_Static_assert(TIMER1_BASE == 0x400B8000UL, "TIMER1_BASE mismatch");
#endif

static bool ranges_overlap(uintptr_t a_lo, uintptr_t a_hi, uintptr_t b_lo, uintptr_t b_hi) {
    return (a_lo < b_hi) && (b_lo < a_hi);
}

static bool mmio_is_allowlisted(uintptr_t base, uint32_t size) {
    uintptr_t end = base + (uintptr_t)size;
    if (end <= base) {
        return false;
    }
    for (size_t i = 0U; i < (sizeof(g_mmio_allowlist) / sizeof(g_mmio_allowlist[0])); i++) {
        uintptr_t w_lo = (uintptr_t)g_mmio_allowlist[i];
        uintptr_t w_hi = w_lo + OS_MMIO_WIN_SIZE;
        if (base >= w_lo && end <= w_hi) {
            return true;
        }
    }
    return false;
}

os_status_t OS_MPU_AddTaskRegion(os_tcb_t *tcb, uintptr_t base, uint32_t size,
                                 uint8_t attr, bool allow_shared) {
    if (tcb == NULL || tcb == OS_Kernel_GetIdleTCB()) {
        return OS_ERR_PARAM;
    }
    if (OS_Kernel_IsStarted()) {
        return OS_ERR_PERM;
    }
    if (size == 0U || (base & 31U) != 0U || (size & 31U) != 0U) {
        return OS_ERR_PARAM;
    }
    uintptr_t end = base + (uintptr_t)size;
    if (end <= base) {
        return OS_ERR_PARAM;
    }

    if (attr == OS_MPU_ATTR_USER_RW_DATA || attr == OS_MPU_ATTR_USER_RO_DATA) {
        /* RAM data domains MUST live strictly inside .magenta_user_domains */
        uintptr_t dom_lo = OS_Port_UserDomainsStart();
        uintptr_t dom_hi = OS_Port_UserDomainsEnd();
        if (dom_hi <= dom_lo || base < dom_lo || end > dom_hi) {
            return OS_ERR_PERM;
        }
        if (attr == OS_MPU_ATTR_USER_RW_DATA && !allow_shared &&
            size > OS_MPU_MAX_USER_DOMAIN_BYTES) {
            return OS_ERR_PARAM;
        }
    } else if (attr == OS_MPU_ATTR_USER_DEVICE_MMIO) {
        if (!mmio_is_allowlisted(base, size)) {
            return OS_ERR_PERM;
        }
    } else {
        return OS_ERR_PARAM;
    }

    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();

    /* Verify tcb is registered and has a free slot in regions 2..5 */
    bool found_tcb = false;
    for (const os_tcb_t *it = OS_Kernel_GetTaskListHead(); it != NULL; it = it->all_next) {
        if (it == tcb) {
            found_tcb = true;
            break;
        }
    }
    if (!found_tcb) {
        OS_EXIT_CRITICAL();
        return OS_ERR_NOT_FOUND;
    }
    if (tcb->mpu_region_count >= OS_MPU_MAX_TASK_REGIONS) {
        OS_EXIT_CRITICAL();
        return OS_ERR_NO_MEM;
    }

    /* Check against own stack and own existing MPU regions (PMSAv8 forbids overlapping regions) */
    uintptr_t own_stk_lo = (uintptr_t)tcb->stack_base;
    uintptr_t own_stk_hi = own_stk_lo + (uintptr_t)tcb->stack_size_bytes;
    if (ranges_overlap(base, end, own_stk_lo, own_stk_hi)) {
        OS_EXIT_CRITICAL();
        return OS_ERR_PERM;
    }
    for (uint32_t i = 0U; i < tcb->mpu_region_count; i++) {
        const os_mpu_region_t *r = &tcb->mpu_regions[i];
        if ((r->flags & OS_MPU_REG_FLAG_VALID) == 0U) continue;
        if (ranges_overlap(base, end, r->base, r->base + (uintptr_t)r->size)) {
            OS_EXIT_CRITICAL();
            return OS_ERR_PERM;
        }
    }

    /* Check cross-task overlap against all other tasks' stacks and domains */
    for (const os_tcb_t *it = OS_Kernel_GetTaskListHead(); it != NULL; it = it->all_next) {
        if (it == tcb) continue;

        uintptr_t stk_lo = (uintptr_t)it->stack_base;
        uintptr_t stk_hi = stk_lo + (uintptr_t)it->stack_size_bytes;
        if (ranges_overlap(base, end, stk_lo, stk_hi)) {
            OS_EXIT_CRITICAL();
            return OS_ERR_PERM;
        }

        for (uint32_t i = 0U; i < it->mpu_region_count; i++) {
            const os_mpu_region_t *r = &it->mpu_regions[i];
            if ((r->flags & OS_MPU_REG_FLAG_VALID) == 0U) continue;
            if (ranges_overlap(base, end, r->base, r->base + (uintptr_t)r->size)) {
                bool other_shared = (r->flags & OS_MPU_REG_FLAG_SHARED) != 0U;
                if (!allow_shared || !other_shared) {
                    OS_EXIT_CRITICAL();
                    return OS_ERR_PERM;
                }
            }
        }
    }

    os_mpu_region_t *slot = &tcb->mpu_regions[tcb->mpu_region_count++];
    slot->base        = base;
    slot->size        = size;
    slot->attr        = attr;
    slot->flags       = (uint8_t)(OS_MPU_REG_FLAG_VALID | (allow_shared ? OS_MPU_REG_FLAG_SHARED : 0U));
    slot->reserved[0] = 0U;
    slot->reserved[1] = 0U;

    OS_EXIT_CRITICAL();
    return OS_OK;
}

#ifndef MAGENTA_HOST_TEST

static void mpu_program_region(uint8_t region, uint32_t base, uint32_t limit,
                               uint32_t rbar_attr, uint32_t rlar_attr) {
    mpu_hw->rnr  = region;
    mpu_hw->rlar = 0U; /* Disable first to prevent transient overlap */
    mpu_hw->rbar = (base & MPU_RBAR_BASE_Msk) | rbar_attr;
    mpu_hw->rlar = (limit & MPU_RLAR_LIMIT_Msk) | rlar_attr | MPU_RLAR_ENABLE;
}

void OS_MPU_Init(void) {
    /* 1. Disable MPU before reconfiguring */
    mpu_hw->ctrl = 0U;
    __asm volatile ("dsb\n\tisb\n" ::: "memory");

    /* 2. Clear all 8 regions so no stale window can overlap */
    for (uint32_t r = 0U; r < OS_MPU_NUM_REGIONS; r++) {
        mpu_hw->rnr  = r;
        mpu_hw->rlar = 0U;
        mpu_hw->rbar = 0U;
    }

    /* 3. MAIR0: Attr 0 = Normal WB-RWA (0xFF), Attr 1 = Device-nGnRE (0x04) */
    mpu_hw->mair[0] = (0xFFUL << 0) | (0x04UL << 8);

    /* 4. Enable MemManage, BusFault, UsageFault, SecureFault, DebugMonitor */
    OS_Port_EnableFaultHandlers();

    /* 5. Region 0: User Flash XIP [XIP_BASE, __magenta_user_flash_end__), RO + Exec.
     *    Strictly excludes .magenta_kernel_secrets placed past __magenta_user_flash_end__. */
    uint32_t fl_start = (uint32_t)OS_Port_FlashStart();
    uint32_t fl_end   = (uint32_t)OS_Port_FlashEnd();
    uint32_t fl_limit = (fl_end > fl_start) ? (fl_end - 1UL) : (fl_start + 31UL);
    mpu_program_region(REG_FLASH_XIP,
                       fl_start,
                       fl_limit,
                       MPU_RBAR_AP_PRO_URO | MPU_RBAR_XN_ALLOW,
                       MPU_RLAR_ATTR_0);

    /* 6. Enable MPU with PRIVDEFENA (Privileged sees default map, incl. .magenta_kernel_secrets) */
    mpu_hw->ctrl = M33_MPU_CTRL_ENABLE_BITS |
                   M33_MPU_CTRL_PRIVDEFENA_BITS |
                   M33_MPU_CTRL_HFNMIENA_BITS;
    __asm volatile ("dsb\n\tisb\n" ::: "memory");

    printf("[MPU] PMSAv8 Active (User Flash 0x%08lX..0x%08lX, Dynamic Stack + REG 2..5 Domains)\n",
           (unsigned long)fl_start, (unsigned long)fl_end);
}

void OS_MPU_Switch(const os_tcb_t *tcb) {
    /* Zero-first invariant: disable REG 1..5 BEFORE programming any new window to avoid
     * any transient PMSAv8 overlap between outgoing and incoming task regions. */
    for (uint32_t r = REG_STACK; r <= REG_TASK_LAST; r++) {
        mpu_hw->rnr  = r;
        mpu_hw->rlar = 0U;
    }

    if (tcb == NULL) {
        __asm volatile ("dsb\n\tisb\n" ::: "memory");
        return;
    }

    /* Region 1: Active task stack (RW, XN, Normal) */
    uint32_t stk_base  = (uint32_t)(uintptr_t)tcb->stack_base;
    uint32_t stk_limit = stk_base + tcb->stack_size_bytes - 1UL;
    mpu_hw->rnr  = REG_STACK;
    mpu_hw->rbar = (stk_base & MPU_RBAR_BASE_Msk) | MPU_RBAR_AP_PRW_URW | MPU_RBAR_XN_FORBID;
    mpu_hw->rlar = (stk_limit & MPU_RLAR_LIMIT_Msk) | MPU_RLAR_ATTR_0 | MPU_RLAR_ENABLE;

    /* Regions 2..5: Per-task isolated data / RO / MMIO domains */
    uint32_t count = tcb->mpu_region_count;
    if (count > OS_MPU_MAX_TASK_REGIONS) {
        count = OS_MPU_MAX_TASK_REGIONS;
    }
    for (uint32_t i = 0U; i < count; i++) {
        const os_mpu_region_t *reg = &tcb->mpu_regions[i];
        if ((reg->flags & OS_MPU_REG_FLAG_VALID) == 0U || reg->size == 0U) {
            continue;
        }
        uint32_t rbar_attr = 0U;
        uint32_t rlar_attr = MPU_RLAR_ATTR_0;
        if (reg->attr == OS_MPU_ATTR_USER_RW_DATA) {
            rbar_attr = MPU_RBAR_AP_PRW_URW | MPU_RBAR_XN_FORBID;
            rlar_attr = MPU_RLAR_ATTR_0;
        } else if (reg->attr == OS_MPU_ATTR_USER_RO_DATA) {
            rbar_attr = MPU_RBAR_AP_PRO_URO | MPU_RBAR_XN_FORBID;
            rlar_attr = MPU_RLAR_ATTR_0;
        } else if (reg->attr == OS_MPU_ATTR_USER_DEVICE_MMIO) {
            rbar_attr = MPU_RBAR_AP_PRW_URW | MPU_RBAR_XN_FORBID;
            rlar_attr = MPU_RLAR_ATTR_1;
        } else {
            continue;
        }
        uint32_t base  = (uint32_t)reg->base;
        uint32_t limit = base + reg->size - 1UL;
        mpu_hw->rnr  = (uint32_t)(REG_TASK_FIRST + i);
        mpu_hw->rbar = (base & MPU_RBAR_BASE_Msk) | rbar_attr;
        mpu_hw->rlar = (limit & MPU_RLAR_LIMIT_Msk) | rlar_attr | MPU_RLAR_ENABLE;
    }

    __asm volatile ("dsb\n\tisb\n" ::: "memory");
}

#else /* MAGENTA_HOST_TEST */

void OS_MPU_Init(void) {}
void OS_MPU_Switch(const os_tcb_t *tcb) {
    (void)tcb;
}

#endif
