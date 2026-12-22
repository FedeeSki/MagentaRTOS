#include "os_mpu.h"
#include "os_port.h"

#ifndef MAGENTA_HOST_TEST

#include "hardware/regs/addressmap.h"
#include "hardware/regs/m33.h"
#include "hardware/structs/mpu.h"
#include "hardware/structs/scb.h"
#include <stdio.h>

/* Physical Flash size (default 4 MB on Pico 2 W/WH) */
#ifndef PICO_FLASH_SIZE_BYTES
#define PICO_FLASH_SIZE_BYTES (4UL * 1024UL * 1024UL)
#endif

static void OS_MPU_Config_Region(uint8_t region, uint32_t base, uint32_t limit,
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
    for (uint32_t r = 0; r < OS_MPU_NUM_REGIONS; r++) {
        mpu_hw->rnr  = r;
        mpu_hw->rlar = 0U;
        mpu_hw->rbar = 0U;
    }

    /* 3. MAIR0: Attr 0 = Normal WB-RWA (0xFF), Attr 1 = Device-nGnRE (0x04) */
    mpu_hw->mair[0] = (0xFFUL << 0) | (0x04UL << 8);

    /* 4. Enable MemManage, BusFault, UsageFault */
    OS_Port_EnableFaultHandlers();

    /* 5. Region 0: Physical Flash XIP (4 MB on Pico 2 W/WH), RO + Exec */
    OS_MPU_Config_Region(REG_FLASH_XIP,
                         (uint32_t)XIP_BASE,
                         (uint32_t)(XIP_BASE + PICO_FLASH_SIZE_BYTES - 1UL),
                         MPU_RBAR_AP_PRO_URO | MPU_RBAR_XN_ALLOW,
                         MPU_RLAR_ATTR_0);

    /*
     * Note (NULL/ROM & MMIO isolation):
     * - 0x00000000 (Boot ROM / NULL page) is intentionally NOT mapped:
     *   (a) User tasks get MemManage on NULL dereference (safer than RO!).
     *   (b) Privileged TinyUSB (EP0 endpoint_control == NULL on RP2040/RP2350) uses the
     *       PRIVDEFENA background map where writes to Boot ROM are silently ignored.
     * - REG_UART and REG_SIO are intentionally NOT mapped: zero direct MMIO for User tasks.
     */

    /* 6. Enable MPU with PRIVDEFENA (Kernel Stealth: Privileged sees default map) */
    mpu_hw->ctrl = M33_MPU_CTRL_ENABLE_BITS |
                   M33_MPU_CTRL_PRIVDEFENA_BITS |
                   M33_MPU_CTRL_HFNMIENA_BITS;
    __asm volatile ("dsb\n\tisb\n" ::: "memory");

    printf("[MPU] PMSAv8 Active (Flash RO + Dynamic Stack; NULL, MMIO & Kernel RAM Locked)\n");
}

void OS_MPU_Switch(uintptr_t stack_base, uint32_t stack_size_bytes) {
    uint32_t base  = (uint32_t)stack_base;
    uint32_t limit = base + stack_size_bytes - 1UL;

    mpu_hw->rnr  = REG_STACK;
    mpu_hw->rlar = 0U; /* Disable first to prevent transient overlap */
    mpu_hw->rbar = (base & MPU_RBAR_BASE_Msk) | MPU_RBAR_AP_PRW_URW | MPU_RBAR_XN_FORBID;
    mpu_hw->rlar = (limit & MPU_RLAR_LIMIT_Msk) | MPU_RLAR_ATTR_0 | MPU_RLAR_ENABLE;

    __asm volatile ("dsb\n\tisb\n" ::: "memory");
}

#else /* MAGENTA_HOST_TEST */

void OS_MPU_Init(void) {}
void OS_MPU_Switch(uintptr_t stack_base, uint32_t stack_size_bytes) {
    (void)stack_base;
    (void)stack_size_bytes;
}

#endif
