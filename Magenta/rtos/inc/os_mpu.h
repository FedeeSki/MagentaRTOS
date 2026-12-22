#ifndef OS_MPU_H
#define OS_MPU_H

#include <stdint.h>

/* MPU Region IDs (Phase 1 hardened layout: zero MMIO & zero NULL/ROM regions exposed to User Mode) */
#define REG_FLASH_XIP       0U
#define REG_STACK           1U

#define OS_MPU_NUM_REGIONS  8U

/* MPU_RBAR bit fields (verified against rp2350/hardware_structs/mpu.h) */
#define MPU_RBAR_BASE_Msk   0xFFFFFFE0UL
#define MPU_RBAR_AP_PRW_UNO (0UL << 1) /* Priv: RW, User: None */
#define MPU_RBAR_AP_PRW_URW (1UL << 1) /* Priv: RW, User: RW   */
#define MPU_RBAR_AP_PRO_UNO (2UL << 1) /* Priv: RO, User: None */
#define MPU_RBAR_AP_PRO_URO (3UL << 1) /* Priv: RO, User: RO   */
#define MPU_RBAR_XN_ALLOW   (0UL << 0)
#define MPU_RBAR_XN_FORBID  (1UL << 0)

/* MPU_RLAR bit fields */
#define MPU_RLAR_LIMIT_Msk  0xFFFFFFE0UL
#define MPU_RLAR_ATTR_0     (0UL << 1) /* MAIR0 Attr0: Normal WB-RWA */
#define MPU_RLAR_ATTR_1     (1UL << 1) /* MAIR0 Attr1: Device-nGnRE  */
#define MPU_RLAR_ENABLE     (1UL << 0)

void OS_MPU_Init(void);
void OS_MPU_Switch(uintptr_t stack_base, uint32_t stack_size_bytes);

#endif /* OS_MPU_H */
