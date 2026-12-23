#ifndef OS_MPU_H
#define OS_MPU_H

#include "os_types.h"

/* MPU Region IDs (PMSAv8 8-region layout on RP2350 Cortex-M33):
 *   REG 0: Flash XIP User RO+Exec [XIP_BASE, __magenta_user_flash_end__) (excludes .magenta_kernel_secrets)
 *   REG 1: Dynamic active task stack [stack_base, stack_base + stack_size)
 *   REG 2..5: Per-task isolated domains (USER_RW_DATA / USER_RO_DATA / USER_DEVICE_MMIO)
 *   REG 6..7: Reserved (always disabled)
 */
#define REG_FLASH_XIP       0U
#define REG_STACK           1U
#define REG_TASK_FIRST      2U
#define REG_TASK_LAST       (REG_TASK_FIRST + OS_MPU_MAX_TASK_REGIONS - 1U) /* 5 */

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

void        OS_MPU_Init(void);
void        OS_MPU_Switch(const os_tcb_t *tcb);
os_status_t OS_MPU_AddTaskRegion(os_tcb_t *tcb, uintptr_t base, uint32_t size,
                                 uint8_t attr, bool allow_shared);

#endif /* OS_MPU_H */
