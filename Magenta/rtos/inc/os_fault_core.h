#ifndef OS_FAULT_CORE_H
#define OS_FAULT_CORE_H

#include "os_types.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * MagentaRTOS Layer 3 — Pure Fault Containment Predicates, Checksum & Live Ring
 *
 * Compiled identically on RP2350 (ARM Cortex-M33) and Host (ASan+UBSan+gcov).
 * Predicates are intentionally staged so os_port.c preserves the exact hardware
 * barrier (DSB/ISB) and MMIO read sequence in OS_Fault_TryContainUserFault().
 */

/* ARMv8-M CFSR bit positions verified via _Static_assert in os_port.c */
#define OS_FAULT_CFSR_IMPRECISERR_BIT  (1UL << 10)
#define OS_FAULT_CFSR_MSTKERR_BIT      (1UL << 4)
#define OS_FAULT_CFSR_STKERR_BIT       (1UL << 12)
#define OS_FAULT_CFSR_STKOF_BIT        (1UL << 20)
#define OS_FAULT_CFSR_BAD_STACK_MASK   (OS_FAULT_CFSR_MSTKERR_BIT | \
                                        OS_FAULT_CFSR_STKERR_BIT  | \
                                        OS_FAULT_CFSR_STKOF_BIT)

/* Staged pure containment eligibility predicates (fail-closed) */
bool OS_Fault_PreGate(uint32_t reentry_count, bool kernel_started,
                      uint32_t fault_type, uint32_t exc_return);
bool OS_Fault_CfsrContainable(uint32_t cfsr);
bool OS_Fault_TcbPtrValid(uintptr_t tcb_addr, uintptr_t sram_lo,
                          uintptr_t sram_hi, size_t tcb_size);
bool OS_Fault_TaskContainable(bool is_idle, uint8_t task_flags);
bool OS_Fault_FrameBoundsValid(uint32_t fault_type, uint32_t cfsr,
                               uintptr_t frame_ptr, uintptr_t stack_base,
                               uint32_t stack_size);

/* FNV-1a checksum over os_fault_record_t excluding magic (bytes 0..3) and checksum (4..7) */
uint32_t OS_Fault_RecordChecksum(const os_fault_record_t *rec);

/* Circular live Fault Ring (capacity OS_FAULT_RING_SIZE, index 0 = newest) */
void     OS_Fault_RingReset(void);
void     OS_Fault_RingPush(const os_fault_record_t *rec);
bool     OS_Fault_RingGet(uint32_t index, os_fault_record_t *out_rec);
uint32_t OS_Fault_RingCount(void);

#endif /* OS_FAULT_CORE_H */
