#include "os_fault_core.h"
#include "os_port.h"
#include <string.h>

/* Live circular Fault Ring for contained User-Mode faults (newest at index 0) */
static os_fault_record_t g_fault_ring[OS_FAULT_RING_SIZE];
static uint32_t          g_fault_ring_head  = 0U;
static uint32_t          g_fault_ring_count = 0U;

bool OS_Fault_PreGate(uint32_t reentry_count, bool kernel_started,
                      uint32_t fault_type, uint32_t exc_return) {
    if (reentry_count >= 1U) {
        return false;
    }
    if (!kernel_started) {
        return false;
    }
    if (fault_type == OS_FAULT_HARDFAULT) {
        return false;
    }
    /* Bits [3:2] of EXC_RETURN must be 0b11 (return to Thread Mode using PSP) */
    if ((exc_return & 0x0CUL) != 0x0CUL) {
        return false;
    }
    return true;
}

bool OS_Fault_CfsrContainable(uint32_t cfsr) {
    return (cfsr & OS_FAULT_CFSR_IMPRECISERR_BIT) == 0U;
}

bool OS_Fault_TcbPtrValid(uintptr_t tcb_addr, uintptr_t sram_lo,
                          uintptr_t sram_hi, size_t tcb_size) {
    if (tcb_addr == 0U || (tcb_addr & 3U) != 0U) {
        return false;
    }
    if (tcb_size == 0U || sram_hi < sram_lo || (sram_hi - sram_lo) < tcb_size) {
        return false;
    }
    if (tcb_addr < sram_lo || tcb_addr > (sram_hi - tcb_size)) {
        return false;
    }
    return true;
}

bool OS_Fault_TaskContainable(bool is_idle, uint8_t task_flags) {
    if (is_idle) {
        return false;
    }
    if ((task_flags & OS_TASK_FLAG_PRIVILEGED) != 0U) {
        return false;
    }
    return true;
}

bool OS_Fault_FrameBoundsValid(uint32_t fault_type, uint32_t cfsr,
                               uintptr_t frame_ptr, uintptr_t stack_base,
                               uint32_t stack_size) {
    if (fault_type == OS_FAULT_STACK_CORRUPT) {
        return false;
    }
    if ((cfsr & OS_FAULT_CFSR_BAD_STACK_MASK) != 0U) {
        return false;
    }
    if ((frame_ptr & 3U) != 0U) {
        return false;
    }
    if (stack_size < 32U) {
        return false;
    }
    uintptr_t hi = stack_base + (uintptr_t)stack_size;
    if (hi <= stack_base) {
        return false;
    }
    if (frame_ptr < stack_base || frame_ptr > (hi - 32U)) {
        return false;
    }
    return true;
}

uint32_t OS_Fault_RecordChecksum(const os_fault_record_t *rec) {
    if (rec == NULL) {
        return 0U;
    }
    const uint8_t *p = (const uint8_t *)rec;
    uint32_t h = 2166136261UL; /* FNV-1a offset basis */
    /* Skip magic (0..3) and checksum (4..7) */
    for (size_t i = 8U; i < sizeof(os_fault_record_t); i++) {
        h ^= p[i];
        h *= 16777619UL;
    }
    return h;
}

void OS_Fault_RingReset(void) {
    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();
    memset(g_fault_ring, 0, sizeof(g_fault_ring));
    g_fault_ring_head  = 0U;
    g_fault_ring_count = 0U;
    OS_EXIT_CRITICAL();
}

void OS_Fault_RingPush(const os_fault_record_t *rec) {
    if (rec == NULL) {
        return;
    }
    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();
    g_fault_ring[g_fault_ring_head] = *rec;
    g_fault_ring_head = (g_fault_ring_head + 1U) % OS_FAULT_RING_SIZE;
    if (g_fault_ring_count < OS_FAULT_RING_SIZE) {
        g_fault_ring_count++;
    }
    OS_EXIT_CRITICAL();
}

bool OS_Fault_RingGet(uint32_t index, os_fault_record_t *out_rec) {
    if (out_rec == NULL) {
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
    *out_rec = g_fault_ring[slot];
    OS_EXIT_CRITICAL();
    return true;
}

uint32_t OS_Fault_RingCount(void) {
    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();
    uint32_t n = g_fault_ring_count;
    OS_EXIT_CRITICAL();
    return n;
}
