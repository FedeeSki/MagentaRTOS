#ifndef OS_PORT_H
#define OS_PORT_H

#include "os_types.h"

/*
 * NVIC / System Exception priorities (multiples of 0x20: safe on both 3-bit and 4-bit
 * priority fields in RP2350 SHPR/NVIC; all >= OS_BASEPRI_KERNEL > PICO_DEFAULT_IRQ_PRIORITY 0x80).
 *
 * RULE: Because BASEPRI = 0xA0 allows hardware IRQs with priority < 0xA0 (e.g., USB at 0x80)
 * to preempt kernel critical sections, NO hardware ISR with priority < 0xA0 may call
 * scheduler, time, sync, or FromISR APIs.
 */
#define OS_PRIO_SVCALL      0xA0U
#define OS_PRIO_SYSTICK     0xC0U
#define OS_PRIO_PENDSV      0xE0U
#define OS_BASEPRI_KERNEL   0xA0U

#ifndef MAGENTA_HOST_TEST

#include "hardware/regs/addressmap.h"
#include "hardware/regs/m33.h"
#include "hardware/structs/scb.h"
#include "hardware/structs/systick.h"
#include "hardware/structs/timer.h"

/* Nestable critical sections using ARMv8-M BASEPRI_MAX */
static inline uint32_t os_port_enter_critical(void) {
    uint32_t prev;
    uint32_t level = OS_BASEPRI_KERNEL;
    __asm volatile ("mrs %0, basepri" : "=r" (prev) : : "memory");
    __asm volatile ("msr basepri_max, %0" : : "r" (level) : "memory");
    __asm volatile ("dsb\n\tisb\n" : : : "memory");
    return prev;
}

static inline void os_port_exit_critical(uint32_t prev) {
    __asm volatile ("msr basepri, %0" : : "r" (prev) : "memory");
    __asm volatile ("isb\n" : : : "memory");
}

#define OS_CRITICAL_STATE()  uint32_t _os_crit_prev = 0U
#define OS_ENTER_CRITICAL()  do { _os_crit_prev = os_port_enter_critical(); } while (0)
#define OS_EXIT_CRITICAL()   do { os_port_exit_critical(_os_crit_prev); } while (0)

#define OS_TRIGGER_PENDSV()  do { \
    scb_hw->icsr = M33_ICSR_PENDSVSET_BITS; \
    __asm volatile ("dsb\n\tisb\n" : : : "memory"); \
} while (0)

static inline uint32_t OS_Port_GetTimeUs32(void) {
    return timer0_hw->timerawl;
}

static inline uint64_t OS_Port_GetTimeUs64(void) {
    uint32_t hi0, lo, hi1;
    do {
        hi0 = timer0_hw->timerawh;
        lo  = timer0_hw->timerawl;
        hi1 = timer0_hw->timerawh;
    } while (hi0 != hi1);
    return ((uint64_t)hi1 << 32) | (uint64_t)lo;
}

static inline bool OS_Port_InISR(void) {
    uint32_t ipsr;
    __asm volatile ("mrs %0, ipsr" : "=r" (ipsr));
    return ipsr != 0U;
}

/*
 * Runtime guard for FromISR APIs:
 * Returns true if called from Thread Mode or from an ISR/system exception whose priority
 * is >= OS_BASEPRI_KERNEL (i.e. maskable by kernel critical sections).
 * Returns false if called from a high-priority hardware ISR (< 0xA0) or fault/NMI.
 */
static inline bool OS_Port_IsSafeFromISR(void) {
    uint32_t ipsr;
    __asm volatile ("mrs %0, ipsr" : "=r" (ipsr));
    if (ipsr == 0U) {
        return true; /* Thread Mode (Privileged caller) */
    }
    if (ipsr < 16U) {
        return (ipsr == 11U || ipsr == 14U || ipsr == 15U); /* SVCall, PendSV, SysTick */
    }
    uint32_t irq = ipsr - 16U;
    const volatile uint8_t *ipr = (const volatile uint8_t *)(PPB_BASE + M33_NVIC_IPR0_OFFSET);
    return ipr[irq] >= OS_BASEPRI_KERNEL;
}

#else /* MAGENTA_HOST_TEST */

/* Host unit-test stubs (injected by test_kernel_host.c / test_ipc_host.c) */
static inline uint32_t os_port_enter_critical(void) { return 0U; }
static inline void     os_port_exit_critical(uint32_t prev) { (void)prev; }
static inline bool     OS_Port_InISR(void) { return false; }

#define OS_CRITICAL_STATE()  uint32_t _os_crit_prev = 0U
#define OS_ENTER_CRITICAL()  do { (void)_os_crit_prev; } while (0)
#define OS_EXIT_CRITICAL()   do { (void)_os_crit_prev; } while (0)

extern void os_host_trigger_pendsv(void);
extern uint32_t os_host_get_time_us32(void);
extern uint64_t os_host_get_time_us64(void);

#define OS_TRIGGER_PENDSV()   os_host_trigger_pendsv()
#define OS_Port_GetTimeUs32() os_host_get_time_us32()
#define OS_Port_GetTimeUs64() os_host_get_time_us64()

static inline bool OS_Port_IsSafeFromISR(void) {
    return true;
}

#endif /* MAGENTA_HOST_TEST */

/* Sentinel marking FPU registers dirty after a contained fault (forces scrub before next non-FPU User task) */
#define OS_FPU_OWNER_DIRTY  ((os_tcb_t *)(uintptr_t)1U)

/* Porting functions */
os_stack_t *OS_Port_StackInit(void (*task_func)(void), uintptr_t arg, os_stack_t *stack_top);
void OS_Port_InitTick(uint32_t tick_ms);
uint32_t OS_Port_ConfigureCoprocessors(void);
void OS_Port_EnableFaultHandlers(void);
void OS_Port_Reboot(void);
uint32_t OS_Port_GetFpuScrubCount(void);

/* Fault crash record & live contained Fault Ring API */
void OS_Port_FaultRecordBootCheck(void);
bool OS_Port_GetLastFault(os_fault_record_t *out_record);
bool OS_Port_GetFaultRing(uint32_t index, os_fault_record_t *out_record);
void OS_Port_ResetContainGuard(void);

/* Linker bounds helpers */
uintptr_t OS_Port_FlashStart(void);
uintptr_t OS_Port_FlashEnd(void);
uintptr_t OS_Port_UserDomainsStart(void);
uintptr_t OS_Port_UserDomainsEnd(void);

#endif /* OS_PORT_H */
