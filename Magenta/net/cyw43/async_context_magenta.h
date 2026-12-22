#ifndef MAGENTA_ASYNC_CONTEXT_H
#define MAGENTA_ASYNC_CONTEXT_H

#include "pico/async_context.h"
#include "os_types.h"

/*
 * MagentaRTOS Native async_context Implementation for CYW43439 + lwIP
 *
 * Implements the full pico-sdk async_context_type_t vtable over MagentaRTOS Layer 2 IPC:
 *   - Recursive OS_Mutex for context lock (shared with lwIP LOCK_TCPIP_CORE)
 *   - OS_Event Flags with TWO distinct bits:
 *       BIT_WORK_TASK   (bit 0): wakes Task_Cyw43 worker loop
 *       BIT_WORK_WAITER (bit 1): wakes threads inside wait_for_work_until()
 *   - IO_IRQ_BANK0 configured to OS_BASEPRI_KERNEL (0xA0) so CYW43 GPIO 24 ISR calls
 *     OS_EventSetFromISR() cleanly within ARMv8-M BASEPRI rules.
 */

#define ASYNC_CONTEXT_MAGENTA 4U

typedef struct async_context_magenta {
    async_context_t core;              /* MUST remain first field for pico-sdk casts */
    os_handle_t     lock_mutex;
    os_handle_t     wake_event;
    os_handle_t     task_complete_sem;
    os_tcb_t       *task_tcb;
    os_tcb_t       *lock_owner;
    uint32_t        nesting;
    absolute_time_t sleep_until;
    volatile bool   task_should_exit;
    volatile uint32_t irq_from_isr_ok;
    volatile uint32_t irq_from_isr_err;
} async_context_magenta_t;

/*
 * One-shot initialization: g_cyw43_tcb is statically registered for the lifetime of the
 * firmware (re-initialization after deinit is explicitly rejected and returns false).
 */
bool async_context_magenta_init(async_context_magenta_t *self, os_priority_t task_prio);
void async_context_magenta_get_irq_stats(uint32_t *out_ok, uint32_t *out_err);

#endif /* MAGENTA_ASYNC_CONTEXT_H */
