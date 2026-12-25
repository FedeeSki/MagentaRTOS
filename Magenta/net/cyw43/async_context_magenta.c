#include "async_context_magenta.h"
#include "rx_budget.h"
#include "pico/async_context_base.h"
#include "pico/cyw43_arch.h"
#include "pico/cyw43_driver.h"
#include "hardware/irq.h"
#include "lwip/tcpip.h"
#include "magenta.h"
#include <string.h>

extern os_tcb_t *currentTCB;

/* Distinct Event Flag bits prevent waiter consumption from stealing Task_Cyw43 wakeups */
#define ASYNC_BIT_WORK_TASK   (1UL << 0)
#define ASYNC_BIT_WORK_WAITER (1UL << 1)
#define ASYNC_BIT_ALL         (ASYNC_BIT_WORK_TASK | ASYNC_BIT_WORK_WAITER)

#define CYW43_TASK_STACK_WORDS 1024U /* 4096 bytes */
#define CYW43_TASK_DEFAULT_PRIO 14U

__attribute__((aligned(8)))  static os_tcb_t   g_cyw43_tcb;
__attribute__((aligned(32))) static os_stack_t g_cyw43_stack[CYW43_TASK_STACK_WORDS];

static async_context_magenta_t g_default_ctx;
static async_context_t * volatile g_lwip_ctx = NULL;
static os_handle_t g_tcpip_blocker_sem = OS_HANDLE_INVALID;
static bool g_lwip_initialized = false;
static bool g_async_init_used = false;
static rx_budget_t g_rx_budget;        /* Touched only by Task_Cyw43 */
static bool g_rx_draining = false;     /* Written only by Task_Cyw43 under the context lock */

static const async_context_type_t g_magenta_async_vtable;

static uint32_t sensible_ms_until(absolute_time_t until) {
    int64_t diff_us = absolute_time_diff_us(get_absolute_time(), until);
    if (diff_us <= 0) {
        return 0U;
    }
    if (diff_us > 60000000LL) {
        diff_us = 60000000LL;
    }
    /* Round up + 1 ms so we never wake slightly early before absolute_time expires */
    return (uint32_t)((diff_us + 999LL) / 1000LL) + 1U;
}

static void async_context_magenta_wake_up(async_context_t *self_base) {
    async_context_magenta_t *self = (async_context_magenta_t *)self_base;
    if (self->wake_event <= 0) {
        return;
    }

    if (OS_Port_InISR()) {
        os_status_t st = OS_EventSetFromISR(self->wake_event, ASYNC_BIT_ALL);
        if (st == OS_OK) {
            self->irq_from_isr_ok++;
        } else {
            self->irq_from_isr_err++;
        }
        return;
    }

    /* Never self-wake Task_Cyw43 (it already processes pending work before outermost unlock) */
    if (currentTCB != self->task_tcb) {
        (void)OS_EventSet(self->wake_event, ASYNC_BIT_ALL);
    }
}

static void process_under_lock(async_context_magenta_t *self) {
    for (;;) {
        absolute_time_t next_time = async_context_base_execute_once(&self->core);
        self->sleep_until = next_time;
        if (is_at_the_end_of_time(next_time) || sensible_ms_until(next_time) > 0U) {
            break;
        }
    }
}

static void async_context_magenta_acquire_lock_blocking(async_context_t *self_base) {
    async_context_magenta_t *self = (async_context_magenta_t *)self_base;
    hard_assert(!OS_Port_InISR());
    os_status_t st = OS_MutexLock(self->lock_mutex, OS_WAIT_FOREVER);
    hard_assert(st == OS_OK);
    self->lock_owner = currentTCB;
    self->nesting++;
}

static void async_context_magenta_lock_check(async_context_t *self_base) {
    async_context_magenta_t *self = (async_context_magenta_t *)self_base;
    hard_assert(self->nesting > 0U && self->lock_owner == currentTCB);
}

static void async_context_magenta_release_lock(async_context_t *self_base) {
    async_context_magenta_t *self = (async_context_magenta_t *)self_base;
    bool do_wakeup = false;

    if (self->nesting == 1U) {
        if (currentTCB != self->task_tcb) {
            do_wakeup = true;
        } else {
            process_under_lock(self);
        }
        self->lock_owner = NULL;
    }
    self->nesting--;
    (void)OS_MutexUnlock(self->lock_mutex);

    if (do_wakeup) {
        async_context_magenta_wake_up(self_base);
    }
}

/* =========================================================================
 * CPU budget of Task_Cyw43
 *
 * The driver drains the chip in a loop that ends only when no packet is left, holding the lwIP core
 * lock at a priority above tcpip_thread: sustained traffic would starve every task below. The linker
 * wraps that loop and its per-packet callback, so the task can stop between two packets.
 * ========================================================================= */
void __real_cyw43_ll_process_packets(cyw43_ll_t *ll);
void __wrap_cyw43_ll_process_packets(cyw43_ll_t *ll);
void __real_cyw43_cb_process_ethernet(void *cb_data, int itf, size_t len, const uint8_t *buf);
void __wrap_cyw43_cb_process_ethernet(void *cb_data, int itf, size_t len, const uint8_t *buf);

void __wrap_cyw43_ll_process_packets(cyw43_ll_t *ll) {
    g_rx_draining = true;
    __real_cyw43_ll_process_packets(ll);
    g_rx_draining = false;
}

void __wrap_cyw43_cb_process_ethernet(void *cb_data, int itf, size_t len, const uint8_t *buf) {
    __real_cyw43_cb_process_ethernet(cb_data, itf, len, buf);

    /* The same callback also runs while an ioctl waits for its reply: the lock must be kept there */
    async_context_magenta_t *self = &g_default_ctx;
    if (!g_rx_draining || currentTCB != self->task_tcb || self->nesting != 1U) {
        return;
    }
    uint32_t rest_ms = rx_budget_charge(&g_rx_budget, time_us_32());
    if (rest_ms == 0U) {
        return;
    }
    /* Plain unlock: async_context_magenta_release_lock() would run the pending workers again */
    self->lock_owner = NULL;
    self->nesting--;
    (void)OS_MutexUnlock(self->lock_mutex);
    OS_Delay(rest_ms);
    async_context_magenta_acquire_lock_blocking(&self->core);
    rx_budget_start(&g_rx_budget, time_us_32());
}

typedef struct {
    async_when_pending_worker_t worker;
    os_handle_t                 sem;
    uint32_t (*func)(void *param);
    void                       *param;
    uint32_t                    rc;
} magenta_sync_call_t;

static void handle_sync_call(async_context_t *context, async_when_pending_worker_t *worker) {
    (void)context;
    magenta_sync_call_t *call = (magenta_sync_call_t *)worker;
    call->rc = call->func(call->param);
    (void)OS_SemPost(call->sem);
}

static uint32_t async_context_magenta_execute_sync(async_context_t *self_base,
                                                   uint32_t (*func)(void *param), void *param) {
    async_context_magenta_t *self = (async_context_magenta_t *)self_base;
    hard_assert(self->lock_owner != currentTCB);

    magenta_sync_call_t call;
    memset(&call, 0, sizeof(call));
    call.worker.do_work = handle_sync_call;
    call.func           = func;
    call.param          = param;
    call.sem            = OS_SemCreate(NULL, 0U, 1U);
    hard_assert(call.sem > 0);

    async_context_add_when_pending_worker(self_base, &call.worker);
    async_context_set_work_pending(self_base, &call.worker);
    (void)OS_SemWait(call.sem, OS_WAIT_FOREVER);
    async_context_remove_when_pending_worker(self_base, &call.worker);
    (void)OS_SemDestroy(call.sem);
    return call.rc;
}

static bool async_context_magenta_add_at_time_worker(async_context_t *self_base,
                                                     async_at_time_worker_t *worker) {
    async_context_magenta_t *self = (async_context_magenta_t *)self_base;
    async_context_magenta_acquire_lock_blocking(self_base);
    absolute_time_t prev_next = self->sleep_until;
    bool rc = async_context_base_add_at_time_worker(self_base, worker);
    if (rc && absolute_time_diff_us(worker->next_time, prev_next) > 0) {
        self->sleep_until = worker->next_time;
    }
    async_context_magenta_release_lock(self_base);
    return rc;
}

static bool async_context_magenta_remove_at_time_worker(async_context_t *self_base,
                                                        async_at_time_worker_t *worker) {
    async_context_magenta_acquire_lock_blocking(self_base);
    bool rc = async_context_base_remove_at_time_worker(self_base, worker);
    async_context_magenta_release_lock(self_base);
    return rc;
}

static bool async_context_magenta_add_when_pending_worker(async_context_t *self_base,
                                                          async_when_pending_worker_t *worker) {
    async_context_magenta_acquire_lock_blocking(self_base);
    bool rc = async_context_base_add_when_pending_worker(self_base, worker);
    async_context_magenta_release_lock(self_base);
    return rc;
}

static bool async_context_magenta_remove_when_pending_worker(async_context_t *self_base,
                                                             async_when_pending_worker_t *worker) {
    async_context_magenta_acquire_lock_blocking(self_base);
    bool rc = async_context_base_remove_when_pending_worker(self_base, worker);
    async_context_magenta_release_lock(self_base);
    return rc;
}

static void async_context_magenta_set_work_pending(async_context_t *self_base,
                                                   async_when_pending_worker_t *worker) {
    worker->work_pending = true;
    async_context_magenta_wake_up(self_base);
}

static void async_context_magenta_wait_until(async_context_t *self_base, absolute_time_t until) {
    (void)self_base;
    hard_assert(!OS_Port_InISR());
    uint32_t ms = sensible_ms_until(until);
    if (ms > 0U) {
        OS_Delay(ms);
    }
}

static void async_context_magenta_wait_for_work_until(async_context_t *self_base,
                                                      absolute_time_t until) {
    async_context_magenta_t *self = (async_context_magenta_t *)self_base;
    hard_assert(!OS_Port_InISR());
    while (!time_reached(until)) {
        uint32_t ms = sensible_ms_until(until);
        if (ms == 0U) {
            return;
        }
        os_status_t st = OS_EventWait(self->wake_event, ASYNC_BIT_WORK_WAITER,
                                      OS_EVENT_WAIT_ANY | OS_EVENT_CLEAR_ON_EXIT,
                                      NULL, ms);
        if (st == OS_OK) {
            return;
        }
    }
}

static uint32_t end_task_cb(void *param) {
    async_context_magenta_t *self = (async_context_magenta_t *)param;
    self->task_should_exit = true;
    return 0U;
}

static void async_context_magenta_deinit(async_context_t *self_base) {
    async_context_magenta_t *self = (async_context_magenta_t *)self_base;
    hard_assert(self->nesting == 0U);
    if (self->task_tcb != NULL) {
        (void)async_context_execute_sync(self_base, end_task_cb, self);
        if (self->task_complete_sem > 0) {
            (void)OS_SemWait(self->task_complete_sem, 2000U);
        }
    }
    if (self->lock_mutex > 0)        (void)OS_MutexDestroy(self->lock_mutex);
    if (self->wake_event > 0)        (void)OS_EventDestroy(self->wake_event);
    if (self->task_complete_sem > 0) (void)OS_SemDestroy(self->task_complete_sem);
    memset(self, 0, sizeof(*self));
}

static void async_context_magenta_task(uintptr_t vself) {
    async_context_magenta_t *self = (async_context_magenta_t *)vself;

    while (!self->task_should_exit) {
        uint32_t tmo_ms = is_at_the_end_of_time(self->sleep_until)
                              ? OS_WAIT_FOREVER
                              : sensible_ms_until(self->sleep_until);
        if (tmo_ms > 0U) {
            (void)OS_EventWait(self->wake_event, ASYNC_BIT_WORK_TASK,
                               OS_EVENT_WAIT_ANY | OS_EVENT_CLEAR_ON_EXIT,
                               NULL, tmo_ms);
        }
        if (self->task_should_exit) {
            break;
        }
        async_context_magenta_acquire_lock_blocking(&self->core);
        rx_budget_start(&g_rx_budget, time_us_32());
        process_under_lock(self);
        async_context_magenta_release_lock(&self->core);
        uint32_t rest_ms = rx_budget_charge(&g_rx_budget, time_us_32());
        if (rest_ms > 0U) {
            OS_Delay(rest_ms);
        }
    }

    if (self->task_complete_sem > 0) {
        (void)OS_SemPost(self->task_complete_sem);
    }
    OS_TaskExit();
}

static const async_context_type_t g_magenta_async_vtable = {
    .type                       = ASYNC_CONTEXT_MAGENTA,
    .acquire_lock_blocking      = async_context_magenta_acquire_lock_blocking,
    .release_lock               = async_context_magenta_release_lock,
    .lock_check                 = async_context_magenta_lock_check,
    .execute_sync               = async_context_magenta_execute_sync,
    .add_at_time_worker         = async_context_magenta_add_at_time_worker,
    .remove_at_time_worker      = async_context_magenta_remove_at_time_worker,
    .add_when_pending_worker    = async_context_magenta_add_when_pending_worker,
    .remove_when_pending_worker = async_context_magenta_remove_when_pending_worker,
    .set_work_pending           = async_context_magenta_set_work_pending,
    .poll                       = NULL,
    .wait_until                 = async_context_magenta_wait_until,
    .wait_for_work_until        = async_context_magenta_wait_for_work_until,
    .deinit                     = async_context_magenta_deinit,
};

bool async_context_magenta_init(async_context_magenta_t *self, os_priority_t task_prio) {
    if (g_async_init_used) {
        return false; /* One-shot static TCB lifecycle */
    }
    g_async_init_used = true;
    memset(self, 0, sizeof(*self));
    self->core.type     = &g_magenta_async_vtable;
    self->core.flags    = ASYNC_CONTEXT_FLAG_CALLBACK_FROM_NON_IRQ;
    self->core.core_num = (uint8_t)get_core_num();
    self->sleep_until   = at_the_end_of_time;

    self->lock_mutex        = OS_MutexCreate("cyw43_mtx");
    self->wake_event        = OS_EventCreate("cyw43_ev");
    self->task_complete_sem = OS_SemCreate(NULL, 0U, 1U);
    if (self->lock_mutex <= 0 || self->wake_event <= 0 || self->task_complete_sem <= 0) {
        async_context_magenta_deinit(&self->core);
        return false;
    }

    self->task_tcb = &g_cyw43_tcb;
    os_status_t st = OS_TaskCreatePrivilegedWithArg(
        &g_cyw43_tcb, "Task_Cyw43",
        async_context_magenta_task, (uintptr_t)self,
        g_cyw43_stack, (uint32_t)sizeof(g_cyw43_stack),
        task_prio);
    if (st != OS_OK) {
        self->task_tcb = NULL;
        async_context_magenta_deinit(&self->core);
        return false;
    }
    return true;
}

void async_context_magenta_get_irq_stats(uint32_t *out_ok, uint32_t *out_err) {
    if (out_ok != NULL)  *out_ok  = g_default_ctx.irq_from_isr_ok;
    if (out_err != NULL) *out_err = g_default_ctx.irq_from_isr_err;
}

/* =========================================================================
 * lwIP Core Lock & pico_cyw43_arch Integration Hooks
 * ========================================================================= */

static void tcpip_init_done_cb(void *param) {
    os_handle_t sem = (os_handle_t)(uintptr_t)param;
    (void)OS_SemPost(sem);
}

static bool lwip_magenta_init(async_context_t *context) {
    g_lwip_ctx = context;
    if (!g_lwip_initialized) {
        g_lwip_initialized = true;
        os_handle_t init_sem = OS_SemCreate(NULL, 0U, 1U);
        g_tcpip_blocker_sem  = OS_SemCreate(NULL, 0U, 1U);
        if (init_sem <= 0 || g_tcpip_blocker_sem <= 0) {
            return false;
        }
        tcpip_init(tcpip_init_done_cb, (void *)(uintptr_t)init_sem);
        (void)OS_SemWait(init_sem, OS_WAIT_FOREVER);
        (void)OS_SemDestroy(init_sem);
    } else if (g_tcpip_blocker_sem > 0) {
        (void)OS_SemPost(g_tcpip_blocker_sem);
    }
    return true;
}

static uint32_t clear_lwip_ctx_cb(void *param) {
    (void)param;
    g_lwip_ctx = NULL;
    return 0U;
}

void pico_lwip_custom_lock_tcpip_core(void) {
    while (g_lwip_ctx == NULL) {
        if (g_tcpip_blocker_sem > 0) {
            (void)OS_SemWait(g_tcpip_blocker_sem, OS_WAIT_FOREVER);
        } else {
            OS_Delay(1U);
        }
    }
    async_context_acquire_lock_blocking(g_lwip_ctx);
}

void pico_lwip_custom_unlock_tcpip_core(void) {
    async_context_t *ctx = g_lwip_ctx;
    hard_assert(ctx != NULL);
    async_context_release_lock(ctx);
}

async_context_t *cyw43_arch_init_default_async_context(void) {
    if (async_context_magenta_init(&g_default_ctx, CYW43_TASK_DEFAULT_PRIO)) {
        return &g_default_ctx.core;
    }
    return NULL;
}

int cyw43_arch_init(void) {
    async_context_t *context = cyw43_arch_async_context();
    if (context == NULL) {
        context = cyw43_arch_init_default_async_context();
        if (context == NULL) {
            return PICO_ERROR_GENERIC;
        }
        cyw43_arch_set_async_context(context);
    }

    /*
     * CRITICAL NVIC RULE (ADR-0004):
     * IO_IRQ_BANK0 (CYW43_PIN_WL_HOST_WAKE = GPIO 24) defaults to 0x80 < OS_BASEPRI_KERNEL (0xA0).
     * Lower its numerical priority to OS_BASEPRI_KERNEL (0xA0) BEFORE and AFTER cyw43_driver_init()
     * so cyw43_gpio_irq_handler() is safely masked by kernel critical sections and passes
     * OS_Port_IsSafeFromISR() when calling OS_EventSetFromISR().
     */
    irq_set_priority(IO_IRQ_BANK0, OS_BASEPRI_KERNEL);

    bool ok = cyw43_driver_init(context);
    irq_set_priority(IO_IRQ_BANK0, OS_BASEPRI_KERNEL);

    if (ok) {
        ok = lwip_magenta_init(context);
    }
    if (!ok) {
        cyw43_arch_deinit();
        return PICO_ERROR_GENERIC;
    }
    return 0;
}

void cyw43_arch_deinit(void) {
    async_context_t *context = cyw43_arch_async_context();
    if (context == NULL) {
        return;
    }
    cyw43_driver_deinit(context);
    (void)async_context_execute_sync(context, clear_lwip_ctx_cb, NULL);
    if (context == &g_default_ctx.core) {
        async_context_deinit(context);
        cyw43_arch_set_async_context(NULL);
    }
}
