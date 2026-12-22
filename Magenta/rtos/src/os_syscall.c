#include "os_syscall.h"
#include "os_kernel.h"
#include "os_time.h"
#include "os_port.h"
#include "os_fmt.h"
#include <stdarg.h>
#include <string.h>

#ifndef MAGENTA_HOST_TEST
#include "pico/stdlib.h"
#include "pico/stdio.h"
#include "hardware/gpio.h"
#endif

extern os_tcb_t *currentTCB;

/* Kernel static TX/RX console ring buffers (power-of-two sizes) */
#define OS_CONSOLE_TX_SIZE 1024U
#define OS_CONSOLE_TX_MASK (OS_CONSOLE_TX_SIZE - 1U)
#define OS_CONSOLE_RX_SIZE 128U
#define OS_CONSOLE_RX_MASK (OS_CONSOLE_RX_SIZE - 1U)

static uint8_t  g_tx_buf[OS_CONSOLE_TX_SIZE];
static uint32_t g_tx_head = 0U;
static uint32_t g_tx_tail = 0U;
static uint32_t g_tx_dropped = 0U;

static uint8_t  g_rx_buf[OS_CONSOLE_RX_SIZE];
static uint32_t g_rx_head = 0U;
static uint32_t g_rx_tail = 0U;

/* Byte-wise copy prevents compiler from emitting unaligned LDRD/STRD/STM on user pointers */
static void os_byte_copy(void *dst, const void *src, size_t n) {
    volatile uint8_t *d = (volatile uint8_t *)dst;
    const volatile uint8_t *s = (const volatile uint8_t *)src;
    for (size_t i = 0U; i < n; i++) {
        d[i] = s[i];
    }
}

void OS_Syscall_Init(void) {
    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();
    g_tx_head    = 0U;
    g_tx_tail    = 0U;
    g_tx_dropped = 0U;
    g_rx_head    = 0U;
    g_rx_tail    = 0U;
    OS_EXIT_CRITICAL();
}

uint32_t OS_Syscall_GetConsoleTxDropped(void) {
    return g_tx_dropped;
}

#ifdef MAGENTA_HOST_TEST
/* Host-test-only hook to test TX ring buffer saturation directly */
int32_t OS_Syscall_HostConsoleTxEnqueue(const uint8_t *src, uint32_t len, uint32_t flags);
#endif

/*
 * Validate user-space pointer against caller's authorized regions:
 *   - write == true:  must lie strictly within [stack_base + OS_CTX_SW_FRAME_MAX, stack_top)
 *   - write == false: must lie within [stack_base, stack_top) OR [FlashStart, FlashEnd)
 *   - overflow-safe check: ptr >= lo && ptr <= hi && len <= (hi - ptr)
 */
bool OS_Syscall_ValidateUserBuffer(const os_tcb_t *tcb, uintptr_t ptr, size_t len, bool write) {
    if (tcb == NULL) {
        return false;
    }
    if (len == 0U) {
        return true;
    }
    if (ptr == 0U) {
        return false;
    }

    /* Privileged tasks (e.g., Console, temporary L2 tests) are trusted; still reject wraparound */
    if ((tcb->flags & OS_TASK_FLAG_PRIVILEGED) != 0U) {
        return (ptr + len) >= ptr;
    }

    uintptr_t stk_base = (uintptr_t)tcb->stack_base;
    uintptr_t stk_top  = stk_base + (uintptr_t)tcb->stack_size_bytes;
    uintptr_t stk_lo   = write ? (stk_base + (uintptr_t)OS_CTX_SW_FRAME_MAX) : stk_base;

    if (stk_top > stk_lo && ptr >= stk_lo && ptr <= stk_top && len <= (stk_top - ptr)) {
        return true;
    }

    if (!write) {
        uintptr_t fl_lo = OS_Port_FlashStart();
        uintptr_t fl_hi = OS_Port_FlashEnd();
        if (fl_hi > fl_lo && ptr >= fl_lo && ptr <= fl_hi && len <= (fl_hi - ptr)) {
            return true;
        }
    }

    return false;
}

/* Non-blocking push into TX ring buffer (< 2 us in SVC) */
static int32_t console_tx_enqueue(const uint8_t *src, uint32_t len, uint32_t flags) {
    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();

    uint32_t used = (g_tx_head - g_tx_tail) & OS_CONSOLE_TX_MASK;
    uint32_t free_space = (OS_CONSOLE_TX_SIZE - 1U) - used;
    uint32_t to_copy = (len <= free_space) ? len : free_space;

    for (uint32_t i = 0U; i < to_copy; i++) {
        g_tx_buf[g_tx_head] = src[i];
        g_tx_head = (g_tx_head + 1U) & OS_CONSOLE_TX_MASK;
    }

    if ((flags & OS_CONSOLE_WRITE_FINAL) != 0U && to_copy < len) {
        g_tx_dropped += (len - to_copy);
    }

    OS_EXIT_CRITICAL();
    return (int32_t)to_copy;
}

#ifdef MAGENTA_HOST_TEST
int32_t OS_Syscall_HostConsoleTxEnqueue(const uint8_t *src, uint32_t len, uint32_t flags) {
    return console_tx_enqueue(src, len, flags);
}
#endif

static int32_t console_rx_pop(void) {
    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();

    if (g_rx_head == g_rx_tail) {
        OS_EXIT_CRITICAL();
        return -1;
    }

    uint8_t ch = g_rx_buf[g_rx_tail];
    g_rx_tail = (g_rx_tail + 1U) & OS_CONSOLE_RX_MASK;

    OS_EXIT_CRITICAL();
    return (int32_t)ch;
}

#ifndef MAGENTA_HOST_TEST
/*
 * Dedicated Console Flush Task (prio 4, Privileged temporary until Phase 4/5).
 * Sole owner of stdio_usb: drains TX ring buffer and pumps RX chars in preemptible Thread Mode.
 */
void OS_Console_TaskFunc(void) {
    char chunk[64];

    while (1) {
        bool did_work = false;

        /* 1. Drain TX ring buffer in up to 64-byte chunks */
        for (;;) {
            uint32_t count = 0U;
            OS_CRITICAL_STATE();
            OS_ENTER_CRITICAL();
            while (count < sizeof(chunk) && g_tx_tail != g_tx_head) {
                chunk[count++] = (char)g_tx_buf[g_tx_tail];
                g_tx_tail = (g_tx_tail + 1U) & OS_CONSOLE_TX_MASK;
            }
            OS_EXIT_CRITICAL();

            if (count == 0U) {
                break;
            }
            did_work = true;
            stdio_put_string(chunk, (int)count, false, false);
        }

        if (did_work) {
            stdio_flush();
        }

        /* 2. Pump RX characters into RX ring buffer (non-blocking) */
        for (int i = 0; i < 32; i++) {
            int c = getchar_timeout_us(0);
            if (c == PICO_ERROR_TIMEOUT) {
                break;
            }
            did_work = true;
            OS_CRITICAL_STATE();
            OS_ENTER_CRITICAL();
            uint32_t next_head = (g_rx_head + 1U) & OS_CONSOLE_RX_MASK;
            if (next_head != g_rx_tail) {
                g_rx_buf[g_rx_head] = (uint8_t)c;
                g_rx_head = next_head;
            }
            OS_EXIT_CRITICAL();
        }

        OS_Delay(did_work ? 1U : 2U);
    }
}
#endif

/*
 * Kernel SVC Dispatcher (Handler Mode, Privileged).
 * frame[0]=R0, frame[1]=R1, frame[2]=R2, frame[3]=R3, frame[6]=PC.
 * Writes return values into frame[0] (and frame[1] for 64-bit returns).
 */
void OS_Syscall_Handler(uint32_t id, uint32_t *frame) {
    if (frame == NULL) {
        return;
    }

    switch (id) {
        case SYSCALL_YIELD:
            OS_TRIGGER_PENDSV();
            frame[0] = (uint32_t)OS_OK;
            break;

        case SYSCALL_DELAY:
            OS_Internal_Delay(frame[0]);
            frame[0] = (uint32_t)OS_OK;
            break;

        case SYSCALL_DELAY_UNTIL: {
            uintptr_t user_ptr = (uintptr_t)frame[0];
            uint32_t period    = frame[1];
            if (!OS_Syscall_ValidateUserBuffer(currentTCB, user_ptr, sizeof(os_tick_t), true)) {
                frame[0] = (uint32_t)OS_ERR_PARAM;
                break;
            }
            os_tick_t last_wake = 0ULL;
            os_byte_copy(&last_wake, (const void *)user_ptr, sizeof(last_wake));
            os_status_t st = OS_Internal_DelayUntil(&last_wake, period);
            if (st == OS_OK || st == OS_ERR_OVERRUN) {
                os_byte_copy((void *)user_ptr, &last_wake, sizeof(last_wake));
            }
            frame[0] = (uint32_t)st;
            break;
        }

        case SYSCALL_GET_TICKS: {
            os_tick_t ticks = OS_Time_GetTicks();
            frame[0] = (uint32_t)(ticks & 0xFFFFFFFFULL);
            frame[1] = (uint32_t)(ticks >> 32);
            break;
        }

        case SYSCALL_TASK_EXIT:
            frame[0] = (uint32_t)OS_Internal_TaskExit();
            break;

        case SYSCALL_CONSOLE_WRITE: {
            uintptr_t user_ptr = (uintptr_t)frame[0];
            uint32_t len       = frame[1];
            uint32_t flags     = frame[2];
            if (len > OS_CONSOLE_MAX_WRITE) {
                frame[0] = (uint32_t)OS_ERR_PARAM;
                break;
            }
            if (!OS_Syscall_ValidateUserBuffer(currentTCB, user_ptr, len, false)) {
                frame[0] = (uint32_t)OS_ERR_PARAM;
                break;
            }
            uint8_t kbuf[OS_CONSOLE_MAX_WRITE];
            if (len > 0U) {
                os_byte_copy(kbuf, (const void *)user_ptr, len);
            }
            frame[0] = (uint32_t)console_tx_enqueue(kbuf, len, flags);
            break;
        }

        case SYSCALL_CONSOLE_GETC:
            frame[0] = (uint32_t)console_rx_pop();
            break;

        case SYSCALL_GET_TASK_INFO: {
            uint32_t idx       = frame[0];
            uintptr_t user_ptr = (uintptr_t)frame[1];
            if (!OS_Syscall_ValidateUserBuffer(currentTCB, user_ptr, sizeof(os_task_info_t), true)) {
                frame[0] = (uint32_t)OS_ERR_PARAM;
                break;
            }
            os_task_info_t kinfo;
            memset(&kinfo, 0, sizeof(kinfo));
            os_status_t st = OS_Kernel_GetTaskInfo(idx, &kinfo);
            if (st == OS_OK) {
                os_byte_copy((void *)user_ptr, &kinfo, sizeof(kinfo));
            }
            frame[0] = (uint32_t)st;
            break;
        }

        case SYSCALL_GET_MEM_INFO: {
            uintptr_t user_ptr = (uintptr_t)frame[0];
            if (!OS_Syscall_ValidateUserBuffer(currentTCB, user_ptr, sizeof(os_mem_info_t), true)) {
                frame[0] = (uint32_t)OS_ERR_PARAM;
                break;
            }
            os_mem_info_t kmem;
            memset(&kmem, 0, sizeof(kmem));
            OS_Kernel_GetMemInfo(&kmem);
            os_byte_copy((void *)user_ptr, &kmem, sizeof(kmem));
            frame[0] = (uint32_t)OS_OK;
            break;
        }

        case SYSCALL_REBOOT:
            if (currentTCB == NULL ||
                ((currentTCB->flags & (OS_TASK_FLAG_SYS_ADMIN | OS_TASK_FLAG_PRIVILEGED)) == 0U)) {
                frame[0] = (uint32_t)OS_ERR_PERM;
                break;
            }
#ifndef MAGENTA_HOST_TEST
            OS_Port_Reboot();
#endif
            frame[0] = (uint32_t)OS_OK;
            break;

        case SYSCALL_GET_LAST_FAULT: {
            uintptr_t user_ptr = (uintptr_t)frame[0];
            if (!OS_Syscall_ValidateUserBuffer(currentTCB, user_ptr, sizeof(os_fault_record_t), true)) {
                frame[0] = (uint32_t)OS_ERR_PARAM;
                break;
            }
            os_fault_record_t krec;
            memset(&krec, 0, sizeof(krec));
            if (OS_Port_GetLastFault(&krec)) {
                os_byte_copy((void *)user_ptr, &krec, sizeof(krec));
                frame[0] = (uint32_t)OS_OK;
            } else {
                frame[0] = (uint32_t)OS_ERR_NOT_FOUND;
            }
            break;
        }

        case SYSCALL_GPIO_SET: {
            uint32_t pin = frame[0];
            uint32_t val = frame[1];
            /* Phase 1 strict whitelist: only user test LED GPIOs 14 & 15 (excludes CYW43 23/24/25/29) */
            if (pin != 14U && pin != 15U) {
                frame[0] = (uint32_t)OS_ERR_PERM;
                break;
            }
#ifndef MAGENTA_HOST_TEST
            gpio_put(pin, val != 0U);
#else
            (void)val;
#endif
            frame[0] = (uint32_t)OS_OK;
            break;
        }

        default:
            frame[0] = (uint32_t)OS_ERR_PARAM;
            break;
    }
}

/* =========================================================================
 * User-Mode API Wrappers (execute in Unprivileged Thread Mode, Flash RO)
 * ========================================================================= */
#ifndef MAGENTA_HOST_TEST

__attribute__((naked)) void OS_Yield(void) {
    __asm volatile ("svc #0\n\tbx lr");
}

__attribute__((naked)) void OS_Delay(uint32_t ms) {
    (void)ms;
    __asm volatile ("svc #1\n\tbx lr");
}

__attribute__((naked)) os_status_t OS_DelayUntil(os_tick_t *last_wake_tick, uint32_t period_ms) {
    (void)last_wake_tick;
    (void)period_ms;
    __asm volatile ("svc #2\n\tbx lr");
}

__attribute__((naked)) os_tick_t OS_GetTicks(void) {
    __asm volatile ("svc #3\n\tbx lr");
}

__attribute__((naked)) void OS_TaskExit(void) {
    __asm volatile ("svc #4\n\tbx lr");
}

__attribute__((naked)) int32_t OS_ConsoleWrite(const char *buf, uint32_t len, uint32_t flags) {
    (void)buf;
    (void)len;
    (void)flags;
    __asm volatile ("svc #5\n\tbx lr");
}

__attribute__((naked)) int32_t OS_ConsoleGetChar(void) {
    __asm volatile ("svc #6\n\tbx lr");
}

__attribute__((naked)) os_status_t OS_GetTaskInfo(uint32_t index, os_task_info_t *out_info) {
    (void)index;
    (void)out_info;
    __asm volatile ("svc #7\n\tbx lr");
}

__attribute__((naked)) os_status_t OS_GetMemInfo(os_mem_info_t *out_info) {
    (void)out_info;
    __asm volatile ("svc #8\n\tbx lr");
}

__attribute__((naked)) os_status_t OS_Reboot(void) {
    __asm volatile ("svc #9\n\tbx lr");
}

__attribute__((naked)) os_status_t OS_GetLastFault(os_fault_record_t *out_record) {
    (void)out_record;
    __asm volatile ("svc #10\n\tbx lr");
}

__attribute__((naked)) os_status_t OS_GpioSet(uint32_t pin, uint32_t value) {
    (void)pin;
    (void)value;
    __asm volatile ("svc #11\n\tbx lr");
}

/*
 * User-mode formatted print:
 *   - Formats into a 160-byte stack buffer via stateless os_vsnprintf (truncated cleanly at 159 chars)
 *   - Sends in <= 128-byte chunks via SYSCALL_CONSOLE_WRITE
 *   - Retries with OS_Delay(1) (up to 10 retries) so higher-priority tasks yield to Task_Console
 *   - Marks the final retry with OS_CONSOLE_WRITE_FINAL so kernel tracks console_tx_dropped accurately
 */
void OS_SafePrintf(const char *format, ...) {
    char buf[160];
    va_list ap;
    va_start(ap, format);
    size_t n = os_vsnprintf(buf, sizeof(buf), format, ap);
    va_end(ap);

    size_t total = (n < sizeof(buf) - 1U) ? n : (sizeof(buf) - 1U);
    size_t offset = 0U;

    while (offset < total) {
        size_t rem = total - offset;
        uint32_t chunk = (rem > OS_CONSOLE_MAX_WRITE) ? OS_CONSOLE_MAX_WRITE : (uint32_t)rem;

        uint32_t sent_chunk = 0U;
        for (int attempt = 0; attempt < 10 && sent_chunk < chunk; attempt++) {
            uint32_t flags = (attempt == 9) ? OS_CONSOLE_WRITE_FINAL : 0U;
            int32_t written = OS_ConsoleWrite(&buf[offset + sent_chunk], chunk - sent_chunk, flags);
            if (written < 0) {
                return;
            }
            sent_chunk += (uint32_t)written;
            if (sent_chunk < chunk && attempt < 9) {
                OS_Delay(1U);
            }
        }
        offset += chunk;
    }
}

#endif /* MAGENTA_HOST_TEST */
