#include "os_syscall.h"
#include "os_kernel.h"
#include "os_time.h"
#include "os_sync.h"
#include "os_fifo.h"
#include "os_port.h"
#include "os_fmt.h"
#if defined(MAGENTA_FS_ENABLED)
#include "magenta_fs.h"
#endif
#include <stdarg.h>
#include <stddef.h>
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

#if defined(MAGENTA_NET_ENABLED) || defined(MAGENTA_HOST_TEST)
#define OS_SSH_TX_SIZE 2048U
#define OS_SSH_TX_MASK (OS_SSH_TX_SIZE - 1U)
#define OS_SSH_RX_SIZE 128U
#define OS_SSH_RX_MASK (OS_SSH_RX_SIZE - 1U)

static uint8_t  g_ssh_tx_buf[OS_SSH_TX_SIZE];
static uint32_t g_ssh_tx_head    = 0U;
static uint32_t g_ssh_tx_tail    = 0U;
static uint32_t g_ssh_tx_dropped = 0U;

static uint8_t  g_ssh_rx_buf[OS_SSH_RX_SIZE];
static uint32_t g_ssh_rx_head    = 0U;
static uint32_t g_ssh_rx_tail    = 0U;

static uint32_t g_ssh_session_gen    = 0U;
static uint32_t g_ssh_acked_gen      = 0U;
static bool     g_ssh_session_active = false;
static uint8_t  g_ssh_session_mode   = OS_SSH_MODE_NONE;
static char     g_ssh_exec_cmd[OS_SSH_EXEC_CMD_MAX];
static bool     g_ssh_done_flag      = false;
static int32_t  g_ssh_done_status    = 0;
static uint32_t g_ssh_done_gen       = 0U;
#if defined(MAGENTA_FS_ENABLED)
static uint16_t g_ssh_term_cols      = 80U;
static uint16_t g_ssh_term_rows      = 24U;
#endif
#endif

#if defined(MAGENTA_FS_ENABLED)
/* Static kernel staging buffers for VFS syscalls (zero MSP stack allocation) */
static uint8_t g_fs_svc_buf[OS_FS_MAX_RW_CHUNK];
static char    g_fs_svc_path1[OS_FS_PATH_MAX];
static char    g_fs_svc_path2[OS_FS_PATH_MAX];

/* Single UserApp job slot. The task keeps console_channel = OS_CONSOLE_CH_USERAPP forever: where its
 * output goes is decided here, so its faults can never touch the SSH session of the launcher. */
typedef struct {
    os_userapp_status_t st;
    const os_tcb_t     *tcb;           /* Registered UserApp task (NULL = feature unavailable) */
    const os_tcb_t     *owner;         /* Task that issued START */
    uint32_t            out_ssh_gen;   /* SSH session generation that owns foreground output */
    uint8_t             out_channel;   /* OS_CONSOLE_CH_USB / OS_CONSOLE_CH_SSH */
    bool                job_taken;     /* POLL_JOB already delivered the job */
    uint8_t             key_head;
    uint8_t             key_tail;
    uint8_t             keys[16];
} os_userapp_ctl_t;
static os_userapp_ctl_t g_userapp;

static bool os_copy_user_path(const os_tcb_t *tcb, uintptr_t user_ptr, char *dst, size_t max_len) {
    if (user_ptr == 0U || dst == NULL || max_len < 2U) {
        return false;
    }
    for (size_t i = 0U; i < max_len; i++) {
        if (!OS_Syscall_ValidateUserBuffer(tcb, user_ptr + i, 1U, false)) {
            return false;
        }
        char c = *(const volatile char *)(user_ptr + i);
        dst[i] = c;
        if (c == '\0') {
            return (i > 0U);
        }
    }
    return false; /* Missing NUL within max_len: reject without truncation */
}

static void os_fs_svc_finish_flash(uint64_t t0_us, bool flash_written) {
    if (flash_written) {
        uint32_t dur_us = (uint32_t)(OS_Port_GetTimeUs64() - t0_us);
        flash_hal_record_svc_us(dur_us);
        OS_Time_SyncToHwMs();
    }
}
#endif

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
#if defined(MAGENTA_NET_ENABLED) || defined(MAGENTA_HOST_TEST)
    g_ssh_tx_head        = 0U;
    g_ssh_tx_tail        = 0U;
    g_ssh_tx_dropped     = 0U;
    g_ssh_rx_head        = 0U;
    g_ssh_rx_tail        = 0U;
    g_ssh_session_gen    = 0U;
    g_ssh_acked_gen      = 0U;
    g_ssh_session_active = false;
    g_ssh_session_mode   = OS_SSH_MODE_NONE;
    g_ssh_exec_cmd[0]    = '\0';
    g_ssh_done_flag      = false;
    g_ssh_done_status    = 0;
    g_ssh_done_gen       = 0U;
#if defined(MAGENTA_FS_ENABLED)
    g_ssh_term_cols      = 80U;
    g_ssh_term_rows      = 24U;
#endif
#endif
#if defined(MAGENTA_FS_ENABLED)
    memset(&g_userapp, 0, sizeof(g_userapp));
#endif
    OS_EXIT_CRITICAL();
}

__attribute__((weak)) os_status_t OS_Kernel_GetNetInfo(os_net_info_t *out_info) {
    if (out_info == NULL) {
        return OS_ERR_PARAM;
    }
    memset(out_info, 0, sizeof(*out_info));
    out_info->state = (uint8_t)OS_NET_DISABLED;
    return OS_OK;
}

uint32_t OS_Syscall_GetConsoleTxDropped(void) {
    return g_tx_dropped;
}

#ifdef MAGENTA_HOST_TEST
/* Host-test-only hook to test TX ring buffer saturation directly */
int32_t OS_Syscall_HostConsoleTxEnqueue(const uint8_t *src, uint32_t len, uint32_t flags);
#endif

static bool ptr_in_user_mpu_domain(const os_tcb_t *tcb, uintptr_t ptr, size_t len,
                                   bool write, bool allow_shared_rw) {
    uint32_t count = tcb->mpu_region_count;
    if (count > OS_MPU_MAX_TASK_REGIONS) {
        count = OS_MPU_MAX_TASK_REGIONS;
    }
    for (uint32_t i = 0U; i < count; i++) {
        const os_mpu_region_t *reg = &tcb->mpu_regions[i];
        if ((reg->flags & OS_MPU_REG_FLAG_VALID) == 0U || reg->size == 0U) {
            continue;
        }
        /* Never allow kernel syscall byte-copy against device MMIO regions */
        if (reg->attr == OS_MPU_ATTR_USER_DEVICE_MMIO) {
            continue;
        }
        if (write) {
            if (reg->attr != OS_MPU_ATTR_USER_RW_DATA) {
                continue;
            }
            if (!allow_shared_rw && (reg->flags & OS_MPU_REG_FLAG_SHARED) != 0U) {
                continue;
            }
        } else {
            if (reg->attr != OS_MPU_ATTR_USER_RW_DATA && reg->attr != OS_MPU_ATTR_USER_RO_DATA) {
                continue;
            }
        }
        uintptr_t lo = reg->base;
        uintptr_t hi = lo + (uintptr_t)reg->size;
        if (hi > lo && ptr >= lo && ptr <= hi && len <= (hi - ptr)) {
            return true;
        }
    }
    return false;
}

/*
 * Validate user-space pointer against caller's authorized regions:
 *   - write == true:  [stack_base + OS_CTX_SW_FRAME_MAX, stack_top) OR USER_RW_DATA domain
 *   - write == false: [stack_base, stack_top) OR USER_RW/RO_DATA domain OR [FlashStart, FlashEnd)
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

    /* Privileged tasks (e.g., Console) are trusted; still reject wraparound */
    if ((tcb->flags & OS_TASK_FLAG_PRIVILEGED) != 0U) {
        return (ptr + len) >= ptr;
    }

    uintptr_t stk_base = (uintptr_t)tcb->stack_base;
    uintptr_t stk_top  = stk_base + (uintptr_t)tcb->stack_size_bytes;
    uintptr_t stk_lo   = write ? (stk_base + (uintptr_t)OS_CTX_SW_FRAME_MAX) : stk_base;

    if (stk_top > stk_lo && ptr >= stk_lo && ptr <= stk_top && len <= (stk_top - ptr)) {
        return true;
    }

    if (ptr_in_user_mpu_domain(tcb, ptr, len, write, true)) {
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

/*
 * Stricter validator for deferred kernel writes into a blocked task's buffer (QueueRecv, EventWait):
 *   - If ptr lies in a PRIVATE (!SHARED) USER_RW_DATA domain, allow immediately: private domains
 *     cannot overlap any other task's MPU regions (e.g. a peer's USER_RO_DATA PRO_URO mapping),
 *     so deferred writes from another task/ISR always hit the PRIVDEFENA RW background map.
 *   - SHARED USER_RW_DATA domains are rejected for deferred writes to prevent Handler-Mode
 *     MemManage if a peer maps the same memory as USER_RO_DATA.
 *   - If ptr lies in the caller's stack, require ptr >= (uintptr_t)frame + hw_frame_size so deferred
 *     writes can NEVER overwrite the {R4-R11, R12, LR/EXC_RETURN} software context saved by PendSV.
 */
bool OS_Syscall_ValidateBlockingOut(const os_tcb_t *tcb, const uint32_t *frame,
                                    uint32_t exc_return, uintptr_t ptr, size_t len) {
    if (!OS_Syscall_ValidateUserBuffer(tcb, ptr, len, true)) {
        return false;
    }
    if (len == 0U || (tcb->flags & OS_TASK_FLAG_PRIVILEGED) != 0U) {
        return true;
    }
    if (ptr_in_user_mpu_domain(tcb, ptr, len, true, false)) {
        return true;
    }
    /* Reject SHARED RW domains for deferred cross-task writes */
    if (ptr_in_user_mpu_domain(tcb, ptr, len, true, true)) {
        return false;
    }
    if (frame == NULL) {
        return false;
    }
    size_t hw_frame_size = ((exc_return & 0x10U) != 0U) ? 32U : 104U;
    uintptr_t min_allowed = (uintptr_t)frame + hw_frame_size;
    if (min_allowed < (uintptr_t)frame) {
        return false;
    }
    return ptr >= min_allowed;
}

/*
 * Safe byte-by-byte copy of a NUL-terminated user IPC name into a kernel stack buffer.
 * Rejects strings without NUL within OS_IPC_NAME_MAX bytes (never truncates).
 * Validates every single byte against caller's stack or Flash RO before dereferencing.
 */
static bool os_copy_user_name(const os_tcb_t *tcb, uintptr_t user_ptr,
                              char kname[OS_IPC_NAME_MAX], bool allow_null) {
    if (user_ptr == 0U) {
        if (!allow_null) {
            return false;
        }
        kname[0] = '\0';
        return true;
    }

    for (size_t i = 0U; i < OS_IPC_NAME_MAX; i++) {
        uintptr_t addr = user_ptr + i;
        if (addr < user_ptr || !OS_Syscall_ValidateUserBuffer(tcb, addr, 1U, false)) {
            return false;
        }
        char c = *(const volatile char *)addr;
        kname[i] = c;
        if (c == '\0') {
            return true;
        }
    }

    /* No NUL terminator found within OS_IPC_NAME_MAX bytes -> reject */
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

uint32_t OS_Syscall_HostConsoleTxPop(uint8_t *dst, uint32_t max_len) {
    uint32_t n = 0U;
    while (n < max_len && g_tx_tail != g_tx_head) {
        dst[n++] = g_tx_buf[g_tx_tail];
        g_tx_tail = (g_tx_tail + 1U) & OS_CONSOLE_TX_MASK;
    }
    return n;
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

#if defined(MAGENTA_NET_ENABLED) || defined(MAGENTA_HOST_TEST)
static int32_t ssh_tx_enqueue(const uint8_t *src, uint32_t len, uint32_t flags) {
    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();

    /* Reject writes from stale session generation or closed session */
    if (!g_ssh_session_active || g_ssh_acked_gen != g_ssh_session_gen) {
        OS_EXIT_CRITICAL();
        return (int32_t)OS_ERR_DESTROYED;
    }

    uint32_t used = (g_ssh_tx_head - g_ssh_tx_tail) & OS_SSH_TX_MASK;
    uint32_t free_space = (OS_SSH_TX_SIZE - 1U) - used;
    uint32_t to_copy = (len <= free_space) ? len : free_space;

    if (to_copy == 0U && len > 0U && (flags & OS_CONSOLE_WRITE_FINAL) == 0U) {
        /* Distinct signal to OS_SafePrintf: SSH channel full -> eligible for long backpressure */
        OS_EXIT_CRITICAL();
        return (int32_t)OS_ERR_RESOURCE_BUSY;
    }

    for (uint32_t i = 0U; i < to_copy; i++) {
        g_ssh_tx_buf[g_ssh_tx_head] = src[i];
        g_ssh_tx_head = (g_ssh_tx_head + 1U) & OS_SSH_TX_MASK;
    }

    if ((flags & OS_CONSOLE_WRITE_FINAL) != 0U && to_copy < len) {
        g_ssh_tx_dropped += (len - to_copy);
    }

    OS_EXIT_CRITICAL();
    return (int32_t)to_copy;
}

static int32_t ssh_rx_pop(void) {
    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();

    if (!g_ssh_session_active || g_ssh_acked_gen != g_ssh_session_gen) {
        OS_EXIT_CRITICAL();
        return (int32_t)OS_ERR_DESTROYED;
    }

    if (g_ssh_rx_head == g_ssh_rx_tail) {
        OS_EXIT_CRITICAL();
        return -1;
    }

    uint8_t ch = g_ssh_rx_buf[g_ssh_rx_tail];
    g_ssh_rx_tail = (g_ssh_rx_tail + 1U) & OS_SSH_RX_MASK;

    OS_EXIT_CRITICAL();
    return (int32_t)ch;
}

uint32_t OS_Console_SshStartSession(uint8_t mode, const char *exec_cmd) {
    /* Fail fast if Task_SshShell has been quarantined (TERMINATED) so clients do not hang */
    if (!OS_Kernel_IsConsoleChannelAlive(OS_CONSOLE_CH_SSH)) {
        return 0U;
    }

    /* Strict length check on EXEC command: reject >= OS_SSH_EXEC_CMD_MAX (64) without truncating */
    size_t cmd_len = 0U;
    if (mode == OS_SSH_MODE_EXEC) {
        if (exec_cmd == NULL) {
            return 0U;
        }
        bool found_nul = false;
        for (size_t i = 0U; i < OS_SSH_EXEC_CMD_MAX; i++) {
            if (exec_cmd[i] == '\0') {
                cmd_len = i;
                found_nul = true;
                break;
            }
        }
        if (!found_nul) {
            return 0U;
        }
    }

    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();

    g_ssh_session_gen++;
    if (g_ssh_session_gen == 0U) {
        g_ssh_session_gen = 1U;
    }
    g_ssh_tx_head        = 0U;
    g_ssh_tx_tail        = 0U;
    g_ssh_rx_head        = 0U;
    g_ssh_rx_tail        = 0U;
    g_ssh_session_active = true;
    g_ssh_session_mode   = mode;
    g_ssh_done_flag      = false;
    g_ssh_done_status    = 0;
    g_ssh_done_gen       = 0U;

    /* Clear it all: the whole buffer is copied to the shell, previous command included */
    memset(g_ssh_exec_cmd, 0, sizeof(g_ssh_exec_cmd));
    if (mode == OS_SSH_MODE_EXEC) {
        memcpy(g_ssh_exec_cmd, exec_cmd, cmd_len);
    }

    uint32_t gen = g_ssh_session_gen;
    OS_EXIT_CRITICAL();
    return gen;
}

void OS_Console_SshEndSession(void) {
    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();
    g_ssh_session_active = false;
    g_ssh_session_mode   = OS_SSH_MODE_NONE;
#if defined(MAGENTA_FS_ENABLED)
    g_ssh_term_cols      = 80U;
    g_ssh_term_rows      = 24U;
#endif
    g_ssh_session_gen++;
    if (g_ssh_session_gen == 0U) {
        g_ssh_session_gen = 1U;
    }
    OS_EXIT_CRITICAL();
}

/* Atomically abort an active SSH shell/exec session upon User Fault containment:
 *   - Publishes done=true with exit_code (e.g. 139) for current gen so magenta_sshd exits cleanly
 *   - Deactivates g_ssh_session_active & clears g_ssh_acked_gen so a restarted Task_SshShell
 *     will NOT re-execute the crashed exec command before magenta_sshd closes the channel. */
void OS_Console_SshAbortSession(int32_t exit_code) {
    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();
    if (g_ssh_session_active) {
        g_ssh_done_flag      = true;
        g_ssh_done_status    = exit_code;
        g_ssh_done_gen       = g_ssh_session_gen;
        g_ssh_session_active = false;
        g_ssh_session_mode   = OS_SSH_MODE_NONE;
        g_ssh_acked_gen      = 0U;
    }
    OS_EXIT_CRITICAL();
}

uint32_t OS_Console_SshRxPush(const uint8_t *src, uint32_t len) {
    if (src == NULL || len == 0U) {
        return 0U;
    }
    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();

    if (!g_ssh_session_active) {
        OS_EXIT_CRITICAL();
        return 0U;
    }

    uint32_t accepted = 0U;
    for (uint32_t i = 0U; i < len; i++) {
        uint32_t next_head = (g_ssh_rx_head + 1U) & OS_SSH_RX_MASK;
        if (next_head == g_ssh_rx_tail) {
            break;
        }
        g_ssh_rx_buf[g_ssh_rx_head] = src[i];
        g_ssh_rx_head = next_head;
        accepted++;
    }

    OS_EXIT_CRITICAL();
    return accepted;
}

uint32_t OS_Console_SshTxPop(uint8_t *dst, uint32_t max_len) {
    if (dst == NULL || max_len == 0U) {
        return 0U;
    }
    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();

    uint32_t count = 0U;
    while (count < max_len && g_ssh_tx_tail != g_ssh_tx_head) {
        dst[count++] = g_ssh_tx_buf[g_ssh_tx_tail];
        g_ssh_tx_tail = (g_ssh_tx_tail + 1U) & OS_SSH_TX_MASK;
    }

    OS_EXIT_CRITICAL();
    return count;
}

uint32_t OS_Console_SshTxAvailable(void) {
    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();
    uint32_t avail = (g_ssh_tx_head - g_ssh_tx_tail) & OS_SSH_TX_MASK;
    OS_EXIT_CRITICAL();
    return avail;
}

bool OS_Console_SshIsDone(uint32_t gen, int32_t *out_exit_code) {
    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();
    bool done = g_ssh_done_flag && (g_ssh_done_gen == gen);
    if (done && out_exit_code != NULL) {
        *out_exit_code = g_ssh_done_status;
    }
    OS_EXIT_CRITICAL();
    return done;
}

static os_status_t ssh_session_poll_impl(os_ssh_session_ev_t *out_ev) {
    if (out_ev == NULL) {
        return OS_ERR_PARAM;
    }
    memset(out_ev, 0, sizeof(*out_ev));
    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();
    out_ev->gen    = g_ssh_session_gen;
    out_ev->active = g_ssh_session_active ? 1U : 0U;
    out_ev->mode   = g_ssh_session_mode;
    if (g_ssh_session_active) {
        memcpy(out_ev->exec_cmd, g_ssh_exec_cmd, OS_SSH_EXEC_CMD_MAX);
        g_ssh_acked_gen = g_ssh_session_gen;
    }
    OS_EXIT_CRITICAL();
    return OS_OK;
}

static os_status_t ssh_session_done_impl(uint32_t gen, int32_t exit_code) {
    os_status_t st = OS_ERR_DESTROYED;
    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();
    if (g_ssh_session_active && gen == g_ssh_session_gen && gen == g_ssh_acked_gen) {
        g_ssh_done_flag   = true;
        g_ssh_done_status = exit_code;
        g_ssh_done_gen    = gen;
        st = OS_OK;
    }
    OS_EXIT_CRITICAL();
    return st;
}

uint32_t OS_Console_GetSshTxDropped(void) {
    return g_ssh_tx_dropped;
}

#if defined(MAGENTA_FS_ENABLED)
void OS_Console_SshSetTermSize(uint16_t cols, uint16_t rows) {
    OS_CRITICAL_STATE();
    OS_ENTER_CRITICAL();
    g_ssh_term_cols = (cols < 40U) ? 40U : ((cols > 200U) ? 200U : cols);
    g_ssh_term_rows = (rows < 10U) ? 10U : ((rows > 60U) ? 60U : rows);
    OS_EXIT_CRITICAL();
}
#endif

#ifdef MAGENTA_HOST_TEST
int32_t OS_Syscall_HostSshWrite(const uint8_t *src, uint32_t len, uint32_t flags) {
    return ssh_tx_enqueue(src, len, flags);
}

int32_t OS_Syscall_HostSshGetc(void) {
    return ssh_rx_pop();
}

os_status_t OS_Syscall_HostSshSessionPoll(os_ssh_session_ev_t *out_ev) {
    return ssh_session_poll_impl(out_ev);
}

os_status_t OS_Syscall_HostSshSessionDone(uint32_t gen, int32_t exit_code) {
    return ssh_session_done_impl(gen, exit_code);
}
#endif
#endif

#if defined(MAGENTA_FS_ENABLED)
/* =========================================================================
 * UserApp job control (SYSCALL_USERAPP_CTL)
 * ========================================================================= */
os_status_t OS_UserApp_RegisterTask(os_tcb_t *tcb) {
    const uint32_t allowed = OS_CAP_DEFAULT_USER | OS_CAP_FS_READ | OS_CAP_FS_WRITE;
    if (tcb == NULL || tcb->console_channel != OS_CONSOLE_CH_USERAPP) {
        return OS_ERR_PARAM;
    }
    if (OS_Kernel_IsStarted() || g_userapp.tcb != NULL ||
        (tcb->flags & (OS_TASK_FLAG_PRIVILEGED | OS_TASK_FLAG_SYS_ADMIN)) != 0U ||
        (tcb->caps & ~allowed) != 0U) {
        return OS_ERR_PERM;
    }
    g_userapp.tcb = tcb;
    return OS_OK;
}

void OS_UserApp_OnTaskFaultOrExit(const os_tcb_t *tcb) {
    if (tcb == NULL || g_userapp.st.running == 0U) {
        return;
    }
    if (tcb == g_userapp.tcb) {
        static const char k_msg[] = "terminated by a contained fault";
        memset(&g_userapp.st.result, 0, sizeof(g_userapp.st.result));
        g_userapp.st.result.exit_code = OS_USERAPP_EXIT_FAULT;
        g_userapp.st.result.error     = OS_USERAPP_EXIT_FAULT;
        memcpy(g_userapp.st.result.err_msg, k_msg, sizeof(k_msg));
        g_userapp.st.running = 0U;
    } else if (tcb == g_userapp.owner && g_userapp.st.mode != OS_USERAPP_MODE_RUN_BG) {
        g_userapp.st.stop_req = 1U; /* Foreground job lost its shell */
    }
}

/* True while the SSH session that launched the foreground job is still the active one */
static bool userapp_ssh_session_valid(void) {
#if defined(MAGENTA_NET_ENABLED) || defined(MAGENTA_HOST_TEST)
    return g_ssh_session_active && g_ssh_session_gen == g_userapp.out_ssh_gen &&
           g_ssh_acked_gen == g_userapp.out_ssh_gen;
#else
    return false;
#endif
}

static int32_t userapp_console_write(const uint8_t *src, uint32_t len, uint32_t flags) {
    if (currentTCB != g_userapp.tcb) {
        return (int32_t)OS_ERR_PERM;
    }
    if (g_userapp.st.running == 0U || !g_userapp.job_taken) {
        return (int32_t)OS_ERR_DESTROYED;
    }
    if (g_userapp.st.mode == OS_USERAPP_MODE_RUN_BG) {
        /* Background: keep the tail for `jobs`, never block, never write into an SSH session */
        char *log = g_userapp.st.last_log;
        uint32_t used = 0U;
        while (used < OS_USERAPP_LOG_MAX - 1U && log[used] != '\0') {
            used++;
        }
        for (uint32_t i = 0U; i < len; i++) {
            if (used == OS_USERAPP_LOG_MAX - 1U) {
                memmove(log, log + 1, used - 1U);
                used--;
            }
            log[used++] = (src[i] == 0U) ? ' ' : (char)src[i];
        }
        log[used] = '\0';
        if (g_userapp.out_channel == OS_CONSOLE_CH_USB) {
            (void)console_tx_enqueue(src, len, OS_CONSOLE_WRITE_FINAL);
        }
        return (int32_t)len;
    }
#if defined(MAGENTA_NET_ENABLED) || defined(MAGENTA_HOST_TEST)
    if (g_userapp.out_channel == OS_CONSOLE_CH_SSH) {
        return userapp_ssh_session_valid() ? ssh_tx_enqueue(src, len, flags)
                                           : (int32_t)OS_ERR_DESTROYED;
    }
#endif
    return console_tx_enqueue(src, len, flags);
}

static int32_t userapp_start(uintptr_t user_job) {
    if (!OS_Syscall_ValidateUserBuffer(currentTCB, user_job, sizeof(os_userapp_job_t), false)) {
        return (int32_t)OS_ERR_PARAM;
    }
    if (g_userapp.tcb == NULL || g_userapp.tcb->state == OS_TASK_STATE_TERMINATED) {
        return (int32_t)OS_ERR_DESTROYED; /* Quarantined: fail fast instead of hanging the shell */
    }
    if (g_userapp.st.running != 0U) {
        return (int32_t)OS_ERR_RESOURCE_BUSY;
    }
    uint8_t mode = 0U;
    os_byte_copy(&mode, (const void *)(user_job + offsetof(os_userapp_job_t, mode)), 1U);
    if (mode != OS_USERAPP_MODE_CHECK && mode != OS_USERAPP_MODE_RUN_FG &&
        mode != OS_USERAPP_MODE_RUN_BG) {
        return (int32_t)OS_ERR_PARAM;
    }
    if (!os_copy_user_path(currentTCB, user_job + offsetof(os_userapp_job_t, path),
                           g_fs_svc_path1, sizeof(g_fs_svc_path1))) {
        return (int32_t)OS_ERR_PARAM;
    }

    uint32_t id = (g_userapp.st.run_count + 1U) & 0x7FFFFFFFU;
    memset(&g_userapp.st, 0, sizeof(g_userapp.st));
    /* Copy only this path: the scratch buffer still holds the tail of paths used by other tasks */
    memcpy(g_userapp.st.path, g_fs_svc_path1, strlen(g_fs_svc_path1) + 1U);
    g_userapp.st.mode      = mode;
    g_userapp.st.run_count = (id == 0U) ? 1U : id;
    g_userapp.owner        = currentTCB;
    g_userapp.out_channel  = OS_CONSOLE_CH_USB;
    g_userapp.out_ssh_gen  = 0U;
#if defined(MAGENTA_NET_ENABLED) || defined(MAGENTA_HOST_TEST)
    if (currentTCB->console_channel == OS_CONSOLE_CH_SSH) {
        g_userapp.out_channel = OS_CONSOLE_CH_SSH;
        g_userapp.out_ssh_gen = g_ssh_acked_gen;
    }
#endif
    g_userapp.job_taken  = false;
    g_userapp.key_head   = 0U;
    g_userapp.key_tail   = 0U;
    g_userapp.st.running = 1U;
    return (int32_t)g_userapp.st.run_count;
}

static int32_t userapp_ctl(uint32_t op, uint32_t arg) {
    if (currentTCB == NULL) {
        return (int32_t)OS_ERR_PERM;
    }
    const bool is_app = (g_userapp.tcb != NULL && currentTCB == g_userapp.tcb);

    if (op == OS_USERAPP_OP_START || op == OS_USERAPP_OP_STOP || op == OS_USERAPP_OP_STATUS) {
        if ((currentTCB->caps & OS_CAP_APP_EXEC) == 0U) {
            return (int32_t)OS_ERR_PERM;
        }
        if (op == OS_USERAPP_OP_START) {
            return userapp_start((uintptr_t)arg);
        }
        if (op == OS_USERAPP_OP_STOP) {
            if (g_userapp.st.running == 0U) {
                return (int32_t)OS_ERR_NOT_FOUND;
            }
            g_userapp.st.stop_req = 1U;
            return (int32_t)OS_OK;
        }
        if (!OS_Syscall_ValidateUserBuffer(currentTCB, (uintptr_t)arg, sizeof(os_userapp_status_t), true)) {
            return (int32_t)OS_ERR_PARAM;
        }
        g_userapp.st.quarantined = (g_userapp.tcb == NULL ||
                                    g_userapp.tcb->state == OS_TASK_STATE_TERMINATED) ? 1U : 0U;
        os_byte_copy((void *)(uintptr_t)arg, &g_userapp.st, sizeof(g_userapp.st));
        return (int32_t)OS_OK;
    }

    if (op == OS_USERAPP_OP_PUSH_KEY) {
        if (currentTCB != g_userapp.owner || g_userapp.st.running == 0U ||
            g_userapp.st.mode != OS_USERAPP_MODE_RUN_FG) {
            return (int32_t)OS_ERR_PERM;
        }
        uint8_t next = (uint8_t)((g_userapp.key_head + 1U) % sizeof(g_userapp.keys));
        if (next == g_userapp.key_tail) {
            return (int32_t)OS_ERR_RESOURCE_BUSY;
        }
        g_userapp.keys[g_userapp.key_head] = (uint8_t)arg;
        g_userapp.key_head = next;
        return (int32_t)OS_OK;
    }

    if (!is_app) {
        return (op >= OS_USERAPP_OP_POLL_JOB && op <= OS_USERAPP_OP_GET_KEY)
               ? (int32_t)OS_ERR_PERM : (int32_t)OS_ERR_PARAM;
    }

    switch (op) {
        case OS_USERAPP_OP_POLL_JOB: {
            if (!OS_Syscall_ValidateUserBuffer(currentTCB, (uintptr_t)arg, sizeof(os_userapp_job_t), true)) {
                return (int32_t)OS_ERR_PARAM;
            }
            if (g_userapp.st.running == 0U || g_userapp.job_taken) {
                return (int32_t)OS_ERR_NOT_FOUND;
            }
            uint8_t hdr[4] = { g_userapp.st.mode, 0U, 0U, 0U };
            os_byte_copy((void *)(uintptr_t)arg, hdr, sizeof(hdr));
            os_byte_copy((void *)((uintptr_t)arg + offsetof(os_userapp_job_t, path)),
                         g_userapp.st.path, sizeof(g_userapp.st.path));
            g_userapp.job_taken = true;
            return (int32_t)OS_OK;
        }
        case OS_USERAPP_OP_CHECK_STOP:
            if (g_userapp.st.running == 0U || g_userapp.st.stop_req != 0U) {
                return 1;
            }
            return (g_userapp.st.mode != OS_USERAPP_MODE_RUN_BG &&
                    g_userapp.out_channel == OS_CONSOLE_CH_SSH &&
                    !userapp_ssh_session_valid()) ? 1 : 0;
        case OS_USERAPP_OP_FINISH:
            if (!OS_Syscall_ValidateUserBuffer(currentTCB, (uintptr_t)arg, sizeof(os_userapp_result_t), false)) {
                return (int32_t)OS_ERR_PARAM;
            }
            if (g_userapp.st.running == 0U || !g_userapp.job_taken) {
                return (int32_t)OS_ERR_NOT_FOUND;
            }
            OS_Fs_CloseTaskFds(currentTCB);
            os_byte_copy(&g_userapp.st.result, (const void *)(uintptr_t)arg, sizeof(g_userapp.st.result));
            g_userapp.st.result.err_msg[OS_USERAPP_MSG_MAX - 1U] = '\0';
            g_userapp.st.running = 0U;
            return (int32_t)OS_OK;
        case OS_USERAPP_OP_GET_KEY: {
            if (g_userapp.st.mode != OS_USERAPP_MODE_RUN_FG || g_userapp.key_head == g_userapp.key_tail) {
                return -1;
            }
            uint8_t ch = g_userapp.keys[g_userapp.key_tail];
            g_userapp.key_tail = (uint8_t)((g_userapp.key_tail + 1U) % sizeof(g_userapp.keys));
            return (int32_t)ch;
        }
        default:
            return (int32_t)OS_ERR_PARAM;
    }
}
#endif /* MAGENTA_FS_ENABLED */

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
#if defined(MAGENTA_FS_ENABLED)
            /* Ring full: leave the data in the USB stack, which makes the host wait (long pastes) */
            if (((g_rx_head + 1U) & OS_CONSOLE_RX_MASK) == *(volatile uint32_t *)&g_rx_tail) {
                break;
            }
#endif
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
 * Writes return values into frame[0] (and frame[1] for 64-bit returns), EXCEPT when a
 * blocking IPC call returns OS_INTERNAL_BLOCKED — in that case OS_Kernel_WakeTask writes
 * the final status directly into wait_ret_slot (&frame[0]) upon wakeup/timeout/destroy.
 */
void OS_Syscall_Handler(uint32_t id, uint32_t *frame, uint32_t exc_return) {
    if (frame == NULL) {
        return;
    }

    switch (id) {
        case SYSCALL_YIELD:
            OS_Kernel_YieldTurn();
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
#if defined(MAGENTA_FS_ENABLED)
            if (currentTCB != NULL && currentTCB->console_channel == OS_CONSOLE_CH_USERAPP) {
                frame[0] = (uint32_t)userapp_console_write(kbuf, len, flags);
                break;
            }
#endif
#if defined(MAGENTA_NET_ENABLED) || defined(MAGENTA_HOST_TEST)
            if (currentTCB != NULL && currentTCB->console_channel == OS_CONSOLE_CH_SSH) {
                frame[0] = (uint32_t)ssh_tx_enqueue(kbuf, len, flags);
            } else {
                frame[0] = (uint32_t)console_tx_enqueue(kbuf, len, flags);
            }
#else
            frame[0] = (uint32_t)console_tx_enqueue(kbuf, len, flags);
#endif
            break;
        }

        case SYSCALL_CONSOLE_GETC:
#if defined(MAGENTA_FS_ENABLED)
            if (currentTCB != NULL && currentTCB->console_channel == OS_CONSOLE_CH_USERAPP) {
                frame[0] = (uint32_t)OS_ERR_PERM; /* Keys only through OS_USERAPP_OP_GET_KEY */
                break;
            }
#endif
#if defined(MAGENTA_NET_ENABLED) || defined(MAGENTA_HOST_TEST)
            if (currentTCB != NULL && currentTCB->console_channel == OS_CONSOLE_CH_SSH) {
                frame[0] = (uint32_t)ssh_rx_pop();
            } else {
                frame[0] = (uint32_t)console_rx_pop();
            }
#else
            frame[0] = (uint32_t)console_rx_pop();
#endif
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
            if (currentTCB == NULL || (currentTCB->caps & OS_CAP_REBOOT) == 0U) {
                frame[0] = (uint32_t)OS_ERR_PERM;
                break;
            }
#ifndef MAGENTA_HOST_TEST
            OS_Port_Reboot();
#endif
            frame[0] = (uint32_t)OS_OK;
            break;

        case SYSCALL_GET_LAST_FAULT: {
            if (currentTCB == NULL || (currentTCB->caps & OS_CAP_FAULT_VIEW) == 0U) {
                frame[0] = (uint32_t)OS_ERR_PERM;
                break;
            }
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
            /* Per-task capability + GPIO pin bitmask (never allows CYW43 23/24/25/29 by default) */
            if (currentTCB == NULL ||
                (currentTCB->caps & OS_CAP_GPIO) == 0U ||
                pin >= 32U ||
                ((currentTCB->allowed_gpio_mask & (1UL << pin)) == 0U)) {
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

        /* ================= Phase 2: Layer 2 IPC & Sync ================= */

        case SYSCALL_IPC_FIND: {
            char kname[OS_IPC_NAME_MAX];
            if (!os_copy_user_name(currentTCB, (uintptr_t)frame[0], kname, false)) {
                frame[0] = (uint32_t)OS_ERR_PARAM;
                break;
            }
            frame[0] = (uint32_t)OS_Internal_IpcFind(kname);
            break;
        }

        case SYSCALL_SEM_CREATE: {
            char kname[OS_IPC_NAME_MAX];
            if (!os_copy_user_name(currentTCB, (uintptr_t)frame[0], kname, true)) {
                frame[0] = (uint32_t)OS_ERR_PARAM;
                break;
            }
            frame[0] = (uint32_t)OS_Internal_SemCreate(kname, frame[1], frame[2]);
            break;
        }

        case SYSCALL_SEM_DESTROY:
            frame[0] = (uint32_t)OS_Internal_SemDestroy((os_handle_t)frame[0]);
            break;

        case SYSCALL_SEM_WAIT: {
            int32_t r = OS_Internal_SemWait((os_handle_t)frame[0], frame[1], &frame[0]);
            if (r != OS_INTERNAL_BLOCKED) {
                frame[0] = (uint32_t)r;
            }
            break;
        }

        case SYSCALL_SEM_POST:
            frame[0] = (uint32_t)OS_Internal_SemPost((os_handle_t)frame[0]);
            break;

        case SYSCALL_MUTEX_CREATE: {
            char kname[OS_IPC_NAME_MAX];
            if (!os_copy_user_name(currentTCB, (uintptr_t)frame[0], kname, true)) {
                frame[0] = (uint32_t)OS_ERR_PARAM;
                break;
            }
            frame[0] = (uint32_t)OS_Internal_MutexCreate(kname);
            break;
        }

        case SYSCALL_MUTEX_DESTROY:
            frame[0] = (uint32_t)OS_Internal_MutexDestroy((os_handle_t)frame[0]);
            break;

        case SYSCALL_MUTEX_LOCK: {
            int32_t r = OS_Internal_MutexLock((os_handle_t)frame[0], frame[1], &frame[0]);
            if (r != OS_INTERNAL_BLOCKED) {
                frame[0] = (uint32_t)r;
            }
            break;
        }

        case SYSCALL_MUTEX_UNLOCK:
            frame[0] = (uint32_t)OS_Internal_MutexUnlock((os_handle_t)frame[0]);
            break;

        case SYSCALL_QUEUE_CREATE: {
            char kname[OS_IPC_NAME_MAX];
            if (!os_copy_user_name(currentTCB, (uintptr_t)frame[0], kname, true)) {
                frame[0] = (uint32_t)OS_ERR_PARAM;
                break;
            }
            frame[0] = (uint32_t)OS_Internal_QueueCreate(kname, frame[1], frame[2]);
            break;
        }

        case SYSCALL_QUEUE_DESTROY:
            frame[0] = (uint32_t)OS_Internal_QueueDestroy((os_handle_t)frame[0]);
            break;

        case SYSCALL_QUEUE_SEND: {
            os_handle_t h       = (os_handle_t)frame[0];
            uintptr_t user_item = (uintptr_t)frame[1];
            uint32_t timeout_ms = frame[2];
            uint32_t item_size  = 0U;
            os_status_t st = OS_Internal_QueueGetItemSize(h, &item_size);
            if (st != OS_OK) {
                frame[0] = (uint32_t)st;
                break;
            }
            if (!OS_Syscall_ValidateUserBuffer(currentTCB, user_item, item_size, false)) {
                frame[0] = (uint32_t)OS_ERR_PARAM;
                break;
            }
            int32_t r = OS_Internal_QueueSend(h, (const void *)user_item, timeout_ms, &frame[0]);
            if (r != OS_INTERNAL_BLOCKED) {
                frame[0] = (uint32_t)r;
            }
            break;
        }

        case SYSCALL_QUEUE_RECV: {
            os_handle_t h      = (os_handle_t)frame[0];
            uintptr_t user_out = (uintptr_t)frame[1];
            uint32_t timeout_ms = frame[2];
            uint32_t item_size = 0U;
            os_status_t st = OS_Internal_QueueGetItemSize(h, &item_size);
            if (st != OS_OK) {
                frame[0] = (uint32_t)st;
                break;
            }
            /* Strictly validate above SVC hardware frame even for OS_NO_WAIT */
            if (!OS_Syscall_ValidateBlockingOut(currentTCB, frame, exc_return, user_out, item_size)) {
                frame[0] = (uint32_t)OS_ERR_PARAM;
                break;
            }
            int32_t r = OS_Internal_QueueRecv(h, (void *)user_out, timeout_ms, &frame[0]);
            if (r != OS_INTERNAL_BLOCKED) {
                frame[0] = (uint32_t)r;
            }
            break;
        }

        case SYSCALL_QUEUE_STATS: {
            os_handle_t h        = (os_handle_t)frame[0];
            uintptr_t user_count = (uintptr_t)frame[1];
            uintptr_t user_space = (uintptr_t)frame[2];
            if (user_count != 0U &&
                !OS_Syscall_ValidateUserBuffer(currentTCB, user_count, sizeof(uint32_t), true)) {
                frame[0] = (uint32_t)OS_ERR_PARAM;
                break;
            }
            if (user_space != 0U &&
                !OS_Syscall_ValidateUserBuffer(currentTCB, user_space, sizeof(uint32_t), true)) {
                frame[0] = (uint32_t)OS_ERR_PARAM;
                break;
            }
            uint32_t cnt = 0U, spc = 0U;
            os_status_t st = OS_Internal_QueueGetStats(h, &cnt, &spc);
            if (st == OS_OK) {
                if (user_count != 0U) os_byte_copy((void *)user_count, &cnt, sizeof(cnt));
                if (user_space != 0U) os_byte_copy((void *)user_space, &spc, sizeof(spc));
            }
            frame[0] = (uint32_t)st;
            break;
        }

        case SYSCALL_EVENT_CREATE: {
            char kname[OS_IPC_NAME_MAX];
            if (!os_copy_user_name(currentTCB, (uintptr_t)frame[0], kname, true)) {
                frame[0] = (uint32_t)OS_ERR_PARAM;
                break;
            }
            frame[0] = (uint32_t)OS_Internal_EventCreate(kname);
            break;
        }

        case SYSCALL_EVENT_DESTROY:
            frame[0] = (uint32_t)OS_Internal_EventDestroy((os_handle_t)frame[0]);
            break;

        case SYSCALL_EVENT_SET:
            frame[0] = (uint32_t)OS_Internal_EventSet((os_handle_t)frame[0], frame[1]);
            break;

        case SYSCALL_EVENT_CLEAR:
            frame[0] = (uint32_t)OS_Internal_EventClear((os_handle_t)frame[0], frame[1]);
            break;

        case SYSCALL_EVENT_WAIT: {
            uintptr_t user_req = (uintptr_t)frame[0];
            /* Strictly validate entire request struct above SVC hardware frame even for OS_NO_WAIT */
            if (!OS_Syscall_ValidateBlockingOut(currentTCB, frame, exc_return,
                                                user_req, sizeof(os_event_wait_req_t))) {
                frame[0] = (uint32_t)OS_ERR_PARAM;
                break;
            }
            os_event_wait_req_t kreq;
            os_byte_copy(&kreq, (const void *)user_req, sizeof(kreq));
            uint32_t *user_matched = (uint32_t *)(user_req + offsetof(os_event_wait_req_t, matched_bits));
            int32_t r = OS_Internal_EventWait(kreq.handle, kreq.wait_mask, kreq.options,
                                              user_matched, kreq.timeout_ms, &frame[0]);
            if (r != OS_INTERNAL_BLOCKED) {
                frame[0] = (uint32_t)r;
            }
            break;
        }

        case SYSCALL_GET_IPC_INFO: {
            uint32_t idx       = frame[0];
            uintptr_t user_ptr = (uintptr_t)frame[1];
            if (!OS_Syscall_ValidateUserBuffer(currentTCB, user_ptr, sizeof(os_ipc_info_t), true)) {
                frame[0] = (uint32_t)OS_ERR_PARAM;
                break;
            }
            os_ipc_info_t kinfo;
            memset(&kinfo, 0, sizeof(kinfo));
            os_status_t st = OS_Ipc_GetInfo(idx, &kinfo);
            if (st == OS_OK) {
                os_byte_copy((void *)user_ptr, &kinfo, sizeof(kinfo));
            }
            frame[0] = (uint32_t)st;
            break;
        }

        case SYSCALL_GET_SELF_INFO: {
            uintptr_t user_ptr = (uintptr_t)frame[0];
            if (!OS_Syscall_ValidateUserBuffer(currentTCB, user_ptr, sizeof(os_task_info_t), true)) {
                frame[0] = (uint32_t)OS_ERR_PARAM;
                break;
            }
            os_task_info_t kinfo;
            memset(&kinfo, 0, sizeof(kinfo));
            os_status_t st = OS_Kernel_GetSelfInfo(&kinfo);
            if (st == OS_OK) {
                os_byte_copy((void *)user_ptr, &kinfo, sizeof(kinfo));
            }
            frame[0] = (uint32_t)st;
            break;
        }

        case SYSCALL_GET_NET_INFO: {
            if (currentTCB == NULL || (currentTCB->caps & OS_CAP_NET_INFO) == 0U) {
                frame[0] = (uint32_t)OS_ERR_PERM;
                break;
            }
            uintptr_t user_ptr = (uintptr_t)frame[0];
            if (!OS_Syscall_ValidateUserBuffer(currentTCB, user_ptr, sizeof(os_net_info_t), true)) {
                frame[0] = (uint32_t)OS_ERR_PARAM;
                break;
            }
            os_net_info_t knet;
            memset(&knet, 0, sizeof(knet));
            os_status_t st = OS_Kernel_GetNetInfo(&knet);
            if (st == OS_OK) {
                os_byte_copy((void *)user_ptr, &knet, sizeof(knet));
            }
            frame[0] = (uint32_t)st;
            break;
        }

        case SYSCALL_CONSOLE_SESSION: {
#if defined(MAGENTA_NET_ENABLED) || defined(MAGENTA_HOST_TEST)
            if (currentTCB == NULL || currentTCB->console_channel != OS_CONSOLE_CH_SSH) {
                frame[0] = (uint32_t)OS_ERR_PERM;
                break;
            }
            uint32_t op = frame[0];
            if (op == OS_CONSOLE_SESSION_OP_POLL) {
                uintptr_t user_ptr = (uintptr_t)frame[1];
                if (!OS_Syscall_ValidateUserBuffer(currentTCB, user_ptr, sizeof(os_ssh_session_ev_t), true)) {
                    frame[0] = (uint32_t)OS_ERR_PARAM;
                    break;
                }
                os_ssh_session_ev_t kev;
                os_status_t st = ssh_session_poll_impl(&kev);
                if (st == OS_OK) {
                    os_byte_copy((void *)user_ptr, &kev, sizeof(kev));
                }
                frame[0] = (uint32_t)st;
            } else if (op == OS_CONSOLE_SESSION_OP_DONE) {
                uint32_t gen    = frame[1];
                int32_t  status = (int32_t)frame[2];
#if defined(MAGENTA_FS_ENABLED)
                OS_Fs_CloseTaskFds(currentTCB);
#endif
                frame[0] = (uint32_t)ssh_session_done_impl(gen, status);
            } else {
                frame[0] = (uint32_t)OS_ERR_PARAM;
            }
#else
            frame[0] = (uint32_t)OS_ERR_PERM;
#endif
            break;
        }

        case SYSCALL_GET_TASK_CAPS: {
            if (currentTCB == NULL || (currentTCB->caps & OS_CAP_FAULT_VIEW) == 0U) {
                frame[0] = (uint32_t)OS_ERR_PERM;
                break;
            }
            uint32_t idx       = frame[0];
            uintptr_t user_ptr = (uintptr_t)frame[1];
            if (!OS_Syscall_ValidateUserBuffer(currentTCB, user_ptr, sizeof(os_task_caps_info_t), true)) {
                frame[0] = (uint32_t)OS_ERR_PARAM;
                break;
            }
            os_task_caps_info_t kcaps;
            memset(&kcaps, 0, sizeof(kcaps));
            os_status_t st = OS_Kernel_GetTaskCapsInfo(idx, &kcaps);
            if (st == OS_OK) {
                os_byte_copy((void *)user_ptr, &kcaps, sizeof(kcaps));
            }
            frame[0] = (uint32_t)st;
            break;
        }

        case SYSCALL_GET_FAULT_RING: {
            if (currentTCB == NULL || (currentTCB->caps & OS_CAP_FAULT_VIEW) == 0U) {
                frame[0] = (uint32_t)OS_ERR_PERM;
                break;
            }
            uint32_t idx       = frame[0];
            uintptr_t user_ptr = (uintptr_t)frame[1];
            if (!OS_Syscall_ValidateUserBuffer(currentTCB, user_ptr, sizeof(os_fault_record_t), true)) {
                frame[0] = (uint32_t)OS_ERR_PARAM;
                break;
            }
            os_fault_record_t krec;
            memset(&krec, 0, sizeof(krec));
            if (OS_Port_GetFaultRing(idx, &krec)) {
                os_byte_copy((void *)user_ptr, &krec, sizeof(krec));
                frame[0] = (uint32_t)OS_OK;
            } else {
                frame[0] = (uint32_t)OS_ERR_NOT_FOUND;
            }
            break;
        }

#if defined(MAGENTA_FS_ENABLED)
        case SYSCALL_FS_OPEN: {
            uintptr_t path_ptr = (uintptr_t)frame[0];
            uint32_t  flags    = frame[1];
            if (!os_copy_user_path(currentTCB, path_ptr, g_fs_svc_path1, sizeof(g_fs_svc_path1))) {
                frame[0] = (uint32_t)OS_ERR_PARAM;
                break;
            }
            frame[0] = (uint32_t)OS_Fs_Open(currentTCB, g_fs_svc_path1, flags);
            break;
        }

        case SYSCALL_FS_FLUSH: {
            int32_t fd = (int32_t)frame[0];
            uint64_t t0 = OS_Port_GetTimeUs64();
            bool wrote = false;
            os_status_t st = OS_Fs_Flush(currentTCB, fd, &wrote);
            os_fs_svc_finish_flash(t0, wrote);
            frame[0] = (uint32_t)st;
            break;
        }

        case SYSCALL_FS_CLOSE: {
            int32_t  fd    = (int32_t)frame[0];
            uint32_t abort = frame[1];
            if (abort != 0U) {
                frame[0] = (uint32_t)OS_Fs_Abort(currentTCB, fd);
                break;
            }
            uint64_t t0 = OS_Port_GetTimeUs64();
            bool wrote = false;
            os_status_t st = OS_Fs_Close(currentTCB, fd, &wrote);
            os_fs_svc_finish_flash(t0, wrote);
            frame[0] = (uint32_t)st;
            break;
        }

        case SYSCALL_FS_READ: {
            int32_t   fd       = (int32_t)frame[0];
            uintptr_t user_ptr = (uintptr_t)frame[1];
            uint32_t  len      = frame[2];
            if (len > OS_FS_MAX_RW_CHUNK) {
                len = OS_FS_MAX_RW_CHUNK;
            }
            if (!OS_Syscall_ValidateUserBuffer(currentTCB, user_ptr, len, true)) {
                frame[0] = (uint32_t)OS_ERR_PARAM;
                break;
            }
            int32_t n = OS_Fs_Read(currentTCB, fd, g_fs_svc_buf, len);
            if (n > 0) {
                os_byte_copy((void *)user_ptr, g_fs_svc_buf, (size_t)n);
            }
            frame[0] = (uint32_t)n;
            break;
        }

        case SYSCALL_FS_WRITE: {
            int32_t   fd       = (int32_t)frame[0];
            uintptr_t user_ptr = (uintptr_t)frame[1];
            uint32_t  len      = frame[2];
            if (len > OS_FS_MAX_RW_CHUNK) {
                len = OS_FS_MAX_RW_CHUNK;
            }
            if (!OS_Syscall_ValidateUserBuffer(currentTCB, user_ptr, len, false)) {
                frame[0] = (uint32_t)OS_ERR_PARAM;
                break;
            }
            if (len > 0U) {
                os_byte_copy(g_fs_svc_buf, (const void *)user_ptr, len);
            }
            uint64_t t0 = OS_Port_GetTimeUs64();
            bool wrote = false;
            int32_t n = OS_Fs_Write(currentTCB, fd, g_fs_svc_buf, len, &wrote);
            os_fs_svc_finish_flash(t0, wrote);
            frame[0] = (uint32_t)n;
            break;
        }

        case SYSCALL_FS_STAT: {
            uintptr_t path_ptr = (uintptr_t)frame[0];
            uintptr_t out_ptr  = (uintptr_t)frame[1];
            if (!os_copy_user_path(currentTCB, path_ptr, g_fs_svc_path1, sizeof(g_fs_svc_path1)) ||
                !OS_Syscall_ValidateUserBuffer(currentTCB, out_ptr, sizeof(os_fs_stat_t), true)) {
                frame[0] = (uint32_t)OS_ERR_PARAM;
                break;
            }
            os_fs_stat_t kst;
            os_status_t st = OS_Fs_Stat(currentTCB, g_fs_svc_path1, &kst);
            if (st == OS_OK) {
                os_byte_copy((void *)out_ptr, &kst, sizeof(kst));
            }
            frame[0] = (uint32_t)st;
            break;
        }

        case SYSCALL_FS_READDIR: {
            uintptr_t path_ptr = (uintptr_t)frame[0];
            uint32_t  idx      = frame[1];
            uintptr_t out_ptr  = (uintptr_t)frame[2];
            if (!os_copy_user_path(currentTCB, path_ptr, g_fs_svc_path1, sizeof(g_fs_svc_path1)) ||
                !OS_Syscall_ValidateUserBuffer(currentTCB, out_ptr, sizeof(os_fs_dirent_t), true)) {
                frame[0] = (uint32_t)OS_ERR_PARAM;
                break;
            }
            os_fs_dirent_t kde;
            os_status_t st = OS_Fs_Readdir(currentTCB, g_fs_svc_path1, idx, &kde);
            if (st == OS_OK) {
                os_byte_copy((void *)out_ptr, &kde, sizeof(kde));
            }
            frame[0] = (uint32_t)st;
            break;
        }

        case SYSCALL_FS_MKDIR: {
            uintptr_t path_ptr = (uintptr_t)frame[0];
            if (!os_copy_user_path(currentTCB, path_ptr, g_fs_svc_path1, sizeof(g_fs_svc_path1))) {
                frame[0] = (uint32_t)OS_ERR_PARAM;
                break;
            }
            uint64_t t0 = OS_Port_GetTimeUs64();
            bool wrote = false;
            os_status_t st = OS_Fs_Mkdir(currentTCB, g_fs_svc_path1, &wrote);
            os_fs_svc_finish_flash(t0, wrote);
            frame[0] = (uint32_t)st;
            break;
        }

        case SYSCALL_FS_UNLINK: {
            uintptr_t path_ptr = (uintptr_t)frame[0];
            if (!os_copy_user_path(currentTCB, path_ptr, g_fs_svc_path1, sizeof(g_fs_svc_path1))) {
                frame[0] = (uint32_t)OS_ERR_PARAM;
                break;
            }
            uint64_t t0 = OS_Port_GetTimeUs64();
            bool wrote = false;
            os_status_t st = OS_Fs_Unlink(currentTCB, g_fs_svc_path1, &wrote);
            os_fs_svc_finish_flash(t0, wrote);
            frame[0] = (uint32_t)st;
            break;
        }

        case SYSCALL_FS_RMDIR: {
            uintptr_t path_ptr = (uintptr_t)frame[0];
            if (!os_copy_user_path(currentTCB, path_ptr, g_fs_svc_path1, sizeof(g_fs_svc_path1))) {
                frame[0] = (uint32_t)OS_ERR_PARAM;
                break;
            }
            uint64_t t0 = OS_Port_GetTimeUs64();
            bool wrote = false;
            os_status_t st = OS_Fs_Rmdir(currentTCB, g_fs_svc_path1, &wrote);
            os_fs_svc_finish_flash(t0, wrote);
            frame[0] = (uint32_t)st;
            break;
        }

        case SYSCALL_FS_RENAME: {
            uintptr_t old_ptr = (uintptr_t)frame[0];
            uintptr_t new_ptr = (uintptr_t)frame[1];
            if (!os_copy_user_path(currentTCB, old_ptr, g_fs_svc_path1, sizeof(g_fs_svc_path1)) ||
                !os_copy_user_path(currentTCB, new_ptr, g_fs_svc_path2, sizeof(g_fs_svc_path2))) {
                frame[0] = (uint32_t)OS_ERR_PARAM;
                break;
            }
            uint64_t t0 = OS_Port_GetTimeUs64();
            bool wrote = false;
            os_status_t st = OS_Fs_Rename(currentTCB, g_fs_svc_path1, g_fs_svc_path2, &wrote);
            os_fs_svc_finish_flash(t0, wrote);
            frame[0] = (uint32_t)st;
            break;
        }

        case SYSCALL_FS_INFO: {
            uintptr_t out_ptr = (uintptr_t)frame[0];
            if (!OS_Syscall_ValidateUserBuffer(currentTCB, out_ptr, sizeof(os_fs_info_t), true)) {
                frame[0] = (uint32_t)OS_ERR_PARAM;
                break;
            }
            os_fs_info_t kinfo;
            os_status_t st = OS_Fs_GetInfo(currentTCB, &kinfo);
            if (st == OS_OK) {
                os_byte_copy((void *)out_ptr, &kinfo, sizeof(kinfo));
            }
            frame[0] = (uint32_t)st;
            break;
        }

        case SYSCALL_FS_MKFS: {
            uint64_t t0 = OS_Port_GetTimeUs64();
            bool wrote = false;
            os_status_t st = OS_Fs_Mkfs(currentTCB, &wrote);
            os_fs_svc_finish_flash(t0, wrote);
            frame[0] = (uint32_t)st;
            break;
        }

        case SYSCALL_USERAPP_CTL:
            frame[0] = (uint32_t)userapp_ctl(frame[0], frame[1]);
            break;

        case SYSCALL_CONSOLE_TERM_SZ: {
            uintptr_t out_ptr = (uintptr_t)frame[0];
            if (!OS_Syscall_ValidateUserBuffer(currentTCB, out_ptr, sizeof(uint32_t), true)) {
                frame[0] = (uint32_t)OS_ERR_PARAM;
                break;
            }
            uint16_t cols = 80U;
            uint16_t rows = 24U;
#if defined(MAGENTA_NET_ENABLED) || defined(MAGENTA_HOST_TEST)
            if (currentTCB != NULL && currentTCB->console_channel == OS_CONSOLE_CH_SSH) {
                OS_CRITICAL_STATE();
                OS_ENTER_CRITICAL();
                cols = g_ssh_term_cols;
                rows = g_ssh_term_rows;
                OS_EXIT_CRITICAL();
            }
#endif
            uint32_t packed = (((uint32_t)cols) << 16) | (uint32_t)rows;
            os_byte_copy((void *)out_ptr, &packed, sizeof(packed));
            frame[0] = (uint32_t)OS_OK;
            break;
        }
#endif /* MAGENTA_FS_ENABLED */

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

/* --- Phase 2 IPC User-Mode Wrappers --- */

__attribute__((naked)) os_handle_t OS_IpcFind(const char *name) {
    (void)name;
    __asm volatile ("svc #12\n\tbx lr");
}

__attribute__((naked)) os_handle_t OS_SemCreate(const char *name, uint32_t initial_count, uint32_t max_count) {
    (void)name; (void)initial_count; (void)max_count;
    __asm volatile ("svc #13\n\tbx lr");
}

__attribute__((naked)) os_status_t OS_SemDestroy(os_handle_t handle) {
    (void)handle;
    __asm volatile ("svc #14\n\tbx lr");
}

__attribute__((naked)) os_status_t OS_SemWait(os_handle_t handle, uint32_t timeout_ms) {
    (void)handle; (void)timeout_ms;
    __asm volatile ("svc #15\n\tbx lr");
}

__attribute__((naked)) os_status_t OS_SemPost(os_handle_t handle) {
    (void)handle;
    __asm volatile ("svc #16\n\tbx lr");
}

__attribute__((naked)) os_handle_t OS_MutexCreate(const char *name) {
    (void)name;
    __asm volatile ("svc #17\n\tbx lr");
}

__attribute__((naked)) os_status_t OS_MutexDestroy(os_handle_t handle) {
    (void)handle;
    __asm volatile ("svc #18\n\tbx lr");
}

__attribute__((naked)) os_status_t OS_MutexLock(os_handle_t handle, uint32_t timeout_ms) {
    (void)handle; (void)timeout_ms;
    __asm volatile ("svc #19\n\tbx lr");
}

__attribute__((naked)) os_status_t OS_MutexUnlock(os_handle_t handle) {
    (void)handle;
    __asm volatile ("svc #20\n\tbx lr");
}

__attribute__((naked)) os_handle_t OS_QueueCreate(const char *name, uint32_t item_size, uint32_t capacity) {
    (void)name; (void)item_size; (void)capacity;
    __asm volatile ("svc #21\n\tbx lr");
}

__attribute__((naked)) os_status_t OS_QueueDestroy(os_handle_t handle) {
    (void)handle;
    __asm volatile ("svc #22\n\tbx lr");
}

__attribute__((naked)) os_status_t OS_QueueSend(os_handle_t handle, const void *item, uint32_t timeout_ms) {
    (void)handle; (void)item; (void)timeout_ms;
    __asm volatile ("svc #23\n\tbx lr");
}

__attribute__((naked)) os_status_t OS_QueueRecv(os_handle_t handle, void *out_item, uint32_t timeout_ms) {
    (void)handle; (void)out_item; (void)timeout_ms;
    __asm volatile ("svc #24\n\tbx lr");
}

__attribute__((naked)) os_status_t OS_QueueStats(os_handle_t handle, uint32_t *out_count, uint32_t *out_space) {
    (void)handle; (void)out_count; (void)out_space;
    __asm volatile ("svc #25\n\tbx lr");
}

__attribute__((naked)) os_handle_t OS_EventCreate(const char *name) {
    (void)name;
    __asm volatile ("svc #26\n\tbx lr");
}

__attribute__((naked)) os_status_t OS_EventDestroy(os_handle_t handle) {
    (void)handle;
    __asm volatile ("svc #27\n\tbx lr");
}

__attribute__((naked)) os_status_t OS_EventSet(os_handle_t handle, uint32_t bits) {
    (void)handle; (void)bits;
    __asm volatile ("svc #28\n\tbx lr");
}

__attribute__((naked)) os_status_t OS_EventClear(os_handle_t handle, uint32_t bits) {
    (void)handle; (void)bits;
    __asm volatile ("svc #29\n\tbx lr");
}

__attribute__((naked, noinline)) os_status_t OS_EventWaitRaw(os_event_wait_req_t *req) {
    (void)req;
    __asm volatile ("svc #30\n\tbx lr");
}

os_status_t OS_EventWait(os_handle_t handle, uint32_t wait_mask, uint32_t options,
                         uint32_t *out_bits, uint32_t timeout_ms) {
    os_event_wait_req_t req;
    req.handle       = handle;
    req.wait_mask    = wait_mask;
    req.options      = options;
    req.timeout_ms   = timeout_ms;
    req.matched_bits = 0U;

    os_status_t st = OS_EventWaitRaw(&req);
    if (st == OS_OK && out_bits != NULL) {
        *out_bits = req.matched_bits;
    }
    return st;
}

__attribute__((naked)) os_status_t OS_GetIpcInfo(uint32_t index, os_ipc_info_t *out_info) {
    (void)index; (void)out_info;
    __asm volatile ("svc #31\n\tbx lr");
}

__attribute__((naked)) os_status_t OS_GetSelfInfo(os_task_info_t *out_info) {
    (void)out_info;
    __asm volatile ("svc #32\n\tbx lr");
}

__attribute__((naked)) os_status_t OS_GetNetInfo(os_net_info_t *out_info) {
    (void)out_info;
    __asm volatile ("svc #33\n\tbx lr");
}

static __attribute__((naked, noinline)) os_status_t os_svc_console_session(uint32_t op, uint32_t a1, uint32_t a2) {
    (void)op; (void)a1; (void)a2;
    __asm volatile ("svc #34\n\tbx lr");
}

os_status_t OS_ConsoleSessionPoll(os_ssh_session_ev_t *out_ev) {
    return os_svc_console_session(OS_CONSOLE_SESSION_OP_POLL, (uint32_t)(uintptr_t)out_ev, 0U);
}

os_status_t OS_ConsoleSessionDone(uint32_t gen, int32_t exit_code) {
    return os_svc_console_session(OS_CONSOLE_SESSION_OP_DONE, gen, (uint32_t)exit_code);
}

__attribute__((naked)) os_status_t OS_GetTaskCaps(uint32_t index, os_task_caps_info_t *out_info) {
    (void)index; (void)out_info;
    __asm volatile ("svc #35\n\tbx lr");
}

__attribute__((naked)) os_status_t OS_GetFaultRing(uint32_t index, os_fault_record_t *out_record) {
    (void)index; (void)out_record;
    __asm volatile ("svc #36\n\tbx lr");
}

#if defined(MAGENTA_FS_ENABLED)
__attribute__((naked)) int32_t OS_FsOpen(const char *path, uint32_t flags) {
    (void)path; (void)flags;
    __asm volatile ("svc #37\n\tbx lr");
}

static __attribute__((naked, noinline)) os_status_t os_svc_fs_close_raw(int32_t fd, uint32_t abort_flag) {
    (void)fd; (void)abort_flag;
    __asm volatile ("svc #38\n\tbx lr");
}

__attribute__((naked)) os_status_t OS_FsFlush(int32_t fd) {
    (void)fd;
    __asm volatile ("svc #51\n\tbx lr");
}

/* 2-SVC Close (ADR-0007): flushes final data block in SVC #51 (returning to Thread Mode
 * so Wi-Fi IO_IRQ_BANK0 & scheduler can run), then commits superblock in SVC #38. */
os_status_t OS_FsClose(int32_t fd) {
    (void)OS_FsFlush(fd);
    return os_svc_fs_close_raw(fd, 0U);
}

os_status_t OS_FsAbort(int32_t fd) {
    return os_svc_fs_close_raw(fd, 1U);
}

__attribute__((naked)) int32_t OS_FsRead(int32_t fd, void *buf, uint32_t len) {
    (void)fd; (void)buf; (void)len;
    __asm volatile ("svc #39\n\tbx lr");
}

__attribute__((naked)) int32_t OS_FsWrite(int32_t fd, const void *buf, uint32_t len) {
    (void)fd; (void)buf; (void)len;
    __asm volatile ("svc #40\n\tbx lr");
}

__attribute__((naked)) os_status_t OS_FsStat(const char *path, os_fs_stat_t *out) {
    (void)path; (void)out;
    __asm volatile ("svc #41\n\tbx lr");
}

__attribute__((naked)) os_status_t OS_FsReaddir(const char *path, uint32_t index, os_fs_dirent_t *out) {
    (void)path; (void)index; (void)out;
    __asm volatile ("svc #42\n\tbx lr");
}

__attribute__((naked)) os_status_t OS_FsMkdir(const char *path) {
    (void)path;
    __asm volatile ("svc #43\n\tbx lr");
}

__attribute__((naked)) os_status_t OS_FsUnlink(const char *path) {
    (void)path;
    __asm volatile ("svc #44\n\tbx lr");
}

__attribute__((naked)) os_status_t OS_FsRmdir(const char *path) {
    (void)path;
    __asm volatile ("svc #45\n\tbx lr");
}

__attribute__((naked)) os_status_t OS_FsRename(const char *old_path, const char *new_path) {
    (void)old_path; (void)new_path;
    __asm volatile ("svc #46\n\tbx lr");
}

__attribute__((naked)) os_status_t OS_FsInfo(os_fs_info_t *out) {
    (void)out;
    __asm volatile ("svc #47\n\tbx lr");
}

__attribute__((naked)) os_status_t OS_FsMkfs(void) {
    __asm volatile ("svc #50\n\tbx lr");
}

static __attribute__((naked, noinline)) int32_t os_svc_userapp_ctl(uint32_t op, uint32_t arg) {
    (void)op; (void)arg;
    __asm volatile ("svc #49\n\tbx lr");
}

int32_t OS_UserAppStart(const os_userapp_job_t *job) {
    return os_svc_userapp_ctl(OS_USERAPP_OP_START, (uint32_t)(uintptr_t)job);
}
os_status_t OS_UserAppStop(void) {
    return (os_status_t)os_svc_userapp_ctl(OS_USERAPP_OP_STOP, 0U);
}
os_status_t OS_UserAppStatus(os_userapp_status_t *out) {
    return (os_status_t)os_svc_userapp_ctl(OS_USERAPP_OP_STATUS, (uint32_t)(uintptr_t)out);
}
os_status_t OS_UserAppPollJob(os_userapp_job_t *out) {
    return (os_status_t)os_svc_userapp_ctl(OS_USERAPP_OP_POLL_JOB, (uint32_t)(uintptr_t)out);
}
int32_t OS_UserAppCheckStop(void) {
    return os_svc_userapp_ctl(OS_USERAPP_OP_CHECK_STOP, 0U);
}
os_status_t OS_UserAppFinish(const os_userapp_result_t *res) {
    return (os_status_t)os_svc_userapp_ctl(OS_USERAPP_OP_FINISH, (uint32_t)(uintptr_t)res);
}
os_status_t OS_UserAppPushKey(uint8_t ch) {
    return (os_status_t)os_svc_userapp_ctl(OS_USERAPP_OP_PUSH_KEY, (uint32_t)ch);
}
int32_t OS_UserAppGetKey(void) {
    return os_svc_userapp_ctl(OS_USERAPP_OP_GET_KEY, 0U);
}

static __attribute__((naked, noinline)) os_status_t os_svc_console_term_sz(uint32_t *out_packed) {
    (void)out_packed;
    __asm volatile ("svc #48\n\tbx lr");
}

os_status_t OS_ConsoleGetTermSize(uint16_t *out_cols, uint16_t *out_rows) {
    if (out_cols == NULL || out_rows == NULL) {
        return OS_ERR_PARAM;
    }
    uint32_t packed = 0U;
    os_status_t st = os_svc_console_term_sz(&packed);
    if (st == OS_OK) {
        *out_cols = (uint16_t)(packed >> 16);
        *out_rows = (uint16_t)(packed & 0xFFFFU);
    }
    return st;
}
#endif /* MAGENTA_FS_ENABLED */

/*
 * User-mode formatted print:
 *   - Formats into a 160-byte stack buffer via stateless os_vsnprintf (truncated cleanly at 159 chars)
 *   - Sends in <= 128-byte chunks via SYSCALL_CONSOLE_WRITE
 *   - Channel 0 (USB): bounded to 10 attempts x 1 ms (~10 ms max, unchanged from Phase 1/2)
 *   - Channel 1 (SSH): signaled by OS_ERR_RESOURCE_BUSY when TX ring is full -> extends retry
 *     budget up to ~2000 ms (200 x 10 ms) to tolerate slow TCP/SSH windows, aborting immediately
 *     if the session closes (OS_ERR_DESTROYED).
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
        int max_attempts = 10; /* Default USB budget: 10 x 1 ms */
        bool is_ssh_backpressure = false;

        for (int attempt = 0; attempt < max_attempts && sent_chunk < chunk; attempt++) {
            uint32_t flags = (attempt == (max_attempts - 1)) ? OS_CONSOLE_WRITE_FINAL : 0U;
            int32_t written = OS_ConsoleWrite(&buf[offset + sent_chunk], chunk - sent_chunk, flags);
            if (written == (int32_t)OS_ERR_RESOURCE_BUSY) {
                /* SSH TX ring full: expand retry budget to ~2000 ms without ever affecting USB */
                if (!is_ssh_backpressure) {
                    is_ssh_backpressure = true;
                    max_attempts = 210;
                }
                OS_Delay((attempt < 10) ? 1U : 10U);
                continue;
            }
            if (written < 0) {
                return;
            }
            sent_chunk += (uint32_t)written;
            if (sent_chunk < chunk && attempt < (max_attempts - 1)) {
                OS_Delay((is_ssh_backpressure && attempt >= 10) ? 10U : 1U);
            }
        }
        offset += chunk;
    }
}

/*
 * Non-blocking single-attempt log for privileged network/driver tasks (CYW43_PRINTF, LWIP_PLATFORM_DIAG).
 * Never calls OS_Delay or touches stdio_usb directly, preventing lock-holder priority inversion.
 */
void OS_LogPrintfNonBlocking(const char *format, ...) {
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
        (void)console_tx_enqueue((const uint8_t *)&buf[offset], chunk, OS_CONSOLE_WRITE_FINAL);
        offset += chunk;
    }
}

#endif /* MAGENTA_HOST_TEST */
