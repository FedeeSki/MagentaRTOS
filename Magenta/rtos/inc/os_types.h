#ifndef OS_TYPES_H
#define OS_TYPES_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

typedef uint32_t os_stack_t;
typedef uint64_t os_tick_t;
typedef uint8_t  os_priority_t;

/* Scheduler configuration (ADR-0002) */
#define OS_MAX_PRIORITIES        32U
#define OS_PRIO_IDLE             0U
#define OS_PRIO_MIN_USER         1U
#define OS_PRIO_MAX_USER         (OS_MAX_PRIORITIES - 1U)

/* Context save & stack safety constants (ARMv8-M) */
#define OS_PORT_SW_FRAME_BYTES     40U   /* R4-R11, R12, LR (10 words) */
#define OS_PORT_FPU_SW_FRAME_BYTES 64U   /* S16-S31 (16 words) */
#define OS_CTX_SW_FRAME_MAX        (OS_PORT_SW_FRAME_BYTES + OS_PORT_FPU_SW_FRAME_BYTES) /* 104 bytes */
#define OS_TASK_MIN_STACK_BYTES    256U  /* Must cover HW FPU (104) + SW FPU (104) + margin, multiple of 32 */
#define OS_STACK_WATERMARK_PATTERN 0xA5A5A5A5UL
#define OS_TASK_NAME_MAX           16U

/* Task States (uint8_t) */
#define OS_TASK_STATE_READY      0U
#define OS_TASK_STATE_RUNNING    1U
#define OS_TASK_STATE_BLOCKED    2U
#define OS_TASK_STATE_SLEEPING   3U
#define OS_TASK_STATE_TERMINATED 4U

/* Task Flags (uint8_t) */
#define OS_TASK_FLAG_NONE        0x00U
#define OS_TASK_FLAG_PRIVILEGED  (1U << 0)
#define OS_TASK_FLAG_FPU_ACTIVE  (1U << 1)
#define OS_TASK_FLAG_STATIC      (1U << 2)
#define OS_TASK_FLAG_SYS_ADMIN   (1U << 3)

/* Fault types */
#define OS_FAULT_NONE            0U
#define OS_FAULT_HARDFAULT       1U
#define OS_FAULT_MEMMANAGE       2U
#define OS_FAULT_BUSFAULT        3U
#define OS_FAULT_USAGEFAULT      4U
#define OS_FAULT_STACK_CORRUPT   5U

/* Forward declarations */
struct os_mutex;

/**
 * Task Control Block (TCB)
 *
 * The first 4 fields have fixed ARMv8-M ABI offsets verified via _Static_assert
 * (under #if defined(__arm__)) to match os_port_asm.s:
 *   offset  0: stackPtr
 *   offset  4: stack_base
 *   offset  8: stack_size_bytes
 *   offset 12: flags
 */
typedef struct os_tcb {
    /* --- Assembly ABI header (fixed offsets on 32-bit ARM) --- */
    os_stack_t      *stackPtr;         /* Offset 0  */
    os_stack_t      *stack_base;       /* Offset 4  */
    uint32_t         stack_size_bytes; /* Offset 8  (always in bytes, multiple of 32) */
    uint8_t          flags;            /* Offset 12 */
    uint8_t          state;            /* Offset 13 */
    os_priority_t    priority;         /* Offset 14 */
    os_priority_t    base_priority;    /* Offset 15 */

    /* --- Kernel metadata & accounting --- */
    uint32_t         task_id;
    char             name[OS_TASK_NAME_MAX];
    os_tick_t        wake_tick;        /* Absolute 64-bit wake tick when SLEEPING */
    uint64_t         cpu_time_us;      /* Accumulated CPU execution time in microseconds */

    /* --- Kernel intrusive list pointers (disjoint lists, no aliasing) --- */
    struct os_tcb   *all_next;         /* Global task list */
    struct os_tcb   *ready_next;       /* Circular doubly-linked ready queue */
    struct os_tcb   *ready_prev;       /* Circular doubly-linked ready queue */
    struct os_tcb   *sleep_next;       /* Sorted sleep queue (ascending wake_tick) */
    struct os_tcb   *wait_next;        /* Sync wait list (semaphore / mutex) */
    struct os_mutex *owned_mutexes;    /* Chain of mutexes currently owned by this task */
} os_tcb_t;

typedef enum {
    OS_OK = 0,
    OS_ERR_PARAM = -1,
    OS_ERR_STACK_OVERFLOW = -2,
    OS_ERR_RESOURCE_BUSY = -3,
    OS_ERR_PERM = -4,
    OS_ERR_NOT_FOUND = -5,
    OS_ERR_OVERRUN = -6,
    OS_ERR_FAULT = -7
} os_status_t;

/* User-space DTO for SYSCALL_GET_TASK_INFO (no kernel pointers!) */
typedef struct {
    uint32_t      task_id;
    char          name[OS_TASK_NAME_MAX];
    uint8_t       state;
    os_priority_t priority;
    os_priority_t base_priority;
    uint8_t       flags;
    uint32_t      stack_size_bytes;
    uint32_t      stack_hwm_bytes;     /* Peak stack usage measured from watermark */
    uint64_t      cpu_time_us;
} os_task_info_t;

/* User-space DTO for SYSCALL_GET_MEM_INFO */
typedef struct {
    uint32_t sram_total_bytes;
    uint32_t sram_static_used_bytes;
    uint32_t kernel_stack_bytes;
    uint32_t tasks_stack_total_bytes;
    uint32_t flash_used_bytes;
    uint32_t console_tx_dropped;
    uint64_t hw_time_us;
} os_mem_info_t;

/* Fault crash record preserved across watchdog reboot in .uninitialized_data */
#define OS_FAULT_RECORD_MAGIC 0xFA17C0DEU

typedef struct {
    uint32_t magic;
    uint32_t checksum;
    uint32_t fault_type;
    uint32_t cfsr;
    uint32_t hfsr;
    uint32_t mmfar;
    uint32_t bfar;
    uint32_t exc_return;
    uint32_t frame_ptr;
    uint32_t pc;
    uint32_t lr;
    uint32_t psr;
    uint32_t task_id;
    char     task_name[OS_TASK_NAME_MAX];
    uint8_t  frame_valid;
    uint8_t  reserved[3];
} os_fault_record_t;

#endif /* OS_TYPES_H */
