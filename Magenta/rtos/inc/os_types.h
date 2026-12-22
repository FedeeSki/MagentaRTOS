#ifndef OS_TYPES_H
#define OS_TYPES_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

typedef uint32_t os_stack_t;
typedef uint64_t os_tick_t;
typedef uint8_t  os_priority_t;
typedef int32_t  os_handle_t;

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
#define OS_TASK_ID_KERNEL          0xFFFFFFFFUL

/* Timeout constants */
#define OS_NO_WAIT                 0U
#define OS_WAIT_FOREVER            0xFFFFFFFFUL

/* IPC Object Pools & Handle configuration (compile-time overridable for Phase 3 lwIP) */
#ifndef OS_MAX_SEMS
#define OS_MAX_SEMS                16U
#endif
#ifndef OS_MAX_MUTEXES
#define OS_MAX_MUTEXES             16U
#endif
#ifndef OS_MAX_QUEUES
#define OS_MAX_QUEUES              8U
#endif
#ifndef OS_QUEUE_SLOT_BYTES
#define OS_QUEUE_SLOT_BYTES        512U
#endif
#ifndef OS_MAX_EVENTS
#define OS_MAX_EVENTS              8U
#endif
#define OS_IPC_NAME_MAX            16U

/* Opaque handle layout: [0 | type:3 (bits 28..30) | gen:20 (bits 8..27) | idx:8 (bits 0..7)] */
#define OS_HANDLE_INVALID          ((os_handle_t)-1)
#define OS_HANDLE_TYPE_SHIFT       28U
#define OS_HANDLE_TYPE_MASK        0x7UL
#define OS_HANDLE_GEN_SHIFT        8U
#define OS_HANDLE_GEN_MASK         0xFFFFFUL
#define OS_HANDLE_IDX_MASK         0xFFUL

/* IPC object types */
#define OS_OBJ_NONE                0U
#define OS_OBJ_SEM                 1U
#define OS_OBJ_MUTEX               2U
#define OS_OBJ_QUEUE               3U
#define OS_OBJ_EVENT               4U

/* Blocked wait object types (stored in TCB) */
#define OS_WAIT_NONE               0U
#define OS_WAIT_SEM                1U
#define OS_WAIT_MUTEX              2U
#define OS_WAIT_QUEUE_SEND         3U
#define OS_WAIT_QUEUE_RECV         4U
#define OS_WAIT_EVENT              5U

/* Event Flags wait options */
#define OS_EVENT_WAIT_ANY          0x00U
#define OS_EVENT_WAIT_ALL          (1U << 0)
#define OS_EVENT_CLEAR_ON_EXIT     (1U << 1)

/* Task States (uint8_t) */
#define OS_TASK_STATE_READY        0U
#define OS_TASK_STATE_RUNNING      1U
#define OS_TASK_STATE_BLOCKED      2U
#define OS_TASK_STATE_SLEEPING     3U
#define OS_TASK_STATE_TERMINATED   4U

/* Task Flags (uint8_t) */
#define OS_TASK_FLAG_NONE          0x00U
#define OS_TASK_FLAG_PRIVILEGED    (1U << 0)
#define OS_TASK_FLAG_FPU_ACTIVE    (1U << 1)
#define OS_TASK_FLAG_STATIC        (1U << 2)
#define OS_TASK_FLAG_SYS_ADMIN     (1U << 3)

/* Fault types */
#define OS_FAULT_NONE              0U
#define OS_FAULT_HARDFAULT         1U
#define OS_FAULT_MEMMANAGE         2U
#define OS_FAULT_BUSFAULT          3U
#define OS_FAULT_USAGEFAULT        4U
#define OS_FAULT_STACK_CORRUPT     5U

/* Internal kernel-only status returned when a syscall has blocked the caller */
#define OS_INTERNAL_BLOCKED        1

typedef enum {
    OS_OK = 0,
    OS_ERR_PARAM = -1,
    OS_ERR_STACK_OVERFLOW = -2,
    OS_ERR_RESOURCE_BUSY = -3,
    OS_ERR_PERM = -4,
    OS_ERR_NOT_FOUND = -5,
    OS_ERR_OVERRUN = -6,
    OS_ERR_FAULT = -7,
    OS_ERR_TIMEOUT = -8,
    OS_ERR_INVALID_HANDLE = -9,
    OS_ERR_DESTROYED = -10,
    OS_ERR_NO_MEM = -11,
    OS_ERR_EXISTS = -12,
    OS_ERR_DEADLOCK = -13
} os_status_t;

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
    os_tick_t        wake_tick;        /* Absolute 64-bit wake/timeout tick */
    uint64_t         cpu_time_us;      /* Accumulated CPU execution time in microseconds */

    /* --- Kernel intrusive list pointers (disjoint lists, no aliasing) --- */
    struct os_tcb   *all_next;         /* Global task list */
    struct os_tcb   *ready_next;       /* Circular doubly-linked ready queue */
    struct os_tcb   *ready_prev;       /* Circular doubly-linked ready queue */
    struct os_tcb   *sleep_next;       /* Doubly-linked sorted sleep/timeout queue */
    struct os_tcb   *sleep_prev;       /* Doubly-linked sorted sleep/timeout queue */
    struct os_tcb   *wait_next;        /* IPC wait list (semaphore / mutex / queue / event) */
    struct os_mutex *owned_mutexes;    /* Chain of mutexes currently owned by this task */
    struct os_mutex *blocked_mutex;    /* Mutex currently blocking this task (transitive PI) */

    /* --- Unified IPC blocking & syscall wake-result state --- */
    uint8_t          in_sleep_list;    /* 1 iff linked in sorted sleep_list */
    uint8_t          wait_obj_type;    /* OS_WAIT_* */
    uint8_t          wait_obj_idx;     /* Pool index of blocking IPC object */
    uint8_t          _pad_wait;
    uint32_t        *wait_ret_slot;    /* Pointer to stacked R0 during blocking SVC (NULL otherwise) */
    void            *wait_buf;         /* Validated user buffer for QueueSend/Recv or EventWait */
    uint32_t         wait_mask;        /* Event wait bitmask */
    uint32_t         wait_options;     /* Event wait options (OS_EVENT_WAIT_*) */
    os_status_t      wait_result;      /* Final status delivered by OS_Kernel_WakeTask */
} os_tcb_t;

/* User-space DTO for SYSCALL_GET_TASK_INFO / SYSCALL_GET_SELF_INFO (no kernel pointers!) */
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

/* User-space DTO for SYSCALL_GET_IPC_INFO (shell `ipc` command) */
typedef struct {
    os_handle_t handle;
    uint8_t     type;                  /* OS_OBJ_SEM / MUTEX / QUEUE / EVENT */
    uint8_t     reserved[3];
    char        name[OS_IPC_NAME_MAX];
    uint32_t    val1;                  /* Sem: count | Mutex: lock_count | Queue: count    | Event: bits */
    uint32_t    val2;                  /* Sem: max   | Mutex: owner_prio | Queue: capacity | Event: 0    */
    uint32_t    waiters;               /* Total blocked tasks on this object */
    uint32_t    owner_id;              /* Mutex owner task_id, or OS_TASK_ID_KERNEL if none */
} os_ipc_info_t;

/* User-space request struct passed in R0 for SYSCALL_EVENT_WAIT (5 params -> 1 reg) */
typedef struct {
    os_handle_t handle;
    uint32_t    wait_mask;
    uint32_t    options;
    uint32_t    timeout_ms;
    uint32_t    matched_bits;          /* Output written safely by kernel on OS_OK */
} os_event_wait_req_t;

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
