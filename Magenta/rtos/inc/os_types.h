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

/* Round-Robin turn between equal priorities. The slack absorbs tick jitter, so that a
 * full tick measured as 999 us still ends the turn. */
#define OS_RR_QUANTUM_US         1000U
#define OS_RR_SLACK_US           20U
#define OS_RR_YIELD              0xFFFFFFFFU /* slice_us value: give up the turn now */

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

/* Per-task IPC access list size: one bit for every slot of the four kernel object pools */
#define OS_IPC_ACCESS_SLOTS        (OS_MAX_SEMS + OS_MAX_MUTEXES + OS_MAX_QUEUES + OS_MAX_EVENTS)
#define OS_IPC_ACCESS_WORDS        ((OS_IPC_ACCESS_SLOTS + 31U) / 32U)

/* Per-task IPC quota & privileged pool reserve (Phase 4 anti-DoS) */
#define OS_IPC_DEFAULT_USER_QUOTA  4U
#define OS_IPC_QUOTA_UNLIMITED     0xFFU
#define OS_IPC_PRIV_RESERVE        4U

/* IPC internal object flags */
#define OS_IPC_FLAG_NONE           0x00U
#define OS_IPC_FLAG_KERNEL_ONLY    (1U << 0)
#define OS_IPC_FLAG_ORPHANED       (1U << 1)
#define OS_IPC_FLAG_OWNER_DEAD     (1U << 2)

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
#define OS_TASK_FLAG_RESTARTABLE   (1U << 4)

/* Task Capability Bitmask (uint32_t, single source of truth for syscall authorization) */
#define OS_CAP_NONE                0x00000000UL
#define OS_CAP_IPC_CREATE          (1UL << 0)
#define OS_CAP_IPC_LOOKUP          (1UL << 1)
#define OS_CAP_IPC_ADMIN           (1UL << 2)
#define OS_CAP_GPIO                (1UL << 3)
#define OS_CAP_NET_INFO            (1UL << 4)
#define OS_CAP_REBOOT              (1UL << 5)
#define OS_CAP_FAULT_VIEW          (1UL << 6)
#define OS_CAP_FS_READ             (1UL << 7)
#define OS_CAP_FS_WRITE            (1UL << 8)
#define OS_CAP_APP_EXEC            (1UL << 9)
#define OS_CAP_FS_ADMIN            (1UL << 10)

#define OS_CAP_DEFAULT_USER        (OS_CAP_IPC_CREATE | OS_CAP_IPC_LOOKUP | OS_CAP_GPIO)
#if defined(MAGENTA_FS_ENABLED)
#define OS_CAP_SYS_ADMIN_SET       (OS_CAP_REBOOT | OS_CAP_NET_INFO | OS_CAP_FAULT_VIEW | \
                                    OS_CAP_IPC_ADMIN | OS_CAP_FS_READ | OS_CAP_FS_WRITE | \
                                    OS_CAP_APP_EXEC | OS_CAP_FS_ADMIN)
#else
#define OS_CAP_SYS_ADMIN_SET       (OS_CAP_REBOOT | OS_CAP_NET_INFO | OS_CAP_FAULT_VIEW | OS_CAP_IPC_ADMIN)
#endif
#define OS_CAP_ALL                 0xFFFFFFFFUL

#define OS_GPIO_DEFAULT_USER_MASK  ((1UL << 14) | (1UL << 15))
#define OS_TASK_DEFAULT_MAX_RESTARTS 3U
#define OS_TASK_RESTART_WINDOW_MS    10000ULL

/* Per-task MPU PMSAv8 domain configuration (hardware regions 2..5) */
#define OS_MPU_MAX_TASK_REGIONS      4U
#define OS_MPU_MAX_USER_DOMAIN_BYTES 4096U

#define OS_MPU_ATTR_NONE             0U
#define OS_MPU_ATTR_USER_RW_DATA     1U /* Priv: RW, User: RW, XN, MAIR Attr0 (Normal) */
/* Priv: RO, User: RO, XN, MAIR Attr0 (Normal).
 * Contract: programmed as MPU_RBAR_AP_PRO_URO (RO even for Privileged while this task's MPU
 * map is active). Populate private RO domains before OS_Start() or share with a RW+SHARED
 * producer; kernel code must never write a USER_RO_DATA domain while the reader is active. */
#define OS_MPU_ATTR_USER_RO_DATA     2U
#define OS_MPU_ATTR_USER_DEVICE_MMIO 3U /* Priv: RW, User: RW, XN, MAIR Attr1 (Device) */

#define OS_MPU_REG_FLAG_VALID        (1U << 0)
#define OS_MPU_REG_FLAG_SHARED       (1U << 1)

typedef struct {
    uintptr_t base;
    uint32_t  size;
    uint8_t   attr;
    uint8_t   flags;
    uint8_t   reserved[2];
} os_mpu_region_t;

#ifndef MAGENTA_HOST_TEST
#define OS_USER_DOMAIN_ATTR __attribute__((section(".magenta_user_domains"), aligned(32)))
#define OS_KERNEL_SECRET    __attribute__((section(".magenta_kernel_secrets"), aligned(32), used))
#else
#define OS_USER_DOMAIN_ATTR __attribute__((aligned(32)))
#define OS_KERNEL_SECRET    __attribute__((aligned(32)))
#endif

#define OS_USER_DOMAIN_DEFINE(name, bytes) \
    _Static_assert(((bytes) >= 32U) && (((bytes) % 32U) == 0U) && ((bytes) <= OS_MPU_MAX_USER_DOMAIN_BYTES), \
                   "OS_USER_DOMAIN_DEFINE size must be a 32-byte multiple in [32, 4096]"); \
    static uint8_t name[(bytes)] OS_USER_DOMAIN_ATTR

/* Console channels (0 = USB CDC always present; 1 = SSH PTY; 2 = isolated UserApp) */
#define OS_CONSOLE_CH_USB          0U
#define OS_CONSOLE_CH_SSH          1U
#define OS_CONSOLE_CH_USERAPP      2U

/* SSH Session Modes for SYSCALL_CONSOLE_SESSION */
#define OS_SSH_MODE_NONE           0U
#define OS_SSH_MODE_SHELL          1U
#define OS_SSH_MODE_EXEC           2U
#define OS_SSH_EXEC_CMD_MAX        64U

#define OS_CONSOLE_SESSION_OP_POLL 0U
#define OS_CONSOLE_SESSION_OP_DONE 1U

/* Self-test tri-state status for os_net_info_t */
#define OS_SELFTEST_PENDING        0U
#define OS_SELFTEST_PASS           1U
#define OS_SELFTEST_FAIL           2U

/* Negotiated SSHv2 KEX algorithm identifiers (for net telemetry) */
#define OS_SSH_KEX_NONE                0U
#define OS_SSH_KEX_CLASSIC_X25519      1U
#define OS_SSH_KEX_PQ_MLKEM768_X25519  2U

/* Network stack status codes */
typedef enum {
    OS_NET_DISABLED     = 0,
    OS_NET_UNCONFIGURED = 1,
    OS_NET_INIT         = 2,
    OS_NET_CONNECTING   = 3,
    OS_NET_UP           = 4,
    OS_NET_ERROR        = 5
} os_net_state_t;

/* Fault types */
#define OS_FAULT_NONE              0U
#define OS_FAULT_HARDFAULT         1U
#define OS_FAULT_MEMMANAGE         2U
#define OS_FAULT_BUSFAULT          3U
#define OS_FAULT_USAGEFAULT        4U
#define OS_FAULT_STACK_CORRUPT     5U
#define OS_FAULT_DEBUGMON          6U
#define OS_FAULT_SECUREFAULT       7U

/* Live Fault Ring capacity for contained User-Mode faults */
#define OS_FAULT_RING_SIZE         8U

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
    OS_ERR_DEADLOCK = -13,
    /*
     * Returned by OS_MutexLock when the previous owner terminated due to a fault.
     * IMPORTANT: The caller NOW OWNS the mutex (POSIX robust mutex semantics),
     * must validate/recover shared state, and MUST call OS_MutexUnlock().
     */
    OS_ERR_OWNER_DEAD = -14,
    OS_ERR_IO = -15,
    OS_ERR_NO_SPACE = -16,
    OS_ERR_RATE_LIMIT = -17,
    OS_ERR_CORRUPT = -18,
    OS_ERR_NOT_DIR = -19,
    OS_ERR_IS_DIR = -20,
    OS_ERR_NOT_EMPTY = -21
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
    uint8_t          console_channel;  /* OS_CONSOLE_CH_USB (0), _SSH (1) or _USERAPP (2) */
    uint32_t        *wait_ret_slot;    /* Pointer to stacked R0 during blocking SVC (NULL otherwise) */
    void            *wait_buf;         /* Validated user buffer for QueueSend/Recv or EventWait */
    uint32_t         wait_mask;        /* Event wait bitmask */
    uint32_t         wait_options;     /* Event wait options (OS_EVENT_WAIT_*) */
    os_status_t      wait_result;      /* Final status delivered by OS_Kernel_WakeTask */

    /* --- Phase 4: Capabilities, IPC Quotas & Restart Policy --- */
    uint32_t         caps;             /* Single source of truth for syscall permissions */
    uint32_t         allowed_gpio_mask;/* Per-task GPIO pin allowlist (bits 0..31) */
    uint8_t          ipc_quota;        /* Max concurrent IPC objects owned (0xFF = unlimited) */
    uint8_t          ipc_owned_count;  /* Currently owned IPC objects */
    uint8_t          max_restarts;     /* Max faults in restart window before quarantine */
    uint8_t          crash_burst_count;/* Faults within current OS_TASK_RESTART_WINDOW_MS */
    uint16_t         fault_total;      /* Cumulative lifetime fault count (diagnostics) */
    uint16_t         reserved_p4;
    os_tick_t        last_fault_tick;  /* Timestamp of last contained fault */
    void            (*entry_func)(void); /* Saved entry point for RESTARTABLE recovery */
    uintptr_t        entry_arg;        /* Saved R0 entry argument for RESTARTABLE recovery */

    /* --- Phase 4: Per-Task MPU PMSAv8 Regions (hardware regions 2..5) --- */
    os_mpu_region_t  mpu_regions[OS_MPU_MAX_TASK_REGIONS];
    uint8_t          mpu_region_count;
    uint8_t          reserved_mpu[3];
    uint32_t         slice_us;         /* CPU time used in the current Round-Robin turn */

    /* --- Per-task IPC access list: one bit per kernel pool slot (see OS_Ipc_CallerCanUseLocked) --- */
    uint32_t         ipc_access[OS_IPC_ACCESS_WORDS];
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

/* User-space DTO for SYSCALL_GET_TASK_CAPS (shell `caps` command) */
typedef struct {
    uint32_t task_id;
    char     name[OS_TASK_NAME_MAX];
    uint32_t caps;
    uint32_t allowed_gpio_mask;
    uint8_t  flags;
    uint8_t  ipc_owned_count;
    uint8_t  ipc_quota;
    uint8_t  mpu_region_count;
    uint16_t fault_total;
    uint8_t  crash_burst_count;
    uint8_t  max_restarts;
} os_task_caps_info_t;

/* User-space DTO for SYSCALL_GET_MEM_INFO */
typedef struct {
    uint32_t sram_total_bytes;
    uint32_t sram_static_used_bytes;
    uint32_t kernel_stack_bytes;
#if defined(MAGENTA_FS_ENABLED)
    uint32_t kernel_stack_hwm_bytes;   /* Peak MSP use since OS_Start (SVC + nested IRQs) */
#endif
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

/* User-space DTO for SYSCALL_GET_NET_INFO (shell `net` command) */
typedef struct {
    uint8_t  state;                    /* os_net_state_t */
    uint8_t  hostkey_ephemeral;        /* 1 if ephemeral TRNG host key, 0 if persistent */
    uint8_t  ssh_active;               /* 1 if an SSH session is currently connected */
    uint8_t  crypto_selftest_ok;       /* 1 if RP2350 HW crypto self-test passed */
    uint8_t  loopback_selftest_ok;     /* 1 if lwIP loopback SSH self-test passed */
    uint8_t  mac[6];                   /* Physical CYW43439 MAC address */
    uint8_t  reserved;
    uint32_t ip_addr;                  /* IPv4 in network byte order (0 if none) */
    uint32_t netmask;
    uint32_t gateway;
    uint8_t  hostkey_fp[32];           /* Full 32-byte SHA-256(hostkey blob) -> SHA256:<base64> */
    uint32_t irq_from_isr_ok;          /* Successful OS_EventSetFromISR from CYW43 IRQ */
    uint32_t irq_from_isr_err;         /* Failed OS_EventSetFromISR (expected 0) */
    uint32_t ssh_sessions;             /* Total SSH connections handled */
    uint32_t ssh_auth_ok;              /* Successful SSH authentications */
    uint32_t ssh_auth_fail;            /* Failed SSH authentication attempts */
    uint32_t ssh_tx_dropped;           /* Dropped TX bytes on SSH console channel */
    char     ssid[33];                 /* Configured Wi-Fi SSID (NUL-terminated) */
    uint8_t  reserved2[3];
#if defined(MAGENTA_NET_ENABLED) || defined(MAGENTA_HOST_TEST)
    uint8_t  ssh_last_kex;             /* OS_SSH_KEX_* of most recent public SSH handshake */
    uint8_t  reserved3[3];
    uint32_t ssh_kex_pq;               /* Public SSH sessions negotiated with mlkem768x25519-sha256 */
    uint32_t ssh_kex_classic;          /* Public SSH sessions negotiated with curve25519-sha256 */
#endif
} os_net_info_t;

/* User-space DTO for SYSCALL_CONSOLE_SESSION(POLL) (channel 1 SSH shell only) */
typedef struct {
    uint32_t gen;
    uint8_t  active;
    uint8_t  mode;                     /* OS_SSH_MODE_* */
    uint8_t  reserved[2];
    char     exec_cmd[OS_SSH_EXEC_CMD_MAX];
} os_ssh_session_ev_t;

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
    uint8_t  contained;                /* 1 = User Fault contained live (no reboot), 0 = Fatal reboot */
    uint8_t  restarted;                /* 1 = RESTARTABLE task restarted, 0 = Terminated/Quarantined */
    uint8_t  reserved;
    uint32_t contain_us;               /* Measured containment latency in microseconds */
} os_fault_record_t;

#if defined(MAGENTA_FS_ENABLED)
/* Phase 5A: MagentaFS VFS Constants & User-Space DTOs */
#define OS_FS_PATH_MAX             128U
#define OS_FS_NAME_MAX             48U
#define OS_FS_MAX_RW_CHUNK         512U

/* Open flags */
#define OS_FS_O_RDONLY             (1UL << 0)
#define OS_FS_O_WRONLY             (1UL << 1)
#define OS_FS_O_CREAT              (1UL << 2)
#define OS_FS_O_TRUNC              (1UL << 3)
#define OS_FS_O_APPEND             (1UL << 4)

/* Inode types */
#define OS_FS_TYPE_FREE            0U
#define OS_FS_TYPE_FILE            1U
#define OS_FS_TYPE_DIR             2U

/* Mount states */
#define OS_FS_STATE_UNMOUNTED      0U
#define OS_FS_STATE_MOUNTED        1U
#define OS_FS_STATE_READONLY       2U
#define OS_FS_STATE_CORRUPT        3U

typedef struct {
    uint8_t  type;                     /* OS_FS_TYPE_FILE / DIR */
    uint8_t  reserved[3];
    uint32_t size;
    uint32_t mtime_s;
    uint32_t inode_id;
} os_fs_stat_t;

typedef struct {
    uint8_t  type;
    uint8_t  reserved[3];
    uint32_t size;
    uint32_t mtime_s;
    char     name[OS_FS_NAME_MAX];
} os_fs_dirent_t;

typedef struct {
    uint8_t  mount_state;              /* OS_FS_STATE_* */
    uint8_t  jedec_id[3];
    uint32_t total_bytes;
    uint32_t used_bytes;
    uint32_t free_bytes;
    uint32_t inodes_used;
    uint32_t inodes_total;
    uint32_t bad_blocks;
    uint32_t corrupt_data_blocks;
    uint32_t seq;
    uint32_t commit_count;
    uint32_t erase_ops;
    uint32_t erase_us_min;
    uint32_t erase_us_max;
    uint32_t svc_us_max;
} os_fs_info_t;

/* Phase 5A: Isolated C UserApp job control (SYSCALL_USERAPP_CTL) */
#define OS_USERAPP_OP_START        1U  /* R1 = const os_userapp_job_t*    (OS_CAP_APP_EXEC) */
#define OS_USERAPP_OP_STOP         2U  /*                                 (OS_CAP_APP_EXEC) */
#define OS_USERAPP_OP_STATUS       3U  /* R1 = os_userapp_status_t*       (OS_CAP_APP_EXEC) */
#define OS_USERAPP_OP_POLL_JOB     4U  /* R1 = os_userapp_job_t*          (UserApp task only) */
#define OS_USERAPP_OP_CHECK_STOP   5U  /* -> 1 if the job must stop       (UserApp task only) */
#define OS_USERAPP_OP_FINISH       6U  /* R1 = const os_userapp_result_t* (UserApp task only) */
#define OS_USERAPP_OP_PUSH_KEY     7U  /* R1 = byte                       (foreground owner only) */
#define OS_USERAPP_OP_GET_KEY      8U  /* -> 0..255 or -1                 (UserApp task only) */

#define OS_USERAPP_MODE_NONE       0U
#define OS_USERAPP_MODE_CHECK      1U  /* Compile only */
#define OS_USERAPP_MODE_RUN_FG     2U
#define OS_USERAPP_MODE_RUN_BG     3U

#define OS_USERAPP_MSG_MAX         64U
#define OS_USERAPP_LOG_MAX         128U
#define OS_USERAPP_EXIT_FAULT      (-139)

typedef struct {
    uint8_t mode;                      /* OS_USERAPP_MODE_* */
    uint8_t reserved[3];
    char    path[OS_FS_PATH_MAX];
} os_userapp_job_t;

typedef struct {
    int32_t  exit_code;
    int32_t  error;                    /* 0 = clean, otherwise MCC_ERR_* */
    uint32_t err_line;
    uint32_t err_col;
    char     err_msg[OS_USERAPP_MSG_MAX];
} os_userapp_result_t;

typedef struct {
    uint8_t             running;
    uint8_t             quarantined;
    uint8_t             mode;
    uint8_t             stop_req;
    uint32_t            run_count;     /* Equals the job id returned by START */
    os_userapp_result_t result;
    char                path[OS_FS_PATH_MAX];
    char                last_log[OS_USERAPP_LOG_MAX]; /* Tail of background output */
} os_userapp_status_t;
#endif /* MAGENTA_FS_ENABLED */

#endif /* OS_TYPES_H */
