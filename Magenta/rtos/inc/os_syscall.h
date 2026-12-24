#ifndef OS_SYSCALL_H
#define OS_SYSCALL_H

#include "os_types.h"

/*
 * MagentaRTOS Syscall ABI (SVC immediate 0..51)
 *
 * Phase 1 (Core, Console, Diagnostics, Whitelisted GPIO):
 *  0  | SYSCALL_YIELD          | -                                 | OS_OK
 *  1  | SYSCALL_DELAY          | R0 = ticks                        | OS_OK
 *  2  | SYSCALL_DELAY_UNTIL    | R0 = os_tick_t *last, R1 = period | OS_OK / OS_ERR_OVERRUN / ERR_PARAM
 *  3  | SYSCALL_GET_TICKS      | -                                 | R0:R1 = uint64_t ticks
 *  4  | SYSCALL_TASK_EXIT      | -                                 | no return (or OS_ERR_PERM for Idle)
 *  5  | SYSCALL_CONSOLE_WRITE  | R0 = buf, R1 = len, R2 = flags    | >=0 bytes accepted, or <0 error
 *  6  | SYSCALL_CONSOLE_GETC   | -                                 | 0..255 char, or -1 if RX empty
 *  7  | SYSCALL_GET_TASK_INFO  | R0 = index, R1 = os_task_info_t*  | OS_OK / OS_ERR_PARAM / NOT_FOUND
 *  8  | SYSCALL_GET_MEM_INFO   | R0 = os_mem_info_t *out           | OS_OK / OS_ERR_PARAM
 *  9  | SYSCALL_REBOOT         | -                                 | no return, or OS_ERR_PERM
 * 10  | SYSCALL_GET_LAST_FAULT | R0 = os_fault_record_t *out       | OS_OK / OS_ERR_NOT_FOUND / PARAM
 * 11  | SYSCALL_GPIO_SET       | R0 = pin, R1 = value              | OS_OK / OS_ERR_PERM
 *
 * Phase 2 (Layer 2 IPC & Synchronization via Opaque Handles):
 * 12  | SYSCALL_IPC_FIND       | R0 = const char *name             | os_handle_t (>0) or <0 error
 * 13  | SYSCALL_SEM_CREATE     | R0 = name, R1 = init, R2 = max    | os_handle_t
 * 14  | SYSCALL_SEM_DESTROY    | R0 = handle                       | os_status_t
 * 15  | SYSCALL_SEM_WAIT       | R0 = handle, R1 = timeout_ms      | os_status_t (blocking)
 * 16  | SYSCALL_SEM_POST       | R0 = handle                       | os_status_t
 * 17  | SYSCALL_MUTEX_CREATE   | R0 = name                         | os_handle_t
 * 18  | SYSCALL_MUTEX_DESTROY  | R0 = handle                       | os_status_t
 * 19  | SYSCALL_MUTEX_LOCK     | R0 = handle, R1 = timeout_ms      | os_status_t (blocking)
 * 20  | SYSCALL_MUTEX_UNLOCK   | R0 = handle                       | os_status_t
 * 21  | SYSCALL_QUEUE_CREATE   | R0 = name, R1 = item_sz, R2 = cap | os_handle_t
 * 22  | SYSCALL_QUEUE_DESTROY  | R0 = handle                       | os_status_t
 * 23  | SYSCALL_QUEUE_SEND     | R0 = handle, R1 = item, R2 = tmo  | os_status_t (blocking)
 * 24  | SYSCALL_QUEUE_RECV     | R0 = handle, R1 = out, R2 = tmo   | os_status_t (blocking)
 * 25  | SYSCALL_QUEUE_STATS    | R0 = handle, R1 = *cnt, R2 = *spc | os_status_t
 * 26  | SYSCALL_EVENT_CREATE   | R0 = name                         | os_handle_t
 * 27  | SYSCALL_EVENT_DESTROY  | R0 = handle                       | os_status_t
 * 28  | SYSCALL_EVENT_SET      | R0 = handle, R1 = bits            | os_status_t
 * 29  | SYSCALL_EVENT_CLEAR    | R0 = handle, R1 = bits            | os_status_t
 * 30  | SYSCALL_EVENT_WAIT     | R0 = os_event_wait_req_t *req     | os_status_t (blocking)
 * 31  | SYSCALL_GET_IPC_INFO   | R0 = index, R1 = os_ipc_info_t*   | os_status_t
 * 32  | SYSCALL_GET_SELF_INFO  | R0 = os_task_info_t *out          | os_status_t
 *
 * Phase 3/4: 33 GET_NET_INFO, 34 CONSOLE_SESSION, 35 GET_TASK_CAPS, 36 GET_FAULT_RING
 * Phase 5A : 37..47 + 50..51 MagentaFS VFS, 48 CONSOLE_TERM_SZ, 49 USERAPP_CTL (OS_USERAPP_OP_*)
 */
#define SYSCALL_YIELD           0U
#define SYSCALL_DELAY           1U
#define SYSCALL_DELAY_UNTIL     2U
#define SYSCALL_GET_TICKS       3U
#define SYSCALL_TASK_EXIT       4U
#define SYSCALL_CONSOLE_WRITE   5U
#define SYSCALL_CONSOLE_GETC    6U
#define SYSCALL_GET_TASK_INFO   7U
#define SYSCALL_GET_MEM_INFO    8U
#define SYSCALL_REBOOT          9U
#define SYSCALL_GET_LAST_FAULT  10U
#define SYSCALL_GPIO_SET        11U

#define SYSCALL_IPC_FIND        12U
#define SYSCALL_SEM_CREATE      13U
#define SYSCALL_SEM_DESTROY     14U
#define SYSCALL_SEM_WAIT        15U
#define SYSCALL_SEM_POST        16U
#define SYSCALL_MUTEX_CREATE    17U
#define SYSCALL_MUTEX_DESTROY   18U
#define SYSCALL_MUTEX_LOCK      19U
#define SYSCALL_MUTEX_UNLOCK    20U
#define SYSCALL_QUEUE_CREATE    21U
#define SYSCALL_QUEUE_DESTROY   22U
#define SYSCALL_QUEUE_SEND      23U
#define SYSCALL_QUEUE_RECV      24U
#define SYSCALL_QUEUE_STATS     25U
#define SYSCALL_EVENT_CREATE    26U
#define SYSCALL_EVENT_DESTROY   27U
#define SYSCALL_EVENT_SET       28U
#define SYSCALL_EVENT_CLEAR     29U
#define SYSCALL_EVENT_WAIT      30U
#define SYSCALL_GET_IPC_INFO    31U
#define SYSCALL_GET_SELF_INFO   32U
#define SYSCALL_GET_NET_INFO    33U
#define SYSCALL_CONSOLE_SESSION 34U
#define SYSCALL_GET_TASK_CAPS   35U
#define SYSCALL_GET_FAULT_RING  36U

/* Phase 5A: MagentaFS VFS, Console Term Size & UserApp Syscalls (37..51) */
#define SYSCALL_FS_OPEN         37U
#define SYSCALL_FS_CLOSE        38U
#define SYSCALL_FS_READ         39U
#define SYSCALL_FS_WRITE        40U
#define SYSCALL_FS_STAT         41U
#define SYSCALL_FS_READDIR      42U
#define SYSCALL_FS_MKDIR        43U
#define SYSCALL_FS_UNLINK       44U
#define SYSCALL_FS_RMDIR        45U
#define SYSCALL_FS_RENAME       46U
#define SYSCALL_FS_INFO         47U
#define SYSCALL_CONSOLE_TERM_SZ 48U
#define SYSCALL_USERAPP_CTL     49U
#define SYSCALL_FS_MKFS         50U
#define SYSCALL_FS_FLUSH        51U

#define OS_CONSOLE_MAX_WRITE    128U
#define OS_CONSOLE_WRITE_FINAL  (1UL << 0)

/*
 * User-Mode API Wrappers (must be called only after OS_Start(), from Thread Mode).
 */
void OS_Yield(void);
void OS_Delay(uint32_t ms);
os_status_t OS_DelayUntil(os_tick_t *last_wake_tick, uint32_t period_ms);
os_tick_t OS_GetTicks(void);
void OS_TaskExit(void);
int32_t OS_ConsoleWrite(const char *buf, uint32_t len, uint32_t flags);
int32_t OS_ConsoleGetChar(void);
os_status_t OS_GetTaskInfo(uint32_t index, os_task_info_t *out_info);
os_status_t OS_GetMemInfo(os_mem_info_t *out_info);
os_status_t OS_Reboot(void);
os_status_t OS_GetLastFault(os_fault_record_t *out_record);
os_status_t OS_GpioSet(uint32_t pin, uint32_t value);

/* Phase 2: User-Mode IPC & Synchronization API Wrappers */
os_handle_t OS_IpcFind(const char *name);
os_handle_t OS_SemCreate(const char *name, uint32_t initial_count, uint32_t max_count);
os_status_t OS_SemDestroy(os_handle_t handle);
os_status_t OS_SemWait(os_handle_t handle, uint32_t timeout_ms);
os_status_t OS_SemPost(os_handle_t handle);

os_handle_t OS_MutexCreate(const char *name);
os_status_t OS_MutexDestroy(os_handle_t handle);
os_status_t OS_MutexLock(os_handle_t handle, uint32_t timeout_ms);
os_status_t OS_MutexUnlock(os_handle_t handle);

os_handle_t OS_QueueCreate(const char *name, uint32_t item_size, uint32_t capacity);
os_status_t OS_QueueDestroy(os_handle_t handle);
os_status_t OS_QueueSend(os_handle_t handle, const void *item, uint32_t timeout_ms);
os_status_t OS_QueueRecv(os_handle_t handle, void *out_item, uint32_t timeout_ms);
os_status_t OS_QueueStats(os_handle_t handle, uint32_t *out_count, uint32_t *out_space);

os_handle_t OS_EventCreate(const char *name);
os_status_t OS_EventDestroy(os_handle_t handle);
os_status_t OS_EventSet(os_handle_t handle, uint32_t bits);
os_status_t OS_EventClear(os_handle_t handle, uint32_t bits);
os_status_t OS_EventWait(os_handle_t handle, uint32_t wait_mask, uint32_t options,
                         uint32_t *out_bits, uint32_t timeout_ms);
os_status_t OS_EventWaitRaw(os_event_wait_req_t *req);

os_status_t OS_GetIpcInfo(uint32_t index, os_ipc_info_t *out_info);
os_status_t OS_GetSelfInfo(os_task_info_t *out_info);
os_status_t OS_GetNetInfo(os_net_info_t *out_info);
os_status_t OS_GetTaskCaps(uint32_t index, os_task_caps_info_t *out_info);
os_status_t OS_GetFaultRing(uint32_t index, os_fault_record_t *out_record);
os_status_t OS_ConsoleSessionPoll(os_ssh_session_ev_t *out_ev);
os_status_t OS_ConsoleSessionDone(uint32_t gen, int32_t exit_code);

#if defined(MAGENTA_FS_ENABLED)
/* Phase 5A: User-Mode MagentaFS VFS API Wrappers */
int32_t     OS_FsOpen(const char *path, uint32_t flags);
os_status_t OS_FsFlush(int32_t fd);
os_status_t OS_FsClose(int32_t fd);
os_status_t OS_FsAbort(int32_t fd);
int32_t     OS_FsRead(int32_t fd, void *buf, uint32_t len);
int32_t     OS_FsWrite(int32_t fd, const void *buf, uint32_t len);
os_status_t OS_FsStat(const char *path, os_fs_stat_t *out);
os_status_t OS_FsReaddir(const char *path, uint32_t index, os_fs_dirent_t *out);
os_status_t OS_FsMkdir(const char *path);
os_status_t OS_FsUnlink(const char *path);
os_status_t OS_FsRmdir(const char *path);
os_status_t OS_FsRename(const char *old_path, const char *new_path);
os_status_t OS_FsInfo(os_fs_info_t *out);
os_status_t OS_FsMkfs(void);
os_status_t OS_ConsoleGetTermSize(uint16_t *out_cols, uint16_t *out_rows);

/* Phase 5A: UserApp job control. Start returns the job id (> 0) or a negative error. */
int32_t     OS_UserAppStart(const os_userapp_job_t *job);
os_status_t OS_UserAppStop(void);
os_status_t OS_UserAppStatus(os_userapp_status_t *out);
os_status_t OS_UserAppPollJob(os_userapp_job_t *out);
int32_t     OS_UserAppCheckStop(void);
os_status_t OS_UserAppFinish(const os_userapp_result_t *res);
os_status_t OS_UserAppPushKey(uint8_t ch);
int32_t     OS_UserAppGetKey(void);
#endif

/* Safe formatted output (formats on caller stack via os_fmt, max 159 chars per call) */
void OS_SafePrintf(const char *format, ...);

/* Non-blocking kernel/network log (single attempt, never blocks/delays caller holding locks) */
void OS_LogPrintfNonBlocking(const char *format, ...);

/* --- Kernel-Internal Syscall & Console Support --- */
void OS_Syscall_Init(void);
void OS_Syscall_Handler(uint32_t id, uint32_t *frame, uint32_t exc_return);
bool OS_Syscall_ValidateUserBuffer(const os_tcb_t *tcb, uintptr_t ptr, size_t len, bool write);
bool OS_Syscall_ValidateBlockingOut(const os_tcb_t *tcb, const uint32_t *frame,
                                    uint32_t exc_return, uintptr_t ptr, size_t len);
uint32_t OS_Syscall_GetConsoleTxDropped(void);

/* Network info hook (weak default returns OS_NET_DISABLED; overridden by net_manager.c in L3) */
os_status_t OS_Kernel_GetNetInfo(os_net_info_t *out_info);

/* Kernel-side SSH Console Channel (channel 1) management API (MAGENTA_NET_ENABLED or host test) */
#if defined(MAGENTA_NET_ENABLED) || defined(MAGENTA_HOST_TEST)
uint32_t OS_Console_SshStartSession(uint8_t mode, const char *exec_cmd);
void     OS_Console_SshEndSession(void);
void     OS_Console_SshAbortSession(int32_t exit_code);
uint32_t OS_Console_SshRxPush(const uint8_t *src, uint32_t len);
uint32_t OS_Console_SshTxPop(uint8_t *dst, uint32_t max_len);
uint32_t OS_Console_SshTxAvailable(void);
bool     OS_Console_SshIsDone(uint32_t gen, int32_t *out_exit_code);
uint32_t OS_Console_GetSshTxDropped(void);
#if defined(MAGENTA_FS_ENABLED)
void     OS_Console_SshSetTermSize(uint16_t cols, uint16_t rows);
#endif
#endif

#if defined(MAGENTA_FS_ENABLED)
/* Kernel-side registration of the single UserApp task (before OS_Start, fail-closed):
 * must be unprivileged, on OS_CONSOLE_CH_USERAPP, and hold no capability beyond
 * OS_CAP_DEFAULT_USER | OS_CAP_FS_READ | OS_CAP_FS_WRITE. */
os_status_t OS_UserApp_RegisterTask(os_tcb_t *tcb);
/* Hook from OS_Internal_TaskExit / OS_Kernel_HandleUserFault (kernel critical section held) */
void        OS_UserApp_OnTaskFaultOrExit(const os_tcb_t *tcb);
#endif

#ifndef MAGENTA_HOST_TEST
void OS_Console_TaskFunc(void);
#endif

#endif /* OS_SYSCALL_H */
