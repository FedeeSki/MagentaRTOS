#ifndef OS_SYSCALL_H
#define OS_SYSCALL_H

#include "os_types.h"

/*
 * MagentaRTOS Phase 1 Syscall ABI (SVC immediate 0..11)
 *
 * ID  | Name                   | Args (R0..R2)                     | Return (R0[:R1])
 * ----+------------------------+-----------------------------------+----------------------------------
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

/* Safe formatted output (formats on caller stack via os_fmt, max 159 chars per call) */
void OS_SafePrintf(const char *format, ...);

/* --- Kernel-Internal Syscall & Console Support --- */
void OS_Syscall_Init(void);
void OS_Syscall_Handler(uint32_t id, uint32_t *frame);
bool OS_Syscall_ValidateUserBuffer(const os_tcb_t *tcb, uintptr_t ptr, size_t len, bool write);
uint32_t OS_Syscall_GetConsoleTxDropped(void);

#ifndef MAGENTA_HOST_TEST
void OS_Console_TaskFunc(void);
#endif

#endif /* OS_SYSCALL_H */
