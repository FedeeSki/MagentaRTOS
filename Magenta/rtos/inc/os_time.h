#ifndef OS_TIME_H
#define OS_TIME_H

#include "os_types.h"

/* Kernel Time Management (64-bit ticks, doubly-linked sorted sleep/timeout queue) */
void OS_Time_Init(void);
os_tick_t OS_Time_GetTicks(void);
void OS_Internal_Delay(uint32_t ticks);
os_status_t OS_Internal_DelayUntil(os_tick_t *last_wake_tick, uint32_t period_ticks);
bool OS_Time_Update(void);

/* Unified Sleep/Timeout Queue Helpers (caller MUST hold kernel critical section) */
void OS_Time_SleepAdd(os_tcb_t *tcb, os_tick_t wake_tick);
void OS_Time_SleepRemove(os_tcb_t *tcb);

/* IPC timeout hook (implemented in os_sync.c) */
void OS_Ipc_OnTaskTimeout(os_tcb_t *tcb);

#if defined(MAGENTA_FS_ENABLED)
/* Realign 64-bit system_ticks to hardware timer0_hw after Flash write SVC (no-op before OS_Start) */
void OS_Time_SyncToHwMs(void);
#endif

#ifdef MAGENTA_HOST_TEST
void OS_Time_AssertSleepListInvariantsHost(void);
#endif

#endif /* OS_TIME_H */
