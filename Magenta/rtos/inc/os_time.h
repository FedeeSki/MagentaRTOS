#ifndef OS_TIME_H
#define OS_TIME_H

#include "os_types.h"

/* Kernel Time Management (64-bit ticks, sorted sleep queue) */
void OS_Time_Init(void);
os_tick_t OS_Time_GetTicks(void);
void OS_Internal_Delay(uint32_t ticks);
os_status_t OS_Internal_DelayUntil(os_tick_t *last_wake_tick, uint32_t period_ticks);
bool OS_Time_Update(void);

#endif /* OS_TIME_H */
