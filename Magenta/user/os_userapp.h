#ifndef OS_USERAPP_H
#define OS_USERAPP_H

#include "mcc.h"

#if defined(MAGENTA_FS_ENABLED)

/* Body of the single unprivileged UserApp task: polls jobs through SYSCALL_USERAPP_CTL,
 * compiles and runs them inside the 3 private MPU domains of `mem`. Never returns. */
void OS_UserApp_TaskLoop(os_userapp_mem_t *mem);

/* Execute one job already fetched with OS_UserAppPollJob and fill `res` */
void OS_UserApp_RunJob(os_userapp_mem_t *mem, const os_userapp_job_t *job, os_userapp_result_t *res);

#endif /* MAGENTA_FS_ENABLED */
#endif /* OS_USERAPP_H */
