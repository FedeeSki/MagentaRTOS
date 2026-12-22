#include "pico/stdlib.h"
#include "magenta.h"
#include <stdio.h>

/*
 * Layer 2 Priority Inheritance Verification (Phase 1 compatibility test).
 * Note: TaskL/TaskM/TaskH temporarily use OS_TaskCreatePrivileged until Phase 2
 * moves Mutex/Semaphore APIs behind SVC syscalls.
 * Priorities scaled to ADR-0002 range (1..31): L=5, M=15, H=25.
 */

static os_mutex_t shared_mutex;

extern os_tcb_t *currentTCB;

static void print_task_status(const char *name, os_priority_t p, os_priority_t bp) {
    OS_SafePrintf("[%s] Prio Corrente: %u (Base: %u)\r\n", name, (unsigned)p, (unsigned)bp);
}

/* Task L: Priority 5 (Low) */
OS_TASK_STACK_DEFINE(TaskL, 512);
OS_TASK_TCB_DEFINE(TaskL);
void TaskL_Func(void) {
    while (1) {
        OS_SafePrintf("[L] Tento di prendere il Mutex...\r\n");
        (void)OS_MutexLock(&shared_mutex);
        print_task_status("L", currentTCB->priority, currentTCB->base_priority);
        OS_SafePrintf("[L] Mutex preso. Lavoro critico per 1500ms...\r\n");

        /* While L sleeps, H (prio 25) wakes and blocks on shared_mutex -> L inherits 25! */
        OS_Delay(1500U);

        print_task_status("L", currentTCB->priority, currentTCB->base_priority);
        OS_SafePrintf("[L] Rilascio Mutex.\r\n");
        OS_MutexUnlock(&shared_mutex);
        print_task_status("L-post", currentTCB->priority, currentTCB->base_priority);
        OS_Delay(1000U);
    }
}

/* Task M: Priority 15 (Medium) - Disturber */
OS_TASK_STACK_DEFINE(TaskM, 512);
OS_TASK_TCB_DEFINE(TaskM);
void TaskM_Func(void) {
    OS_Delay(400U);
    while (1) {
        OS_SafePrintf("[M] Task Medio (15) attivo.\r\n");
        OS_Delay(600U);
    }
}

/* Task H: Priority 25 (High) */
OS_TASK_STACK_DEFINE(TaskH, 512);
OS_TASK_TCB_DEFINE(TaskH);
void TaskH_Func(void) {
    OS_Delay(700U);
    while (1) {
        OS_SafePrintf("[H] Task Alta (25) richiede Mutex...\r\n");
        (void)OS_MutexLock(&shared_mutex);
        OS_SafePrintf("[H] SUCCESSO! Mutex acquisito (prio=%u).\r\n", (unsigned)currentTCB->priority);
        OS_MutexUnlock(&shared_mutex);
        OS_Delay(2000U);
    }
}

int main(void) {
    stdio_init_all();
    sleep_ms(2000);
    OS_Init();
    OS_MutexInit(&shared_mutex);

    printf("\n--- MagentaRTOS L2 Priority Inheritance Test (5/15/25) ---\n");

    (void)OS_TASK_CREATE_STATIC_PRIVILEGED(TaskL, TaskL_Func, 512, 5);
    (void)OS_TASK_CREATE_STATIC_PRIVILEGED(TaskM, TaskM_Func, 512, 15);
    (void)OS_TASK_CREATE_STATIC_PRIVILEGED(TaskH, TaskH_Func, 512, 25);

    OS_Start();
    return 0;
}
