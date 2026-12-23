#include "pico/stdlib.h"
#include "hardware/gpio.h"
#include "magenta.h"
#include "os_shell.h"
#include <stdio.h>

#define BLUE_LED 15U
#define RED_LED  14U

/* ------------------------------------------------------------------
 * TASK 1: Heartbeat (Blue LED via whitelisted SYSCALL_GPIO_SET + Event bit, User Mode)
 * Priority 10
 * ------------------------------------------------------------------ */
OS_TASK_STACK_DEFINE(Task_Heart, 256);
OS_TASK_TCB_DEFINE(Task_Heart);
void Task_Heart_Func(void) {
    os_handle_t sys_evt = OS_IpcFind("sys_evt");
    while (1) {
        (void)OS_GpioSet(BLUE_LED, 1U);
        if (sys_evt > 0) (void)OS_EventSet(sys_evt, 1UL);
        OS_Delay(100U);
        (void)OS_GpioSet(BLUE_LED, 0U);
        if (sys_evt > 0) (void)OS_EventClear(sys_evt, 1UL);
        OS_Delay(100U);
    }
}

/* ------------------------------------------------------------------
 * TASK 2: Periodic Zero-Drift Worker (OS_DelayUntil, User Mode)
 * Priority 8
 * ------------------------------------------------------------------ */
OS_TASK_STACK_DEFINE(Task_Period, 256);
OS_TASK_TCB_DEFINE(Task_Period);
void Task_Period_Func(void) {
    os_tick_t last_wake = OS_GetTicks();
    volatile uint32_t beats = 0U;
    while (1) {
        beats++;
        (void)OS_DelayUntil(&last_wake, 250U);
    }
}

/* ------------------------------------------------------------------
 * TASK 3: Non-Admin One-Shot Security Self-Test (User Mode)
 * Priority 2 — verifies OS_Reboot(), CYW43 GPIO, and kernel-object Destroy are denied,
 * then exits cleanly via OS_TaskExit!
 * ------------------------------------------------------------------ */
OS_TASK_STACK_DEFINE(Task_NonAdmin, 384);
OS_TASK_TCB_DEFINE(Task_NonAdmin);
void Task_NonAdmin_Func(void) {
    OS_Delay(500U);
    os_status_t r_reb  = OS_Reboot();
    os_status_t r_gpio = OS_GpioSet(23U, 1U); /* CYW43 REG_ON pin */
    os_handle_t hb_sem = OS_IpcFind("heartbeat");
    os_status_t r_dest = (hb_sem > 0) ? OS_SemDestroy(hb_sem) : OS_ERR_NOT_FOUND;
    OS_SafePrintf("[SELFTEST] NonAdmin: reboot=%d gpio23=%d ksem_del=%d -> %s (exiting)\r\n",
                  (int)r_reb, (int)r_gpio, (int)r_dest,
                  (r_reb == OS_ERR_PERM && r_gpio == OS_ERR_PERM && r_dest == OS_ERR_PERM) ? "PASS" : "FAIL");
    /* Returning from task function automatically jumps to OS_TaskExit() via stacked LR! */
}

/* ------------------------------------------------------------------
 * TASK 4: Magenta Interactive Shell (User Mode + SYS_ADMIN)
 * Priority 3 (below Console=4 and RT tasks, above NonAdmin=2 and Idle=0)
 * ------------------------------------------------------------------ */
OS_TASK_STACK_DEFINE(Task_Shell, 512);
OS_TASK_TCB_DEFINE(Task_Shell);
void Task_Shell_Func(void) {
    OS_Shell_Run((uintptr_t)Task_Shell_stack);
}

int main(void) {
    stdio_init_all();

    gpio_init(BLUE_LED);
    gpio_set_dir(BLUE_LED, GPIO_OUT);

    gpio_init(RED_LED);
    gpio_set_dir(RED_LED, GPIO_OUT);

    /* Brief window for USB CDC enumeration / picotool attach */
    sleep_ms(2000);
    printf("\n--- MagentaRTOS Phase 2: O(1) Microkernel, IPC & User-Mode Shell ---\n");

    OS_Init();

    /* Boot-time kernel IPC objects (creator_id = OS_TASK_ID_KERNEL) visible via shell `ipc` */
    (void)OS_Kernel_SemCreate("heartbeat", 0U, 10U);
    (void)OS_Kernel_EventCreate("sys_evt");

    (void)OS_TASK_CREATE_STATIC(Task_Heart,    Task_Heart_Func,    256, 10);
    (void)OS_TASK_CREATE_STATIC(Task_Period,   Task_Period_Func,   256, 8);
    (void)OS_TASK_CREATE_STATIC_FLAGS(Task_Shell, Task_Shell_Func, 512, 3, OS_TASK_FLAG_SYS_ADMIN);
    (void)OS_Kernel_SetTaskRestartPolicy(&Task_Shell_tcb, true, OS_TASK_DEFAULT_MAX_RESTARTS);
    (void)OS_TASK_CREATE_STATIC(Task_NonAdmin, Task_NonAdmin_Func, 384, 2);

    OS_Start();
    return 0;
}
