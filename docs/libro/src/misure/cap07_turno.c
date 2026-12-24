/*
 * Esperimento del capitolo 7: ripartizione del tempo tra task con la stessa priorità.
 * Esegue sul PC il vero scheduler di MagentaRTOS con un orologio simulato. Dalla radice del repository:
 *   gcc -DMAGENTA_HOST_TEST -IMagenta/rtos/inc -IMagenta/rtos/port docs/libro/src/misure/cap07_turno.c \
 *       Magenta/rtos/src/os_*.c -o turno && ./turno
 * Con la versione attuale il risultato è 50/50. Lo squilibrio descritto nel capitolo si ottiene con i sorgenti
 * del kernel nel commit 8bc8866 (git worktree add /tmp/prima 8bc8866, poi usare i percorsi di quella copia).
 * A e B usano sempre la CPU (priorità 10). H (priorità 20) si sveglia una volta per tick,
 * d microsecondi dopo il tick, e lavora 100 us.
 */
#include "magenta.h"
#include <stdio.h>

extern os_tcb_t *currentTCB;
static uint64_t us;
static uint8_t flash[64], domini[64];

/* Sostituti delle funzioni che dipendono dalla scheda */
void os_host_trigger_pendsv(void) {}
uint32_t os_host_get_time_us32(void) { return (uint32_t)us; }
uint64_t os_host_get_time_us64(void) { return us; }
uintptr_t OS_Port_FlashStart(void) { return (uintptr_t)flash; }
uintptr_t OS_Port_FlashEnd(void) { return (uintptr_t)(flash + sizeof flash); }
uintptr_t OS_Port_UserDomainsStart(void) { return (uintptr_t)domini; }
uintptr_t OS_Port_UserDomainsEnd(void) { return (uintptr_t)(domini + sizeof domini); }
uint32_t OS_Port_GetFpuScrubCount(void) { return 0U; }
os_stack_t *OS_Port_StackInit(void (*f)(void), uintptr_t a, os_stack_t *s) { (void)f; (void)a; return s - 18; }
void OS_Port_InitTick(uint32_t t) { (void)t; }
uint32_t OS_Port_ConfigureCoprocessors(void) { return 0U; }
void OS_Port_EnableFaultHandlers(void) {}
void OS_Port_Reboot(void) {}
void OS_Port_FaultRecordBootCheck(void) {}
bool OS_Port_GetLastFault(os_fault_record_t *r) { (void)r; return false; }
bool OS_Port_GetFaultRing(uint32_t i, os_fault_record_t *r) { (void)i; (void)r; return false; }
void OS_Port_ResetContainGuard(void) {}

__attribute__((aligned(32))) static os_stack_t sA[128], sB[128], sH[128];
static os_tcb_t A, B, H;
static void vuota(void) {}

static void blocca_H(void) {            /* H attende il prossimo evento */
    OS_Kernel_ReadyRemove(&H);
    H.state = OS_TASK_STATE_BLOCKED;
    OS_Scheduler();
}

int main(void) {
    static const uint32_t ritardi[] = {100, 300, 500, 700};
    printf("H dopo il tick     A       B\n");
    for (unsigned k = 0; k < 4; k++) {
        uint32_t d = ritardi[k];
        us = 0;
        OS_Init();
        (void)OS_TaskCreate(&A, "A", vuota, sA, sizeof sA, 10);
        (void)OS_TaskCreate(&B, "B", vuota, sB, sizeof sB, 10);
        (void)OS_TaskCreate(&H, "H", vuota, sH, sizeof sH, 20);
        OS_Scheduler();
        blocca_H();
        for (int t = 0; t < 10000; t++) {
            if (OS_Time_Update()) OS_Scheduler();      /* tick */
            us += d;
            OS_Kernel_WakeTask(&H, OS_OK);             /* evento: H interrompe chi è in esecuzione */
            OS_Scheduler();
            us += 100;
            blocca_H();
            us += 1000 - d - 100;
        }
        OS_Scheduler();                                /* contabilizza l'ultimo intervallo */
        double tot = (double)(A.cpu_time_us + B.cpu_time_us);
        printf("%8u us    %5.1f%%  %5.1f%%\n", (unsigned)d, 100.0 * A.cpu_time_us / tot, 100.0 * B.cpu_time_us / tot);
    }

    /* Confronto: H è svegliato dal tick stesso (OS_Delay), quindi la coda ruota una sola volta */
    us = 0;
    OS_Init();
    (void)OS_TaskCreate(&A, "A", vuota, sA, sizeof sA, 10);
    (void)OS_TaskCreate(&B, "B", vuota, sB, sizeof sB, 10);
    (void)OS_TaskCreate(&H, "H", vuota, sH, sizeof sH, 20);
    OS_Scheduler();
    for (int t = 0; t < 10000; t++) {
        OS_Internal_Delay(1U);
        OS_Scheduler();
        us += 900;
        if (OS_Time_Update()) OS_Scheduler();
        us += 100;
    }
    OS_Scheduler();
    double tot = (double)(A.cpu_time_us + B.cpu_time_us);
    printf("dal tick stesso %5.1f%%  %5.1f%%\n", 100.0 * A.cpu_time_us / tot, 100.0 * B.cpu_time_us / tot);
    return 0;
}
