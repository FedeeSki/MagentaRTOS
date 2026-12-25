/* Capitolo 17: la politica di riavvio del vero kernel, con un orologio simulato, sul PC.
 * Dalla radice del progetto:
 * gcc -DMAGENTA_HOST_TEST -IMagenta/rtos/inc -IMagenta/rtos/port docs/libro/src/misure/cap17_riavvio.c \
 *     Magenta/rtos/src/os_*.c -o /tmp/riavvio && /tmp/riavvio
 * Un task riavviabile con al più 3 riavvii va in guasto a intervalli regolari. */
#include "os_time.h"
#include "magenta.h"
#include "os_sync.h"
#include <stdio.h>

extern os_tcb_t *currentTCB;
static uint64_t us;
static uint8_t flash[64], domini[64];

/* Sostituti delle funzioni che dipendono dalla scheda */
static bool cambio;
void os_host_trigger_pendsv(void) { cambio = true; }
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

static void nulla(void) {}

static void prova(uint32_t intervallo_ms) {
    __attribute__((aligned(32))) static os_stack_t s[128];
    __attribute__((aligned(8))) static os_tcb_t t;

    OS_Init();
    OS_Ipc_Init();
    OS_TaskCreate(&t, "fragile", nulla, s, sizeof s, 5);
    OS_Kernel_SetTaskRestartPolicy(&t, true, 3);
    printf("un guasto ogni %u ms:\n", (unsigned)intervallo_ms);
    for (int i = 1; i <= 6; i++) {
        unsigned long inizio = (unsigned long)OS_Time_GetTicks();
        if (!OS_Kernel_HandleUserFault(&t)) {
            printf("  guasto %d a %6lu ms: quarantena\n", i, inizio);
            return;
        }
        uint32_t attesa = 0;
        while (t.state == OS_TASK_STATE_SLEEPING) { OS_Time_Update(); attesa++; }
        printf("  guasto %d a %6lu ms: ripartito dopo %u ms\n", i, inizio, (unsigned)attesa);
        while (OS_Time_GetTicks() < inizio + intervallo_ms) OS_Time_Update();
    }
    printf("  mai in quarantena in 6 guasti\n");
}

int main(void) {
    prova(9000);
    prova(10000);
    return 0;
}
