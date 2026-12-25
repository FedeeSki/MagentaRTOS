/* Capitolo 12: inversione di priorità eseguita sul vero kernel con un orologio simulato, sul PC.
 * Dalla radice del progetto:
 * gcc -DMAGENTA_HOST_TEST -IMagenta/rtos/inc -IMagenta/rtos/port docs/libro/src/misure/cap12_inversione.c \
 *     Magenta/rtos/src/os_*.c -o /tmp/inversione && /tmp/inversione
 * L tiene la risorsa per 4 ms. H la chiede dopo 1 ms. Subito dopo si sveglia M, che calcola per un tempo variabile. */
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
static void scegli(void) { cambio = false; OS_Scheduler(); }

static uint32_t prova(bool mutex, uint32_t lavoro_m) {
    __attribute__((aligned(32))) static os_stack_t s[3][128];
    __attribute__((aligned(8))) static os_tcb_t t[3];
    os_tcb_t *L = &t[0], *M = &t[1], *H = &t[2];
    uint32_t esito = 0, resta_l = 4000, resta_m = lavoro_m, inizio;
    os_handle_t r;

    us = 0;
    OS_Init();
    OS_Ipc_Init();
    OS_TaskCreate(L, "L", nulla, s[0], sizeof s[0], 5);
    scegli();
    r = mutex ? OS_Internal_MutexCreate("r") : OS_Internal_SemCreate("r", 1, 1);
    if (mutex) OS_Internal_MutexLock(r, OS_WAIT_FOREVER, &esito);
    else OS_Internal_SemWait(r, OS_WAIT_FOREVER, &esito);
    us += 1000; resta_l -= 1000;
    OS_TaskCreate(H, "H", nulla, s[2], sizeof s[2], 20);
    scegli();
    OS_Internal_IpcFind("r");                       /* H ottiene l'accesso all'oggetto creato da L */
    inizio = (uint32_t)us;
    if (mutex) OS_Internal_MutexLock(r, OS_WAIT_FOREVER, &esito);
    else OS_Internal_SemWait(r, OS_WAIT_FOREVER, &esito);
    OS_TaskCreate(M, "M", nulla, s[1], sizeof s[1], 10);
    scegli();
    while (currentTCB != H) {                                  /* passi da 100 us */
        us += 100;
        if (currentTCB == M) {
            resta_m -= 100;
            if (resta_m == 0) OS_Internal_TaskExit();
        } else if (currentTCB == L) {
            resta_l -= 100;
            if (resta_l == 0) { if (mutex) OS_Internal_MutexUnlock(r); else OS_Internal_SemPost(r); }
        }
        scegli();
    }
    return (uint32_t)us - inizio;
}

int main(void) {
    static const uint32_t m[] = {1000, 10000, 100000, 1000000};
    printf("lavoro di M   attesa di H: semaforo   mutex\n");
    for (unsigned i = 0; i < 4; i++)
        printf("%8.0f ms %17.1f ms %8.1f ms\n", m[i] / 1e3, prova(false, m[i]) / 1e3, prova(true, m[i]) / 1e3);
    return 0;
}
