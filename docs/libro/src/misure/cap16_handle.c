/* Capitolo 16: un handle non è una capability. Eseguito sul vero kernel, sul PC.
 * Dalla radice del progetto:
 * gcc -DMAGENTA_HOST_TEST -IMagenta/rtos/inc -IMagenta/rtos/port docs/libro/src/misure/cap16_handle.c \
 *     Magenta/rtos/src/os_*.c -o /tmp/handle && /tmp/handle
 * I numeri stampati sono codici di os_status_t: 0 riuscita, -4 rifiuto, -8 tempo scaduto.
 * «intruso» non ha alcuna capability: non può cercare oggetti per nome, ma ne costruisce l'handle.
 * «collega» ha i permessi di base: dopo aver trovato il semaforo per nome lo può usare. */
#include "magenta.h"
#include "os_sync.h"
#include "os_fifo.h"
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

static void corri(os_tcb_t *t) { extern os_tcb_t *currentTCB; currentTCB = t; }

/* tipo (bit 28-30), generazione (bit 8-27), indice (bit 0-7): la disposizione è in os_types.h */
static os_handle_t indovina(uint32_t tipo, uint32_t indice) {
    return (os_handle_t)((tipo << OS_HANDLE_TYPE_SHIFT) | (1U << OS_HANDLE_GEN_SHIFT) | indice);
}

int main(void) {
    __attribute__((aligned(32))) static os_stack_t s[4][128];
    __attribute__((aligned(8))) static os_tcb_t t[4];
    os_tcb_t *proprietario = &t[0], *intruso = &t[1], *servizio = &t[2], *collega = &t[3];
    uint32_t v = 1234, letto = 0, esito = 0;

    OS_Init();
    OS_Ipc_Init();
    OS_TaskCreate(proprietario, "proprietario", nulla, s[0], sizeof s[0], 5);
    OS_TaskCreate(intruso, "intruso", nulla, s[1], sizeof s[1], 5);
    OS_TaskCreate(collega, "collega", nulla, s[3], sizeof s[3], 5);
    OS_TaskCreatePrivileged(servizio, "servizio", nulla, s[2], sizeof s[2], 5);
    OS_Kernel_SetTaskCaps(intruso, OS_CAP_NONE, 0, 0);

    corri(proprietario);                                  /* crea tre oggetti e non dice a nessuno gli handle */
    OS_Internal_SemCreate("privato", 0, 10);
    OS_Internal_MutexCreate("mtx");
    os_handle_t q = OS_Internal_QueueCreate("coda", 4, 2);
    OS_Internal_QueueSend(q, &v, 0, &esito);
    corri(servizio);                                      /* un oggetto di un task privilegiato */
    OS_Internal_SemCreate("del_kernel", 0, 10);

    corri(intruso);
    os_handle_t sem = indovina(OS_OBJ_SEM, 0), mtx = indovina(OS_OBJ_MUTEX, 0);
    os_handle_t coda = indovina(OS_OBJ_QUEUE, 0), ris = indovina(OS_OBJ_SEM, 1);
    printf("cerca il semaforo per nome:      %d\n", (int)OS_Internal_IpcFind("privato"));
    printf("segnala il semaforo %08lx:    %d\n", (unsigned long)sem, (int)OS_Internal_SemPost(sem));
    printf("lo distrugge:                    %d\n", (int)OS_Internal_SemDestroy(sem));
    printf("blocca il mutex %08lx:        %d\n", (unsigned long)mtx, (int)OS_Internal_MutexLock(mtx, 0, &esito));
    int r = (int)OS_Internal_QueueRecv(coda, &letto, 0, &esito);
    printf("riceve dalla coda %08lx:      %d, letto %u\n", (unsigned long)coda, r, (unsigned)letto);
    printf("segnala l'oggetto riservato:     %d\n", (int)OS_Internal_SemPost(ris));
    corri(collega);
    printf("il collega segnala il semaforo:  %d\n", (int)OS_Internal_SemPost(sem));
    printf("lo cerca per nome:               %s\n", OS_Internal_IpcFind("privato") == sem ? "stesso handle" : "errore");
    printf("e lo segnala:                    %d\n", (int)OS_Internal_SemPost(sem));
    corri(proprietario);
    printf("il proprietario blocca il mutex: %d\n", (int)OS_Internal_MutexLock(mtx, 0, &esito));
    return 0;
}
