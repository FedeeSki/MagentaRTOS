/*
 * Misure dei capitoli 3 e 4: costo delle fasi di avvio e della creazione di un task.
 * Si compila in una copia del repository, al posto di Magenta/tests/main.c, con TEST=core.
 * Nella copia va tolto da Magenta/CMakeLists.txt il comando check_elf_user_isolation.py,
 * che pretende i task del sistema completo.
 */
#include "pico/stdlib.h"
#include "pico/stdio_usb.h"
#include "magenta.h"
#include "os_port.h"
#include <stdio.h>

#define CYCCNT (*(volatile uint32_t *)0xE0001004U)
#define DWTCTL (*(volatile uint32_t *)0xE0001000U)
#define DEMCR  (*(volatile uint32_t *)0xE000EDFCU)

#define LIBERA      0x20050000U /* SRAM non assegnata in questa configurazione */
#define LIBERA_DIM  0x20000U    /* 128 KB */

extern char __end__, __StackLimit;

enum { AZZERA, COPIA, INIT, CREA_512, CREA_1K, CREA_2K, CREA_4K, PRIMO, NUM };
static const char *const nomi[NUM] = {
    "azzeramento_128KB", "copia_7112B_dalla_flash", "OS_Init", "crea_stack_512", "crea_stack_1024",
    "crea_stack_2048", "crea_stack_4096", "da_OS_Start_al_primo_task"
};
static volatile uint32_t ris[NUM], t0;

/* Stessi cicli del codice di avvio dell'SDK (crt0.S) */
static uint32_t __attribute__((noinline)) azzera(uint32_t da, uint32_t a) {
    uint32_t t = CYCCNT;
    __asm volatile("b 2f\n1: stm %0!,{%2}\n2: cmp %0,%1\n bne 1b" : "+l"(da) : "l"(a), "l"(0U) : "cc", "memory");
    return CYCCNT - t;
}
static uint32_t __attribute__((noinline)) copia(uint32_t da, uint32_t in, uint32_t fine) {
    uint32_t v, t = CYCCNT;
    __asm volatile("b 2f\n1: ldm %0!,{%2}\n stm %1!,{%2}\n2: cmp %1,%3\n blo 1b"
                   : "+l"(da), "+l"(in), "=&l"(v) : "l"(fine) : "cc", "memory");
    return CYCCNT - t;
}

OS_TASK_STACK_DEFINE(Rapporto, 512); OS_TASK_TCB_DEFINE(Rapporto);
OS_TASK_STACK_DEFINE(T512, 128);  OS_TASK_TCB_DEFINE(T512);
OS_TASK_STACK_DEFINE(T1K, 256);   OS_TASK_TCB_DEFINE(T1K);
OS_TASK_STACK_DEFINE(T2K, 512);   OS_TASK_TCB_DEFINE(T2K);
OS_TASK_STACK_DEFINE(T4K, 1024);  OS_TASK_TCB_DEFINE(T4K);

static void Fine_Func(void) { }  /* ritorna subito: passa da OS_TaskExit */

/* Il task a priorità più alta è il primo a essere eseguito */
static void Rapporto_Func(void) {
    ris[PRIMO] = CYCCNT - t0;
    stdio_set_driver_enabled(&stdio_usb, true);
    for (;;) {
        OS_Delay(2000U);
        for (uint32_t i = 0; i < NUM; i++) OS_SafePrintf("BENCH %s cicli=%lu\r\n", nomi[i], (unsigned long)ris[i]);
        OS_SafePrintf("BENCH sizeof_tcb=%u\r\n", (unsigned)sizeof(os_tcb_t));
    }
}

#define CREA(i, nome, parole) do { uint32_t c0 = CYCCNT; \
    (void)OS_TASK_CREATE_STATIC(nome, Fine_Func, parole, 2); ris[i] = CYCCNT - c0; } while (0)

int main(void) {
    DEMCR |= 1UL << 24; DWTCTL |= 1U;
    /* L'area di prova non deve toccare i dati del programma né lo stack */
    if ((uint32_t)&__end__ > LIBERA || LIBERA + LIBERA_DIM > (uint32_t)&__StackLimit) {
        stdio_init_all();
        for (;;) { printf("BENCH area di prova non libera\r\n"); sleep_ms(1000); }
    }
    ris[AZZERA] = azzera(LIBERA, LIBERA + LIBERA_DIM);
    ris[COPIA]  = copia(0x10040000U, LIBERA, LIBERA + 7112U);
    stdio_init_all();
    sleep_ms(1000);
    /* OS_Init e OS_Start stampano messaggi: senza USB si misura solo il lavoro del kernel */
    stdio_set_driver_enabled(&stdio_usb, false);
    uint32_t t = CYCCNT;
    OS_Init();
    ris[INIT] = CYCCNT - t;
    /* La prima creazione porta il codice in cache e non viene riportata */
    (void)OS_TASK_CREATE_STATIC_PRIVILEGED(Rapporto, Rapporto_Func, 512, 20);
    CREA(CREA_512, T512, 128); CREA(CREA_1K, T1K, 256); CREA(CREA_2K, T2K, 512); CREA(CREA_4K, T4K, 1024);

    t0 = CYCCNT;
    OS_Start();
    return 0;
}
