/*
 * Misure del capitolo 2: latenza di lettura di SRAM, Flash e periferiche, ed effetto della località.
 * Si compila in una copia del repository, al posto di Magenta/tests/main.c, con TEST=core.
 * Nella copia va tolto da Magenta/CMakeLists.txt il comando check_elf_user_isolation.py,
 * che pretende i task del sistema completo. Il kernel non viene avviato: si misura il solo hardware.
 */
#include "pico/stdlib.h"
#include "hardware/clocks.h"
#include "hardware/sync.h"
#include <stdio.h>

#define CYCCNT (*(volatile uint32_t *)0xE0001004U)
#define DWTCTL (*(volatile uint32_t *)0xE0001000U)
#define DEMCR  (*(volatile uint32_t *)0xE000EDFCU)

#define FLASH_CACHE   0x10100000U /* lettura attraverso la cache XIP */
#define FLASH_DIRETTA 0x14100000U /* stessi dati, cache esclusa      */

static uint32_t sram[1024];

/* n letture, ciascuna dipendente dalla precedente: la CPU non può sovrapporle.
 * Il valore letto viene azzerato e sommato all'indirizzo. Il codice sta in SRAM. */
static uint32_t __attribute__((noinline)) __not_in_flash_func(catena)(uint32_t p, uint32_t passo, uint32_t n) {
    uint32_t v, t0 = CYCCNT;
    __asm volatile(".balign 4\n1: ldr %1,[%0]\n and %1,%1,#0\n add %0,%0,%1\n add %0,%0,%3\n subs %2,%2,#1\n bne 1b"
                   : "+r"(p), "=&r"(v), "+r"(n) : "r"(passo) : "cc", "memory");
    return CYCCNT - t0;
}
/* Stesso ciclo senza la lettura: il suo tempo va sottratto */
static uint32_t __attribute__((noinline)) __not_in_flash_func(vuoto)(uint32_t p, uint32_t passo, uint32_t n) {
    uint32_t v, t0 = CYCCNT;
    __asm volatile(".balign 4\n1: and %1,%0,#0\n add %0,%0,%1\n add %0,%0,%3\n subs %2,%2,#1\n bne 1b"
                   : "+r"(p), "=&r"(v), "+r"(n) : "r"(passo) : "cc", "memory");
    return CYCCNT - t0;
}
/* Somma una matrice di 64 x 128 parole (32 KB) per righe o per colonne.
 * volatile impedisce al compilatore di scambiare i due cicli e annullare la differenza. */
static uint32_t __attribute__((noinline)) __not_in_flash_func(matrice)(const volatile uint32_t *m, bool colonne) {
    uint32_t s = 0, t0 = CYCCNT;
    if (colonne) { for (uint32_t j = 0; j < 128U; j++) for (uint32_t i = 0; i < 64U; i++) s += m[i * 128U + j]; }
    else         { for (uint32_t i = 0; i < 64U; i++) for (uint32_t j = 0; j < 128U; j++) s += m[i * 128U + j]; }
    uint32_t t = CYCCNT - t0;
    __asm volatile("" :: "r"(s));
    return t;
}

int main(void) {
    stdio_init_all();
    DEMCR |= 1UL << 24; DWTCTL |= 1U;
    const uint32_t n = 1000U;
    struct { const char *nome; uint32_t base, passo; } prove[] = {
        {"sram", (uint32_t)sram, 4U}, {"flash_in_cache", FLASH_CACHE, 4U},
        /* La cache ha 1024 insiemi da due linee di 8 byte. Con passo 72 le 1000 letture cadono in insiemi
         * diversi e restano tutte in cache; con passo 1024 cadono in 8 insiemi e si espellono a vicenda. */
        {"flash_passo_72", FLASH_CACHE, 72U}, {"flash_passo_1024", FLASH_CACHE, 1024U},
        {"flash_diretta", FLASH_DIRETTA, 1024U},
        {"sio", 0xD0000000U, 0U}, {"periferica_apb", 0x400B0028U, 0U}, /* TIMER0 TIMERAWL */
    };
    for (;;) {
        sleep_ms(2000);
        printf("BENCH clk=%lu\r\n", (unsigned long)clock_get_hz(clk_sys));
        for (uint32_t k = 0; k < 7U; k++) {
            uint32_t mn = ~0U, mx = 0U;
            uint32_t irq = save_and_disable_interrupts();
            (void)catena(prove[k].base, prove[k].passo, n); /* riscaldamento */
            for (uint32_t r = 0; r < 50U; r++) {
                uint32_t t = catena(prove[k].base, prove[k].passo, n) - vuoto(prove[k].base, prove[k].passo, n);
                if (t < mn) mn = t;
                if (t > mx) mx = t;
            }
            restore_interrupts(irq);
            printf("BENCH %s cicli_per_1000_letture min=%lu max=%lu\r\n", prove[k].nome, (unsigned long)mn, (unsigned long)mx);
        }
        uint32_t irq = save_and_disable_interrupts();
        (void)matrice((const uint32_t *)FLASH_CACHE, false);
        uint32_t fr = matrice((const uint32_t *)FLASH_CACHE, false);
        (void)matrice((const uint32_t *)FLASH_CACHE, true);
        uint32_t fc = matrice((const uint32_t *)FLASH_CACHE, true);
        uint32_t sr = matrice((const uint32_t *)0x20000000U, false), sc = matrice((const uint32_t *)0x20000000U, true);
        restore_interrupts(irq);
        printf("BENCH matrice flash righe=%lu colonne=%lu sram righe=%lu colonne=%lu\r\n",
               (unsigned long)fr, (unsigned long)fc, (unsigned long)sr, (unsigned long)sc);
    }
}
