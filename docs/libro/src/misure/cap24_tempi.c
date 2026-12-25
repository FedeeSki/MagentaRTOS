/* Capitolo 24: la stessa funzione misurata un milione di volte, con la macchina piu' o meno carica.
 * gcc -O2 -Wall -pthread docs/libro/src/misure/cap24_tempi.c -o /tmp/tempi && /tmp/tempi
 * Le serie cariche avviano 8 e 24 thread che occupano le CPU: la macchina di prova ne ha 16. */
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

enum { PROVE = 1000000, BYTE = 256 };
static uint8_t dati[BYTE];
static atomic_int fine;
static volatile uint32_t pozzo;

static uint32_t crc32(const uint8_t *p, int n) {
    uint32_t c = ~0u;
    while (n--) {
        c ^= *p++;
        for (int k = 0; k < 8; k++) c = c >> 1 ^ (0xEDB88320u & (0u - (c & 1)));
    }
    return ~c;
}
static uint64_t ns(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000000000u + (uint64_t)t.tv_nsec;
}
static void *occupa(void *a) {
    static _Thread_local uint8_t grande[1 << 22];               /* disturba anche le cache */
    for (unsigned i = 0; !atomic_load(&fine); i += 64) grande[i % sizeof grande]++;
    return a;
}
static int confronta(const void *a, const void *b) {
    uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b;
    return x < y ? -1 : x > y;
}
static void serie(int carico) {
    pthread_t t[64];
    atomic_store(&fine, 0);
    for (int i = 0; i < carico; i++) pthread_create(&t[i], NULL, occupa, NULL);
    static uint32_t d[PROVE];
    for (int i = 0; i < PROVE; i++) {
        uint64_t t0 = ns();
        pozzo = crc32(dati, BYTE);
        d[i] = (uint32_t)(ns() - t0);
    }
    qsort(d, PROVE, sizeof *d, confronta);
    atomic_store(&fine, 1);
    for (int i = 0; i < carico; i++) pthread_join(t[i], NULL);
    printf("%10d %8u %8u %8u %10u %10u\n", carico, d[0], d[PROVE / 2], d[PROVE / 100 * 99],
           d[PROVE / 10000 * 9999], d[PROVE - 1]);
}

int main(void) {
    for (int i = 0; i < BYTE; i++) dati[i] = (uint8_t)i;
    printf("%10s %8s %8s %8s %10s %10s   (ns)\n", "disturbo", "minimo", "mediana", "99%", "99,99%", "massimo");
    serie(0);
    serie(8);
    serie(24);
    return 0;
}
