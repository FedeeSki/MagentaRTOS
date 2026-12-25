/* Capitolo 21: un confronto che si ferma al primo byte diverso rivela quanti byte sono giusti.
 * gcc -O2 docs/libro/src/misure/cap21_tempo.c -o /tmp/tempo && /tmp/tempo     (x86-64)
 * Codice segreto di 32 byte; il tentativo ne ha k corretti all'inizio. Mediana dei cicli, 200.000 prove
 * per ogni k, in ordine alternato perche' le variazioni di frequenza colpiscano tutti allo stesso modo. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <x86intrin.h>

enum { L = 32, PROVE = 200000, NK = 5, MAXC = 4096 };

__attribute__((noinline)) static int ingenuo(const uint8_t *a, const uint8_t *b) {
    for (int i = 0; i < L; i++) if (a[i] != b[i]) return 0;
    return 1;
}
/* Come ssh_ct_memeq in Magenta/net/ssh/ssh_crypto.c */
__attribute__((noinline)) static int costante(const uint8_t *a, const uint8_t *b) {
    volatile uint8_t d = 0;
    for (int i = 0; i < L; i++) d |= (uint8_t)(a[i] ^ b[i]);
    return d == 0;
}

static uint32_t isto[2][NK][MAXC];
static int mediana(const uint32_t *h) {
    uint32_t s = 0;
    for (int c = 0; c < MAXC; c++) if ((s += h[c]) > PROVE / 2) return c;
    return MAXC;
}

int main(void) {
    static const int giusti[NK] = { 0, 8, 16, 24, 31 };
    static int (*const f[2])(const uint8_t *, const uint8_t *) = { ingenuo, costante };
    uint8_t segreto[L], prova[NK][L];
    unsigned aux, somma = 0;
    for (int i = 0; i < L; i++) segreto[i] = (uint8_t)(i * 37 + 11);
    for (int k = 0; k < NK; k++) {
        memcpy(prova[k], segreto, L);
        for (int i = giusti[k]; i < L; i++) prova[k][i] ^= 0x5A;
    }
    for (int p = 0; p < PROVE; p++)
        for (int k = 0; k < NK; k++)
            for (int m = 0; m < 2; m++) {
                _mm_lfence();
                uint64_t t = __rdtsc();
                _mm_lfence();
                somma += (unsigned)f[m](segreto, prova[k]);
                t = __rdtscp(&aux) - t;
                isto[m][k][t < MAXC ? t : MAXC - 1]++;
            }
    printf("byte giusti   ingenuo   costante   (cicli, mediana)\n");
    for (int k = 0; k < NK; k++) printf("%11d %9d %10d\n", giusti[k], mediana(isto[0][k]), mediana(isto[1][k]));
    return somma != 0;
}
