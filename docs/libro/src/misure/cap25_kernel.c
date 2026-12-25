/* Capitolo 25: il prodotto scalare di uno strato denso a 8 bit, semplice e con le istruzioni DSP.
 *
 * Verifica sul PC:  gcc -O2 -Wall docs/libro/src/misure/cap25_kernel.c -o /tmp/kernel && /tmp/kernel
 * Codice per M33:   arm-none-eabi-gcc -mcpu=cortex-m33 -mthumb -O3 -S docs/libro/src/misure/cap25_kernel.c -o -
 * Sul PC le tre istruzioni DSP sono sostituite da funzioni C equivalenti.
 * Come sull'M33, si assume una macchina little-endian. */
#include <stdint.h>
#include <string.h>

#ifdef __ARM_FEATURE_DSP
#include <arm_acle.h>
#else
static uint32_t __ror(uint32_t x, uint32_t n) { return x >> n | x << (32 - n); }
static uint32_t __sxtb16(uint32_t x) {             /* byte 0 e 2 estesi a due mezze parole */
    return (uint16_t)(int8_t)x | (uint32_t)(uint16_t)(int8_t)(x >> 16) << 16;
}
static uint32_t __sadd16(uint32_t a, uint32_t b) {
    return (uint16_t)(a + b) | (uint32_t)(uint16_t)((a >> 16) + (b >> 16)) << 16;
}
static int32_t __smlad(uint32_t a, uint32_t b, int32_t acc) {
    return acc + (int16_t)a * (int16_t)b + (int16_t)(a >> 16) * (int16_t)(b >> 16);
}
#endif

int32_t prodotto(const int8_t *x, const int8_t *w, uint32_t n, int32_t scarto) {
    int32_t acc = 0;
    for (uint32_t i = 0; i < n; i++) acc += (x[i] + scarto) * w[i];
    return acc;
}

/* Quattro MAC per giro: n deve essere multiplo di 4 */
int32_t prodotto_dsp(const int8_t *x, const int8_t *w, uint32_t n, int32_t scarto) {
    int32_t acc = 0;
    uint32_t due = (uint16_t)scarto * 0x00010001u;
    for (uint32_t i = 0; i < n; i += 4) {
        uint32_t a, b;
        memcpy(&a, x + i, 4);
        memcpy(&b, w + i, 4);
        acc = __smlad(__sadd16(__sxtb16(a), due), __sxtb16(b), acc);
        acc = __smlad(__sadd16(__sxtb16(__ror(a, 8)), due), __sxtb16(__ror(b, 8)), acc);
    }
    return acc;
}

#ifndef __arm__
#include <stdio.h>
#include <stdlib.h>
int main(void) {
    static int8_t x[256], w[256];
    srand(1);
    for (int prova = 0; prova < 100000; prova++) {
        uint32_t n = 4u * (1u + (uint32_t)rand() % 64);
        int32_t scarto = rand() % 256 - 128;
        for (uint32_t i = 0; i < n; i++) {
            x[i] = (int8_t)(rand() & 255);
            w[i] = (int8_t)(rand() & 255);
        }
        if (prodotto(x, w, n, scarto) != prodotto_dsp(x, w, n, scarto)) {
            printf("diverse alla prova %d\n", prova);
            return 1;
        }
    }
    printf("100000 prove: stessi risultati\n");
    return 0;
}
#endif
