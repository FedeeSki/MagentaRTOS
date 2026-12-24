/*
 * Misura del capitolo 9 su Linux: attese relative e assolute con periodo di 1 ms.
 *   gcc -O2 cap09_linux_attese.c -o attese && ./attese
 * Riporta lo scarto finale dopo N periodi e il ritardo dei singoli risvegli.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

#define N 5000
#define T 1000000L /* ns */
static double r[N];

static long long ns(struct timespec t) { return t.tv_sec * 1000000000LL + t.tv_nsec; }
static long long ora(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return ns(t); }
static int cfr(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}
static void prova(int assoluta) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    long long t0 = ns(t);
    for (int i = 0; i < N; i++) {
        long long atteso;
        if (assoluta) {
            t.tv_nsec += T;
            if (t.tv_nsec >= 1000000000L) { t.tv_nsec -= 1000000000L; t.tv_sec++; }
            atteso = ns(t);
            while (clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &t, NULL) == EINTR) { }
        } else {
            struct timespec d = {0, T};
            atteso = ora() + T;
            while (clock_nanosleep(CLOCK_MONOTONIC, 0, &d, &d) == EINTR) { }
        }
        r[i] = (double)(ora() - atteso) / 1000.0;
    }
    double scarto = (double)(ora() - t0 - (long long)N * T) / 1e6;
    qsort(r, N, sizeof r[0], cfr);
    printf("%-9s scarto finale %8.3f ms   ritardo: mediana %6.1f us, p99 %6.1f us, max %7.1f us\n",
           assoluta ? "assoluta" : "relativa", scarto, r[N / 2], r[N * 99 / 100], r[N - 1]);
}
int main(void) {
    prova(0);
    prova(1);
    return 0;
}
