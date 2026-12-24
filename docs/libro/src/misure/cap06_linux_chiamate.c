/*
 * Misure del capitolo 6 su Linux: chiamata di funzione, vDSO, system call.
 *   gcc -O2 cap06_linux_chiamate.c -o chiamate && ./chiamate 0
 * L'argomento è il core su cui eseguire: nei processori ibridi i core hanno velocità diverse.
 * Ogni prova ripete l'operazione molte volte; si riporta la mediana delle medie.
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#define PROVE 101
#define GIRI  20000

static int fz;
static char buf[65536];
static __attribute__((noinline)) long funzione(long x) { __asm__ volatile("" : "+r"(x)); return x; }

static void f_funzione(void) { funzione(1); }
static void f_vdso(void)     { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); }
static void f_orologio(void) { struct timespec t; syscall(SYS_clock_gettime, CLOCK_MONOTONIC, &t); }
static void f_getppid(void)  { syscall(SYS_getppid); }
static void f_read1(void)    { if (read(fz, buf, 1) != 1) abort(); }
static void f_read64k(void)  { if (read(fz, buf, sizeof buf) != (ssize_t)sizeof buf) abort(); }

static int cfr(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}
static void misura(const char *nome, void (*f)(void), int giri) {
    static double t[PROVE];
    for (int p = 0; p < PROVE; p++) {
        struct timespec a, b;
        clock_gettime(CLOCK_MONOTONIC, &a);
        for (int i = 0; i < giri; i++) f();
        clock_gettime(CLOCK_MONOTONIC, &b);
        t[p] = ((b.tv_sec - a.tv_sec) * 1e9 + (b.tv_nsec - a.tv_nsec)) / giri;
    }
    qsort(t, PROVE, sizeof t[0], cfr);
    printf("%-34s %9.1f ns\n", nome, t[PROVE / 2]);
}
int main(int argc, char **argv) {
    cpu_set_t c;
    CPU_ZERO(&c);
    CPU_SET(argc > 1 ? atoi(argv[1]) : 0, &c);
    if (sched_setaffinity(0, sizeof c, &c)) return 1;
    fz = open("/dev/zero", O_RDONLY);
    if (fz < 0) return 1;
    misura("funzione", f_funzione, GIRI);
    misura("clock_gettime, vDSO", f_vdso, GIRI);
    misura("clock_gettime, system call", f_orologio, GIRI);
    misura("getppid, system call", f_getppid, GIRI);
    misura("read di 1 byte da /dev/zero", f_read1, GIRI);
    misura("read di 64 KB da /dev/zero", f_read64k, GIRI / 20);
    return 0;
}
