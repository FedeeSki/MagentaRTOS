/*
 * Capitolo 14: quanto costa la memoria virtuale su Linux.
 *   gcc -O2 -Wall -Wextra cap14_memoria.c -o memoria && ./memoria
 * Usa circa 600 MB di memoria per pochi secondi.
 */
#define _GNU_SOURCE
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define PAGINA 4096UL

static double ora(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec * 1e9 + (double)t.tv_nsec;
}

/* Regione anonima allineata e arrotondata a 2 MB, con o senza pagine grandi.
 * L'arrotondamento serve: con meno di 2 MB interi il kernel non usa la pagina grande. */
static unsigned char *regione(size_t n, int grandi) {
    size_t due_mb = 2UL << 20;
    n = (n + due_mb - 1) & ~(due_mb - 1);
    unsigned char *p = mmap(NULL, n + due_mb, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) { perror("mmap"); exit(1); }
    p = (unsigned char *)(((uintptr_t)p + due_mb - 1) & ~(uintptr_t)(due_mb - 1));
    madvise(p, n, grandi ? MADV_HUGEPAGE : MADV_NOHUGEPAGE);
    return p;
}

static double tocca(volatile unsigned char *p, size_t n) {
    double t0 = ora();
    for (size_t i = 0; i < n; i += PAGINA) p[i] = 1;
    return (ora() - t0) / (double)(n / PAGINA);
}

static long grandi_in_uso(void) {
    FILE *f = fopen("/proc/self/smaps_rollup", "r");
    char riga[128];
    long kb = -1;
    while (f && fgets(riga, sizeof riga, f))
        if (sscanf(riga, "AnonHugePages: %ld", &kb) == 1) break;
    if (f) fclose(f);
    return kb;
}

/* Catena di puntatori in ordine casuale, un nodo per linea di cache */
static double insegui(size_t byte, int grandi) {
    size_t n = byte / 64;
    unsigned char *p = regione(byte, grandi);
    size_t *ordine = malloc(n * sizeof *ordine);
    for (size_t i = 0; i < n; i++) ordine[i] = i;
    uint64_t x = 88172645463325252ULL;
    for (size_t i = n - 1; i > 0; i--) {
        x ^= x << 13; x ^= x >> 7; x ^= x << 17;
        size_t j = (size_t)(x % (i + 1)), t = ordine[i];
        ordine[i] = ordine[j];
        ordine[j] = t;
    }
    for (size_t i = 0; i < n; i++)
        *(void **)(p + ordine[i] * 64) = p + ordine[(i + 1) % n] * 64;
    free(ordine);
    if (grandi) printf("  [%zu KB: pagine grandi in uso %ld KB]\n", byte >> 10, grandi_in_uso());
    void **q = (void **)p;
    long passi = 20000000;
    for (long i = 0; i < passi; i++) q = (void **)*q;      /* riscaldamento */
    double t0 = ora();
    for (long i = 0; i < passi; i++) q = (void **)*q;
    double d = (ora() - t0) / (double)passi;
    if (q == NULL) puts("");                              /* impedisce di eliminare il ciclo */
    munmap(p, byte);
    return d;
}

int main(void) {
    cpu_set_t s;
    CPU_ZERO(&s);
    CPU_SET(0, &s);
    sched_setaffinity(0, sizeof s, &s);

    size_t n = 256UL << 20;
    for (int grandi = 0; grandi < 2; grandi++) {
        unsigned char *p = regione(n, grandi);
        double primo = tocca(p, n), secondo = tocca(p, n);
        printf("pagine %s: primo accesso %7.1f ns per 4 KB, secondo %5.1f ns\n",
               grandi ? "grandi " : "di 4 KB", primo, secondo);
        munmap(p, n);
    }

    n = 64UL << 20;
    unsigned char *p = regione(n, 0);
    tocca(p, n);
    fflush(stdout);
    if (fork() == 0) {
        printf("dopo fork: prima scrittura %7.1f ns per pagina, ", tocca(p, n));
        printf("seconda %5.1f ns\n", tocca(p, n));
        fflush(stdout);
        _exit(0);
    }
    wait(NULL);
    munmap(p, n);

    static const size_t taglie[] = { 32UL << 10, 1UL << 20, 16UL << 20, 256UL << 20 };
    for (size_t i = 0; i < sizeof taglie / sizeof *taglie; i++) {
        double a = insegui(taglie[i], 0), b = insegui(taglie[i], 1);
        printf("insieme di %6zu KB: %6.1f ns per accesso con 4 KB, %6.1f ns con pagine grandi\n",
               taglie[i] >> 10, a, b);
    }
    return 0;
}
