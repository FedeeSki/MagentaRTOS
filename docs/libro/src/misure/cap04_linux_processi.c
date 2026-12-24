/*
 * Misure del capitolo 4 su Linux: costo di creare e attendere un processo o un thread.
 *   gcc -O2 -pthread cap04_linux_processi.c -o misura && ./misura
 * Per fork si varia la memoria già usata dal processo padre.
 */
#define _GNU_SOURCE
#include <pthread.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define N 400
extern char **environ;
static double t[N];

static double ora(void) {
    struct timespec s;
    clock_gettime(CLOCK_MONOTONIC, &s);
    return s.tv_sec * 1e6 + s.tv_nsec / 1e3;
}
static int cfr(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}
static void riporta(const char *nome) {
    qsort(t, N, sizeof t[0], cfr);
    printf("%-28s mediana %8.1f us   p99 %8.1f us\n", nome, t[N / 2], t[N * 99 / 100]);
}
static void *vuoto(void *a) { return a; }

int main(void) {
    for (int i = 0; i < N; i++) {
        pthread_t h;
        double a = ora();
        if (pthread_create(&h, NULL, vuoto, NULL)) return 1;
        pthread_join(h, NULL);
        t[i] = ora() - a;
    }
    riporta("pthread_create + join");
    static const size_t mb[] = {0, 64, 256, 1024};
    for (int k = 0; k < 4; k++) {
        size_t dim = mb[k] << 20;
        char *m = NULL;
        if (dim) {
            m = mmap(NULL, dim, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (m == MAP_FAILED) return 1;
            madvise(m, dim, MADV_NOHUGEPAGE); /* pagine da 4 KB, come nel caso generale */
            memset(m, 1, dim);
        }
        for (int i = 0; i < N; i++) {
            double a = ora();
            pid_t p = fork();
            if (p == 0) _exit(0);
            if (p < 0) return 1;
            waitpid(p, NULL, 0);
            t[i] = ora() - a;
        }
        char nome[40];
        snprintf(nome, sizeof nome, "fork + wait, padre +%zu MB", mb[k]);
        riporta(nome);
        if (m) munmap(m, dim);
    }
    for (int i = 0; i < N; i++) {
        char *arg[] = {"true", NULL};
        pid_t p;
        double a = ora();
        if (posix_spawn(&p, "/bin/true", NULL, NULL, arg, environ)) return 1;
        waitpid(p, NULL, 0);
        t[i] = ora() - a;
    }
    riporta("posix_spawn /bin/true");
    return 0;
}
