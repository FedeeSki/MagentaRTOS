/* Capitolo 13: pipe e memoria condivisa tra due processi Linux.
 * gcc -O2 cap13_ipc.c -o ipc && ./ipc [core1 core2] */
#define _GNU_SOURCE
#include <sched.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

enum { POSTI = 64, MAXMSG = 65536 };
struct anello {
    _Alignas(64) atomic_uint scritti;
    _Alignas(64) atomic_uint letti;
    _Alignas(64) unsigned char dati[POSTI][MAXMSG];
};
static int core[2] = {0, 2};

static double ora(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}
static void lega(int c) {
    cpu_set_t s;
    CPU_ZERO(&s);
    CPU_SET(c, &s);
    sched_setaffinity(0, sizeof s, &s);
}
static void tutto(int fd, unsigned char *p, size_t n, int scrivi) {
    while (n > 0) {
        ssize_t k = scrivi ? write(fd, p, n) : read(fd, p, n);
        if (k <= 0) _exit(1);
        p += k;
        n -= (size_t)k;
    }
}
int main(int argc, char **argv) {
    static unsigned char buf[MAXMSG];
    if (argc == 3) { core[0] = atoi(argv[1]); core[1] = atoi(argv[2]); }
    struct anello *q = mmap(NULL, sizeof *q, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    memset(q, 1, sizeof *q);
    static const size_t dim[] = {16, 1024, 65536};
    for (int k = 0; k < 3; k++) {
        size_t n = dim[k];
        long msg = n > 4096 ? 50000 : 1000000;
        for (int modo = 0; modo < 2; modo++) {
            int p[2], stato;
            if (pipe(p) != 0) return 1;
            atomic_store(&q->scritti, 0);
            atomic_store(&q->letti, 0);
            fflush(stdout);
            double t0 = ora();
            if (fork() == 0) {
                int errato = 0;
                close(p[1]);
                lega(core[1]);
                for (long i = 0; i < msg; i++) {
                    if (modo == 0) {
                        tutto(p[0], buf, n, 0);
                        errato |= memcmp(buf, &i, sizeof i) != 0;
                        continue;
                    }
                    unsigned l = atomic_load_explicit(&q->letti, memory_order_relaxed);
                    while (atomic_load_explicit(&q->scritti, memory_order_acquire) == l) { }
                    memcpy(buf, q->dati[l % POSTI], n);
                    errato |= memcmp(buf, &i, sizeof i) != 0;          /* ordine dei messaggi */
                    atomic_store_explicit(&q->letti, l + 1, memory_order_release);
                }
                _exit(errato ? 2 : 0);   /* a errore continua a leggere, per non fermare il padre */
            }
            close(p[0]);
            lega(core[0]);
            for (long i = 0; i < msg; i++) {
                memcpy(buf, &i, sizeof i);
                if (modo == 0) { tutto(p[1], buf, n, 1); continue; }
                unsigned s = atomic_load_explicit(&q->scritti, memory_order_relaxed);
                while (s - atomic_load_explicit(&q->letti, memory_order_acquire) == POSTI) { }
                memcpy(q->dati[s % POSTI], buf, n);
                atomic_store_explicit(&q->scritti, s + 1, memory_order_release);
            }
            wait(&stato);
            double d = ora() - t0;
            printf("%5zu byte %-18s %8.0f ns per messaggio %8.0f MB/s%s\n", n, modo ? "memoria condivisa" : "pipe",
                   d / msg * 1e9, n * msg / d / 1e6, stato ? "  ERRORE" : "");
            close(p[1]);
        }
    }
    return 0;
}
