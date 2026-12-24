/* Capitolo 10: incrementi perduti e costo dei rimedi, su un PC con Linux.
 * gcc -O2 -pthread cap10_corsa.c -o corsa && ./corsa [core1 core2]
 * Con lo stesso core due volte (./corsa 0 0) le corse dipendono solo dalla prelazione. */
#define _GNU_SOURCE
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

#define N 20000000L
static volatile long semplice;
static atomic_long atomico;
static long protetto;
static pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;
static atomic_flag spin = ATOMIC_FLAG_INIT;
static int core[2] = {0, 2}, modo;
static pthread_barrier_t via;

static void *lavora(void *arg) {
    cpu_set_t c;
    CPU_ZERO(&c);
    CPU_SET(core[(long)arg], &c);
    pthread_setaffinity_np(pthread_self(), sizeof c, &c);
    pthread_barrier_wait(&via);
    for (long i = 0; i < N; i++) {
        switch (modo) {
        case 0: semplice = semplice + 1; break;            /* lettura, somma, scrittura */
        case 1: atomic_fetch_add(&atomico, 1); break;
        case 2: pthread_mutex_lock(&mutex); protetto++; pthread_mutex_unlock(&mutex); break;
        default:
            while (atomic_flag_test_and_set_explicit(&spin, memory_order_acquire)) { }
            protetto++;
            atomic_flag_clear_explicit(&spin, memory_order_release);
        }
    }
    return NULL;
}

int main(int argc, char **argv) {
    static const char *nomi[] = {"semplice", "atomico", "mutex", "spinlock"};
    if (argc == 3) { core[0] = atoi(argv[1]); core[1] = atoi(argv[2]); }
    pthread_barrier_init(&via, NULL, 2);
    for (modo = 0; modo < 4; modo++) {
        if (modo == 3 && core[0] == core[1]) break;        /* attesa attiva su un solo core: inutile */
        struct timespec a, b;
        pthread_t t[2];
        semplice = 0; atomico = 0; protetto = 0;
        clock_gettime(CLOCK_MONOTONIC, &a);
        for (long i = 0; i < 2; i++) pthread_create(&t[i], NULL, lavora, (void *)i);
        for (int i = 0; i < 2; i++) pthread_join(t[i], NULL);
        clock_gettime(CLOCK_MONOTONIC, &b);
        long v = modo == 0 ? semplice : modo == 1 ? atomic_load(&atomico) : protetto;
        double ns = (b.tv_sec - a.tv_sec) * 1e9 + (b.tv_nsec - a.tv_nsec);
        printf("%-9s attesi %ld ottenuti %ld persi %.4f%%  %.1f ns per incremento\n",
               nomi[modo], 2 * N, v, 100.0 * (2 * N - v) / (2.0 * N), ns / (2.0 * N));
    }
    return 0;
}
