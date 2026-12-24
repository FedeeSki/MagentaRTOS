/* Capitolo 11: costo di mutex e semafori su Linux, senza e con attesa.
 * gcc -O2 -pthread cap11_attese.c -o attese && ./attese [core1 core2] ; strace -fc ./attese conta le system call */
#define _GNU_SOURCE
#include <pthread.h>
#include <sched.h>
#include <semaphore.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

static sem_t a, b;
static int core[2] = {0, 2};
enum { GIRI = 200000 };

static double ora(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1e9 + t.tv_nsec;
}
static void lega(int c) {
    cpu_set_t s;
    CPU_ZERO(&s);
    CPU_SET(c, &s);
    pthread_setaffinity_np(pthread_self(), sizeof s, &s);
}
static void *altro(void *x) {
    lega(core[1]);
    for (int i = 0; i < GIRI; i++) { sem_wait(&a); sem_post(&b); }
    return x;
}
int main(int argc, char **argv) {
    pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;
    pthread_t t;
    double t0;
    if (argc == 3) { core[0] = atoi(argv[1]); core[1] = atoi(argv[2]); }
    lega(core[0]);
    sem_init(&a, 0, 0);
    sem_init(&b, 0, 0);
    pthread_create(&t, NULL, altro, NULL);
    t0 = ora();
    for (int i = 0; i < GIRI; i++) { sem_post(&a); sem_wait(&b); }
    printf("semafori, andata e ritorno tra due thread: %.0f ns\n", (ora() - t0) / GIRI);
    pthread_join(t, NULL);
    t0 = ora();
    for (int i = 0; i < 50000000; i++) { pthread_mutex_lock(&m); pthread_mutex_unlock(&m); }
    printf("mutex libero, lock + unlock: %.1f ns\n", (ora() - t0) / 5e7);
    t0 = ora();
    for (int i = 0; i < 50000000; i++) { sem_post(&a); sem_wait(&a); }
    printf("semaforo disponibile, post + wait: %.1f ns\n", (ora() - t0) / 5e7);
    return 0;
}
