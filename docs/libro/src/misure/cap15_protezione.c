/*
 * Capitolo 15: quanto costa la protezione su Linux.
 *   gcc -O2 -Wall -Wextra cap15_protezione.c -o protezione && ./protezione
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static sigjmp_buf ritorno;

static void gestore(int sig) {
    (void)sig;
    siglongjmp(ritorno, 1);
}

static double ora(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec * 1e9 + (double)t.tv_nsec;
}

int main(void) {
    cpu_set_t s;
    CPU_ZERO(&s);
    CPU_SET(0, &s);
    sched_setaffinity(0, sizeof s, &s);

    unsigned char *p = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) return 1;
    p[0] = 1;

    double t0 = ora();
    for (int i = 0; i < 1000000; i++) syscall(SYS_getppid);
    printf("system call minima              %7.0f ns\n", (ora() - t0) / 1e6);

    t0 = ora();
    for (int i = 0; i < 200000; i++) {
        mprotect(p, 4096, PROT_READ);
        mprotect(p, 4096, PROT_READ | PROT_WRITE);
        p[0] = 1;
    }
    printf("toglie e ridà il permesso       %7.0f ns\n", (ora() - t0) / 2e5);

    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = gestore;
    sa.sa_flags = SA_NODEFER;          /* la maschera dei segnali non va salvata e ripristinata */
    sigaction(SIGSEGV, &sa, NULL);
    mprotect(p, 4096, PROT_READ);
    volatile int presi = 0;
    t0 = ora();
    for (volatile int i = 0; i < 100000; i++) {
        if (sigsetjmp(ritorno, 0) == 0) *(volatile unsigned char *)p = 1;
        else presi++;
    }
    printf("violazione, segnale e ritorno   %7.0f ns  (%d su 100000)\n", (ora() - t0) / 1e5, presi);

    /* Il kernel controlla i puntatori che riceve: nessun segnale, solo un codice di errore */
    int fd = open("/dev/zero", O_RDONLY);
    ssize_t r = read(fd, p, 16);                       /* destinazione non scrivibile */
    printf("read verso pagina di sola lettura: %zd, %s\n", r, r < 0 ? strerror(errno) : "riuscita");
    return 0;
}
