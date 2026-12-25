/* Capitolo 20: due scritture piccole, un'attesa inspiegabile. Linux, interfaccia di loopback.
 * gcc -O2 -pthread docs/libro/src/misure/cap20_nagle.c -o /tmp/nagle && /tmp/nagle
 * Una richiesta di 20 byte viene inviata in uno o due pezzi; il server risponde quando l'ha tutta.
 * Mediana di 100 richieste. */
#include <arpa/inet.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

enum { N = 100, LUNGA = 20 };
static int ascolto;
static double ora(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1e6 + t.tv_nsec / 1e3; }
static int cmp(const void *a, const void *b) { double x = *(const double *)a, y = *(const double *)b; return (x > y) - (x < y); }

static void *server(void *u) {
    char b[LUNGA];
    for (int s; (s = accept(ascolto, NULL, NULL)) >= 0; close(s))
        while (recv(s, b, LUNGA, MSG_WAITALL) == LUNGA) if (send(s, b, 1, 0) != 1) break;
    return u;
}

static double prova(const struct sockaddr_in *a, int pezzi, int subito) {
    double t[N];
    char b[LUNGA] = {0};
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0 || connect(s, (const struct sockaddr *)a, sizeof *a) != 0) { perror("connect"); exit(1); }
    setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &subito, sizeof subito);
    for (int i = 0; i < N; i++) {
        double x = ora();
        for (int p = 0; p < pezzi; p++) if (send(s, b, LUNGA / pezzi, 0) < 0) exit(1);
        if (recv(s, b, 1, 0) != 1) exit(1);
        t[i] = ora() - x;
    }
    close(s);
    qsort(t, N, sizeof *t, cmp);
    return t[N / 2];
}

int main(void) {
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    socklen_t n = sizeof a;
    pthread_t th;
    ascolto = socket(AF_INET, SOCK_STREAM, 0);
    if (bind(ascolto, (struct sockaddr *)&a, n) || listen(ascolto, 1) || getsockname(ascolto, (struct sockaddr *)&a, &n)) { perror("bind"); return 1; }
    pthread_create(&th, NULL, server, NULL);
    printf("una scrittura:                 %9.0f us\n", prova(&a, 1, 0));
    printf("due scritture:                 %9.0f us\n", prova(&a, 2, 0));
    printf("due scritture, TCP_NODELAY:    %9.0f us\n", prova(&a, 2, 1));
    return 0;
}
