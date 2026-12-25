/* Capitolo 19: quanto costa la durabilita'. Linux.
 * gcc -O2 docs/libro/src/misure/cap19_linux.c -o /tmp/durata && /tmp/durata DIRECTORY
 * La directory deve stare su un disco vero: con tmpfs, spesso usato per /tmp, fsync non fa nulla.
 * Mediana e massimo di 200 prove; 4096 byte per prova. I file creati vengono cancellati. */
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>

enum { PROVE = 200 };
static char buf[4096];
static double ora(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1e6 + t.tv_nsec / 1e3; }
static int cmp(const void *a, const void *b) { double x = *(const double *)a, y = *(const double *)b; return (x > y) - (x < y); }
static void serve(int r) { if (r < 0) { perror("errore"); exit(1); } }

int main(int argc, char **argv) {
    if (argc != 2 || chdir(argv[1]) != 0) { fprintf(stderr, "uso: durata DIRECTORY\n"); return 1; }
    static const char *nomi[] = { "write", "write + fsync", "sostituzione atomica" };
    int dir = open(".", O_RDONLY | O_DIRECTORY), fd = open("cap19.dat", O_WRONLY | O_CREAT | O_TRUNC, 0600);
    serve(dir); serve(fd);
    for (int m = 0; m < 3; m++) {
        double t[PROVE];
        for (int i = 0; i < PROVE; i++) {
            buf[0] = (char)i;
            double a = ora();
            if (m < 2) {
                serve((int)pwrite(fd, buf, sizeof buf, 0));
                if (m == 1) serve(fsync(fd));
            } else {
                int n = open("cap19.tmp", O_WRONLY | O_CREAT | O_TRUNC, 0600);
                serve(n);
                serve((int)write(n, buf, sizeof buf));
                serve(fsync(n));
                serve(close(n));
                serve(rename("cap19.tmp", "cap19.dat"));
                serve(fsync(dir));
            }
            t[i] = ora() - a;
        }
        qsort(t, PROVE, sizeof *t, cmp);
        printf("%-22s mediana %9.1f us   massimo %9.1f us\n", nomi[m], t[PROVE / 2], t[PROVE - 1]);
    }
    unlink("cap19.dat");
    return 0;
}
