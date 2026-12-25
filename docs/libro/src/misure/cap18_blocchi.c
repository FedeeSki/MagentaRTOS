/* Capitolo 18: quanto costa un byte al variare della dimensione del blocco. Linux.
 * gcc -O2 docs/libro/src/misure/cap18_blocchi.c -o /tmp/blocchi && /tmp/blocchi
 * Legge da /dev/zero: il dispositivo non fa attendere, resta il costo di chiamata e copia.
 * Per ogni dimensione si tiene la migliore di 9 prove. */
#include <fcntl.h>
#include <stdio.h>
#include <time.h>
#include <unistd.h>

static double ora(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1e9 + t.tv_nsec; }

int main(void) {
    static char buf[65536];
    int fd = open("/dev/zero", O_RDONLY);
    if (fd < 0) { perror("/dev/zero"); return 1; }
    printf("%8s %14s %14s\n", "byte", "ns/chiamata", "ns/byte");
    for (size_t n = 1; n <= sizeof buf; n *= 4) {
        long giri = n < 4096 ? 200000 : 40000;
        double meglio = 1e30;
        for (int p = 0; p < 9; p++) {
            double t = ora();
            for (long i = 0; i < giri; i++) if (read(fd, buf, n) != (ssize_t)n) return 1;
            t = (ora() - t) / giri;
            if (t < meglio) meglio = t;
        }
        printf("%8zu %14.1f %14.4f\n", n, meglio, meglio / n);
    }
    return 0;
}
