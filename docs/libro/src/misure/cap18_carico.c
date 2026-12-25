/* Capitolo 18: livelock di ricezione. Simulazione a passi di 1 microsecondo, non una misura.
 * gcc -O2 docs/libro/src/misure/cap18_carico.c -o /tmp/carico && /tmp/carico
 * Un pacchetto richiede sempre 100 us di CPU. Cambia chi li spende:
 *   A  30 us nell'interruzione, che lo mette in una coda, poi 70 us in un task;
 *   B  10 us nell'interruzione, che si maschera e sveglia un task; il task svuota la scheda,
 *      100 us per pacchetto, e riabilita l'interruzione quando non trova altro.
 * Coda e scheda contengono 32 pacchetti; arrivi regolari; 10 s simulati. */
#include <stdio.h>

enum { POSTI = 32, DURATA = 10000000 };

static double consegnati_A(double ritmo) {
    double credito = 0; long fatti = 0; int coda = 0, irq = 0, task = 0, attesa = 0;
    for (long t = 0; t < DURATA; t++) {
        credito += ritmo / 1e6;
        if (credito >= 1) { credito -= 1; if (attesa < POSTI) attesa++; }
        if (irq == 0 && attesa > 0) { attesa--; irq = 30; }       /* l'interruzione passa davanti */
        if (irq > 0) { if (--irq == 0 && coda < POSTI) coda++; continue; }
        if (task == 0 && coda > 0) { coda--; task = 70; }
        if (task > 0 && --task == 0) fatti++;
    }
    return fatti / (DURATA / 1e6);
}

static double consegnati_B(double ritmo) {
    double credito = 0; long fatti = 0; int attesa = 0, irq = 0, task = 0, attivo = 0;
    for (long t = 0; t < DURATA; t++) {
        credito += ritmo / 1e6;
        if (credito >= 1) { credito -= 1; if (attesa < POSTI) attesa++; }
        if (!attivo && attesa > 0) { attivo = 1; irq = 10; }      /* da qui l'interruzione e' mascherata */
        if (irq > 0) { irq--; continue; }
        if (attivo && task == 0) { if (attesa > 0) { attesa--; task = 100; } else attivo = 0; }
        if (task > 0 && --task == 0) fatti++;
    }
    return fatti / (DURATA / 1e6);
}

int main(void) {
    static const int ritmi[] = { 2000, 5000, 8000, 10000, 12000, 15000, 20000, 25000, 30000, 35000 };
    printf("%10s %12s %12s   pacchetti al secondo\n", "arrivi", "A", "B");
    for (unsigned i = 0; i < sizeof ritmi / sizeof *ritmi; i++)
        printf("%10d %12.0f %12.0f\n", ritmi[i], consegnati_A(ritmi[i]), consegnati_B(ritmi[i]));
    return 0;
}
