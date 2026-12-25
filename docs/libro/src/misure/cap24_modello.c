/* Capitolo 24: esplorare tutti gli intrecci di due task, e confrontare con prove a caso.
 * gcc -O2 -Wall docs/libro/src/misure/cap24_modello.c -o /tmp/modello && /tmp/modello
 * Uno stato e' un vettore di pochi byte; un passo esegue una sola istruzione di un task
 * oppure, nel modello con buffer di scrittura, rende visibile la scrittura piu' vecchia. */
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { PC0, PC1, FLAG0, FLAG1, TURNO, BUF0, BUF1, NBUF0, NBUF1, CONTO, DORME, LETTO0, LETTO1, N };
typedef struct { uint16_t v[N]; } stato_t;   /* un buffer tiene fino a 4 scritture da 4 bit */
enum { RISVEGLIO, RISVEGLIO_ATOMICO, PETERSON, PETERSON_BUFFER, PETERSON_BARRIERA, CONTATORE };

/* Scrittura di Peterson: subito in memoria, oppure in coda nel buffer del task (variabile e valore) */
static void scrivi(stato_t *s, int m, int i, int var, int val) {
    if (m == PETERSON) s->v[var] = val;
    else {
        assert(s->v[NBUF0 + i] < 4);
        s->v[BUF0 + i] |= (uint16_t)((var << 1 | val) << (4 * s->v[NBUF0 + i]++));
    }
}
static int leggi(const stato_t *s, int i, int var) {          /* prima il proprio buffer */
    for (int k = s->v[NBUF0 + i] - 1; k >= 0; k--) {
        int w = s->v[BUF0 + i] >> (4 * k) & 15;
        if (w >> 1 == var) return w & 1;
    }
    return s->v[var];
}

/* Esegue il passo del task i; falso se non puo' avanzare */
static bool passo(int m, stato_t *s, int i) {
    uint16_t *pc = &s->v[PC0 + i];
    if (m == RISVEGLIO || m == RISVEGLIO_ATOMICO) {
        if (i == 0) switch (*pc) {                             /* consumatore */
        case 0: if (m == RISVEGLIO_ATOMICO) { if (s->v[CONTO]) *pc = 9; else { s->v[DORME] = 1; *pc = 2; } }
                else { s->v[LETTO0] = s->v[CONTO]; *pc = 1; } return true;
        case 1: if (s->v[LETTO0]) *pc = 9; else { s->v[DORME] = 1; *pc = 2; } return true;
        case 2: if (s->v[DORME]) return false; *pc = 9; return true;
        default: return false;
        }
        switch (*pc) {                                         /* produttore */
        case 0: s->v[CONTO] = 1; *pc = 1; return true;
        case 1: s->v[DORME] = 0; *pc = 9; return true;
        default: return false;
        }
    }
    if (m == CONTATORE) switch (*pc) {
        case 0: s->v[LETTO0 + i] = s->v[CONTO]; *pc = 1; return true;
        case 1: s->v[CONTO] = (uint8_t)(s->v[LETTO0 + i] + 1); *pc = 9; return true;
        default: return false;
    }
    int j = 1 - i;
    switch (*pc) {                                             /* Peterson, un solo ingresso */
    case 0: scrivi(s, m, i, FLAG0 + i, 1); *pc = 1; return true;
    case 1: scrivi(s, m, i, TURNO, j);
            *pc = m == PETERSON_BARRIERA ? 2 : 3; return true;
    case 2: if (s->v[NBUF0 + i]) return false; *pc = 3; return true;      /* barriera */
    case 3: if (!leggi(s, i, FLAG0 + j)) *pc = 5; else *pc = 4; return true;
    case 4: *pc = leggi(s, i, TURNO) == j ? 3 : 5; return true;
    case 5: scrivi(s, m, i, FLAG0 + i, 0); *pc = 9; return true;          /* 5 = sezione critica */
    default: return false;
    }
}
static bool svuota(stato_t *s, int i) {
    if (s->v[NBUF0 + i] == 0) return false;
    int w = s->v[BUF0 + i] & 15, var = w >> 1;
    s->v[var] = (uint8_t)(w & 1);
    s->v[BUF0 + i] >>= 4;
    s->v[NBUF0 + i]--;
    return true;
}
static bool mossa(int m, stato_t *s, int k) { return k < 2 ? passo(m, s, k) : svuota(s, k - 2); }

static bool errato(int m, const stato_t *s, bool fermo) {
    if (m >= PETERSON && m <= PETERSON_BARRIERA) return s->v[PC0] == 5 && s->v[PC1] == 5;
    if (m == CONTATORE) return fermo && s->v[CONTO] != 2;
    return fermo && s->v[PC0] != 9;                            /* il consumatore dorme per sempre */
}

static stato_t iniziale(void) { stato_t s = {0}; return s; }

/* Visita in ampiezza di tutti gli stati raggiungibili */
static void esplora(int m, int *stati, int *cattivi) {
    static stato_t coda[100000];
    int n = 1;
    coda[0] = iniziale();
    *cattivi = 0;
    for (int t = 0; t < n; t++) {
        bool fermo = true;
        for (int k = 0; k < 4; k++) {
            stato_t s = coda[t];
            if (!mossa(m, &s, k)) continue;
            fermo = false;
            int i = 0;
            while (i < n && memcmp(&coda[i], &s, sizeof s)) i++;
            if (i == n) { if (n == 100000) exit(1); coda[n++] = s; }
        }
        *cattivi += errato(m, &coda[t], fermo);
    }
    *stati = n;
}

/* Prove a caso: dopo ogni passo il task in esecuzione viene sostituito con probabilita' p */
static double a_caso(int m, double p, int prove) {
    int trovati = 0;
    for (int n = 0; n < prove; n++) {
        stato_t s = iniziale();
        int corrente = rand() & 1;
        for (int passi = 0; passi < 200; passi++) {
            if (errato(m, &s, false)) { trovati++; break; }
            stato_t t = s;
            if (!passo(m, &t, corrente)) {
                t = s;
                if (!passo(m, &t, 1 - corrente)) {
                    if (svuota(&s, 0) || svuota(&s, 1)) continue;
                    trovati += errato(m, &s, true);
                    break;
                }
                corrente = 1 - corrente;
            }
            s = t;
            for (int i = 0; i < 2; i++) if (rand() < RAND_MAX / 2) svuota(&s, i);
            if (rand() < p * RAND_MAX) corrente = 1 - corrente;
        }
    }
    return 100.0 * trovati / prove;
}

int main(void) {
    static const char *nomi[] = { "risveglio: controlla poi dorme", "risveglio: passo atomico",
        "Peterson, memoria sequenziale", "Peterson con buffer di scrittura", "Peterson, buffer e barriera",
        "contatore senza protezione" };
    printf("%-34s %6s %8s %10s %10s %10s\n", "modello", "stati", "errati", "p=0,5", "p=0,01", "p=0,0001");
    srand(1);
    for (int m = 0; m < 6; m++) {
        int stati, cattivi;
        esplora(m, &stati, &cattivi);
        printf("%-34s %6d %8d", nomi[m], stati, cattivi);
        for (double p = 0.5; p > 0.00005; p = p > 0.1 ? 0.01 : p / 100) printf(" %9.3f%%", a_caso(m, p, 1000000));
        printf("\n");
    }
    return 0;
}
