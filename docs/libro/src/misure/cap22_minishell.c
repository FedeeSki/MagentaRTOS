/* Capitolo 22: una shell in cento righe. Comandi, pipe, < e >, & e Ctrl+C.
 * gcc -O2 -Wall docs/libro/src/misure/cap22_minishell.c -o /tmp/msh && /tmp/msh
 * Gli elementi vanno separati da spazi. Mancano: virgolette, variabili, jolly, >>, fg e bg. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

enum { MAXC = 16, MAXA = 32 };
typedef struct { char *arg[MAXA + 1]; int n; char *in, *out; } comando_t;

/* Divide la riga in comandi separati da |. Restituisce quanti, 0 se vuota, -1 se errata. */
static int analizza(char *riga, comando_t *c, int *sfondo) {
    int k = 0;
    memset(c, 0, MAXC * sizeof *c);
    *sfondo = 0;
    for (char *p = strtok(riga, " \t\n"); p != NULL; p = strtok(NULL, " \t\n")) {
        if (*sfondo) return -1;                                  /* & solo in fondo */
        if (strcmp(p, "|") == 0) {
            if (c[k].n == 0 || ++k == MAXC) return -1;
        } else if (strcmp(p, "<") == 0 || strcmp(p, ">") == 0) {
            char *f = strtok(NULL, " \t\n");
            if (f == NULL) return -1;
            *(*p == '<' ? &c[k].in : &c[k].out) = f;
        } else if (strcmp(p, "&") == 0) {
            *sfondo = 1;
        } else if (c[k].n == MAXA) {
            return -1;
        } else {
            c[k].arg[c[k].n++] = p;
        }
    }
    if (c[k].n == 0) return (k == 0 && !*sfondo && !c[0].in && !c[0].out) ? 0 : -1;
    return k + 1;
}

/* Il descrittore del file prende il numero n; quello di partenza si chiude */
static void collega(int da, int n) {
    if (da == n) { fcntl(n, F_SETFD, 0); return; }              /* deve sopravvivere a exec */
    if (dup2(da, n) < 0) { perror("dup2"); _exit(1); }
    close(da);
}
static void apri(const char *nome, int modo, int n) {
    int f = open(nome, modo | O_CLOEXEC, 0666);
    if (f < 0) { perror(nome); _exit(1); }
    collega(f, n);
}

/* Avvia i comandi collegati da pipe; restituisce l'esito dell'ultimo */
static int esegui(comando_t *c, int n, int sfondo) {
    int prima = -1, esito = 0;
    pid_t gruppo = 0, ultimo = -1;
    for (int i = 0; i < n; i++) {
        int p[2] = { -1, -1 };
        if (i + 1 < n && pipe2(p, O_CLOEXEC) != 0) { perror("pipe"); break; }
        pid_t f = fork();
        if (f == 0) {                                            /* il figlio prepara se stesso */
            setpgid(0, gruppo);
            if (!sfondo) tcsetpgrp(0, getpgrp());
            signal(SIGINT, SIG_DFL);
            signal(SIGQUIT, SIG_DFL);                            /* SIGTSTP resta ignorato: non c'e' fg */
            signal(SIGTTOU, SIG_DFL);
            if (prima >= 0) collega(prima, 0);
            if (p[1] >= 0) collega(p[1], 1);
            if (c[i].in) apri(c[i].in, O_RDONLY, 0);
            if (c[i].out) apri(c[i].out, O_WRONLY | O_CREAT | O_TRUNC, 1);
            execvp(c[i].arg[0], c[i].arg);
            fprintf(stderr, "%s: %s\n", c[i].arg[0], strerror(errno));
            _exit(127);
        }
        if (prima >= 0) close(prima);                            /* il padre chiude cio' che non usa */
        if (p[1] >= 0) close(p[1]);
        prima = p[0];
        if (f < 0) { perror("fork"); break; }
        if (gruppo == 0) gruppo = f;
        setpgid(f, gruppo);
        ultimo = f;
    }
    if (prima >= 0) close(prima);
    if (gruppo == 0) return 1;
    if (sfondo) { fprintf(stderr, "[%d]\n", (int)gruppo); return 0; }
    tcsetpgrp(0, gruppo);
    for (int s; ; ) {
        pid_t f = waitpid(-gruppo, &s, 0);
        if (f < 0 && errno == EINTR) continue;
        if (f < 0) break;
        if (f == ultimo) esito = WIFEXITED(s) ? WEXITSTATUS(s) : 128 + WTERMSIG(s);
    }
    tcsetpgrp(0, getpgrp());                                     /* la shell torna in primo piano */
    return esito;
}

int main(void) {
    char riga[1024];
    comando_t c[MAXC];
    int sfondo, esito = 0;
    signal(SIGINT, SIG_IGN);                                     /* Ctrl+C riguarda i programmi */
    signal(SIGQUIT, SIG_IGN);                                    /* cosi' Ctrl+\ */
    signal(SIGTSTP, SIG_IGN);                                    /* e Ctrl+Z */
    signal(SIGTTOU, SIG_IGN);
    for (;;) {
        while (waitpid(-1, NULL, WNOHANG) > 0) {}                /* raccoglie chi lavorava in sfondo */
        if (isatty(0)) { printf("[%d] $ ", esito); fflush(stdout); }
        if (fgets(riga, sizeof riga, stdin) == NULL) return esito;
        if (strchr(riga, '\n') == NULL && !feof(stdin)) {        /* il resto non va eseguito */
            for (int ch; (ch = getchar()) != '\n' && ch != EOF; ) {}
            fprintf(stderr, "riga troppo lunga\n");
            esito = 2;
            continue;
        }
        int n = analizza(riga, c, &sfondo);
        if (n < 0) { fprintf(stderr, "sintassi errata\n"); esito = 2; continue; }
        if (n == 0) continue;
        if (strcmp(c[0].arg[0], "exit") == 0) return c[0].arg[1] ? atoi(c[0].arg[1]) : esito;
        if (strcmp(c[0].arg[0], "cd") == 0) {                    /* deve cambiare la shell, non un figlio */
            const char *d = c[0].arg[1] ? c[0].arg[1] : getenv("HOME");
            esito = (d != NULL && chdir(d) == 0) ? 0 : 1;
            if (esito) perror("cd");
            continue;
        }
        esito = esegui(c, n, sfondo);
    }
}
