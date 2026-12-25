/* Capitolo 22: quanti byte invia nano al terminale a ogni tasto. Dalla radice:
 * gcc -O2 -DMAGENTA_HOST_TEST -DMAGENTA_FS_ENABLED=1 -IMagenta/rtos/inc -IMagenta/rtos/port -IMagenta/fs -IMagenta/user \
 *     docs/libro/src/misure/cap22_schermo.c Magenta/user/os_nano.c Magenta/rtos/src/os_fmt.c -o /tmp/schermo && /tmp/schermo
 * Il terminale e il file sono simulati: 80 x 24, un file C di 60 righe. */
#include "os_nano.h"
#include <stdio.h>
#include <string.h>

static os_nano_state_t st;
static os_nano_text_t testo;
static char file[4096];
static size_t lungo, letto, byte;
static unsigned fase;

static const struct { const char *nome, *tasti; } prove[] = {
    { "schermo intero (apertura)", "" },
    { "freccia a destra", "\x1b[C" },
    { "prima lettera (cambia il titolo)", "x" },
    { "seconda lettera", "y" },
    { "freccia in basso", "\x1b[B" },
    { "Invio: scorrono le righe sotto", "\r" },
    { "pagina avanti", "\x1b[6~" },
};
static const char *resto = "";

static int32_t tasto(void *c) {
    (void)c;
    if (*resto) return (unsigned char)*resto++;
    if (fase < sizeof prove / sizeof *prove) {
        static const char *nome;
        if (nome) printf("%-32s %5zu byte\n", nome, byte);
        nome = NULL;
        if (fase == 0) printf("%-32s %5zu byte\n", prove[0].nome, byte);
        byte = 0;
        if (++fase < sizeof prove / sizeof *prove) { nome = prove[fase].nome; resto = prove[fase].tasti; return (unsigned char)*resto++; }
    }
    return OS_ERR_DESTROYED;
}
static void attendi(void *c, uint32_t ms) { (void)c; (void)ms; }
static os_status_t scrivi(void *c, const char *b, size_t n) { (void)c; (void)b; byte += n; return OS_OK; }
static void misure(void *c, uint16_t *col, uint16_t *rig) { (void)c; *col = 80; *rig = 24; }
static int32_t apri(void *c, const char *p, uint32_t f) { (void)c; (void)p; letto = 0; return (f & OS_FS_O_WRONLY) ? 4 : 3; }
static int32_t leggi(void *c, int32_t fd, void *b, uint32_t n) {
    (void)c; (void)fd;
    if (n > lungo - letto) n = (uint32_t)(lungo - letto);
    memcpy(b, file + letto, n);
    letto += n;
    return (int32_t)n;
}
static int32_t salva(void *c, int32_t fd, const void *b, uint32_t n) { (void)c; (void)fd; (void)b; return (int32_t)n; }
static os_status_t chiudi(void *c, int32_t fd) { (void)c; (void)fd; return OS_OK; }
static os_status_t stato(void *c, const char *p, os_fs_stat_t *o) {
    (void)c;
    if (strstr(p, ".save")) return OS_ERR_NOT_FOUND;
    memset(o, 0, sizeof *o);
    o->size = (uint32_t)lungo;
    o->type = OS_FS_TYPE_FILE;
    return OS_OK;
}

int main(void) {
    for (int i = 0; i < 60; i++)
        lungo += (size_t)sprintf(file + lungo, "    valore[%d] = leggi_sensore(%d) * scala;\n", i, i);
    const os_nano_io_t io = { NULL, tasto, attendi, scrivi, misure, apri, leggi, salva, chiudi, stato };
    (void)OS_Nano_Run(&st, &testo, &io, "/home/prova.c");
    return 0;
}
