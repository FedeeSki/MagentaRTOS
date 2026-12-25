/* Capitolo 19: togliere la corrente in ogni punto della riscrittura di un file.
 * MagentaFS vero sulla flash simulata del progetto, sul PC. Dalla radice:
 * gcc -O2 -DMAGENTA_HOST_TEST -DMAGENTA_FS_ENABLED=1 -IMagenta/rtos/inc -IMagenta/rtos/port -IMagenta/fs \
 *     docs/libro/src/misure/cap19_taglio.c Magenta/fs/magenta_fs.c Magenta/fs/flash_hal.c -o /tmp/taglio && /tmp/taglio
 * Un file di 10.000 byte (3 blocchi) viene sostituito con un altro della stessa lunghezza.
 * Ogni settore richiede due operazioni, cancellare e programmare; il taglio cade dopo i primi k byte
 * di una di esse, per k = 0, 64, 128, ... 4096. Confronto: lo stesso file riscritto sul posto. */
#include "magenta.h"
#include "magenta_fs.h"
#include <stdio.h>
#include <string.h>

enum { LUNGO = 10000, PASSO = 64 };
static uint8_t vecchio[LUNGO], nuovo[LUNGO], letto[LUNGO + 1];

os_tick_t OS_Time_GetTicks(void) { return 0; }

static os_status_t scrivi(const uint8_t *d) {
    bool w;
    int32_t fd = OS_Fs_Open(NULL, "/home/dati", OS_FS_O_WRONLY | OS_FS_O_CREAT | OS_FS_O_TRUNC);
    if (fd < 0) return fd;
    for (uint32_t i = 0; i < LUNGO;) {
        int32_t n = OS_Fs_Write(NULL, fd, d + i, LUNGO - i, &w);
        if (n < 0) { OS_Fs_Close(NULL, fd, &w); return n; }
        i += (uint32_t)n;
    }
    return OS_Fs_Close(NULL, fd, &w);
}

static int leggi(void) {                               /* 0 vecchio, 1 nuovo, 2 altro */
    int32_t fd = OS_Fs_Open(NULL, "/home/dati", OS_FS_O_RDONLY), n;
    if (fd < 0) return 2;
    uint32_t i = 0;
    while (i <= LUNGO && (n = OS_Fs_Read(NULL, fd, letto + i, LUNGO + 1 - i)) > 0) i += (uint32_t)n;
    OS_Fs_Close(NULL, fd, NULL);
    if (i != LUNGO) return 2;
    return !memcmp(letto, vecchio, LUNGO) ? 0 : !memcmp(letto, nuovo, LUNGO) ? 1 : 2;
}

static os_status_t sul_posto(const uint8_t *d) {       /* settori 8, 9, 10, senza alcuna cautela */
    static uint8_t s[MGFS_SECTOR_SIZE];
    for (uint32_t b = 0; b * MGFS_SECTOR_SIZE < LUNGO; b++) {
        uint32_t resto = LUNGO - b * MGFS_SECTOR_SIZE;
        memset(s, 0xFF, sizeof s);
        memcpy(s, d + b * MGFS_SECTOR_SIZE, resto < sizeof s ? resto : sizeof s);
        os_status_t r = flash_hal_erase_and_program(8 + b, s);
        if (r != OS_OK) return r;
    }
    return OS_OK;
}

int main(void) {
    for (int i = 0; i < LUNGO; i++) { vecchio[i] = (uint8_t)(i * 7); nuovo[i] = (uint8_t)(i * 13 + 5); }
    int cow[8][3] = {{0}}, posto[3] = {0}, tagli = 0, prove = 0, smontati = 0;
    for (uint32_t op = 0; op < 8; op++)
        for (uint32_t k = 0; k <= MGFS_SECTOR_SIZE; k += PASSO, tagli++) {
            flash_hal_host_reset();
            if (OS_Fs_Init() != OS_OK || scrivi(vecchio) != OS_OK) return 1;
            flash_hal_host_arm_power_cut(op, k);
            if (scrivi(nuovo) == OS_OK) return 2;
            flash_hal_host_clear_power_cut();
            if (OS_Fs_Init() != OS_OK) smontati++;      /* il riavvio */
            cow[op][leggi()]++;
        }
    for (uint32_t op = 0; op < 6; op++)
        for (uint32_t k = 0; k <= MGFS_SECTOR_SIZE; k += PASSO, prove++) {
            flash_hal_host_reset();
            if (sul_posto(vecchio) != OS_OK) return 3;
            flash_hal_host_arm_power_cut(op, k);
            if (sul_posto(nuovo) == OS_OK) return 4;
            const uint8_t *f = flash_hal_host_raw_ptr() + 8 * MGFS_SECTOR_SIZE;
            posto[!memcmp(f, vecchio, LUNGO) ? 0 : !memcmp(f, nuovo, LUNGO) ? 1 : 2]++;
        }
    printf("MagentaFS, %d tagli, montaggi falliti %d\n%22s %8s %8s %8s\n", tagli, smontati, "operazione", "vecchio", "nuovo", "altro");
    for (int op = 0; op < 8; op++)
        printf("%9s %d %-10s %8d %8d %8d\n", op < 6 ? "blocco" : "superbl.", op < 6 ? op / 2 + 1 : 1,
               op % 2 ? "programma" : "cancella", cow[op][0], cow[op][1], cow[op][2]);
    printf("Sul posto, %d tagli: vecchio %d, nuovo %d, altro %d\n", prove, posto[0], posto[1], posto[2]);
    return 0;
}
