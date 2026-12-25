/* Capitolo 19: come si distribuiscono le cancellazioni. MagentaFS vero, flash simulata, sul PC.
 * gcc -O2 -DMAGENTA_HOST_TEST -DMAGENTA_FS_ENABLED=1 -IMagenta/rtos/inc -IMagenta/rtos/port -IMagenta/fs \
 *     docs/libro/src/misure/cap19_usura.c Magenta/fs/magenta_fs.c Magenta/fs/flash_hal.c -o /tmp/usura && /tmp/usura
 * Un file di 100 byte viene riscritto 12.000 volte, prima con la partizione quasi vuota,
 * poi con 100 blocchi occupati da file che non cambiano mai. */
#include "magenta.h"
#include "magenta_fs.h"
#include <stdio.h>
#include <string.h>

enum { VOLTE = 12000 };
static uint8_t dati[MGFS_DATA_PAYLOAD];

os_tick_t OS_Time_GetTicks(void) { return 0; }

static int scrivi(const char *nome, uint32_t len) {
    bool w;
    int32_t fd = OS_Fs_Open(NULL, nome, OS_FS_O_WRONLY | OS_FS_O_CREAT | OS_FS_O_TRUNC);
    if (fd < 0) return fd;
    for (uint32_t i = 0; i < len;) {
        int32_t n = OS_Fs_Write(NULL, fd, dati, len - i < sizeof dati ? len - i : (uint32_t)sizeof dati, &w);
        if (n < 0) return n;
        i += (uint32_t)n;
    }
    return OS_Fs_Close(NULL, fd, &w);
}

static void prova(uint32_t fermi) {
    static uint32_t prima[MGFS_SECTOR_COUNT];
    char nome[24];
    os_fs_info_t info;
    flash_hal_host_reset();
    if (OS_Fs_Init() != OS_OK) return;
    for (uint32_t i = 0; i < fermi / 5; i++) {         /* file fermi da 5 blocchi */
        snprintf(nome, sizeof nome, "/home/fermo%u", (unsigned)i);
        if (scrivi(nome, 5 * MGFS_DATA_PAYLOAD) != OS_OK) return;
    }
    for (uint32_t s = 0; s < MGFS_SECTOR_COUNT; s++) prima[s] = flash_hal_host_sector_erases(s);
    for (int i = 0; i < VOLTE; i++) if (scrivi("/home/vivo", 100) != OS_OK) return;
    uint32_t mn = ~0u, mx = 0, toccati = 0, smn = ~0u, smx = 0;
    for (uint32_t s = 0; s < MGFS_SECTOR_COUNT; s++) {
        uint32_t c = flash_hal_host_sector_erases(s) - prima[s];
        if (s < MGFS_SB_SLOTS) { if (c < smn) smn = c; if (c > smx) smx = c; continue; }
        if (c == 0) continue;
        toccati++;
        if (c < mn) mn = c;
        if (c > mx) mx = c;
    }
    OS_Fs_GetInfo(NULL, &info);
    printf("%3u blocchi fermi: superblock %u-%u cancellazioni ciascuno; dati: %u settori su %u usati, %u-%u ciascuno; liberi %u\n",
           (unsigned)fermi, (unsigned)smn, (unsigned)smx, (unsigned)toccati, (unsigned)MGFS_DATA_COUNT,
           (unsigned)mn, (unsigned)mx, (unsigned)(info.free_bytes / MGFS_DATA_PAYLOAD));
}

int main(void) {
    static const uint32_t l[] = { 1, 100, 4080, 4081, 32640 };
    prova(0);
    prova(100);
    for (unsigned i = 0; i < sizeof l / sizeof *l; i++) {
        flash_hal_host_reset();
        mgfs_flash_stats_t a, b;
        if (OS_Fs_Init() != OS_OK) return 1;
        flash_hal_get_stats(&a);
        if (scrivi("/home/x", l[i]) != OS_OK) return 1;
        flash_hal_get_stats(&b);
        uint32_t e = b.erase_ops - a.erase_ops;
        printf("%6u byte: %u settori, %6u byte scritti, amplificazione %.1f\n", (unsigned)l[i], (unsigned)e,
               (unsigned)(e * 4096), e * 4096.0 / l[i]);
    }
    return 0;
}
