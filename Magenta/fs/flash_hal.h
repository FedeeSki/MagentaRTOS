#ifndef FLASH_HAL_H
#define FLASH_HAL_H

#include "os_types.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * MagentaFS Flash Partition Geometry (RP2350 / Raspberry Pi Pico 2 W 4 MB Flash):
 *   - Sector size:  4096 B (FLASH_SECTOR_SIZE)
 *   - Page size:     256 B (FLASH_PAGE_SIZE)
 *   - Sector count:  128   (512 KB total)
 *   - Partition:     0x37F000 .. 0x3FEFFF
 *   - Last sector:   0x3FF000 .. 0x3FFFFF KEPT FREE for RP2350-E10 errata workaround!
 */
#define MGFS_SECTOR_SIZE        4096U
#define MGFS_PAGE_SIZE          256U
#define MGFS_SECTOR_COUNT       128U
#define MGFS_FLASH_OFFSET       0x37F000U
#define MGFS_FLASH_SIZE         (MGFS_SECTOR_COUNT * MGFS_SECTOR_SIZE) /* 512 KB */

typedef struct {
    uint8_t  jedec_id[3];
    uint8_t  jedec_valid;
    uint32_t erase_ops;
    uint32_t program_page_ops;
    uint32_t verify_fails;
    uint32_t erase_us_min;
    uint32_t erase_us_max;
    uint64_t erase_us_total;
    uint32_t ep_us_max;       /* Max single-sector erase+program+verify latency (us) */
    uint32_t svc_us_max;      /* Max end-to-end FS write SVC duration (us) */
    uint32_t svc_write_count;
} mgfs_flash_stats_t;

/* Verify firmware binary does not overlap partition & probe JEDEC ID (call before OS_Start) */
os_status_t flash_hal_init(void);

/* Direct XIP read (zero Flash write, zero interrupt disable) */
os_status_t flash_hal_read(uint32_t sector, uint32_t offset, void *dst, size_t len);

/* Erase single 4 KB sector + XIP 0xFF verify (noinline, bounded MSP stack) */
os_status_t flash_hal_erase_sector(uint32_t sector);

/* Erase 4 KB sector, program page-by-page (16 x 256 B), verify via XIP readback */
os_status_t flash_hal_erase_and_program(uint32_t sector, const uint8_t buf[MGFS_SECTOR_SIZE]);

/* Record total end-to-end duration of a Flash-mutating SVC (us) */
void flash_hal_record_svc_us(uint32_t dur_us);

/* Snapshot Flash HAL statistics & JEDEC ID */
void flash_hal_get_stats(mgfs_flash_stats_t *out);

#ifdef MAGENTA_HOST_TEST
/* Host mock flash control & fault-injection helpers (ASan+UBSan testing) */
void     flash_hal_host_reset(void);
void     flash_hal_host_arm_power_cut(uint32_t op_countdown, uint32_t cut_byte_offset);
void     flash_hal_host_clear_power_cut(void);
bool     flash_hal_host_power_cut_triggered(void);
void     flash_hal_host_inject_stuck_bit(uint32_t sector, uint32_t offset,
                                         uint8_t or_mask, uint8_t and_mask);
void     flash_hal_host_clear_stuck_bits(void);
void     flash_hal_host_inject_erase_fail(uint32_t sector, bool enable);
uint8_t *flash_hal_host_raw_ptr(void);
uint32_t flash_hal_host_sector_erases(uint32_t sector);
#endif

#endif /* FLASH_HAL_H */
