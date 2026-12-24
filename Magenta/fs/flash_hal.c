#include "flash_hal.h"
#include "os_port.h"
#include <string.h>

#ifndef MAGENTA_HOST_TEST
#include "hardware/flash.h"
#include "hardware/regs/addressmap.h"
#include "hardware/sync.h"
#include "boards/pico2_w.h"

/* Compile-time verification against official pico-sdk RP2350 / Pico 2 W headers */
_Static_assert(MGFS_SECTOR_SIZE == FLASH_SECTOR_SIZE,
               "MGFS_SECTOR_SIZE must match RP2350 FLASH_SECTOR_SIZE (4096)");
_Static_assert(MGFS_PAGE_SIZE == FLASH_PAGE_SIZE,
               "MGFS_PAGE_SIZE must match RP2350 FLASH_PAGE_SIZE (256)");
_Static_assert((MGFS_FLASH_OFFSET % FLASH_SECTOR_SIZE) == 0U,
               "MGFS_FLASH_OFFSET must be 4 KB aligned");
_Static_assert((MGFS_FLASH_OFFSET + MGFS_FLASH_SIZE) <= (PICO_FLASH_SIZE_BYTES - FLASH_SECTOR_SIZE),
               "MagentaFS partition must keep last sector free for RP2350-E10 errata");

extern uint32_t __flash_binary_end;
#endif

static mgfs_flash_stats_t g_stats;

#ifndef MAGENTA_HOST_TEST

/* Execute JEDEC 0x9F read strictly in RAM with interrupts disabled (call before OS_Start) */
static void __no_inline_not_in_flash_func(ram_read_jedec)(uint8_t out_id[3]) {
    uint8_t tx[4] = { 0x9FU, 0x00U, 0x00U, 0x00U };
    uint8_t rx[4] = { 0U, 0U, 0U, 0U };
    uint32_t irq = save_and_disable_interrupts();
    flash_do_cmd(tx, rx, 4U);
    restore_interrupts(irq);
    out_id[0] = rx[1];
    out_id[1] = rx[2];
    out_id[2] = rx[3];
}

static uint32_t __no_inline_not_in_flash_func(ram_erase_sector)(uint32_t flash_offs) {
    uint32_t irq = save_and_disable_interrupts();
    uint64_t t0  = OS_Port_GetTimeUs64();
    flash_range_erase(flash_offs, MGFS_SECTOR_SIZE);
    uint64_t t1  = OS_Port_GetTimeUs64();
    restore_interrupts(irq);
    return (uint32_t)(t1 - t0);
}

static void __no_inline_not_in_flash_func(ram_program_page)(uint32_t flash_offs,
                                                            const uint8_t page[MGFS_PAGE_SIZE]) {
    uint32_t irq = save_and_disable_interrupts();
    flash_range_program(flash_offs, page, MGFS_PAGE_SIZE);
    restore_interrupts(irq);
}

os_status_t flash_hal_init(void) {
    memset(&g_stats, 0, sizeof(g_stats));
    g_stats.erase_us_min = UINT32_MAX;

    uintptr_t bin_end  = (uintptr_t)&__flash_binary_end;
    uintptr_t part_lo  = (uintptr_t)XIP_BASE + (uintptr_t)MGFS_FLASH_OFFSET;
    if (bin_end > part_lo) {
        return OS_ERR_NO_SPACE;
    }

    ram_read_jedec(g_stats.jedec_id);
    g_stats.jedec_valid = 1U;
    return OS_OK;
}

os_status_t flash_hal_read(uint32_t sector, uint32_t offset, void *dst, size_t len) {
    if (dst == NULL || sector >= MGFS_SECTOR_COUNT ||
        offset > MGFS_SECTOR_SIZE || len > (MGFS_SECTOR_SIZE - offset)) {
        return OS_ERR_PARAM;
    }
    if (len == 0U) {
        return OS_OK;
    }
    const uint8_t *xip = (const uint8_t *)((uintptr_t)XIP_BASE +
                         (uintptr_t)MGFS_FLASH_OFFSET +
                         (uintptr_t)(sector * MGFS_SECTOR_SIZE) +
                         (uintptr_t)offset);
    memcpy(dst, xip, len);
    return OS_OK;
}

static void record_erase_us(uint32_t dur_us) {
    g_stats.erase_ops++;
    g_stats.erase_us_total += (uint64_t)dur_us;
    if (dur_us < g_stats.erase_us_min) {
        g_stats.erase_us_min = dur_us;
    }
    if (dur_us > g_stats.erase_us_max) {
        g_stats.erase_us_max = dur_us;
    }
}

__attribute__((noinline))
os_status_t flash_hal_erase_sector(uint32_t sector) {
    if (sector >= MGFS_SECTOR_COUNT) {
        return OS_ERR_PARAM;
    }
    uint32_t flash_offs = MGFS_FLASH_OFFSET + (sector * MGFS_SECTOR_SIZE);
    uint32_t dur_us = ram_erase_sector(flash_offs);
    record_erase_us(dur_us);

    /* Post-erase XIP verification: every byte must read 0xFF */
    const uint8_t *xip = (const uint8_t *)((uintptr_t)XIP_BASE + (uintptr_t)flash_offs);
    for (uint32_t i = 0U; i < MGFS_SECTOR_SIZE; i++) {
        if (xip[i] != 0xFFU) {
            g_stats.verify_fails++;
            return OS_ERR_IO;
        }
    }
    return OS_OK;
}

__attribute__((noinline))
os_status_t flash_hal_erase_and_program(uint32_t sector, const uint8_t buf[MGFS_SECTOR_SIZE]) {
    if (buf == NULL || sector >= MGFS_SECTOR_COUNT) {
        return OS_ERR_PARAM;
    }
    uint64_t t_start = OS_Port_GetTimeUs64();
    uint32_t flash_offs = MGFS_FLASH_OFFSET + (sector * MGFS_SECTOR_SIZE);

    uint32_t e_us = ram_erase_sector(flash_offs);
    record_erase_us(e_us);

    /* Program 16 x 256 B pages one page at a time, re-enabling IRQs (USB 0x80) between pages */
    for (uint32_t p = 0U; p < MGFS_SECTOR_SIZE; p += MGFS_PAGE_SIZE) {
        ram_program_page(flash_offs + p, &buf[p]);
        g_stats.program_page_ops++;
    }

    /* Mandatory post-write XIP readback verification */
    const uint8_t *xip = (const uint8_t *)((uintptr_t)XIP_BASE + (uintptr_t)flash_offs);
    int cmp = memcmp(xip, buf, MGFS_SECTOR_SIZE);

    uint32_t ep_us = (uint32_t)(OS_Port_GetTimeUs64() - t_start);
    if (ep_us > g_stats.ep_us_max) {
        g_stats.ep_us_max = ep_us;
    }

    if (cmp != 0) {
        g_stats.verify_fails++;
        return OS_ERR_IO;
    }
    return OS_OK;
}

#else /* MAGENTA_HOST_TEST */

/* =========================================================================
 * Host NOR-Flash Simulator (512 KB, 0xFF erase, 1->0 bit program, fault injection)
 * ========================================================================= */
static uint8_t  g_mock_flash[MGFS_FLASH_SIZE];
static uint32_t g_mock_sector_erases[MGFS_SECTOR_COUNT];
static bool     g_mock_erase_fail[MGFS_SECTOR_COUNT];

typedef struct {
    bool     active;
    uint32_t sector;
    uint32_t offset;
    uint8_t  or_mask;
    uint8_t  and_mask;
} stuck_bit_t;

#define MOCK_MAX_STUCK 8U
static stuck_bit_t g_mock_stuck[MOCK_MAX_STUCK];

static bool     g_pcut_armed     = false;
static bool     g_pcut_triggered = false;
static uint32_t g_pcut_countdown = 0U;
static uint32_t g_pcut_byte_off  = 0U;

static void apply_stuck_bits(uint32_t sector) {
    uint32_t base = sector * MGFS_SECTOR_SIZE;
    for (uint32_t i = 0U; i < MOCK_MAX_STUCK; i++) {
        if (g_mock_stuck[i].active && g_mock_stuck[i].sector == sector &&
            g_mock_stuck[i].offset < MGFS_SECTOR_SIZE) {
            uint8_t v = g_mock_flash[base + g_mock_stuck[i].offset];
            v = (uint8_t)((v | g_mock_stuck[i].or_mask) & g_mock_stuck[i].and_mask);
            g_mock_flash[base + g_mock_stuck[i].offset] = v;
        }
    }
}

void flash_hal_host_reset(void) {
    memset(g_mock_flash, 0xFF, sizeof(g_mock_flash));
    memset(g_mock_sector_erases, 0, sizeof(g_mock_sector_erases));
    memset(g_mock_erase_fail, 0, sizeof(g_mock_erase_fail));
    memset(g_mock_stuck, 0, sizeof(g_mock_stuck));
    g_pcut_armed     = false;
    g_pcut_triggered = false;
    g_pcut_countdown = 0U;
    g_pcut_byte_off  = 0U;
    memset(&g_stats, 0, sizeof(g_stats));
    g_stats.erase_us_min = UINT32_MAX;
}

void flash_hal_host_arm_power_cut(uint32_t op_countdown, uint32_t cut_byte_offset) {
    g_pcut_armed     = true;
    g_pcut_triggered = false;
    g_pcut_countdown = op_countdown;
    g_pcut_byte_off  = cut_byte_offset;
}

void flash_hal_host_clear_power_cut(void) {
    g_pcut_armed     = false;
    g_pcut_triggered = false;
}

bool flash_hal_host_power_cut_triggered(void) {
    return g_pcut_triggered;
}

void flash_hal_host_inject_stuck_bit(uint32_t sector, uint32_t offset,
                                     uint8_t or_mask, uint8_t and_mask) {
    for (uint32_t i = 0U; i < MOCK_MAX_STUCK; i++) {
        if (!g_mock_stuck[i].active) {
            g_mock_stuck[i].active   = true;
            g_mock_stuck[i].sector   = sector;
            g_mock_stuck[i].offset   = offset;
            g_mock_stuck[i].or_mask  = or_mask;
            g_mock_stuck[i].and_mask = and_mask;
            return;
        }
    }
}

void flash_hal_host_clear_stuck_bits(void) {
    memset(g_mock_stuck, 0, sizeof(g_mock_stuck));
}

void flash_hal_host_inject_erase_fail(uint32_t sector, bool enable) {
    if (sector < MGFS_SECTOR_COUNT) {
        g_mock_erase_fail[sector] = enable;
    }
}

uint8_t *flash_hal_host_raw_ptr(void) {
    return g_mock_flash;
}

uint32_t flash_hal_host_sector_erases(uint32_t sector) {
    return (sector < MGFS_SECTOR_COUNT) ? g_mock_sector_erases[sector] : 0U;
}

os_status_t flash_hal_init(void) {
    g_stats.jedec_id[0] = 0xEFU; /* Winbond mock */
    g_stats.jedec_id[1] = 0x40U;
    g_stats.jedec_id[2] = 0x16U;
    g_stats.jedec_valid = 1U;
    if (g_stats.erase_us_min == 0U) {
        g_stats.erase_us_min = UINT32_MAX;
    }
    return OS_OK;
}

os_status_t flash_hal_read(uint32_t sector, uint32_t offset, void *dst, size_t len) {
    if (dst == NULL || sector >= MGFS_SECTOR_COUNT ||
        offset > MGFS_SECTOR_SIZE || len > (MGFS_SECTOR_SIZE - offset)) {
        return OS_ERR_PARAM;
    }
    if (len == 0U) {
        return OS_OK;
    }
    memcpy(dst, &g_mock_flash[(sector * MGFS_SECTOR_SIZE) + offset], len);
    return OS_OK;
}

os_status_t flash_hal_erase_sector(uint32_t sector) {
    if (sector >= MGFS_SECTOR_COUNT) {
        return OS_ERR_PARAM;
    }
    if (g_pcut_triggered) {
        return OS_ERR_IO;
    }
    if (g_pcut_armed) {
        if (g_pcut_countdown == 0U) {
            /* Power cut mid-erase: partially erase prefix, leave garbage */
            uint32_t n = (g_pcut_byte_off < MGFS_SECTOR_SIZE) ? g_pcut_byte_off : MGFS_SECTOR_SIZE;
            memset(&g_mock_flash[sector * MGFS_SECTOR_SIZE], 0xFF, n);
            g_pcut_triggered = true;
            return OS_ERR_IO;
        }
        g_pcut_countdown--;
    }
    g_stats.erase_ops++;
    g_mock_sector_erases[sector]++;
    if (g_mock_erase_fail[sector]) {
        g_stats.verify_fails++;
        return OS_ERR_IO;
    }
    memset(&g_mock_flash[sector * MGFS_SECTOR_SIZE], 0xFF, MGFS_SECTOR_SIZE);
    apply_stuck_bits(sector);
    for (uint32_t i = 0U; i < MGFS_SECTOR_SIZE; i++) {
        if (g_mock_flash[(sector * MGFS_SECTOR_SIZE) + i] != 0xFFU) {
            g_stats.verify_fails++;
            return OS_ERR_IO;
        }
    }
    return OS_OK;
}

os_status_t flash_hal_erase_and_program(uint32_t sector, const uint8_t buf[MGFS_SECTOR_SIZE]) {
    if (buf == NULL || sector >= MGFS_SECTOR_COUNT) {
        return OS_ERR_PARAM;
    }
    if (g_pcut_triggered) {
        return OS_ERR_IO;
    }

    /* Erase step */
    os_status_t er = flash_hal_erase_sector(sector);
    if (er != OS_OK) {
        return er;
    }

    /* Program step (real NOR 1->0 semantics, page-by-page) */
    uint32_t base = sector * MGFS_SECTOR_SIZE;
    if (g_pcut_armed) {
        if (g_pcut_countdown == 0U) {
            uint32_t n = (g_pcut_byte_off < MGFS_SECTOR_SIZE) ? g_pcut_byte_off : MGFS_SECTOR_SIZE;
            for (uint32_t i = 0U; i < n; i++) {
                g_mock_flash[base + i] &= buf[i];
            }
            g_pcut_triggered = true;
            return OS_ERR_IO;
        }
        g_pcut_countdown--;
    }

    for (uint32_t p = 0U; p < MGFS_SECTOR_SIZE; p += MGFS_PAGE_SIZE) {
        for (uint32_t i = 0U; i < MGFS_PAGE_SIZE; i++) {
            g_mock_flash[base + p + i] &= buf[p + i];
        }
        g_stats.program_page_ops++;
    }
    apply_stuck_bits(sector);

    if (memcmp(&g_mock_flash[base], buf, MGFS_SECTOR_SIZE) != 0) {
        g_stats.verify_fails++;
        return OS_ERR_IO;
    }
    return OS_OK;
}

#endif /* MAGENTA_HOST_TEST */

void flash_hal_record_svc_us(uint32_t dur_us) {
    g_stats.svc_write_count++;
    if (dur_us > g_stats.svc_us_max) {
        g_stats.svc_us_max = dur_us;
    }
}

void flash_hal_get_stats(mgfs_flash_stats_t *out) {
    if (out != NULL) {
        *out = g_stats;
    }
}
