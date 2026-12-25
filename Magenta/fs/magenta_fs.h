#ifndef MAGENTA_FS_H
#define MAGENTA_FS_H

#include "os_types.h"
#include "flash_hal.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * MagentaFS v1 — Zero-Malloc, Copy-on-Write, Power-Loss-Safe Flash Filesystem
 *
 * On-Flash Geometry (512 KB = 128 x 4096 B sectors at 0x37F000..0x3FEFFF):
 *   - Sectors 0..7   : 8-slot Superblock Ring (wear-leveled, CRC32 + monotonic seq)
 *   - Sectors 8..127 : 120 Data Sectors (16 B integrity header + 4080 B payload)
 */
#define MGFS_MAGIC              0x5346474DUL /* "MGFS" */
#define MGFS_BLK_MAGIC          0x4B42474DUL /* "MGBK" */
#define MGFS_VERSION            1U

#define MGFS_SB_SLOTS           8U
#define MGFS_DATA_FIRST         8U
#define MGFS_DATA_COUNT         (MGFS_SECTOR_COUNT - MGFS_DATA_FIRST) /* 120 */
#define MGFS_DATA_HDR_SIZE      16U
#define MGFS_DATA_PAYLOAD       (MGFS_SECTOR_SIZE - MGFS_DATA_HDR_SIZE) /* 4080 */

#define MGFS_MAX_INODES         64U
#define MGFS_MAX_FDS            16U
#define MGFS_USER_FD_QUOTA      4U    /* Max concurrent open FDs per non-FS_ADMIN task */
#define MGFS_MAX_FILE_BLOCKS    8U
#define MGFS_MAX_FILE_SIZE      (MGFS_MAX_FILE_BLOCKS * MGFS_DATA_PAYLOAD) /* 32640 B */
#define MGFS_MAX_ALLOC_RETRIES  4U

/* next_block[sector] special markers */
#define MGFS_BLK_BAD            0xFCU
#define MGFS_BLK_SUPER          0xFDU
#define MGFS_BLK_EOF            0xFEU
#define MGFS_BLK_FREE           0xFFU
#define MGFS_BLK_NONE           0xFFU

/* Per-erase token bucket for non-OS_CAP_FS_ADMIN tasks */
#define MGFS_RATE_BUCKET_CAP    16U
#define MGFS_RATE_REFILL_MS     500ULL

typedef struct __attribute__((packed)) {
    uint8_t  type;                     /* OS_FS_TYPE_FREE / FILE / DIR */
    uint8_t  parent;                   /* Parent inode index (0..63); root has parent=0 */
    uint8_t  first_block;              /* MGFS_BLK_NONE or 8..127 */
    uint8_t  flags;                    /* Reserved */
    uint32_t size;                     /* File size in bytes (0 for DIR) */
    uint32_t mtime_s;                  /* Uptime seconds at last modification */
    char     name[OS_FS_NAME_MAX];     /* NUL-terminated component (max 47 chars) */
} mgfs_inode_t;

typedef struct __attribute__((packed)) {
    uint32_t     magic;                /* MGFS_MAGIC */
    uint16_t     version;              /* MGFS_VERSION (1) */
    uint16_t     flags;
    uint32_t     seq;                  /* Monotonic commit sequence (>= 1) */
    uint8_t      alloc_cursor;         /* Rotating cursor in [8..127] */
    uint8_t      reserved0[3];
    uint32_t     inode_used_count;
    uint32_t     free_block_count;
    uint32_t     commit_count;
    uint32_t     format_epoch;
    uint8_t      next_block[MGFS_SECTOR_COUNT];
    mgfs_inode_t inodes[MGFS_MAX_INODES];
    uint8_t      lost_map[MGFS_SECTOR_COUNT / 8U]; /* Sectors reused by a commit that was later lost */
    uint8_t      pad[76];
    uint32_t     crc32;                /* IEEE 802.3 CRC-32 over bytes 0..4091 */
} mgfs_superblock_t;

typedef struct __attribute__((packed)) {
    uint32_t magic;                    /* MGFS_BLK_MAGIC */
    uint32_t commit_seq;               /* Superblock seq that committed this block */
    uint16_t data_len;                 /* Valid payload bytes (<= 4080) */
    uint16_t inode_id;                 /* Owning inode index (0..63) */
    uint32_t data_crc32;               /* IEEE 802.3 CRC-32 over payload[0..data_len-1] */
    uint8_t  payload[MGFS_DATA_PAYLOAD];
} mgfs_data_sector_t;

_Static_assert(sizeof(mgfs_inode_t) == 60U, "mgfs_inode_t must be 60 bytes");
_Static_assert(sizeof(mgfs_superblock_t) == MGFS_SECTOR_SIZE,
               "mgfs_superblock_t must fit exactly 1 RP2350 Flash sector (4096 B)");
_Static_assert(sizeof(mgfs_data_sector_t) == MGFS_SECTOR_SIZE,
               "mgfs_data_sector_t must fit exactly 1 RP2350 Flash sector (4096 B)");

/* Kernel-side initialization (call in Privileged Thread Mode after OS_Init, before OS_Start) */
os_status_t OS_Fs_Init(void);

/* Kernel-side VFS operations (called from validated SVC handler or host tests)
 *
 * Write-FD Contract (ADR-0007):
 *   - OS_FS_O_WRONLY without OS_FS_O_APPEND overwrites the file from offset 0 (same as O_TRUNC);
 *     pass OS_FS_O_APPEND (without O_TRUNC) to preserve existing bytes and append via CoW.
 *   - OS_Fs_Flush finalizes the pending tail data block so the subsequent OS_Fs_Close only commits
 *     the superblock (2-SVC close). Further OS_Fs_Write calls after OS_Fs_Flush are rejected
 *     (OS_ERR_PARAM) and latch sticky_err so OS_Fs_Close aborts without corrupting the old file.
 */
int32_t     OS_Fs_Open(const os_tcb_t *caller, const char *path, uint32_t flags);
os_status_t OS_Fs_Flush(const os_tcb_t *caller, int32_t fd, bool *out_flash_written);
os_status_t OS_Fs_Close(const os_tcb_t *caller, int32_t fd, bool *out_flash_written);
os_status_t OS_Fs_Abort(const os_tcb_t *caller, int32_t fd);
int32_t     OS_Fs_Read(const os_tcb_t *caller, int32_t fd, void *buf, uint32_t len);
int32_t     OS_Fs_Write(const os_tcb_t *caller, int32_t fd, const void *buf, uint32_t len,
                        bool *out_flash_written);
os_status_t OS_Fs_Stat(const os_tcb_t *caller, const char *path, os_fs_stat_t *out);
os_status_t OS_Fs_Readdir(const os_tcb_t *caller, const char *path, uint32_t index,
                          os_fs_dirent_t *out);
os_status_t OS_Fs_Mkdir(const os_tcb_t *caller, const char *path, bool *out_flash_written);
os_status_t OS_Fs_Unlink(const os_tcb_t *caller, const char *path, bool *out_flash_written);
os_status_t OS_Fs_Rmdir(const os_tcb_t *caller, const char *path, bool *out_flash_written);
os_status_t OS_Fs_Rename(const os_tcb_t *caller, const char *old_path, const char *new_path,
                         bool *out_flash_written);
os_status_t OS_Fs_GetInfo(const os_tcb_t *caller, os_fs_info_t *out);
os_status_t OS_Fs_Mkfs(const os_tcb_t *caller, bool *out_flash_written);

/* Automatic FD cleanup hook (called from OS_Internal_TaskExit, OS_Kernel_HandleUserFault, etc.) */
void        OS_Fs_CloseTaskFds(const os_tcb_t *tcb);

/* Pure helpers exposed for unit/fuzz testing */
uint32_t    mgfs_crc32(const void *data, size_t len);
bool        mgfs_normalize_path(const char *in, char *out, size_t out_sz);
bool        mgfs_validate_superblock(const mgfs_superblock_t *sb);

#ifdef MAGENTA_HOST_TEST
void        OS_Fs_HostResetRateLimiter(void);
bool        OS_Fs_HostValidateActiveSb(void);
uint8_t     OS_Fs_HostGetMountState(void);
#endif

#endif /* MAGENTA_FS_H */
