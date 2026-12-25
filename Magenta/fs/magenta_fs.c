#include "magenta_fs.h"
#include "os_time.h"
#include <string.h>

/* =========================================================================
 * Static Kernel State (zero malloc, zero 4 KB buffers on MSP stack)
 * ========================================================================= */
static mgfs_superblock_t  g_active_sb;
static mgfs_superblock_t  g_staging_sb;
static mgfs_data_sector_t g_data_buf;       /* Used for writing/staging data blocks */
static mgfs_data_sector_t g_read_buf;       /* Used for XIP read + CRC verification */

static uint8_t  g_mount_state         = OS_FS_STATE_UNMOUNTED;
static uint8_t  g_active_slot         = 0U;
static uint32_t g_corrupt_data_blocks = 0U;

/* Persistent in-RAM bad-sector map (survives write abort until persisted on next commit) */
static bool     g_ram_bad_sectors[MGFS_SECTOR_COUNT];

/* Static path scratch buffers (keep MSP stack frames tiny inside Handler-Mode SVCs) */
static char     g_norm_tmp1[OS_FS_PATH_MAX];
static char     g_norm_tmp2[OS_FS_PATH_MAX];
static char     g_parent_tmp[OS_FS_PATH_MAX];

/* Per-inode open tracking & generation counters (for concurrent FD safety) */
static uint8_t  g_open_read_count[MGFS_MAX_INODES];
static uint32_t g_inode_gen[MGFS_MAX_INODES];

/* Open file descriptor table */
typedef struct {
    bool            in_use;
    const os_tcb_t *owner;
    uint8_t         inode_idx;
    uint32_t        inode_gen;
    uint32_t        open_flags;
    uint32_t        offset;
    bool            is_writer;
} mgfs_fd_t;

static mgfs_fd_t g_fds[MGFS_MAX_FDS];

/* Active single-writer transactional CoW state (committed ONLY on clean close!) */
typedef struct {
    int32_t     fd_idx;                              /* -1 if no active writer */
    uint8_t     inode_idx;
    bool        is_new_inode;
    uint8_t     new_parent;
    char        new_name[OS_FS_NAME_MAX];
    os_status_t sticky_err;                          /* If != OS_OK, close() ABORTS */
    uint8_t     reserved_tokens;                     /* 2 reserved at open (tail + SB) */
    bool        final_flushed;                       /* True after FS_FLUSH wrote tail */
    uint8_t     prefix_blocks[MGFS_MAX_FILE_BLOCKS]; /* Untouched existing blocks (O_APPEND) */
    uint8_t     prefix_count;
    uint8_t     new_blocks[MGFS_MAX_FILE_BLOCKS];    /* Newly allocated CoW blocks */
    uint8_t     new_count;
    uint32_t    total_size;                          /* Bytes written (excl. buffered tail) + tail */
    uint16_t    buf_len;                             /* Buffered bytes in g_data_buf.payload */
    uint8_t     bad_sectors[MGFS_MAX_ALLOC_RETRIES * 2U];
    uint8_t     bad_count;
} mgfs_writer_t;

static mgfs_writer_t g_writer;

/* Per-erase token bucket for non-OS_CAP_FS_ADMIN callers */
static uint32_t  g_rate_tokens     = MGFS_RATE_BUCKET_CAP;
static os_tick_t g_rate_last_tick  = 0ULL;

/* Default starter C program installed on fresh format */
static const char k_default_hello_c[] =
    "// Welcome to MagentaRTOS User-Space C!\n"
    "int main() {\n"
    "    print(\"Hello from MagentaFS on RP2350! ticks=%d\\n\", ticks());\n"
    "    return 0;\n"
    "}\n";

/* =========================================================================
 * IEEE 802.3 CRC-32 (bitwise, zero table RAM, ~40 bytes Flash)
 * ========================================================================= */
uint32_t mgfs_crc32(const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    uint32_t crc = 0xFFFFFFFFUL;
    for (size_t i = 0U; i < len; i++) {
        crc ^= (uint32_t)p[i];
        for (int b = 0; b < 8; b++) {
            uint32_t mask = (uint32_t)(-(int32_t)(crc & 1UL));
            crc = (crc >> 1) ^ (0xEDB88320UL & mask);
        }
    }
    return ~crc;
}

static uint32_t sb_calc_crc(const mgfs_superblock_t *sb) {
    return mgfs_crc32(sb, offsetof(mgfs_superblock_t, crc32));
}

/* =========================================================================
 * Rate Limiter (Per-Erase Token Bucket for non-OS_CAP_FS_ADMIN callers)
 * ========================================================================= */
static bool caller_is_fs_admin(const os_tcb_t *caller) {
    if (caller == NULL) {
        return true; /* Internal kernel/boot path */
    }
    return ((caller->flags & OS_TASK_FLAG_PRIVILEGED) != 0U) ||
           ((caller->caps & OS_CAP_FS_ADMIN) != 0U);
}

static void rate_refill(void) {
    os_tick_t now = OS_Time_GetTicks();
    if (now > g_rate_last_tick) {
        os_tick_t elapsed = now - g_rate_last_tick;
        uint64_t add = elapsed / MGFS_RATE_REFILL_MS;
        if (add > 0ULL) {
            uint64_t next = (uint64_t)g_rate_tokens + add;
            g_rate_tokens = (next > MGFS_RATE_BUCKET_CAP) ? MGFS_RATE_BUCKET_CAP : (uint32_t)next;
            g_rate_last_tick += add * MGFS_RATE_REFILL_MS;
        }
    }
}

static bool rate_take(const os_tcb_t *caller, uint32_t count) {
    if (caller_is_fs_admin(caller)) {
        return true;
    }
    rate_refill();
    if (g_rate_tokens < count) {
        return false;
    }
    g_rate_tokens -= count;
    return true;
}

static void rate_refund(const os_tcb_t *caller, uint32_t count) {
    if (caller_is_fs_admin(caller) || count == 0U) {
        return;
    }
    uint32_t next = g_rate_tokens + count;
    g_rate_tokens = (next > MGFS_RATE_BUCKET_CAP) ? MGFS_RATE_BUCKET_CAP : next;
}

/* =========================================================================
 * Path Normalization & Validation
 * ========================================================================= */
static bool is_valid_name(const char *name) {
    if (name == NULL || name[0] == '\0') {
        return false;
    }
    if ((name[0] == '.' && name[1] == '\0') ||
        (name[0] == '.' && name[1] == '.' && name[2] == '\0')) {
        return false;
    }
    size_t len = 0U;
    while (name[len] != '\0') {
        unsigned char c = (unsigned char)name[len];
        if (c < 0x20U || c == 0x7FU || c == '/') {
            return false;
        }
        len++;
        if (len >= OS_FS_NAME_MAX) {
            return false;
        }
    }
    return true;
}

bool mgfs_normalize_path(const char *in, char *out, size_t out_sz) {
    if (in == NULL || out == NULL || out_sz < 2U || in[0] != '/') {
        return false;
    }
    /* Track component start offsets in `out` for clean `..` popping */
    size_t comp_starts[32];
    size_t depth = 0U;
    size_t pos   = 0U;
    out[pos++]   = '/';

    const char *p = in;
    while (*p != '\0') {
        while (*p == '/') {
            p++;
        }
        if (*p == '\0') {
            break;
        }
        const char *seg = p;
        size_t slen = 0U;
        while (p[slen] != '\0' && p[slen] != '/') {
            unsigned char c = (unsigned char)p[slen];
            if (c < 0x20U || c == 0x7FU) {
                return false;
            }
            slen++;
            if (slen >= OS_FS_NAME_MAX) {
                return false;
            }
        }
        p += slen;

        if (slen == 1U && seg[0] == '.') {
            continue;
        }
        if (slen == 2U && seg[0] == '.' && seg[1] == '.') {
            if (depth > 0U) {
                depth--;
                pos = comp_starts[depth];
                if (pos == 0U) {
                    out[pos++] = '/';
                }
            }
            continue;
        }
        if (depth >= 32U) {
            return false;
        }
        comp_starts[depth++] = (pos == 1U) ? 0U : pos;
        if (pos > 1U) {
            if (pos + 1U >= out_sz) {
                return false;
            }
            out[pos++] = '/';
        }
        if (pos + slen >= out_sz) {
            return false;
        }
        memcpy(&out[pos], seg, slen);
        pos += slen;
    }
    out[pos] = '\0';
    return true;
}

/* =========================================================================
 * Superblock Structural Validator (strictly self-contained, ADR-0007)
 * ========================================================================= */
bool mgfs_validate_superblock(const mgfs_superblock_t *sb) {
    if (sb == NULL) {
        return false;
    }
    if (sb->magic != MGFS_MAGIC || sb->version != MGFS_VERSION || sb->seq == 0U) {
        return false;
    }
    if (sb_calc_crc(sb) != sb->crc32) {
        return false;
    }
    if (sb->alloc_cursor < MGFS_DATA_FIRST || sb->alloc_cursor >= MGFS_SECTOR_COUNT) {
        return false;
    }
    /* Superblock slots must be tagged MGFS_BLK_SUPER */
    for (uint32_t s = 0U; s < MGFS_SB_SLOTS; s++) {
        if (sb->next_block[s] != MGFS_BLK_SUPER) {
            return false;
        }
    }
    /* Root inode 0 must be DIR with empty name, parent 0, no data blocks */
    if (sb->inodes[0].type != OS_FS_TYPE_DIR ||
        sb->inodes[0].parent != 0U ||
        sb->inodes[0].first_block != MGFS_BLK_NONE ||
        sb->inodes[0].size != 0U ||
        sb->inodes[0].name[0] != '\0') {
        return false;
    }

    uint8_t blk_owner[MGFS_SECTOR_COUNT];
    memset(blk_owner, 0xFF, sizeof(blk_owner));

    uint32_t used_inodes = 0U;
    uint32_t used_blocks = 0U;

    for (uint32_t i = 0U; i < MGFS_MAX_INODES; i++) {
        const mgfs_inode_t *in = &sb->inodes[i];
        if (in->type == OS_FS_TYPE_FREE) {
            continue;
        }
        if (in->type != OS_FS_TYPE_FILE && in->type != OS_FS_TYPE_DIR) {
            return false;
        }
        used_inodes++;

        if (i != 0U) {
            /* Name must be NUL-terminated & valid */
            bool has_nul = false;
            for (size_t k = 0U; k < OS_FS_NAME_MAX; k++) {
                if (in->name[k] == '\0') {
                    has_nul = true;
                    break;
                }
            }
            if (!has_nul || !is_valid_name(in->name)) {
                return false;
            }
            if (in->parent >= MGFS_MAX_INODES || sb->inodes[in->parent].type != OS_FS_TYPE_DIR) {
                return false;
            }
            /* Check no cycle in parent chain & reaches root 0 */
            uint8_t cur = in->parent;
            uint32_t hops = 0U;
            while (cur != 0U) {
                if (cur == i || cur >= MGFS_MAX_INODES ||
                    sb->inodes[cur].type != OS_FS_TYPE_DIR ||
                    hops >= MGFS_MAX_INODES) {
                    return false;
                }
                cur = sb->inodes[cur].parent;
                hops++;
            }
            /* Check no duplicate sibling name within same parent */
            for (uint32_t j = 0U; j < i; j++) {
                if (sb->inodes[j].type != OS_FS_TYPE_FREE &&
                    sb->inodes[j].parent == in->parent &&
                    strcmp(sb->inodes[j].name, in->name) == 0) {
                    return false;
                }
            }
        }

        if (in->type == OS_FS_TYPE_DIR) {
            if (in->first_block != MGFS_BLK_NONE || in->size != 0U) {
                return false;
            }
        } else {
            if (in->size > MGFS_MAX_FILE_SIZE) {
                return false;
            }
            uint32_t expected_blks = (in->size == 0U)
                ? 0U
                : ((in->size + MGFS_DATA_PAYLOAD - 1U) / MGFS_DATA_PAYLOAD);
            if (expected_blks == 0U) {
                if (in->first_block != MGFS_BLK_NONE) {
                    return false;
                }
            } else {
                uint8_t b = in->first_block;
                uint32_t cnt = 0U;
                while (b != MGFS_BLK_EOF) {
                    if (b < MGFS_DATA_FIRST || b >= MGFS_SECTOR_COUNT) {
                        return false;
                    }
                    if (blk_owner[b] != 0xFFU) {
                        return false; /* Block shared or cycle */
                    }
                    uint8_t nxt = sb->next_block[b];
                    if (nxt == MGFS_BLK_FREE || nxt == MGFS_BLK_BAD || nxt == MGFS_BLK_SUPER) {
                        return false;
                    }
                    blk_owner[b] = (uint8_t)i;
                    cnt++;
                    used_blocks++;
                    if (cnt > MGFS_MAX_FILE_BLOCKS) {
                        return false;
                    }
                    b = nxt;
                }
                if (cnt != expected_blks) {
                    return false;
                }
            }
        }
    }

    /* Check free/bad counts & zero orphan non-free blocks */
    uint32_t free_cnt = 0U;
    uint32_t bad_cnt  = 0U;
    for (uint32_t s = MGFS_DATA_FIRST; s < MGFS_SECTOR_COUNT; s++) {
        uint8_t v = sb->next_block[s];
        if (v == MGFS_BLK_FREE) {
            if (blk_owner[s] != 0xFFU) {
                return false;
            }
            free_cnt++;
        } else if (v == MGFS_BLK_BAD) {
            if (blk_owner[s] != 0xFFU) {
                return false;
            }
            bad_cnt++;
        } else {
            if (blk_owner[s] == 0xFFU) {
                return false; /* Orphaned allocated block */
            }
        }
    }

    if (sb->inode_used_count != used_inodes ||
        sb->free_block_count != free_cnt ||
        (used_blocks + free_cnt + bad_cnt) != MGFS_DATA_COUNT) {
        return false;
    }
    return true;
}

/* =========================================================================
 * Internal Helpers (Inode Lookup, Block Alloc, Superblock Commit, Data Check)
 * ========================================================================= */
static bool sector_is_all_ff(uint32_t sector) {
    if (flash_hal_read(sector, 0U, &g_read_buf, MGFS_SECTOR_SIZE) != OS_OK) {
        return false;
    }
    const uint8_t *p = (const uint8_t *)&g_read_buf;
    for (uint32_t i = 0U; i < MGFS_SECTOR_SIZE; i++) {
        if (p[i] != 0xFFU) {
            return false;
        }
    }
    return true;
}

static bool sb_has_valid_crc_header(const mgfs_superblock_t *sb) {
    return (sb->magic == MGFS_MAGIC && sb->seq != 0U && sb_calc_crc(sb) == sb->crc32);
}

/* A lost sector is still linked to a file but holds data of a rolled-back commit. Recorded in the
 * superblock: comparing commit_seq alone stops working once new commits catch up with it. */
static bool sector_is_lost(const mgfs_superblock_t *sb, uint32_t sector) {
    return (sb->lost_map[sector / 8U] & (1U << (sector % 8U))) != 0U;
}

static os_status_t read_and_verify_data_sector(uint32_t sector, uint8_t expected_inode,
                                               uint32_t max_seq, mgfs_data_sector_t *out) {
    if (sector < MGFS_DATA_FIRST || sector >= MGFS_SECTOR_COUNT) {
        return OS_ERR_IO;
    }
    if (sector_is_lost(&g_active_sb, sector) ||
        flash_hal_read(sector, 0U, out, MGFS_SECTOR_SIZE) != OS_OK) {
        return OS_ERR_IO;
    }
    if (out->magic != MGFS_BLK_MAGIC ||
        out->inode_id != (uint16_t)expected_inode ||
        out->data_len > MGFS_DATA_PAYLOAD ||
        out->commit_seq == 0U ||
        out->commit_seq > max_seq) {
        return OS_ERR_IO;
    }
    if (mgfs_crc32(out->payload, out->data_len) != out->data_crc32) {
        return OS_ERR_IO;
    }
    return OS_OK;
}

/* Non-fatal boot diagnostic scan of allocated data blocks (ADR-0007). Sectors written by a commit
 * newer than the mounted superblock are marked lost; the next commit makes the mark permanent. */
static uint32_t scan_corrupt_data_blocks(mgfs_superblock_t *sb) {
    uint32_t bad = 0U;
    for (uint32_t i = 1U; i < MGFS_MAX_INODES; i++) {
        if (sb->inodes[i].type != OS_FS_TYPE_FILE || sb->inodes[i].first_block == MGFS_BLK_NONE) {
            continue;
        }
        uint8_t b = sb->inodes[i].first_block;
        uint32_t rem = sb->inodes[i].size;
        uint32_t hops = 0U;
        while (b != MGFS_BLK_EOF && hops < MGFS_MAX_FILE_BLOCKS) {
            uint32_t expect_len = (rem > MGFS_DATA_PAYLOAD) ? MGFS_DATA_PAYLOAD : rem;
            if (read_and_verify_data_sector(b, (uint8_t)i, sb->seq, &g_read_buf) != OS_OK ||
                g_read_buf.data_len != expect_len) {
                bad++;
                if (g_read_buf.magic == MGFS_BLK_MAGIC && g_read_buf.commit_seq > sb->seq) {
                    sb->lost_map[b / 8U] |= (uint8_t)(1U << (b % 8U));
                }
            }
            rem = (rem > expect_len) ? (rem - expect_len) : 0U;
            b = sb->next_block[b];
            hops++;
        }
    }
    sb->crc32 = sb_calc_crc(sb);
    return bad;
}

static bool any_fd_open(void) {
    for (uint32_t i = 0U; i < MGFS_MAX_FDS; i++) {
        if (g_fds[i].in_use) {
            return true;
        }
    }
    return false;
}

static int32_t find_child(const mgfs_superblock_t *sb, uint8_t parent, const char *name) {
    for (uint32_t i = 1U; i < MGFS_MAX_INODES; i++) {
        if (sb->inodes[i].type != OS_FS_TYPE_FREE &&
            sb->inodes[i].parent == parent &&
            strcmp(sb->inodes[i].name, name) == 0) {
            return (int32_t)i;
        }
    }
    return -1;
}

static int32_t lookup_path(const mgfs_superblock_t *sb, const char *norm_path) {
    if (norm_path[0] == '/' && norm_path[1] == '\0') {
        return 0;
    }
    uint8_t cur = 0U;
    const char *p = norm_path + 1;
    char seg[OS_FS_NAME_MAX];
    while (*p != '\0') {
        size_t slen = 0U;
        while (p[slen] != '\0' && p[slen] != '/') {
            if (slen + 1U >= sizeof(seg)) {
                return -1;
            }
            seg[slen] = p[slen];
            slen++;
        }
        seg[slen] = '\0';
        int32_t child = find_child(sb, cur, seg);
        if (child < 0) {
            return -1;
        }
        cur = (uint8_t)child;
        p += slen;
        if (*p == '/') {
            if (sb->inodes[cur].type != OS_FS_TYPE_DIR) {
                return -1;
            }
            p++;
        }
    }
    return (int32_t)cur;
}

static os_status_t resolve_parent_and_leaf(const mgfs_superblock_t *sb, const char *norm_path,
                                           uint8_t *out_parent, char out_leaf[OS_FS_NAME_MAX]) {
    if (norm_path[0] == '/' && norm_path[1] == '\0') {
        return OS_ERR_PARAM; /* Root has no parent/leaf split */
    }
    const char *last_slash = strrchr(norm_path, '/');
    if (last_slash == NULL) {
        return OS_ERR_PARAM;
    }
    const char *leaf = last_slash + 1;
    if (!is_valid_name(leaf)) {
        return OS_ERR_PARAM;
    }
    size_t leaf_len = strlen(leaf);
    memcpy(out_leaf, leaf, leaf_len + 1U);

    if (last_slash == norm_path) {
        *out_parent = 0U;
        return OS_OK;
    }
    size_t plen = (size_t)(last_slash - norm_path);
    if (plen >= sizeof(g_parent_tmp)) {
        return OS_ERR_PARAM;
    }
    memcpy(g_parent_tmp, norm_path, plen);
    g_parent_tmp[plen] = '\0';
    int32_t pidx = lookup_path(sb, g_parent_tmp);
    if (pidx < 0) {
        return OS_ERR_NOT_FOUND;
    }
    if (sb->inodes[pidx].type != OS_FS_TYPE_DIR) {
        return OS_ERR_NOT_DIR;
    }
    *out_parent = (uint8_t)pidx;
    return OS_OK;
}

static int32_t alloc_free_inode(const mgfs_superblock_t *sb) {
    for (uint32_t i = 1U; i < MGFS_MAX_INODES; i++) {
        if (sb->inodes[i].type == OS_FS_TYPE_FREE) {
            return (int32_t)i;
        }
    }
    return -1;
}

static bool sector_is_pending_or_bad(uint8_t sec) {
    if (sec < MGFS_SECTOR_COUNT && g_ram_bad_sectors[sec]) {
        return true;
    }
    for (uint8_t i = 0U; i < g_writer.new_count; i++) {
        if (g_writer.new_blocks[i] == sec) {
            return true;
        }
    }
    for (uint8_t i = 0U; i < g_writer.bad_count; i++) {
        if (g_writer.bad_sectors[i] == sec) {
            return true;
        }
    }
    return false;
}

static int32_t pick_free_data_sector(uint8_t *cursor_io) {
    uint8_t cur = *cursor_io;
    if (cur < MGFS_DATA_FIRST || cur >= MGFS_SECTOR_COUNT) {
        cur = MGFS_DATA_FIRST;
    }
    for (uint32_t i = 0U; i < MGFS_DATA_COUNT; i++) {
        uint8_t cand = (uint8_t)(MGFS_DATA_FIRST +
                       (((uint32_t)(cur - MGFS_DATA_FIRST) + i) % MGFS_DATA_COUNT));
        if (g_active_sb.next_block[cand] == MGFS_BLK_FREE && !sector_is_pending_or_bad(cand)) {
            uint8_t next_cur = (uint8_t)(MGFS_DATA_FIRST +
                               (((uint32_t)(cand - MGFS_DATA_FIRST) + 1U) % MGFS_DATA_COUNT));
            *cursor_io = next_cur;
            return (int32_t)cand;
        }
    }
    return -1;
}

static uint32_t now_uptime_s(void) {
    return (uint32_t)(OS_Time_GetTicks() / 1000ULL);
}

/* Persist any in-RAM bad sectors discovered during earlier/aborted writes */
static void apply_ram_bad_sectors_to_staging(void) {
    for (uint32_t s = MGFS_DATA_FIRST; s < MGFS_SECTOR_COUNT; s++) {
        if (g_ram_bad_sectors[s] && g_staging_sb.next_block[s] == MGFS_BLK_FREE) {
            g_staging_sb.next_block[s] = MGFS_BLK_BAD;
            g_staging_sb.free_block_count--;
        }
    }
}

/* Commit g_staging_sb to next slot in 8-sector ring with XIP verify & READONLY fallback */
static os_status_t commit_staging_sb(bool *out_flash_written) {
    apply_ram_bad_sectors_to_staging();
    /* A sector no longer linked to a file will be rewritten before its next use */
    for (uint32_t s = MGFS_DATA_FIRST; s < MGFS_SECTOR_COUNT; s++) {
        if (g_staging_sb.next_block[s] == MGFS_BLK_FREE || g_staging_sb.next_block[s] == MGFS_BLK_BAD) {
            g_staging_sb.lost_map[s / 8U] &= (uint8_t)~(1U << (s % 8U));
        }
    }
    g_staging_sb.seq = g_active_sb.seq + 1U;
    g_staging_sb.commit_count = g_active_sb.commit_count + 1U;
    g_staging_sb.crc32 = sb_calc_crc(&g_staging_sb);

    /* Never write an invalid superblock */
    if (!mgfs_validate_superblock(&g_staging_sb)) {
        return OS_ERR_CORRUPT;
    }

    uint8_t slot = (uint8_t)((g_active_slot + 1U) % MGFS_SB_SLOTS);
    for (uint32_t attempt = 0U; attempt < 2U; attempt++) {
        if (out_flash_written != NULL) {
            *out_flash_written = true;
        }
        os_status_t st = flash_hal_erase_and_program(slot, (const uint8_t *)&g_staging_sb);
        if (st == OS_OK) {
            g_active_sb   = g_staging_sb;
            g_active_slot = slot;
            return OS_OK;
        }
        slot = (uint8_t)((slot + 1U) % MGFS_SB_SLOTS);
    }

    /* Two consecutive superblock verify failures -> fail-safe READONLY */
    g_mount_state = OS_FS_STATE_READONLY;
    return OS_ERR_IO;
}

static void reset_writer_state(void) {
    memset(&g_writer, 0, sizeof(g_writer));
    g_writer.fd_idx = -1;
}

static void prepare_empty_tree_sb(mgfs_superblock_t *sb, uint32_t seq, uint32_t epoch,
                                  const uint8_t *preserve_bad_map) {
    memset(sb, 0, sizeof(*sb));
    sb->magic        = MGFS_MAGIC;
    sb->version      = MGFS_VERSION;
    sb->flags        = 0U;
    sb->seq          = seq;
    sb->alloc_cursor = MGFS_DATA_FIRST;
    sb->commit_count = 1U;
    sb->format_epoch = epoch;

    for (uint32_t s = 0U; s < MGFS_SB_SLOTS; s++) {
        sb->next_block[s] = MGFS_BLK_SUPER;
    }
    uint32_t free_blks = 0U;
    for (uint32_t s = MGFS_DATA_FIRST; s < MGFS_SECTOR_COUNT; s++) {
        if (preserve_bad_map != NULL && preserve_bad_map[s] == MGFS_BLK_BAD) {
            sb->next_block[s] = MGFS_BLK_BAD;
        } else {
            sb->next_block[s] = MGFS_BLK_FREE;
            free_blks++;
        }
    }
    sb->free_block_count = free_blks;

    uint32_t ts = now_uptime_s();
    /* Inode 0: "/" */
    sb->inodes[0].type        = OS_FS_TYPE_DIR;
    sb->inodes[0].parent      = 0U;
    sb->inodes[0].first_block = MGFS_BLK_NONE;
    sb->inodes[0].mtime_s     = ts;
    sb->inodes[0].name[0]     = '\0';

    /* Inodes 1..3: /home, /etc, /bin */
    static const char *const k_dirs[3] = { "home", "etc", "bin" };
    for (uint32_t d = 0U; d < 3U; d++) {
        sb->inodes[d + 1U].type        = OS_FS_TYPE_DIR;
        sb->inodes[d + 1U].parent      = 0U;
        sb->inodes[d + 1U].first_block = MGFS_BLK_NONE;
        sb->inodes[d + 1U].mtime_s     = ts;
        memcpy(sb->inodes[d + 1U].name, k_dirs[d], strlen(k_dirs[d]) + 1U);
    }
    sb->inode_used_count = 4U;
    sb->crc32 = sb_calc_crc(sb);
}

static void populate_starter_file(bool *out_flash_written) {
    int32_t fd = OS_Fs_Open(NULL, "/home/hello.c",
                            OS_FS_O_WRONLY | OS_FS_O_CREAT | OS_FS_O_TRUNC);
    if (fd >= 0) {
        (void)OS_Fs_Write(NULL, fd, k_default_hello_c,
                          (uint32_t)(sizeof(k_default_hello_c) - 1U), out_flash_written);
        (void)OS_Fs_Flush(NULL, fd, out_flash_written);
        (void)OS_Fs_Close(NULL, fd, out_flash_written);
    }
}

/* =========================================================================
 * Public Kernel Init / Mount (Fail-Closed, ADR-0007)
 * ========================================================================= */
os_status_t OS_Fs_Init(void) {
    memset(g_fds, 0, sizeof(g_fds));
    memset(g_open_read_count, 0, sizeof(g_open_read_count));
    memset(g_ram_bad_sectors, 0, sizeof(g_ram_bad_sectors));
    reset_writer_state();
    g_mount_state         = OS_FS_STATE_UNMOUNTED;
    g_active_slot         = 0U;
    g_corrupt_data_blocks = 0U;
    g_rate_tokens         = MGFS_RATE_BUCKET_CAP;
    g_rate_last_tick      = OS_Time_GetTicks();

    os_status_t hst = flash_hal_init();
    if (hst != OS_OK) {
        g_mount_state = OS_FS_STATE_CORRUPT;
        return hst;
    }

    bool     all_slots_ff      = true;
    bool     has_valid         = false;
    uint32_t best_valid_seq    = 0U;
    uint8_t  best_valid_slot   = 0U;
    bool     has_crc_valid     = false;
    uint32_t best_crc_seq      = 0U;

    for (uint32_t slot = 0U; slot < MGFS_SB_SLOTS; slot++) {
        if (sector_is_all_ff(slot)) {
            continue;
        }
        all_slots_ff = false;

        if (flash_hal_read(slot, 0U, &g_staging_sb, MGFS_SECTOR_SIZE) != OS_OK) {
            continue;
        }
        if (sb_has_valid_crc_header(&g_staging_sb)) {
            if (!has_crc_valid || g_staging_sb.seq > best_crc_seq) {
                has_crc_valid = true;
                best_crc_seq  = g_staging_sb.seq;
            }
            if (mgfs_validate_superblock(&g_staging_sb)) {
                if (!has_valid || g_staging_sb.seq > best_valid_seq) {
                    has_valid       = true;
                    best_valid_seq  = g_staging_sb.seq;
                    best_valid_slot = (uint8_t)slot;
                }
            }
        }
    }

    /* If highest-seq CRC-valid slot is structurally invalid or unknown version,
     * refuse silent rollback -> fail-closed CORRUPT. */
    if (has_crc_valid && (!has_valid || best_crc_seq > best_valid_seq)) {
        g_mount_state = OS_FS_STATE_CORRUPT;
        return OS_ERR_CORRUPT;
    }

    if (has_valid) {
        (void)flash_hal_read(best_valid_slot, 0U, &g_active_sb, MGFS_SECTOR_SIZE);
        g_active_slot         = best_valid_slot;
        g_mount_state         = OS_FS_STATE_MOUNTED;
        g_corrupt_data_blocks = scan_corrupt_data_blocks(&g_active_sb);
        return OS_OK;
    }

    if (all_slots_ff) {
        /* Genuine virgin erased Flash -> auto-format once */
        prepare_empty_tree_sb(&g_staging_sb, 1U, 1U, NULL);
        os_status_t st = flash_hal_erase_and_program(0U, (const uint8_t *)&g_staging_sb);
        if (st != OS_OK) {
            g_mount_state = OS_FS_STATE_CORRUPT;
            return st;
        }
        g_active_sb   = g_staging_sb;
        g_active_slot = 0U;
        g_mount_state = OS_FS_STATE_MOUNTED;
        populate_starter_file(NULL);
        return OS_OK;
    }

    /* Non-0xFF garbage with no valid superblock -> fail-closed CORRUPT */
    g_mount_state = OS_FS_STATE_CORRUPT;
    return OS_ERR_CORRUPT;
}

/* =========================================================================
 * Explicit mkfs --force (seq-safe & preserves MGFS_BLK_BAD, ADR-0007)
 * ========================================================================= */
os_status_t OS_Fs_Mkfs(const os_tcb_t *caller, bool *out_flash_written) {
    if (!caller_is_fs_admin(caller)) {
        return OS_ERR_PERM;
    }
    if (any_fd_open() || g_writer.fd_idx >= 0) {
        return OS_ERR_RESOURCE_BUSY;
    }

    /* Scan all 8 SB slots for max_readable_seq, epoch, and known MGFS_BLK_BAD map */
    uint32_t max_seq   = 0U;
    uint32_t max_epoch = 0U;
    uint8_t  max_slot  = 0U;
    bool     found_any = false;
    uint8_t  bad_map[MGFS_SECTOR_COUNT];
    memset(bad_map, 0, sizeof(bad_map));

    for (uint32_t slot = 0U; slot < MGFS_SB_SLOTS; slot++) {
        if (flash_hal_read(slot, 0U, &g_staging_sb, MGFS_SECTOR_SIZE) == OS_OK &&
            sb_has_valid_crc_header(&g_staging_sb)) {
            if (!found_any || g_staging_sb.seq > max_seq) {
                found_any = true;
                max_seq   = g_staging_sb.seq;
                max_epoch = g_staging_sb.format_epoch;
                max_slot  = (uint8_t)slot;
                memcpy(bad_map, g_staging_sb.next_block, sizeof(bad_map));
            }
        }
    }

    uint32_t new_seq   = found_any ? (max_seq + 1U) : 1U;
    uint32_t new_epoch = found_any ? (max_epoch + 1U) : 1U;
    uint8_t  new_slot  = found_any ? (uint8_t)((max_slot + 1U) % MGFS_SB_SLOTS) : 0U;

    prepare_empty_tree_sb(&g_staging_sb, new_seq, new_epoch, found_any ? bad_map : NULL);

    /* Step 1: Write & XIP-verify new empty superblock (0 data sectors touched!) */
    bool committed = false;
    for (uint32_t attempt = 0U; attempt < MGFS_SB_SLOTS; attempt++) {
        if (out_flash_written != NULL) {
            *out_flash_written = true;
        }
        if (flash_hal_erase_and_program(new_slot, (const uint8_t *)&g_staging_sb) == OS_OK) {
            committed = true;
            break;
        }
        new_slot = (uint8_t)((new_slot + 1U) % MGFS_SB_SLOTS);
    }
    if (!committed) {
        /* Preserve CORRUPT/UNMOUNTED state so reads are never allowed on an unloaded superblock */
        if (g_mount_state == OS_FS_STATE_MOUNTED || g_mount_state == OS_FS_STATE_READONLY) {
            g_mount_state = OS_FS_STATE_READONLY;
        } else {
            g_mount_state = OS_FS_STATE_CORRUPT;
        }
        return OS_ERR_IO;
    }

    g_active_sb           = g_staging_sb;
    g_active_slot         = new_slot;
    g_mount_state         = OS_FS_STATE_MOUNTED;
    g_corrupt_data_blocks = 0U;
    for (uint32_t i = 0U; i < MGFS_MAX_INODES; i++) {
        g_inode_gen[i]++;
    }

    /* Step 2: Erase the remaining 7 SB slots so no stale superblocks remain */
    for (uint32_t slot = 0U; slot < MGFS_SB_SLOTS; slot++) {
        if (slot == new_slot) {
            continue;
        }
        if (!sector_is_all_ff(slot)) {
            (void)flash_hal_erase_sector(slot);
        }
    }

    /* Step 3: Populate /home/hello.c via normal CoW commit (skips MGFS_BLK_BAD) */
    populate_starter_file(out_flash_written);
    return OS_OK;
}

/* =========================================================================
 * Flush Single Data Sector from g_data_buf (CoW, verify + bad-sector retry)
 * ========================================================================= */
static os_status_t writer_flush_data_block(const os_tcb_t *caller, bool use_reserved_token,
                                           bool *out_flash_written) {
    if (g_writer.sticky_err != OS_OK) {
        return g_writer.sticky_err;
    }
    if (g_writer.buf_len == 0U) {
        return OS_OK;
    }
    if ((uint32_t)g_writer.prefix_count + (uint32_t)g_writer.new_count >= MGFS_MAX_FILE_BLOCKS) {
        g_writer.sticky_err = OS_ERR_NO_SPACE;
        return OS_ERR_NO_SPACE;
    }

    if (use_reserved_token) {
        if (g_writer.reserved_tokens < 2U) {
            g_writer.sticky_err = OS_ERR_RATE_LIMIT;
            return OS_ERR_RATE_LIMIT;
        }
        g_writer.reserved_tokens--; /* 2 -> 1 (1 remains reserved for superblock commit) */
    } else {
        if (!rate_take(caller, 1U)) {
            g_writer.sticky_err = OS_ERR_RATE_LIMIT;
            return OS_ERR_RATE_LIMIT;
        }
    }

    /* Fill integrity header (commit_seq = active.seq + 1 matches upcoming superblock!) */
    g_data_buf.magic      = MGFS_BLK_MAGIC;
    g_data_buf.commit_seq = g_active_sb.seq + 1U;
    g_data_buf.data_len   = g_writer.buf_len;
    g_data_buf.inode_id   = (uint16_t)g_writer.inode_idx;
    g_data_buf.data_crc32 = mgfs_crc32(g_data_buf.payload, g_writer.buf_len);
    if (g_writer.buf_len < MGFS_DATA_PAYLOAD) {
        memset(&g_data_buf.payload[g_writer.buf_len], 0xFF, MGFS_DATA_PAYLOAD - g_writer.buf_len);
    }

    uint8_t cursor = g_active_sb.alloc_cursor;
    for (uint32_t attempt = 0U; attempt < MGFS_MAX_ALLOC_RETRIES; attempt++) {
        int32_t sec = pick_free_data_sector(&cursor);
        if (sec < 0) {
            g_writer.sticky_err = OS_ERR_NO_SPACE;
            return OS_ERR_NO_SPACE;
        }
        if (out_flash_written != NULL) {
            *out_flash_written = true;
        }
        os_status_t st = flash_hal_erase_and_program((uint32_t)sec, (const uint8_t *)&g_data_buf);
        if (st == OS_OK) {
            g_writer.new_blocks[g_writer.new_count++] = (uint8_t)sec;
            g_writer.buf_len = 0U;
            return OS_OK;
        }
        /* Mark failed sector bad (persisted in RAM across aborts and committed on next SB) */
        if ((uint32_t)sec < MGFS_SECTOR_COUNT) {
            g_ram_bad_sectors[sec] = true;
        }
        if (g_writer.bad_count < (uint8_t)sizeof(g_writer.bad_sectors)) {
            g_writer.bad_sectors[g_writer.bad_count++] = (uint8_t)sec;
        }
    }

    g_writer.sticky_err = OS_ERR_IO;
    return OS_ERR_IO;
}

/* =========================================================================
 * VFS Operations: Open / Read / Write / Flush / Close
 * ========================================================================= */
int32_t OS_Fs_Open(const os_tcb_t *caller, const char *path, uint32_t flags) {
    if (g_mount_state == OS_FS_STATE_CORRUPT || g_mount_state == OS_FS_STATE_UNMOUNTED) {
        return (int32_t)OS_ERR_CORRUPT;
    }
    bool want_read  = (flags & OS_FS_O_RDONLY) != 0U;
    bool want_write = (flags & OS_FS_O_WRONLY) != 0U;
    if ((want_read && want_write) || (!want_read && !want_write)) {
        return (int32_t)OS_ERR_PARAM;
    }

    if (caller != NULL) {
        if (want_read && (caller->caps & OS_CAP_FS_READ) == 0U) {
            return (int32_t)OS_ERR_PERM;
        }
        if (want_write && (caller->caps & OS_CAP_FS_WRITE) == 0U) {
            return (int32_t)OS_ERR_PERM;
        }
    }

    if (!mgfs_normalize_path(path, g_norm_tmp1, sizeof(g_norm_tmp1))) {
        return (int32_t)OS_ERR_PARAM;
    }

    /* Enforce per-task FD quota for non-OS_CAP_FS_ADMIN callers and find free FD slot */
    int32_t fd = -1;
    uint32_t caller_fds = 0U;
    for (int32_t i = 0; i < (int32_t)MGFS_MAX_FDS; i++) {
        if (!g_fds[i].in_use) {
            if (fd < 0) {
                fd = i;
            }
        } else if (caller != NULL && g_fds[i].owner == caller) {
            caller_fds++;
        }
    }
    if (!caller_is_fs_admin(caller) && caller_fds >= MGFS_USER_FD_QUOTA) {
        return (int32_t)OS_ERR_NO_MEM;
    }
    if (fd < 0) {
        return (int32_t)OS_ERR_NO_MEM;
    }

    int32_t ino = lookup_path(&g_active_sb, g_norm_tmp1);

    if (want_read) {
        if (ino < 0) {
            return (int32_t)OS_ERR_NOT_FOUND;
        }
        if (g_active_sb.inodes[ino].type != OS_FS_TYPE_FILE) {
            return (int32_t)OS_ERR_IS_DIR;
        }
        g_open_read_count[ino]++;
        g_fds[fd].in_use     = true;
        g_fds[fd].owner      = caller;
        g_fds[fd].inode_idx  = (uint8_t)ino;
        g_fds[fd].inode_gen  = g_inode_gen[ino];
        g_fds[fd].open_flags = flags;
        g_fds[fd].offset     = 0U;
        g_fds[fd].is_writer  = false;
        return fd;
    }

    /* Write path */
    if (g_mount_state == OS_FS_STATE_READONLY) {
        return (int32_t)OS_ERR_IO;
    }
    if (g_writer.fd_idx >= 0) {
        return (int32_t)OS_ERR_RESOURCE_BUSY;
    }

    bool    is_new     = false;
    uint8_t new_parent = 0U;
    char    new_name[OS_FS_NAME_MAX];
    new_name[0] = '\0';

    if (ino >= 0) {
        if (g_active_sb.inodes[ino].type != OS_FS_TYPE_FILE) {
            return (int32_t)OS_ERR_IS_DIR;
        }
        if (g_open_read_count[ino] > 0U) {
            return (int32_t)OS_ERR_RESOURCE_BUSY;
        }
    } else {
        if ((flags & OS_FS_O_CREAT) == 0U) {
            return (int32_t)OS_ERR_NOT_FOUND;
        }
        os_status_t pst = resolve_parent_and_leaf(&g_active_sb, g_norm_tmp1, &new_parent, new_name);
        if (pst != OS_OK) {
            return (int32_t)pst;
        }
        ino = alloc_free_inode(&g_active_sb);
        if (ino < 0) {
            return (int32_t)OS_ERR_NO_SPACE;
        }
        is_new = true;
    }

    /* Reserve 2 erase tokens upfront (final data block + superblock commit) */
    if (!rate_take(caller, 2U)) {
        return (int32_t)OS_ERR_RATE_LIMIT;
    }

    reset_writer_state();
    g_writer.fd_idx          = fd;
    g_writer.inode_idx       = (uint8_t)ino;
    g_writer.is_new_inode    = is_new;
    g_writer.new_parent      = new_parent;
    g_writer.sticky_err      = OS_OK;
    g_writer.reserved_tokens = 2U;
    memcpy(g_writer.new_name, new_name, sizeof(g_writer.new_name));

    if (!is_new && (flags & OS_FS_O_APPEND) != 0U && (flags & OS_FS_O_TRUNC) == 0U) {
        /* Copy existing block chain; if last block is partial, stage it in g_data_buf for CoW */
        const mgfs_inode_t *existing = &g_active_sb.inodes[ino];
        uint32_t sz = existing->size;
        uint8_t  b  = existing->first_block;
        uint32_t rem = sz;
        while (b != MGFS_BLK_NONE && b != MGFS_BLK_EOF &&
               g_writer.prefix_count < MGFS_MAX_FILE_BLOCKS) {
            uint8_t nxt = g_active_sb.next_block[b];
            if (nxt == MGFS_BLK_EOF && rem > 0U && rem < MGFS_DATA_PAYLOAD) {
                /* Partial tail block: verify & load into CoW write buffer */
                os_status_t rst = read_and_verify_data_sector(b, (uint8_t)ino,
                                                              g_active_sb.seq, &g_data_buf);
                if (rst != OS_OK || g_data_buf.data_len != rem) {
                    rate_refund(caller, 2U);
                    reset_writer_state();
                    return (int32_t)OS_ERR_IO;
                }
                g_writer.buf_len = (uint16_t)rem;
                break;
            }
            g_writer.prefix_blocks[g_writer.prefix_count++] = b;
            rem = (rem > MGFS_DATA_PAYLOAD) ? (rem - MGFS_DATA_PAYLOAD) : 0U;
            b = nxt;
        }
        g_writer.total_size = sz;
    } else if (!is_new && (flags & OS_FS_O_TRUNC) == 0U && (flags & OS_FS_O_APPEND) == 0U) {
        /* Plain O_WRONLY without O_TRUNC or O_APPEND acts as overwrite from offset 0 */
        g_writer.total_size = 0U;
    }

    g_fds[fd].in_use     = true;
    g_fds[fd].owner      = caller;
    g_fds[fd].inode_idx  = (uint8_t)ino;
    g_fds[fd].inode_gen  = g_inode_gen[ino];
    g_fds[fd].open_flags = flags;
    g_fds[fd].offset     = g_writer.total_size;
    g_fds[fd].is_writer  = true;
    return fd;
}

int32_t OS_Fs_Read(const os_tcb_t *caller, int32_t fd, void *buf, uint32_t len) {
    if (fd < 0 || fd >= (int32_t)MGFS_MAX_FDS || buf == NULL) {
        return (int32_t)OS_ERR_PARAM;
    }
    mgfs_fd_t *f = &g_fds[fd];
    if (!f->in_use || f->owner != caller || f->is_writer) {
        return (int32_t)OS_ERR_PERM;
    }
    if (f->inode_gen != g_inode_gen[f->inode_idx]) {
        return (int32_t)OS_ERR_DESTROYED;
    }
    const mgfs_inode_t *in = &g_active_sb.inodes[f->inode_idx];
    if (in->type != OS_FS_TYPE_FILE) {
        return (int32_t)OS_ERR_IO;
    }
    if (len == 0U || f->offset >= in->size) {
        return 0;
    }
    if (len > OS_FS_MAX_RW_CHUNK) {
        len = OS_FS_MAX_RW_CHUNK;
    }
    uint32_t avail = in->size - f->offset;
    if (len > avail) {
        len = avail;
    }

    uint8_t *dst = (uint8_t *)buf;
    uint32_t copied = 0U;
    while (copied < len) {
        uint32_t pos     = f->offset + copied;
        uint32_t blk_idx = pos / MGFS_DATA_PAYLOAD;
        uint32_t blk_off = pos % MGFS_DATA_PAYLOAD;

        uint8_t sec = in->first_block;
        for (uint32_t k = 0U; k < blk_idx; k++) {
            if (sec < MGFS_DATA_FIRST || sec >= MGFS_SECTOR_COUNT) {
                return (int32_t)OS_ERR_IO;
            }
            sec = g_active_sb.next_block[sec];
        }
        os_status_t vst = read_and_verify_data_sector(sec, f->inode_idx,
                                                      g_active_sb.seq, &g_read_buf);
        if (vst != OS_OK || blk_off >= g_read_buf.data_len) {
            return (int32_t)OS_ERR_IO;
        }
        uint32_t take = (uint32_t)g_read_buf.data_len - blk_off;
        if (take > (len - copied)) {
            take = len - copied;
        }
        memcpy(&dst[copied], &g_read_buf.payload[blk_off], take);
        copied += take;
    }

    f->offset += copied;
    return (int32_t)copied;
}

int32_t OS_Fs_Write(const os_tcb_t *caller, int32_t fd, const void *buf, uint32_t len,
                    bool *out_flash_written) {
    if (fd < 0 || fd >= (int32_t)MGFS_MAX_FDS || (buf == NULL && len > 0U)) {
        return (int32_t)OS_ERR_PARAM;
    }
    mgfs_fd_t *f = &g_fds[fd];
    if (!f->in_use || f->owner != caller || !f->is_writer || g_writer.fd_idx != fd) {
        return (int32_t)OS_ERR_PERM;
    }
    if (g_writer.sticky_err != OS_OK) {
        return (int32_t)g_writer.sticky_err;
    }
    if (g_writer.final_flushed) {
        g_writer.sticky_err = OS_ERR_PARAM;
        return (int32_t)OS_ERR_PARAM;
    }
    if (len == 0U) {
        return 0;
    }
    if (len > OS_FS_MAX_RW_CHUNK) {
        len = OS_FS_MAX_RW_CHUNK;
    }
    if (g_writer.total_size + len > MGFS_MAX_FILE_SIZE) {
        g_writer.sticky_err = OS_ERR_NO_SPACE;
        return (int32_t)OS_ERR_NO_SPACE;
    }

    const uint8_t *src = (const uint8_t *)buf;
    uint32_t written = 0U;
    bool flushed_once = false;

    while (written < len) {
        uint32_t space = MGFS_DATA_PAYLOAD - (uint32_t)g_writer.buf_len;
        if (space == 0U) {
            if (flushed_once) {
                break; /* Max 1 sector flush per SVC call */
            }
            os_status_t fst = writer_flush_data_block(caller, false, out_flash_written);
            if (fst != OS_OK) {
                return (int32_t)fst;
            }
            flushed_once = true;
            space = MGFS_DATA_PAYLOAD;
        }
        uint32_t chunk = len - written;
        if (chunk > space) {
            chunk = space;
        }
        memcpy(&g_data_buf.payload[g_writer.buf_len], &src[written], chunk);
        g_writer.buf_len    = (uint16_t)(g_writer.buf_len + chunk);
        g_writer.total_size += chunk;
        written             += chunk;

        if (g_writer.buf_len == MGFS_DATA_PAYLOAD && !flushed_once && written < len) {
            os_status_t fst = writer_flush_data_block(caller, false, out_flash_written);
            if (fst != OS_OK) {
                return (int32_t)fst;
            }
            flushed_once = true;
        }
    }

    f->offset = g_writer.total_size;
    return (int32_t)written;
}

os_status_t OS_Fs_Flush(const os_tcb_t *caller, int32_t fd, bool *out_flash_written) {
    if (fd < 0 || fd >= (int32_t)MGFS_MAX_FDS) {
        return OS_ERR_PARAM;
    }
    mgfs_fd_t *f = &g_fds[fd];
    if (!f->in_use || f->owner != caller) {
        return OS_ERR_PERM;
    }
    if (!f->is_writer) {
        return OS_OK; /* No-op on read FD */
    }
    if (g_writer.fd_idx != fd) {
        return OS_ERR_PARAM;
    }
    if (g_writer.sticky_err != OS_OK) {
        return g_writer.sticky_err;
    }
    if (g_writer.final_flushed) {
        return OS_OK;
    }
    if (g_writer.buf_len > 0U) {
        os_status_t st = writer_flush_data_block(caller, true, out_flash_written);
        if (st != OS_OK) {
            return st;
        }
    }
    g_writer.final_flushed = true;
    return OS_OK;
}

os_status_t OS_Fs_Close(const os_tcb_t *caller, int32_t fd, bool *out_flash_written) {
    if (fd < 0 || fd >= (int32_t)MGFS_MAX_FDS) {
        return OS_ERR_PARAM;
    }
    mgfs_fd_t *f = &g_fds[fd];
    if (!f->in_use || f->owner != caller) {
        return OS_ERR_PERM;
    }

    if (!f->is_writer) {
        if (g_open_read_count[f->inode_idx] > 0U) {
            g_open_read_count[f->inode_idx]--;
        }
        memset(f, 0, sizeof(*f));
        return OS_OK;
    }

    /* Writer FD close: transactional commit OR clean abort on sticky_err */
    if (g_writer.sticky_err != OS_OK) {
        os_status_t err = g_writer.sticky_err;
        rate_refund(caller, g_writer.reserved_tokens);
        reset_writer_state();
        memset(f, 0, sizeof(*f));
        return err;
    }

    if (!g_writer.final_flushed && g_writer.buf_len > 0U) {
        os_status_t fst = writer_flush_data_block(caller, true, out_flash_written);
        if (fst != OS_OK) {
            rate_refund(caller, g_writer.reserved_tokens);
            reset_writer_state();
            memset(f, 0, sizeof(*f));
            return fst;
        }
        g_writer.final_flushed = true;
    }

    /* Build staging superblock from current active superblock */
    g_staging_sb = g_active_sb;

    /* Persist any sectors discovered bad during this write */
    for (uint8_t b = 0U; b < g_writer.bad_count; b++) {
        uint8_t sec = g_writer.bad_sectors[b];
        if (sec >= MGFS_DATA_FIRST && sec < MGFS_SECTOR_COUNT &&
            g_staging_sb.next_block[sec] == MGFS_BLK_FREE) {
            g_staging_sb.next_block[sec] = MGFS_BLK_BAD;
            g_staging_sb.free_block_count--;
        }
    }

    /* Free old blocks of this inode ONLY in g_staging_sb (old SB untouched until commit!) */
    uint8_t ino = g_writer.inode_idx;
    if (!g_writer.is_new_inode && g_staging_sb.inodes[ino].first_block != MGFS_BLK_NONE) {
        uint8_t b = g_staging_sb.inodes[ino].first_block;
        uint32_t hops = 0U;
        while (b != MGFS_BLK_EOF && hops < MGFS_MAX_FILE_BLOCKS) {
            uint8_t nxt = g_staging_sb.next_block[b];
            bool kept_in_prefix = false;
            for (uint8_t p = 0U; p < g_writer.prefix_count; p++) {
                if (g_writer.prefix_blocks[p] == b) {
                    kept_in_prefix = true;
                    break;
                }
            }
            if (!kept_in_prefix) {
                g_staging_sb.next_block[b] = MGFS_BLK_FREE;
                g_staging_sb.free_block_count++;
            }
            b = nxt;
            hops++;
        }
    }

    /* Link combined chain: prefix_blocks[0..prefix_count-1] + new_blocks[0..new_count-1] */
    uint8_t combined[MGFS_MAX_FILE_BLOCKS];
    uint8_t total_blks = 0U;
    for (uint8_t p = 0U; p < g_writer.prefix_count; p++) {
        combined[total_blks++] = g_writer.prefix_blocks[p];
    }
    for (uint8_t n = 0U; n < g_writer.new_count; n++) {
        uint8_t sec = g_writer.new_blocks[n];
        combined[total_blks++] = sec;
        g_staging_sb.free_block_count--;
    }

    if (total_blks == 0U) {
        g_staging_sb.inodes[ino].first_block = MGFS_BLK_NONE;
    } else {
        g_staging_sb.inodes[ino].first_block = combined[0];
        for (uint8_t k = 0U; k + 1U < total_blks; k++) {
            g_staging_sb.next_block[combined[k]] = combined[k + 1U];
        }
        g_staging_sb.next_block[combined[total_blks - 1U]] = MGFS_BLK_EOF;
        uint8_t last = combined[total_blks - 1U];
        g_staging_sb.alloc_cursor = (uint8_t)(MGFS_DATA_FIRST +
            (((uint32_t)(last - MGFS_DATA_FIRST) + 1U) % MGFS_DATA_COUNT));
    }

    if (g_writer.is_new_inode) {
        g_staging_sb.inodes[ino].type   = OS_FS_TYPE_FILE;
        g_staging_sb.inodes[ino].parent = g_writer.new_parent;
        g_staging_sb.inodes[ino].flags  = 0U;
        memcpy(g_staging_sb.inodes[ino].name, g_writer.new_name, OS_FS_NAME_MAX);
        g_staging_sb.inode_used_count++;
    }
    g_staging_sb.inodes[ino].size    = g_writer.total_size;
    g_staging_sb.inodes[ino].mtime_s = now_uptime_s();

    /* Refund unused tail token if 0 bytes were flushed */
    if (g_writer.reserved_tokens > 1U) {
        rate_refund(caller, (uint32_t)(g_writer.reserved_tokens - 1U));
    }

    os_status_t cst = commit_staging_sb(out_flash_written);
    if (cst == OS_OK && !g_writer.is_new_inode) {
        /* Invalidate any reader FD opened while this overwrite was in flight */
        g_inode_gen[ino]++;
    }
    reset_writer_state();
    memset(f, 0, sizeof(*f));
    return cst;
}

/* Explicitly abort an in-progress write FD without committing (preserves existing file intact) */
os_status_t OS_Fs_Abort(const os_tcb_t *caller, int32_t fd) {
    if (fd < 0 || fd >= (int32_t)MGFS_MAX_FDS) {
        return OS_ERR_PARAM;
    }
    mgfs_fd_t *f = &g_fds[fd];
    if (!f->in_use || f->owner != caller) {
        return OS_ERR_PERM;
    }
    if (!f->is_writer) {
        return OS_Fs_Close(caller, fd, NULL);
    }
    if (g_writer.fd_idx == fd) {
        rate_refund(caller, g_writer.reserved_tokens);
        reset_writer_state();
    }
    memset(f, 0, sizeof(*f));
    return OS_OK;
}

/* =========================================================================
 * Metadata & Directory Operations: Stat / Readdir / Mkdir / Unlink / Rmdir / Rename / Info
 * ========================================================================= */
os_status_t OS_Fs_Stat(const os_tcb_t *caller, const char *path, os_fs_stat_t *out) {
    if (out == NULL) {
        return OS_ERR_PARAM;
    }
    if (caller != NULL && (caller->caps & OS_CAP_FS_READ) == 0U) {
        return OS_ERR_PERM;
    }
    if (g_mount_state == OS_FS_STATE_CORRUPT || g_mount_state == OS_FS_STATE_UNMOUNTED) {
        return OS_ERR_CORRUPT;
    }
    if (!mgfs_normalize_path(path, g_norm_tmp1, sizeof(g_norm_tmp1))) {
        return OS_ERR_PARAM;
    }
    int32_t ino = lookup_path(&g_active_sb, g_norm_tmp1);
    if (ino < 0) {
        return OS_ERR_NOT_FOUND;
    }
    memset(out, 0, sizeof(*out));
    out->type     = g_active_sb.inodes[ino].type;
    out->size     = g_active_sb.inodes[ino].size;
    out->mtime_s  = g_active_sb.inodes[ino].mtime_s;
    out->inode_id = (uint32_t)ino;
    return OS_OK;
}

os_status_t OS_Fs_Readdir(const os_tcb_t *caller, const char *path, uint32_t index,
                          os_fs_dirent_t *out) {
    if (out == NULL) {
        return OS_ERR_PARAM;
    }
    if (caller != NULL && (caller->caps & OS_CAP_FS_READ) == 0U) {
        return OS_ERR_PERM;
    }
    if (g_mount_state == OS_FS_STATE_CORRUPT || g_mount_state == OS_FS_STATE_UNMOUNTED) {
        return OS_ERR_CORRUPT;
    }
    if (!mgfs_normalize_path(path, g_norm_tmp1, sizeof(g_norm_tmp1))) {
        return OS_ERR_PARAM;
    }
    int32_t dir_ino = lookup_path(&g_active_sb, g_norm_tmp1);
    if (dir_ino < 0) {
        return OS_ERR_NOT_FOUND;
    }
    if (g_active_sb.inodes[dir_ino].type != OS_FS_TYPE_DIR) {
        return OS_ERR_NOT_DIR;
    }

    uint32_t seen = 0U;
    for (uint32_t i = 1U; i < MGFS_MAX_INODES; i++) {
        if (g_active_sb.inodes[i].type != OS_FS_TYPE_FREE &&
            g_active_sb.inodes[i].parent == (uint8_t)dir_ino) {
            if (seen == index) {
                memset(out, 0, sizeof(*out));
                out->type    = g_active_sb.inodes[i].type;
                out->size    = g_active_sb.inodes[i].size;
                out->mtime_s = g_active_sb.inodes[i].mtime_s;
                memcpy(out->name, g_active_sb.inodes[i].name, OS_FS_NAME_MAX);
                return OS_OK;
            }
            seen++;
        }
    }
    return OS_ERR_NOT_FOUND;
}

static os_status_t check_meta_write_precond(const os_tcb_t *caller) {
    if (caller != NULL && (caller->caps & OS_CAP_FS_WRITE) == 0U) {
        return OS_ERR_PERM;
    }
    if (g_mount_state == OS_FS_STATE_CORRUPT || g_mount_state == OS_FS_STATE_UNMOUNTED) {
        return OS_ERR_CORRUPT;
    }
    if (g_mount_state == OS_FS_STATE_READONLY) {
        return OS_ERR_IO;
    }
    if (g_writer.fd_idx >= 0) {
        return OS_ERR_RESOURCE_BUSY;
    }
    return OS_OK;
}

os_status_t OS_Fs_Mkdir(const os_tcb_t *caller, const char *path, bool *out_flash_written) {
    os_status_t pre = check_meta_write_precond(caller);
    if (pre != OS_OK) {
        return pre;
    }
    if (!mgfs_normalize_path(path, g_norm_tmp1, sizeof(g_norm_tmp1))) {
        return OS_ERR_PARAM;
    }
    if (lookup_path(&g_active_sb, g_norm_tmp1) >= 0) {
        return OS_ERR_EXISTS;
    }
    uint8_t parent = 0U;
    char leaf[OS_FS_NAME_MAX];
    os_status_t pst = resolve_parent_and_leaf(&g_active_sb, g_norm_tmp1, &parent, leaf);
    if (pst != OS_OK) {
        return pst;
    }
    int32_t ino = alloc_free_inode(&g_active_sb);
    if (ino < 0) {
        return OS_ERR_NO_SPACE;
    }
    if (!rate_take(caller, 1U)) {
        return OS_ERR_RATE_LIMIT;
    }

    g_staging_sb = g_active_sb;
    g_staging_sb.inodes[ino].type        = OS_FS_TYPE_DIR;
    g_staging_sb.inodes[ino].parent      = parent;
    g_staging_sb.inodes[ino].first_block = MGFS_BLK_NONE;
    g_staging_sb.inodes[ino].flags       = 0U;
    g_staging_sb.inodes[ino].size        = 0U;
    g_staging_sb.inodes[ino].mtime_s     = now_uptime_s();
    memcpy(g_staging_sb.inodes[ino].name, leaf, OS_FS_NAME_MAX);
    g_staging_sb.inode_used_count++;

    return commit_staging_sb(out_flash_written);
}

os_status_t OS_Fs_Unlink(const os_tcb_t *caller, const char *path, bool *out_flash_written) {
    os_status_t pre = check_meta_write_precond(caller);
    if (pre != OS_OK) {
        return pre;
    }
    if (!mgfs_normalize_path(path, g_norm_tmp1, sizeof(g_norm_tmp1))) {
        return OS_ERR_PARAM;
    }
    int32_t ino = lookup_path(&g_active_sb, g_norm_tmp1);
    if (ino < 0) {
        return OS_ERR_NOT_FOUND;
    }
    if (g_active_sb.inodes[ino].type != OS_FS_TYPE_FILE) {
        return OS_ERR_IS_DIR;
    }
    if (g_open_read_count[ino] > 0U) {
        return OS_ERR_RESOURCE_BUSY;
    }
    if (!rate_take(caller, 1U)) {
        return OS_ERR_RATE_LIMIT;
    }

    g_staging_sb = g_active_sb;
    uint8_t b = g_staging_sb.inodes[ino].first_block;
    uint32_t hops = 0U;
    while (b != MGFS_BLK_NONE && b != MGFS_BLK_EOF && hops < MGFS_MAX_FILE_BLOCKS) {
        uint8_t nxt = g_staging_sb.next_block[b];
        g_staging_sb.next_block[b] = MGFS_BLK_FREE;
        g_staging_sb.free_block_count++;
        b = nxt;
        hops++;
    }
    memset(&g_staging_sb.inodes[ino], 0, sizeof(mgfs_inode_t));
    g_staging_sb.inodes[ino].first_block = MGFS_BLK_NONE;
    g_staging_sb.inode_used_count--;

    os_status_t cst = commit_staging_sb(out_flash_written);
    if (cst == OS_OK) {
        g_inode_gen[ino]++;
    }
    return cst;
}

os_status_t OS_Fs_Rmdir(const os_tcb_t *caller, const char *path, bool *out_flash_written) {
    os_status_t pre = check_meta_write_precond(caller);
    if (pre != OS_OK) {
        return pre;
    }
    if (!mgfs_normalize_path(path, g_norm_tmp1, sizeof(g_norm_tmp1))) {
        return OS_ERR_PARAM;
    }
    int32_t ino = lookup_path(&g_active_sb, g_norm_tmp1);
    if (ino < 0) {
        return OS_ERR_NOT_FOUND;
    }
    if (ino == 0) {
        return OS_ERR_PERM; /* Cannot remove root "/" */
    }
    if (g_active_sb.inodes[ino].type != OS_FS_TYPE_DIR) {
        return OS_ERR_NOT_DIR;
    }
    /* Must be empty */
    for (uint32_t i = 1U; i < MGFS_MAX_INODES; i++) {
        if (g_active_sb.inodes[i].type != OS_FS_TYPE_FREE &&
            g_active_sb.inodes[i].parent == (uint8_t)ino) {
            return OS_ERR_NOT_EMPTY;
        }
    }
    if (!rate_take(caller, 1U)) {
        return OS_ERR_RATE_LIMIT;
    }

    g_staging_sb = g_active_sb;
    memset(&g_staging_sb.inodes[ino], 0, sizeof(mgfs_inode_t));
    g_staging_sb.inodes[ino].first_block = MGFS_BLK_NONE;
    g_staging_sb.inode_used_count--;

    os_status_t cst = commit_staging_sb(out_flash_written);
    if (cst == OS_OK) {
        g_inode_gen[ino]++;
    }
    return cst;
}

os_status_t OS_Fs_Rename(const os_tcb_t *caller, const char *old_path, const char *new_path,
                         bool *out_flash_written) {
    os_status_t pre = check_meta_write_precond(caller);
    if (pre != OS_OK) {
        return pre;
    }
    if (!mgfs_normalize_path(old_path, g_norm_tmp1, sizeof(g_norm_tmp1)) ||
        !mgfs_normalize_path(new_path, g_norm_tmp2, sizeof(g_norm_tmp2))) {
        return OS_ERR_PARAM;
    }
    int32_t src_ino = lookup_path(&g_active_sb, g_norm_tmp1);
    if (src_ino < 0) {
        return OS_ERR_NOT_FOUND;
    }
    if (src_ino == 0) {
        return OS_ERR_PERM;
    }
    if (g_open_read_count[src_ino] > 0U) {
        return OS_ERR_RESOURCE_BUSY;
    }
    if (strcmp(g_norm_tmp1, g_norm_tmp2) == 0) {
        return OS_OK;
    }
    if (lookup_path(&g_active_sb, g_norm_tmp2) >= 0) {
        return OS_ERR_EXISTS;
    }

    uint8_t dst_parent = 0U;
    char dst_leaf[OS_FS_NAME_MAX];
    os_status_t pst = resolve_parent_and_leaf(&g_active_sb, g_norm_tmp2, &dst_parent, dst_leaf);
    if (pst != OS_OK) {
        return pst;
    }

    /* Ancestor cycle check for directory move (blocks mv /a /a/b) */
    if (g_active_sb.inodes[src_ino].type == OS_FS_TYPE_DIR) {
        uint8_t cur = dst_parent;
        for (uint32_t hops = 0U; hops < MGFS_MAX_INODES; hops++) {
            if (cur == (uint8_t)src_ino) {
                return OS_ERR_PARAM;
            }
            if (cur == 0U) {
                break;
            }
            cur = g_active_sb.inodes[cur].parent;
        }
    }

    if (!rate_take(caller, 1U)) {
        return OS_ERR_RATE_LIMIT;
    }

    g_staging_sb = g_active_sb;
    g_staging_sb.inodes[src_ino].parent  = dst_parent;
    g_staging_sb.inodes[src_ino].mtime_s = now_uptime_s();
    memcpy(g_staging_sb.inodes[src_ino].name, dst_leaf, OS_FS_NAME_MAX);

    return commit_staging_sb(out_flash_written);
}

os_status_t OS_Fs_GetInfo(const os_tcb_t *caller, os_fs_info_t *out) {
    if (out == NULL) {
        return OS_ERR_PARAM;
    }
    if (caller != NULL && (caller->caps & OS_CAP_FS_READ) == 0U) {
        return OS_ERR_PERM;
    }
    memset(out, 0, sizeof(*out));
    out->mount_state = g_mount_state;

    mgfs_flash_stats_t fst;
    flash_hal_get_stats(&fst);
    memcpy(out->jedec_id, fst.jedec_id, 3U);
    out->erase_ops    = fst.erase_ops;
    out->erase_us_min = (fst.erase_us_min == UINT32_MAX) ? 0U : fst.erase_us_min;
    out->erase_us_max = fst.erase_us_max;
    out->svc_us_max   = fst.svc_us_max;

    out->inodes_total = MGFS_MAX_INODES;
    if (g_mount_state == OS_FS_STATE_MOUNTED || g_mount_state == OS_FS_STATE_READONLY) {
        uint32_t bad_cnt = 0U;
        for (uint32_t s = MGFS_DATA_FIRST; s < MGFS_SECTOR_COUNT; s++) {
            if (g_active_sb.next_block[s] == MGFS_BLK_BAD) {
                bad_cnt++;
            }
        }
        uint32_t usable_blks = MGFS_DATA_COUNT - bad_cnt;
        uint32_t used_blks   = (usable_blks >= g_active_sb.free_block_count)
            ? (usable_blks - g_active_sb.free_block_count) : 0U;
        out->total_bytes         = usable_blks * MGFS_DATA_PAYLOAD;
        out->used_bytes          = used_blks * MGFS_DATA_PAYLOAD;
        out->free_bytes          = g_active_sb.free_block_count * MGFS_DATA_PAYLOAD;
        out->inodes_used         = g_active_sb.inode_used_count;
        out->bad_blocks          = bad_cnt;
        out->corrupt_data_blocks = g_corrupt_data_blocks;
        out->seq                 = g_active_sb.seq;
        out->commit_count        = g_active_sb.commit_count;
    }
    return OS_OK;
}

/* =========================================================================
 * Automatic FD Cleanup (Exit / Fault / Finish / Shell Command End)
 * ========================================================================= */
void OS_Fs_CloseTaskFds(const os_tcb_t *tcb) {
    if (tcb == NULL) {
        return;
    }
    for (int32_t i = 0; i < (int32_t)MGFS_MAX_FDS; i++) {
        if (g_fds[i].in_use && g_fds[i].owner == tcb) {
            if (g_fds[i].is_writer && g_writer.fd_idx == i) {
                /* Discard uncommitted write transaction without touching committed SB! */
                rate_refund(tcb, g_writer.reserved_tokens);
                reset_writer_state();
            } else if (!g_fds[i].is_writer) {
                if (g_open_read_count[g_fds[i].inode_idx] > 0U) {
                    g_open_read_count[g_fds[i].inode_idx]--;
                }
            }
            memset(&g_fds[i], 0, sizeof(g_fds[i]));
        }
    }
}

#ifdef MAGENTA_HOST_TEST
void OS_Fs_HostResetRateLimiter(void) {
    g_rate_tokens    = MGFS_RATE_BUCKET_CAP;
    g_rate_last_tick = OS_Time_GetTicks();
}

bool OS_Fs_HostValidateActiveSb(void) {
    return mgfs_validate_superblock(&g_active_sb);
}

uint8_t OS_Fs_HostGetMountState(void) {
    return g_mount_state;
}
#endif
