#include "os_shell.h"
#include "magenta.h"
#ifndef MAGENTA_HOST_TEST
#include "hardware/regs/addressmap.h"
#endif

/* Pure stateless string helpers in Flash (avoid pulling any RAM-resident libc helpers) */
static bool sh_streq(const char *a, const char *b) {
    while (*a != '\0' && *b != '\0') {
        if (*a != *b) return false;
        a++;
        b++;
    }
    return (*a == '\0' && *b == '\0');
}

static bool sh_startswith(const char *s, const char *prefix) {
    while (*prefix != '\0') {
        if (*s != *prefix) return false;
        s++;
        prefix++;
    }
    return true;
}

static const char *state_name(uint8_t st) {
    switch (st) {
        case OS_TASK_STATE_READY:      return "READY";
        case OS_TASK_STATE_RUNNING:    return "RUN";
        case OS_TASK_STATE_BLOCKED:    return "BLOCK";
        case OS_TASK_STATE_SLEEPING:   return "SLEEP";
        case OS_TASK_STATE_TERMINATED: return "EXIT";
        default:                       return "?";
    }
}

static const char *fault_name(uint32_t ft) {
    switch (ft) {
        case OS_FAULT_HARDFAULT:     return "HardFault";
        case OS_FAULT_MEMMANAGE:     return "MemManage";
        case OS_FAULT_BUSFAULT:      return "BusFault";
        case OS_FAULT_USAGEFAULT:    return "UsageFault";
        case OS_FAULT_STACK_CORRUPT: return "StackCorrupt";
        case OS_FAULT_DEBUGMON:      return "DebugMon";
        case OS_FAULT_SECUREFAULT:   return "SecureFault";
        default:                     return "None";
    }
}

static const char *ipc_type_name(uint8_t t) {
    switch (t) {
        case OS_OBJ_SEM:   return "SEM";
        case OS_OBJ_MUTEX: return "MUTEX";
        case OS_OBJ_QUEUE: return "QUEUE";
        case OS_OBJ_EVENT: return "EVENT";
        default:           return "?";
    }
}

static const char *net_state_name(uint8_t st) {
    switch (st) {
        case OS_NET_DISABLED:     return "DISABLED";
        case OS_NET_UNCONFIGURED: return "UNCONFIGURED";
        case OS_NET_INIT:         return "INIT";
        case OS_NET_CONNECTING:   return "CONNECTING";
        case OS_NET_UP:           return "UP";
        case OS_NET_ERROR:        return "ERROR";
        default:                  return "?";
    }
}

static void cmd_help(void) {
    OS_SafePrintf("MagentaRTOS Shell (User Mode / ARMv8-M)\r\n");
    OS_SafePrintf("  help     - Show this help\r\n");
    OS_SafePrintf("  ps       - List tasks, priority, CPU(us), stack HWM\r\n");
    OS_SafePrintf("  caps     - List per-task capabilities, IPC quotas, MPU regions & faults\r\n");
    OS_SafePrintf("  ipc      - List active kernel IPC objects (sem/mutex/queue/event)\r\n");
    OS_SafePrintf("  net      - Show Wi-Fi CYW43, IPv4, IRQ FromISR & SSH status\r\n");
    OS_SafePrintf("  uptime   - Show 64-bit tick uptime & HW timer drift\r\n");
    OS_SafePrintf("  mem      - Show Flash/SRAM usage & console stats\r\n");
    OS_SafePrintf("  faults   - Show live contained Fault Ring & pre-reboot fault record\r\n");
    OS_SafePrintf("  reboot   - Reboot Pico 2 (requires OS_CAP_REBOOT)\r\n");
    OS_SafePrintf("  exit     - Close active SSH session (no-op on USB)\r\n");
    OS_SafePrintf("  villain <timer|resets|gpio|stkof|stkedge|spbad|bkpt|syscall|ipc_sp>\r\n");
}

/* Distinct internal sentinel for `exit` command (never collides with non-zero error codes) */
#define SH_RC_EXIT (-1000)

/* Stateless Base64 (no '=' padding) for 32-byte OpenSSH SHA256:<b64> fingerprint */
static void sh_format_sha256_b64(const uint8_t hash[32], char out[44]) {
    static const char b64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t o = 0U;
    for (size_t i = 0U; i < 32U; i += 3U) {
        uint32_t v = ((uint32_t)hash[i]) << 16;
        if (i + 1U < 32U) v |= ((uint32_t)hash[i + 1U]) << 8;
        if (i + 2U < 32U) v |= ((uint32_t)hash[i + 2U]);
        out[o++] = b64[(v >> 18) & 0x3FU];
        out[o++] = b64[(v >> 12) & 0x3FU];
        if (i + 1U < 32U) out[o++] = b64[(v >> 6) & 0x3FU];
        if (i + 2U < 32U) out[o++] = b64[v & 0x3FU];
    }
    out[o] = '\0';
}

static const char *selftest_name(uint8_t st) {
    switch (st) {
        case OS_SELFTEST_PASS: return "PASS";
        case OS_SELFTEST_FAIL: return "FAIL";
        default:               return "PENDING";
    }
}

#if defined(MAGENTA_NET_ENABLED) || defined(MAGENTA_HOST_TEST)
static const char *kex_alg_name(uint8_t kex_alg) {
    switch (kex_alg) {
        case OS_SSH_KEX_PQ_MLKEM768_X25519: return "mlkem768x25519-sha256";
        case OS_SSH_KEX_CLASSIC_X25519:     return "curve25519-sha256";
        default:                            return "none";
    }
}
#endif

static void cmd_net(void) {
    os_net_info_t ni;
    if (OS_GetNetInfo(&ni) != OS_OK) {
        OS_SafePrintf("net: syscall error\r\n");
        return;
    }
    OS_SafePrintf("Network : %s (SSID=%s)\r\n",
                  net_state_name(ni.state),
                  ni.ssid[0] ? ni.ssid : "<none>");
    if (ni.state == OS_NET_DISABLED) {
        OS_SafePrintf("  (Build with -DTEST=L3 for CYW43439 Wi-Fi + lwIP + SSHv2)\r\n");
        return;
    }
    char fp_b64[44];
    sh_format_sha256_b64(ni.hostkey_fp, fp_b64);
    OS_SafePrintf("  MAC      : %02X:%02X:%02X:%02X:%02X:%02X\r\n",
                  (unsigned)ni.mac[0], (unsigned)ni.mac[1], (unsigned)ni.mac[2],
                  (unsigned)ni.mac[3], (unsigned)ni.mac[4], (unsigned)ni.mac[5]);
    OS_SafePrintf("  IPv4     : %u.%u.%u.%u / %u.%u.%u.%u gw %u.%u.%u.%u\r\n",
                  (unsigned)(ni.ip_addr & 0xFFU), (unsigned)((ni.ip_addr >> 8) & 0xFFU),
                  (unsigned)((ni.ip_addr >> 16) & 0xFFU), (unsigned)((ni.ip_addr >> 24) & 0xFFU),
                  (unsigned)(ni.netmask & 0xFFU), (unsigned)((ni.netmask >> 8) & 0xFFU),
                  (unsigned)((ni.netmask >> 16) & 0xFFU), (unsigned)((ni.netmask >> 24) & 0xFFU),
                  (unsigned)(ni.gateway & 0xFFU), (unsigned)((ni.gateway >> 8) & 0xFFU),
                  (unsigned)((ni.gateway >> 16) & 0xFFU), (unsigned)((ni.gateway >> 24) & 0xFFU));
    OS_SafePrintf("  HostKey  : SHA256:%s (%s)\r\n",
                  fp_b64,
                  ni.hostkey_ephemeral ? "EPHEMERAL" : "PERSISTENT");
    OS_SafePrintf("  CYW43 IRQ: FromISR ok=%lu err=%lu\r\n",
                  (unsigned long)ni.irq_from_isr_ok, (unsigned long)ni.irq_from_isr_err);
    OS_SafePrintf("  SelfTest : crypto_hw=%s loopback_ssh=%s\r\n",
                  selftest_name(ni.crypto_selftest_ok),
                  selftest_name(ni.loopback_selftest_ok));
    OS_SafePrintf("  SSH      : active=%u sessions=%lu auth_ok=%lu auth_fail=%lu tx_drop=%lu\r\n",
                  (unsigned)ni.ssh_active,
                  (unsigned long)ni.ssh_sessions,
                  (unsigned long)ni.ssh_auth_ok,
                  (unsigned long)ni.ssh_auth_fail,
                  (unsigned long)ni.ssh_tx_dropped);
#if defined(MAGENTA_NET_ENABLED) || defined(MAGENTA_HOST_TEST)
    OS_SafePrintf("  KEX      : last=%s (pq=%lu classic=%lu)\r\n",
                  kex_alg_name(ni.ssh_last_kex),
                  (unsigned long)ni.ssh_kex_pq,
                  (unsigned long)ni.ssh_kex_classic);
#endif
}

static void cmd_ipc(void) {
    os_ipc_info_t info;
    uint32_t count = 0U;

    OS_SafePrintf("HANDLE     TYPE  NAME            DETAIL               WAIT\r\n");
    OS_SafePrintf("---------- ----- --------------- -------------------- ----\r\n");

    for (uint32_t i = 0U; i < 64U; i++) {
        if (OS_GetIpcInfo(i, &info) != OS_OK) {
            break;
        }
        count++;
        const char *nm = (info.name[0] != '\0') ? info.name : "<anon>";
        if (info.type == OS_OBJ_SEM) {
            OS_SafePrintf("0x%08lX %-5s %-15s cnt=%lu/%-11lu %4lu\r\n",
                          (unsigned long)info.handle, ipc_type_name(info.type), nm,
                          (unsigned long)info.val1, (unsigned long)info.val2,
                          (unsigned long)info.waiters);
        } else if (info.type == OS_OBJ_MUTEX) {
            if (info.val1 == 0U) {
                OS_SafePrintf("0x%08lX %-5s %-15s unlocked             %4lu\r\n",
                              (unsigned long)info.handle, ipc_type_name(info.type), nm,
                              (unsigned long)info.waiters);
            } else {
                OS_SafePrintf("0x%08lX %-5s %-15s lk=%lu own=%lu(p%lu)   %4lu\r\n",
                              (unsigned long)info.handle, ipc_type_name(info.type), nm,
                              (unsigned long)info.val1, (unsigned long)info.owner_id,
                              (unsigned long)info.val2, (unsigned long)info.waiters);
            }
        } else if (info.type == OS_OBJ_QUEUE) {
            OS_SafePrintf("0x%08lX %-5s %-15s used=%lu/%-10lu %4lu\r\n",
                          (unsigned long)info.handle, ipc_type_name(info.type), nm,
                          (unsigned long)info.val1, (unsigned long)info.val2,
                          (unsigned long)info.waiters);
        } else if (info.type == OS_OBJ_EVENT) {
            OS_SafePrintf("0x%08lX %-5s %-15s bits=0x%08lX      %4lu\r\n",
                          (unsigned long)info.handle, ipc_type_name(info.type), nm,
                          (unsigned long)info.val1, (unsigned long)info.waiters);
        }
    }

    if (count == 0U) {
        OS_SafePrintf("(no active IPC objects)\r\n");
    }
}

static void cmd_ps(void) {
    os_task_info_t info;
    uint64_t total_cpu_us = 0ULL;

    /* Pass 1: sum CPU time across tasks (no 64-bit div here) */
    for (uint32_t i = 0U; i < 32U; i++) {
        if (OS_GetTaskInfo(i, &info) != OS_OK) {
            break;
        }
        total_cpu_us += info.cpu_time_us;
    }

    /* Scale denominator down to 32-bit for percentage via os_u64_divmod */
    uint32_t scale_shift = 0U;
    uint64_t denom64 = total_cpu_us;
    while (denom64 > 0x00FFFFFFULL) {
        denom64 >>= 1;
        scale_shift++;
    }
    uint32_t denom32 = (uint32_t)denom64;

    OS_SafePrintf("ID NAME         STATE PRIO/B FLG    CPU_US  CPU%%   STACK(HWM/SZ)\r\n");
    OS_SafePrintf("-- ------------ ----- ------ --- --------- ----- ---------------\r\n");

    for (uint32_t i = 0U; i < 32U; i++) {
        if (OS_GetTaskInfo(i, &info) != OS_OK) {
            break;
        }
        uint32_t pct10 = 0U; /* tenths of percent */
        if (denom32 > 0U) {
            uint64_t num = (info.cpu_time_us >> scale_shift) * 1000ULL;
            pct10 = (uint32_t)os_u64_divmod(num, denom32, NULL);
        }
        uint32_t pct_int = pct10 / 10U;
        uint32_t pct_dec = pct10 % 10U;

        char flg[4];
        flg[0] = (info.flags & OS_TASK_FLAG_PRIVILEGED) ? 'P' : 'U';
        flg[1] = (info.flags & OS_TASK_FLAG_SYS_ADMIN)  ? 'A' : '-';
        flg[2] = (info.flags & OS_TASK_FLAG_STATIC)     ? 'S' : '-';
        flg[3] = '\0';

        OS_SafePrintf("%2lu %-12s %-5s %2u/%-2u  %s %9llu %3lu.%1lu %5lu / %-5lu\r\n",
                      (unsigned long)info.task_id,
                      info.name,
                      state_name(info.state),
                      (unsigned)info.priority,
                      (unsigned)info.base_priority,
                      flg,
                      (unsigned long long)info.cpu_time_us,
                      (unsigned long)pct_int,
                      (unsigned long)pct_dec,
                      (unsigned long)info.stack_hwm_bytes,
                      (unsigned long)info.stack_size_bytes);
    }
}

static void cmd_uptime(void) {
    os_tick_t ticks = OS_GetTicks();
    os_mem_info_t mem;
    if (OS_GetMemInfo(&mem) != OS_OK) {
        OS_SafePrintf("uptime: syscall error\r\n");
        return;
    }

    uint32_t ms = 0U, sec = 0U, min = 0U;
    uint64_t total_sec = os_u64_divmod(ticks, 1000U, &ms);
    uint64_t total_min = os_u64_divmod(total_sec, 60U, &sec);
    uint64_t hrs       = os_u64_divmod(total_min, 60U, &min);

    uint64_t hw_ms = os_u64_divmod(mem.hw_time_us, 1000U, NULL);
    int32_t drift = (int32_t)((int64_t)ticks - (int64_t)hw_ms);

    OS_SafePrintf("Uptime: %llu:%02lu:%02lu.%03lu (ticks=%llu, hw_ms=%llu, drift=%d ms)\r\n",
                  (unsigned long long)hrs,
                  (unsigned long)min,
                  (unsigned long)sec,
                  (unsigned long)ms,
                  (unsigned long long)ticks,
                  (unsigned long long)hw_ms,
                  (int)drift);
}

static void cmd_mem(void) {
    os_mem_info_t mem;
    if (OS_GetMemInfo(&mem) != OS_OK) {
        OS_SafePrintf("mem: syscall error\r\n");
        return;
    }
    OS_SafePrintf("Flash binary : %lu bytes\r\n", (unsigned long)mem.flash_used_bytes);
    OS_SafePrintf("SRAM total   : %lu bytes (520 KB)\r\n", (unsigned long)mem.sram_total_bytes);
    OS_SafePrintf("SRAM static  : %lu bytes\r\n", (unsigned long)mem.sram_static_used_bytes);
    OS_SafePrintf("Kernel MSP   : %lu bytes\r\n", (unsigned long)mem.kernel_stack_bytes);
    OS_SafePrintf("Task stacks  : %lu bytes\r\n", (unsigned long)mem.tasks_stack_total_bytes);
    OS_SafePrintf("TX dropped   : %lu bytes\r\n", (unsigned long)mem.console_tx_dropped);
}

static void cmd_caps(void) {
    os_task_caps_info_t ci;
    OS_SafePrintf("ID NAME         FLG  CAPS       GPIO_MSK   IPC   MPU FLT RST\r\n");
    OS_SafePrintf("-- ------------ ---- ---------- ---------- ----- --- --- ---\r\n");

    for (uint32_t i = 0U; i < 32U; i++) {
        os_status_t st = OS_GetTaskCaps(i, &ci);
        if (st == OS_ERR_PERM) {
            OS_SafePrintf("caps: permission denied (requires OS_CAP_FAULT_VIEW)\r\n");
            return;
        }
        if (st != OS_OK) {
            break;
        }
        char flg[5];
        flg[0] = (ci.flags & OS_TASK_FLAG_PRIVILEGED)  ? 'P' : 'U';
        flg[1] = (ci.flags & OS_TASK_FLAG_SYS_ADMIN)   ? 'A' : '-';
        flg[2] = (ci.flags & OS_TASK_FLAG_RESTARTABLE) ? 'R' : '-';
        flg[3] = (ci.flags & OS_TASK_FLAG_FPU_ACTIVE)  ? 'F' : '-';
        flg[4] = '\0';

        if (ci.ipc_quota == OS_IPC_QUOTA_UNLIMITED) {
            OS_SafePrintf("%2lu %-12s %s 0x%08lX 0x%08lX %2u/*   %u  %3u %u/%u\r\n",
                          (unsigned long)ci.task_id, ci.name, flg,
                          (unsigned long)ci.caps, (unsigned long)ci.allowed_gpio_mask,
                          (unsigned)ci.ipc_owned_count, (unsigned)ci.mpu_region_count,
                          (unsigned)ci.fault_total, (unsigned)ci.crash_burst_count,
                          (unsigned)ci.max_restarts);
        } else {
            OS_SafePrintf("%2lu %-12s %s 0x%08lX 0x%08lX %2u/%-2u  %u  %3u %u/%u\r\n",
                          (unsigned long)ci.task_id, ci.name, flg,
                          (unsigned long)ci.caps, (unsigned long)ci.allowed_gpio_mask,
                          (unsigned)ci.ipc_owned_count, (unsigned)ci.ipc_quota,
                          (unsigned)ci.mpu_region_count, (unsigned)ci.fault_total,
                          (unsigned)ci.crash_burst_count, (unsigned)ci.max_restarts);
        }
    }
}

static void cmd_faults(void) {
    os_fault_record_t rec;
    uint32_t live_cnt = 0U;

    for (uint32_t i = 0U; i < OS_FAULT_RING_SIZE; i++) {
        os_status_t st = OS_GetFaultRing(i, &rec);
        if (st == OS_ERR_PERM) {
            OS_SafePrintf("faults: permission denied (requires OS_CAP_FAULT_VIEW)\r\n");
            return;
        }
        if (st != OS_OK) {
            break;
        }
        if (live_cnt == 0U) {
            OS_SafePrintf("Live Contained Fault Ring (newest first):\r\n");
        }
        live_cnt++;
        OS_SafePrintf("  [#%lu] %-12s Task=%-12s(id=%lu) CFSR=0x%08lX PC=0x%08lX %s (%lu us)\r\n",
                      (unsigned long)i,
                      fault_name(rec.fault_type),
                      rec.task_name[0] ? rec.task_name : "?",
                      (unsigned long)rec.task_id,
                      (unsigned long)rec.cfsr,
                      (unsigned long)rec.pc,
                      rec.restarted ? "RESTARTED" : "QUARANTINED",
                      (unsigned long)rec.contain_us);
    }

    os_status_t st = OS_GetLastFault(&rec);
    if (st == OS_OK) {
        OS_SafePrintf("Pre-Reboot Fatal Fault: %s | Task: %s (id=%lu)\r\n",
                      fault_name(rec.fault_type),
                      rec.task_name[0] ? rec.task_name : "?",
                      (unsigned long)rec.task_id);
        OS_SafePrintf("  CFSR=0x%08lX HFSR=0x%08lX MMFAR=0x%08lX BFAR=0x%08lX\r\n",
                      (unsigned long)rec.cfsr,
                      (unsigned long)rec.hfsr,
                      (unsigned long)rec.mmfar,
                      (unsigned long)rec.bfar);
        OS_SafePrintf("  EXC_RET=0x%08lX FRAME=0x%08lX valid=%u PC=0x%08lX LR=0x%08lX\r\n",
                      (unsigned long)rec.exc_return,
                      (unsigned long)rec.frame_ptr,
                      (unsigned)rec.frame_valid,
                      (unsigned long)rec.pc,
                      (unsigned long)rec.lr);
    } else if (live_cnt == 0U) {
        OS_SafePrintf("No fault recorded since power-on.\r\n");
    }
}

#ifndef MAGENTA_HOST_TEST
/* Isolated negative test helper for CP0 GPIO coprocessor bypass (expected UsageFault NOCP) */
__attribute__((noinline)) static void villain_trigger_cp0_fault(void) {
    __asm volatile (
        "movs r0, #15\n\t"
        "movs r1, #1\n\t"
        "mcrr p0, #4, r0, r1, c0\n\t"
        ::: "r0", "r1", "memory"
    );
}

/*
 * Worst-case FPU stack-edge test:
 *   1. Activates FPU (CONTROL.FPCA = 1) and loads known patterns into R4-R11 and S16-S31.
 *   2. Temporarily moves SP to self_stack_base + OS_CTX_SW_FRAME_MAX(104) + 104 (exact room
 *      for 104B HW FPU frame down to PSPLIM, plus 104B SW FPU frame down to stack_base!).
 *   3. Executes svc #0 (OS_Yield) -> triggers PendSV context save at exact stack_base edge.
 *   4. Restores original SP and verifies all R4-R11 and S16-S31 patterns survived intact.
 */
__attribute__((noinline)) static uint32_t villain_run_stkedge_fpu(uintptr_t edge_sp) {
    uint32_t ok = 0U;
    __asm volatile (
        /* Save callee-saved core + FPU regs on real stack */
        "push   {r4-r11, lr}\n\t"
        "vpush  {s16-s31}\n\t"
        /* Save current SP in r12 (preserved across nothing, so stash on edge_sp? No, save in r3?
         * Better: store original SP at [edge_sp] right above the HW frame!
         * We pass edge_sp = stack_base + 216 (8-byte aligned), store orig SP at [edge_sp - 8],
         * then set SP = edge_sp - 8 = stack_base + 208 (exact 104 + 104)! */
        "mov    r2, %[esp]\n\t"
        "mov    r3, sp\n\t"
        "str    r3, [r2, #0]\n\t"
        "mov    sp, r2\n\t"

        /* Load deterministic distinct patterns into R4-R11 and S16-S31 (activates FPU) */
        "ldr    r4,  =0x44444444\n\t"
        "ldr    r5,  =0x55555555\n\t"
        "ldr    r6,  =0x66666666\n\t"
        "ldr    r7,  =0x77777777\n\t"
        "ldr    r8,  =0x88888888\n\t"
        "ldr    r9,  =0x99999999\n\t"
        "ldr    r10, =0xAAAAAAAA\n\t"
        "ldr    r11, =0xBBBBBBBB\n\t"
        "vmov   s16, r4\n\t"  "vmov   s17, r5\n\t"  "vmov   s18, r6\n\t"  "vmov   s19, r7\n\t"
        "vmov   s20, r8\n\t"  "vmov   s21, r9\n\t"  "vmov   s22, r10\n\t" "vmov   s23, r11\n\t"
        "vmov   s24, r4\n\t"  "vmov   s25, r5\n\t"  "vmov   s26, r6\n\t"  "vmov   s27, r7\n\t"
        "vmov   s28, r8\n\t"  "vmov   s29, r9\n\t"  "vmov   s30, r10\n\t" "vmov   s31, r11\n\t"

        /* Trigger SVC #0 (Yield -> PendSV saves 104B HW + 104B SW right down to stack_base!) */
        "svc    #0\n\t"

        /* Verify ALL R4-R11 and S16-S31 survived round-trip context switch */
        "movs   r0, #1\n\t"
        "ldr    r1, =0x44444444\n\t" "cmp r4, r1\n\t"  "it ne\n\t" "movne r0, #0\n\t"
        "ldr    r1, =0x55555555\n\t" "cmp r5, r1\n\t"  "it ne\n\t" "movne r0, #0\n\t"
        "ldr    r1, =0x66666666\n\t" "cmp r6, r1\n\t"  "it ne\n\t" "movne r0, #0\n\t"
        "ldr    r1, =0x77777777\n\t" "cmp r7, r1\n\t"  "it ne\n\t" "movne r0, #0\n\t"
        "ldr    r1, =0x88888888\n\t" "cmp r8, r1\n\t"  "it ne\n\t" "movne r0, #0\n\t"
        "ldr    r1, =0x99999999\n\t" "cmp r9, r1\n\t"  "it ne\n\t" "movne r0, #0\n\t"
        "ldr    r1, =0xAAAAAAAA\n\t" "cmp r10, r1\n\t" "it ne\n\t" "movne r0, #0\n\t"
        "ldr    r1, =0xBBBBBBBB\n\t" "cmp r11, r1\n\t" "it ne\n\t" "movne r0, #0\n\t"
        "vmov   r2, s16\n\t" "cmp r2, r4\n\t"  "it ne\n\t" "movne r0, #0\n\t"
        "vmov   r2, s17\n\t" "cmp r2, r5\n\t"  "it ne\n\t" "movne r0, #0\n\t"
        "vmov   r2, s18\n\t" "cmp r2, r6\n\t"  "it ne\n\t" "movne r0, #0\n\t"
        "vmov   r2, s19\n\t" "cmp r2, r7\n\t"  "it ne\n\t" "movne r0, #0\n\t"
        "vmov   r2, s20\n\t" "cmp r2, r8\n\t"  "it ne\n\t" "movne r0, #0\n\t"
        "vmov   r2, s21\n\t" "cmp r2, r9\n\t"  "it ne\n\t" "movne r0, #0\n\t"
        "vmov   r2, s22\n\t" "cmp r2, r10\n\t" "it ne\n\t" "movne r0, #0\n\t"
        "vmov   r2, s23\n\t" "cmp r2, r11\n\t" "it ne\n\t" "movne r0, #0\n\t"
        "vmov   r2, s24\n\t" "cmp r2, r4\n\t"  "it ne\n\t" "movne r0, #0\n\t"
        "vmov   r2, s25\n\t" "cmp r2, r5\n\t"  "it ne\n\t" "movne r0, #0\n\t"
        "vmov   r2, s26\n\t" "cmp r2, r6\n\t"  "it ne\n\t" "movne r0, #0\n\t"
        "vmov   r2, s27\n\t" "cmp r2, r7\n\t"  "it ne\n\t" "movne r0, #0\n\t"
        "vmov   r2, s28\n\t" "cmp r2, r8\n\t"  "it ne\n\t" "movne r0, #0\n\t"
        "vmov   r2, s29\n\t" "cmp r2, r9\n\t"  "it ne\n\t" "movne r0, #0\n\t"
        "vmov   r2, s30\n\t" "cmp r2, r10\n\t" "it ne\n\t" "movne r0, #0\n\t"
        "vmov   r2, s31\n\t" "cmp r2, r11\n\t" "it ne\n\t" "movne r0, #0\n\t"

        /* Restore original SP and saved registers */
        "ldr    r3, [sp, #0]\n\t"
        "mov    sp, r3\n\t"
        "vpop   {s16-s31}\n\t"
        "pop    {r4-r11, lr}\n\t"
        "mov    %[res], r0\n\t"
        : [res] "=r" (ok)
        : [esp] "r" (edge_sp)
        : "r0", "r1", "r2", "r3", "memory", "cc"
    );
    return ok;
}

static void cmd_villain(const char *arg, uintptr_t self_stack_base) {
    if (sh_streq(arg, "timer")) {
        OS_SafePrintf("[VILLAIN] Reading forbidden TIMER0_BASE (0x400B0000)...\r\n");
        OS_Delay(30U);
        volatile uint32_t *p = (volatile uint32_t *)TIMER0_BASE;
        uint32_t v = *p;
        OS_SafePrintf("[FAIL] MPU did NOT block TIMER0! val=0x%08lX\r\n", (unsigned long)v);
    } else if (sh_streq(arg, "resets")) {
        OS_SafePrintf("[VILLAIN] Reading forbidden RESETS_BASE (0x40020000)...\r\n");
        OS_Delay(30U);
        volatile uint32_t *p = (volatile uint32_t *)RESETS_BASE;
        uint32_t v = *p;
        OS_SafePrintf("[FAIL] MPU did NOT block RESETS! val=0x%08lX\r\n", (unsigned long)v);
    } else if (sh_streq(arg, "gpio")) {
        OS_SafePrintf("[VILLAIN] Attempting CP0 GPIO coprocessor bypass (MCRR p0)...\r\n");
        OS_Delay(30U);
        villain_trigger_cp0_fault();
        OS_SafePrintf("[FAIL] CPACR did NOT block CP0!\r\n");
    } else if (sh_streq(arg, "stkof")) {
        OS_SafePrintf("[VILLAIN] Forcing SP below PSPLIM (expect UsageFault STKOF)...\r\n");
        OS_Delay(30U);
        __asm volatile (
            "sub sp, sp, #4096\n\t"
            "push {r0}\n\t"
            ::: "memory"
        );
        OS_SafePrintf("[FAIL] PSPLIM did NOT trigger STKOF!\r\n");
    } else if (sh_streq(arg, "stkedge")) {
        if (self_stack_base == 0U) {
            OS_SafePrintf("[VILLAIN] stkedge unavailable (no stack_base)\r\n");
            return;
        }
        /* Exact worst-case FPU edge: stack_base + 104(SW) + 104(HW) = stack_base + 208 (8-byte aligned) */
        uintptr_t edge_sp = self_stack_base + (uintptr_t)OS_CTX_SW_FRAME_MAX + 104U;
        OS_SafePrintf("[VILLAIN] Running FPU stkedge at SP=0x%08lX (base+208)...\r\n",
                      (unsigned long)edge_sp);
        uint32_t ok = villain_run_stkedge_fpu(edge_sp);
        OS_SafePrintf("[VILLAIN] stkedge result: %s\r\n",
                      ok ? "PASS (all R4-R11 & S16-S31 preserved)" : "FAIL (register mismatch!)");
    } else if (sh_streq(arg, "spbad")) {
        OS_SafePrintf("[VILLAIN] Setting SP=0x30000000 (unmapped) + SVC (expect User Fault Containment)...\r\n");
        OS_Delay(30U);
        __asm volatile (
            "ldr r0, =0x30000000\n\t"
            "mov sp, r0\n\t"
            "svc #0\n\t"
            ::: "r0", "memory"
        );
    } else if (sh_streq(arg, "bkpt")) {
        OS_SafePrintf("[VILLAIN] Executing BKPT #0 (expect DebugMonitor User Fault Containment)...\r\n");
        OS_Delay(30U);
        __asm volatile ("bkpt #0" ::: "memory");
        OS_SafePrintf("[FAIL] BKPT did NOT trigger DebugMonitor!\r\n");
    } else if (sh_streq(arg, "syscall")) {
        int32_t r1 = OS_ConsoleWrite(NULL, 16U, 0U);
        int32_t r2 = OS_ConsoleWrite((const char *)0xFFFFFFF0UL, 32U, 0U);
        int32_t r3 = OS_ConsoleWrite((const char *)SRAM_BASE, 16U, 0U);
        os_status_t r4 = OS_GetTaskInfo(0U, (os_task_info_t *)SRAM_BASE);
        /* Unaligned stack pointer for OS_DelayUntil (valid inside stack, must NOT fault!) */
        uint8_t raw[16];
        for (size_t i = 0U; i < sizeof(raw); i++) raw[i] = 0U;
        os_status_t r5 = OS_DelayUntil((os_tick_t *)(void *)(&raw[1]), 1U);
        os_status_t r6 = OS_GpioSet(23U, 1U); /* CYW43 REG_ON pin must be denied! */

        bool all_ok = (r1 == OS_ERR_PARAM) &&
                      (r2 == OS_ERR_PARAM) &&
                      (r3 == OS_ERR_PARAM) &&
                      (r4 == OS_ERR_PARAM) &&
                      (r5 == OS_OK || r5 == OS_ERR_OVERRUN) &&
                      (r6 == OS_ERR_PERM);
        OS_SafePrintf("[VILLAIN] syscall checks: %s (null=%ld ovf=%ld kram=%ld out=%d unalign=%d gpio23=%d)\r\n",
                      all_ok ? "PASS" : "FAIL",
                      (long)r1, (long)r2, (long)r3, (int)r4, (int)r5, (int)r6);
    } else if (sh_streq(arg, "ipc_sp")) {
        /* Negative test: pass stack pointers strictly BELOW current SP to blocking IPC syscalls.
         * Must be rejected by OS_Syscall_ValidateBlockingOut with OS_ERR_PARAM (no EXC_RETURN corruption). */
        os_handle_t q  = OS_QueueCreate(NULL, sizeof(uint32_t), 2U);
        os_handle_t ev = OS_EventCreate(NULL);
        uintptr_t cur_sp = 0U;
        __asm volatile ("mov %0, sp" : "=r" (cur_sp));
        os_status_t r_q  = OS_QueueRecv(q, (void *)(cur_sp - 48U), OS_NO_WAIT);
        os_status_t r_ev = OS_EventWaitRaw((os_event_wait_req_t *)(cur_sp - 64U));
        os_status_t dq   = OS_QueueDestroy(q);
        os_status_t dev  = OS_EventDestroy(ev);
        bool ok = (q > 0) && (ev > 0) &&
                  (r_q == OS_ERR_PARAM) && (r_ev == OS_ERR_PARAM) &&
                  (dq == OS_OK) && (dev == OS_OK);
        OS_SafePrintf("[VILLAIN] ipc_sp checks: %s (q_recv=%d ev_wait=%d)\r\n",
                      ok ? "PASS" : "FAIL", (int)r_q, (int)r_ev);
    } else {
        OS_SafePrintf("Usage: villain <timer|resets|gpio|stkof|stkedge|spbad|bkpt|syscall|ipc_sp>\r\n");
    }
}
#else
static void cmd_villain(const char *arg, uintptr_t self_stack_base) {
    (void)arg;
    (void)self_stack_base;
    OS_SafePrintf("[VILLAIN] unavailable on host build\r\n");
}
#endif

static int32_t shell_execute(const char *line, uintptr_t self_stack_base) {
    if (line[0] == '\0') {
        return 0;
    } else if (sh_streq(line, "help")) {
        cmd_help();
        return 0;
    } else if (sh_streq(line, "ps")) {
        cmd_ps();
        return 0;
    } else if (sh_streq(line, "caps")) {
        cmd_caps();
        return 0;
    } else if (sh_streq(line, "ipc")) {
        cmd_ipc();
        return 0;
    } else if (sh_streq(line, "net")) {
        cmd_net();
        return 0;
    } else if (sh_streq(line, "uptime")) {
        cmd_uptime();
        return 0;
    } else if (sh_streq(line, "mem")) {
        cmd_mem();
        return 0;
    } else if (sh_streq(line, "faults")) {
        cmd_faults();
        return 0;
    } else if (sh_streq(line, "exit")) {
        return SH_RC_EXIT; /* Distinct sentinel: request session close on SSH channel */
    } else if (sh_streq(line, "reboot")) {
        OS_SafePrintf("Rebooting MagentaRTOS...\r\n");
        OS_Delay(30U);
        os_status_t st = OS_Reboot();
        OS_SafePrintf("Reboot denied (err=%d)\r\n", (int)st);
        return (st == OS_OK) ? 0 : 1;
    } else if (sh_startswith(line, "villain ")) {
        cmd_villain(line + 8, self_stack_base);
        return 0;
    } else if (sh_streq(line, "villain")) {
        cmd_villain("", self_stack_base);
        return 0;
    } else {
        OS_SafePrintf("Unknown command: '%s' (type 'help')\r\n", line);
        return 127;
    }
}

static void shell_print_banner(void) {
    OS_SafePrintf("\r\n========================================\r\n");
    OS_SafePrintf("  MagentaRTOS v4.0-phase4 (RP2350 M33)\r\n");
    OS_SafePrintf("  Type 'help' for available commands.\r\n");
    OS_SafePrintf("========================================\r\n");
}

void OS_Shell_RunChannel(uintptr_t self_stack_base, uint8_t channel) {
    /* Line buffer lives strictly on the User task stack (zero .bss) */
    char line[64];
    size_t len = 0U;

    if (channel == OS_CONSOLE_CH_USB) {
        shell_print_banner();
        OS_SafePrintf("magenta> ");

        while (1) {
            int32_t c = OS_ConsoleGetChar();
            if (c < 0) {
                OS_Delay(10U);
                continue;
            }

            if (c == '\r' || c == '\n') {
                OS_SafePrintf("\r\n");
                line[len] = '\0';
                (void)shell_execute(line, self_stack_base);
                len = 0U;
                OS_SafePrintf("magenta> ");
            } else if (c == '\b' || c == 0x7F) {
                if (len > 0U) {
                    len--;
                    OS_SafePrintf("\b \b");
                }
            } else if (c >= 0x20 && c <= 0x7E) {
                if (len + 1U < sizeof(line)) {
                    line[len++] = (char)c;
                    char echo[2] = { (char)c, '\0' };
                    (void)OS_ConsoleWrite(echo, 1U, 0U);
                }
            }
        }
    }

    /* SSH PTY / Exec channel (OS_CONSOLE_CH_SSH): driven by SYSCALL_CONSOLE_SESSION */
    uint32_t last_gen = 0U;
    while (1) {
        os_ssh_session_ev_t ev;
        if (OS_ConsoleSessionPoll(&ev) != OS_OK || !ev.active || ev.gen == last_gen) {
            OS_Delay(10U);
            continue;
        }

        /* New SSH session generation: reset stack line buffer cleanly */
        last_gen = ev.gen;
        len = 0U;
        line[0] = '\0';

        if (ev.mode == OS_SSH_MODE_EXEC) {
            /* Exec mode: suppress banner, echo, and prompt; execute command and signal DONE */
            int32_t rc = shell_execute(ev.exec_cmd, self_stack_base);
            (void)OS_ConsoleSessionDone(ev.gen, (rc == SH_RC_EXIT) ? 0 : rc);
            continue;
        }

        if (ev.mode == OS_SSH_MODE_SHELL) {
            shell_print_banner();
            OS_SafePrintf("magenta> ");

            bool session_open = true;
            while (session_open) {
                int32_t c = OS_ConsoleGetChar();
                if (c == (int32_t)OS_ERR_DESTROYED) {
                    /* Session closed or superseded by newer generation */
                    break;
                }
                if (c < 0) {
                    OS_Delay(10U);
                    continue;
                }

                if (c == '\r' || c == '\n') {
                    OS_SafePrintf("\r\n");
                    line[len] = '\0';
                    int32_t rc = shell_execute(line, self_stack_base);
                    len = 0U;
                    if (rc == SH_RC_EXIT) {
                        /* User ran `exit`: close SSH session cleanly */
                        (void)OS_ConsoleSessionDone(ev.gen, 0);
                        session_open = false;
                    } else {
                        OS_SafePrintf("magenta> ");
                    }
                } else if (c == 0x04) {
                    /* Ctrl-D / peer EOF: execute any pending unterminated line, then close cleanly */
                    int32_t exit_rc = 0;
                    if (len > 0U) {
                        OS_SafePrintf("\r\n");
                        line[len] = '\0';
                        int32_t rc = shell_execute(line, self_stack_base);
                        len = 0U;
                        exit_rc = (rc == SH_RC_EXIT) ? 0 : rc;
                    } else {
                        OS_SafePrintf("logout\r\n");
                    }
                    (void)OS_ConsoleSessionDone(ev.gen, exit_rc);
                    session_open = false;
                } else if (c == '\b' || c == 0x7F) {
                    if (len > 0U) {
                        len--;
                        OS_SafePrintf("\b \b");
                    }
                } else if (c >= 0x20 && c <= 0x7E) {
                    if (len + 1U < sizeof(line)) {
                        line[len++] = (char)c;
                        OS_SafePrintf("%c", (char)c);
                    }
                }
            }
        }
    }
}

void OS_Shell_Run(uintptr_t self_stack_base) {
    OS_Shell_RunChannel(self_stack_base, OS_CONSOLE_CH_USB);
}
