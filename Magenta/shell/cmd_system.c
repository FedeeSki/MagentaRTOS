#include "shell_internal.h"

/* System status commands: tasks, capabilities, IPC objects, time, memory, faults */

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

SHELL_COMMAND(help) {
    (void)args;
    OS_SafePrintf("MagentaRTOS Shell (User Mode / ARMv8-M)\r\n");
    const shell_command_t *cmd;
    for (uint32_t i = 0U; (cmd = shell_command_at(sh, i)) != NULL; i++) {
        char usage[32];
        (void)os_snprintf(usage, sizeof(usage), "%s %s", cmd->name, (cmd->args != NULL) ? cmd->args : "");
        OS_SafePrintf("  %-24s %s\r\n", usage, cmd->summary);
    }
    return 0;
}

SHELL_COMMAND(ipc) {
    (void)sh;
    (void)args;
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
    return 0;
}

SHELL_COMMAND(ps) {
    (void)sh;
    (void)args;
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
    return 0;
}

SHELL_COMMAND(uptime) {
    (void)sh;
    (void)args;
    os_tick_t ticks = OS_GetTicks();
    os_mem_info_t mem;
    if (OS_GetMemInfo(&mem) != OS_OK) {
        OS_SafePrintf("uptime: syscall error\r\n");
        return 1;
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
    return 0;
}

SHELL_COMMAND(mem) {
    (void)sh;
    (void)args;
    os_mem_info_t mem;
    if (OS_GetMemInfo(&mem) != OS_OK) {
        OS_SafePrintf("mem: syscall error\r\n");
        return 1;
    }
    OS_SafePrintf("Flash binary : %lu bytes\r\n", (unsigned long)mem.flash_used_bytes);
    OS_SafePrintf("SRAM total   : %lu bytes (520 KB)\r\n", (unsigned long)mem.sram_total_bytes);
    OS_SafePrintf("SRAM static  : %lu bytes\r\n", (unsigned long)mem.sram_static_used_bytes);
#if defined(MAGENTA_FS_ENABLED)
    OS_SafePrintf("Kernel MSP   : %lu bytes (peak %lu)\r\n", (unsigned long)mem.kernel_stack_bytes,
                  (unsigned long)mem.kernel_stack_hwm_bytes);
#else
    OS_SafePrintf("Kernel MSP   : %lu bytes\r\n", (unsigned long)mem.kernel_stack_bytes);
#endif
    OS_SafePrintf("Task stacks  : %lu bytes\r\n", (unsigned long)mem.tasks_stack_total_bytes);
    OS_SafePrintf("TX dropped   : %lu bytes\r\n", (unsigned long)mem.console_tx_dropped);
    return 0;
}

SHELL_COMMAND(caps) {
    (void)sh;
    (void)args;
    os_task_caps_info_t ci;
    OS_SafePrintf("ID NAME         FLG  CAPS       GPIO_MSK   IPC   MPU FLT RST\r\n");
    OS_SafePrintf("-- ------------ ---- ---------- ---------- ----- --- --- ---\r\n");

    for (uint32_t i = 0U; i < 32U; i++) {
        os_status_t st = OS_GetTaskCaps(i, &ci);
        if (st == OS_ERR_PERM) {
            OS_SafePrintf("caps: permission denied (requires OS_CAP_FAULT_VIEW)\r\n");
            return 1;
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
    return 0;
}

SHELL_COMMAND(faults) {
    (void)sh;
    (void)args;
    os_fault_record_t rec;
    uint32_t live_cnt = 0U;

    for (uint32_t i = 0U; i < OS_FAULT_RING_SIZE; i++) {
        os_status_t st = OS_GetFaultRing(i, &rec);
        if (st == OS_ERR_PERM) {
            OS_SafePrintf("faults: permission denied (requires OS_CAP_FAULT_VIEW)\r\n");
            return 1;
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
    return 0;
}

SHELL_COMMAND(reboot) {
    (void)sh;
    (void)args;
    OS_SafePrintf("Rebooting MagentaRTOS...\r\n");
    OS_Delay(30U);
    os_status_t st = OS_Reboot();
    OS_SafePrintf("Reboot denied (err=%d)\r\n", (int)st);
    return (st == OS_OK) ? 0 : 1;
}

SHELL_COMMAND(exit) {
    (void)sh;
    (void)args;
    return SHELL_RC_EXIT;
}
