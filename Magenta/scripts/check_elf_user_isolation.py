#!/usr/bin/env python3
"""
Post-build ELF static verification for MagentaRTOS (Phase 1 + Phase 2):
  1. Verifies that OS_Scheduler emits the ARM Thumb-2 `clz` instruction.
  2. Enforces mandatory User-Mode root symbols per build target (--test L1|L2).
  3. Computes the transitive call-graph starting from all User-Mode entry functions
     and verifies:
       a) ZERO reachable functions or veneers jump to SRAM (0x20000000..0x20081FFF),
          e.g. libgcc __aeabi_uldivmod or __time_critical_func.
       b) ZERO literal-pool references to SRAM data (0x20000000..0x20081FFF) inside
          User-Mode functions (which would trigger MemManage in Unprivileged mode).
       c) ZERO coprocessor instructions (mcr/mrc/mcrr/mrrc/cdp) targeting p0, p4, or p7
          in User-Mode code (except the explicit negative test `villain_trigger_cp0_fault`).
"""
import argparse
import re
import struct
import subprocess
import sys

XIP_BASE = 0x10000000
SRAM_LO  = 0x20000000
SRAM_HI  = 0x20082000

# User-Mode root functions (any present in ELF will be checked transitively)
USER_ROOT_PREFIXES = (
    "os_vsnprintf",
    "os_snprintf",
    "os_u64_divmod",
    "OS_SafePrintf",
    "OS_Shell_Run",
    "OS_Shell_RunChannel",
    "OS_Shell_RunChannelWithMem",
    "OS_Shell_ResolvePath",
    "OS_Nano_Run",
    "os_shell_nano_getc",
    "os_shell_nano_delay",
    "os_shell_nano_write_all",
    "os_shell_nano_term_size",
    "os_shell_nano_fs_open",
    "os_shell_nano_fs_read",
    "os_shell_nano_fs_write",
    "os_shell_nano_fs_close",
    "os_shell_nano_fs_stat",
    "OS_ConsoleGetTermSize",
    "OS_Yield",
    "OS_Delay",
    "OS_DelayUntil",
    "OS_GetTicks",
    "OS_TaskExit",
    "OS_ConsoleWrite",
    "OS_ConsoleGetChar",
    "OS_GetTaskInfo",
    "OS_GetMemInfo",
    "OS_Reboot",
    "OS_GetLastFault",
    "OS_GpioSet",
    # Phase 2 IPC User-Mode Wrappers
    "OS_IpcFind",
    "OS_SemCreate",
    "OS_SemDestroy",
    "OS_SemWait",
    "OS_SemPost",
    "OS_MutexCreate",
    "OS_MutexDestroy",
    "OS_MutexLock",
    "OS_MutexUnlock",
    "OS_QueueCreate",
    "OS_QueueDestroy",
    "OS_QueueSend",
    "OS_QueueRecv",
    "OS_QueueStats",
    "OS_EventCreate",
    "OS_EventDestroy",
    "OS_EventSet",
    "OS_EventClear",
    "OS_EventWait",
    "OS_EventWaitRaw",
    "OS_GetIpcInfo",
    "OS_GetSelfInfo",
    "OS_GetNetInfo",
    "OS_GetTaskCaps",
    "OS_GetFaultRing",
    "OS_ConsoleSessionPoll",
    "OS_ConsoleSessionDone",
    # Phase 5A VFS User-Mode Wrappers
    "OS_FsOpen",
    "OS_FsFlush",
    "OS_FsClose",
    "OS_FsAbort",
    "OS_FsRead",
    "OS_FsWrite",
    "OS_FsStat",
    "OS_FsReaddir",
    "OS_FsMkdir",
    "OS_FsUnlink",
    "OS_FsRmdir",
    "OS_FsRename",
    "OS_FsInfo",
    "OS_FsMkfs",
    # Phase 5A C compiler/VM and UserApp control wrappers
    "OS_UserApp_TaskLoop",
    "OS_UserApp_RunJob",
    "MCC_Load",
    "MCC_Compile",
    "MCC_Run",
    "os_userapp_io_write_all",
    "os_userapp_io_get_key",
    "os_userapp_io_delay",
    "os_userapp_io_ticks",
    "os_userapp_io_yield",
    "os_userapp_io_check_stop",
    "os_userapp_io_gpio_set",
    "os_userapp_io_fs_open",
    "os_userapp_io_fs_read",
    "os_userapp_io_fs_write",
    "os_userapp_io_fs_close",
    "OS_UserAppStart",
    "OS_UserAppStop",
    "OS_UserAppStatus",
    "OS_UserAppPollJob",
    "OS_UserAppCheckStop",
    "OS_UserAppFinish",
    "OS_UserAppPushKey",
    "OS_UserAppGetKey",
    # L1 / L3 User-Mode Tasks
    "Task_UserApp_Func",
    "Task_Heart_Func",
    "Task_Period_Func",
    "Task_Shell_Func",
    "Task_SshShell_Func",
    "Task_NonAdmin_Func",
    "Task_Safe_Func",
    # L2 User-Mode Tasks
    "TaskL_Func",
    "TaskMidOwn_Func",
    "TaskDisturb_Func",
    "TaskH_Func",
    "TaskProd_Func",
    "TaskCons_Func",
    "TaskEvt_Func",
    # L4 User-Mode Tasks
    "Task_DomA_Func",
    "Task_DomB_Func",
    "Task_DomRoWrite_Func",
    "Task_SecretProbe_Func",
    "Task_FpuWriter_Func",
    "Task_FpuProbe1_Func",
    "Task_FpuCrasher_Func",
    "Task_FpuProbe2_Func",
    "Task_CapTest_Entry",
    "Task_MutexCrasher_Func",
    "Task_MutexWaiter_Func",
    "Task_Restartable_Func",
    "Task_SpInDom_Func",
    "Task_SpInDomPendsv_Func",
    "Task_SpBad_Func",
    "Task_Bkpt_Func",
    "Task_CoincStkof_Func",
    "Task_NullRead_Func",
    "Task_NullWrite_Func",
    "Task_BigScrub_Func",
    "Task_RingFlood_Func",
    "Task_PiLow_Func",
    "Task_PiMid_Func",
    "Task_PiHigh_Func",
    "Task_SysProbe_Func",
)

# Shell command handlers are only reached through pointers (k_commands in shell/shell.c), which a
# call graph cannot follow: the SHELL_COMMAND macro gives them all this prefix, so each is a root.
SHELL_COMMAND_PREFIX = "shell_cmd_"

MANDATORY_ROOTS = {
    "L1": (
        "OS_SafePrintf",
        "OS_Shell_Run",
        "shell_cmd_help",
        "shell_cmd_villain",
        "OS_GetIpcInfo",
        "Task_Heart_Func",
        "Task_Period_Func",
        "Task_Shell_Func",
        "Task_NonAdmin_Func",
    ),
    "L2": (
        "OS_SafePrintf",
        "OS_IpcFind",
        "OS_MutexLock",
        "OS_MutexUnlock",
        "OS_QueueSend",
        "OS_QueueRecv",
        "OS_EventWait",
        "OS_EventSet",
        "OS_GetSelfInfo",
        "TaskL_Func",
        "TaskMidOwn_Func",
        "TaskDisturb_Func",
        "TaskH_Func",
        "TaskProd_Func",
        "TaskCons_Func",
        "TaskEvt_Func",
    ),
    "L3": (
        "OS_SafePrintf",
        "shell_cmd_help",
        "shell_cmd_villain",
        "shell_cmd_cat",
        "shell_cmd_run",
        "OS_Shell_RunChannelWithMem",
        "OS_Shell_ResolvePath",
        "OS_Nano_Run",
        "os_shell_nano_getc",
        "os_shell_nano_delay",
        "os_shell_nano_write_all",
        "os_shell_nano_term_size",
        "os_shell_nano_fs_open",
        "os_shell_nano_fs_read",
        "os_shell_nano_fs_write",
        "os_shell_nano_fs_close",
        "os_shell_nano_fs_stat",
        "OS_ConsoleGetTermSize",
        "OS_FsOpen",
        "OS_FsFlush",
        "OS_FsClose",
        "OS_FsRead",
        "OS_FsWrite",
        "OS_FsStat",
        "OS_FsReaddir",
        "OS_FsMkdir",
        "OS_FsUnlink",
        "OS_FsRmdir",
        "OS_FsRename",
        "OS_FsInfo",
        "OS_FsMkfs",
        "OS_GetNetInfo",
        "OS_ConsoleSessionPoll",
        "OS_ConsoleSessionDone",
        "Task_Heart_Func",
        "Task_Period_Func",
        "Task_Shell_Func",
        "Task_SshShell_Func",
        "Task_UserApp_Func",
        "OS_UserApp_TaskLoop",
        "MCC_Compile",
        "MCC_Run",
        "os_userapp_io_write_all",
        "os_userapp_io_get_key",
        "os_userapp_io_delay",
        "os_userapp_io_ticks",
        "os_userapp_io_yield",
        "os_userapp_io_check_stop",
        "os_userapp_io_gpio_set",
        "os_userapp_io_fs_open",
        "os_userapp_io_fs_read",
        "os_userapp_io_fs_write",
        "os_userapp_io_fs_close",
        "OS_UserAppStart",
        "OS_UserAppStop",
        "OS_UserAppStatus",
        "OS_UserAppPollJob",
        "OS_UserAppCheckStop",
        "OS_UserAppFinish",
        "OS_UserAppPushKey",
        "OS_UserAppGetKey",
    ),
    "L4": (
        "OS_SafePrintf",
        "OS_Shell_Run",
        "shell_cmd_help",
        "shell_cmd_villain",
        "OS_GetTaskCaps",
        "OS_GetFaultRing",
        "Task_Heart_Func",
        "Task_Period_Func",
        "Task_Shell_Func",
        "Task_DomA_Func",
        "Task_DomB_Func",
        "Task_DomRoWrite_Func",
        "Task_SecretProbe_Func",
        "Task_FpuWriter_Func",
        "Task_FpuProbe1_Func",
        "Task_FpuCrasher_Func",
        "Task_FpuProbe2_Func",
        "Task_CapTest_Entry",
        "Task_MutexCrasher_Func",
        "Task_MutexWaiter_Func",
        "Task_Restartable_Func",
        "Task_SpInDom_Func",
        "Task_SpInDomPendsv_Func",
        "Task_SpBad_Func",
        "Task_Bkpt_Func",
        "Task_CoincStkof_Func",
        "Task_NullRead_Func",
        "Task_NullWrite_Func",
        "Task_BigScrub_Func",
        "Task_RingFlood_Func",
        "Task_PiLow_Func",
        "Task_PiMid_Func",
        "Task_PiHigh_Func",
        "Task_SysProbe_Func",
    ),
}

# Functions allowed to deliberately trigger faults or refer to their own stack symbol
ALLOW_CP0_TEST = {"villain_trigger_cp0_fault"}
ALLOW_STACK_SYM_LITERAL = {"Task_Shell_Func", "Task_SshShell_Func"}

# Explicit (function, .magenta_user_domains symbol) allowlist for TEST=L4 User tasks
L4_ALLOWED_USER_DOMAIN_REFS = {
    ("Task_DomA_Func",        "g_dom_a"),
    ("Task_DomA_Func",        "g_dom_shared"),
    ("Task_DomB_Func",        "g_dom_shared"),
    ("Task_DomB_Func",        "g_dom_a"),       # Deliberate cross-domain MemManage test
    ("Task_DomRoWrite_Func",  "g_dom_shared"),  # Deliberate RO-write MemManage test
    ("Task_Restartable_Func", "g_dom_rst"),
    ("Task_Restartable_Func", "g_dom_rst_sh"),
    ("Task_SpInDom_Func",       "g_dom_sp"),
    ("Task_SpInDomPendsv_Func", "g_dom_sp_pendsv"),
    ("Task_BigScrub_Func",      "g_dom_big0"),
    ("Task_BigScrub_Func",      "g_dom_big1"),
    ("Task_BigScrub_Func",      "g_dom_big2"),
    ("Task_BigScrub_Func",      "g_dom_big3"),
    ("Task_RingFlood_Func",     "g_dom_ring_idx"),
    ("Task_SysProbe_Func",      "g_dom_sys_rw"),
    ("Task_SysProbe_Func",      "g_dom_shared"),
    ("Task_SysProbe_Func",      "g_dom_a"),         # Deliberate cross-domain syscall probe
}

FUNC_HDR_RE = re.compile(r"^([0-9a-fA-F]+)\s+<([^>]+)>:\s*$")
INSN_RE = re.compile(r"^\s*([0-9a-fA-F]+):\s+[0-9a-fA-F ]+\t(\S+)(?:\s+(.*))?$")
BRANCH_TARGET_RE = re.compile(r"<([^+>]+)(?:\+0x[0-9a-fA-F]+)?>")
WORD_RE = re.compile(r"^\s*([0-9a-fA-F]+):\s+([0-9a-fA-F]{8})\s+\.word\s+0x([0-9a-fA-F]+)")
CP_INSN_RE = re.compile(r"^(mcr|mrc|mcrr|mrrc|cdp|mcr2|mrc2|mcrr2|mrrc2|cdp2)\b")


def parse_disasm(elf_path: str):
    out = subprocess.check_output(["arm-none-eabi-objdump", "-d", elf_path], text=True)
    funcs = {}
    cur_name = None
    cur_addr = 0
    for line in out.splitlines():
        m = FUNC_HDR_RE.match(line)
        if m:
            cur_addr = int(m.group(1), 16)
            cur_name = m.group(2)
            funcs[cur_name] = {"addr": cur_addr, "lines": [], "calls": set(), "words": []}
            continue
        if cur_name is None:
            continue
        funcs[cur_name]["lines"].append(line)
        wm = WORD_RE.match(line)
        if wm:
            val = int(wm.group(3), 16)
            funcs[cur_name]["words"].append((int(wm.group(1), 16), val))
            continue
        im = INSN_RE.match(line)
        if im:
            mnem = im.group(2)
            ops = im.group(3) or ""
            if mnem.startswith(("bl", "b")) and not mnem.startswith(("bic", "bfi", "bfx", "bkpt")):
                bm = BRANCH_TARGET_RE.search(ops)
                if bm:
                    tgt = bm.group(1)
                    if tgt != cur_name:
                        funcs[cur_name]["calls"].add(tgt)
    return funcs


def parse_symbols(elf_path: str):
    """Returns dict[name] -> (addr, size) parsed from `arm-none-eabi-nm -S -n`."""
    out = subprocess.check_output(["arm-none-eabi-nm", "-S", "-n", elf_path], text=True)
    syms = {}
    for line in out.splitlines():
        parts = line.split()
        if len(parts) == 4:
            # addr size type name
            try:
                addr = int(parts[0], 16)
                size = int(parts[1], 16)
            except ValueError:
                continue
            syms[parts[3]] = (addr, size)
        elif len(parts) == 3:
            # addr type name (no size)
            try:
                addr = int(parts[0], 16)
            except ValueError:
                continue
            syms[parts[2]] = (addr, 0)
    return syms


def read_elf_vaddr_slice(elf_path: str, start_va: int, end_va: int) -> bytes:
    """Read raw bytes mapped at [start_va, end_va) from ELF PT_LOAD segments (32-bit LE ELF)."""
    if end_va <= start_va:
        return b""
    with open(elf_path, "rb") as f:
        data = f.read()
    if data[:4] != b"\x7fELF" or data[4] != 1 or data[5] != 1:
        return b""
    e_phoff = struct.unpack_from("<I", data, 28)[0]
    e_phentsize = struct.unpack_from("<H", data, 42)[0]
    e_phnum = struct.unpack_from("<H", data, 44)[0]
    out = bytearray(end_va - start_va)
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz = struct.unpack_from("<6I", data, off)
        if p_type != 1 or p_filesz == 0:  # PT_LOAD
            continue
        seg_lo = p_paddr if (XIP_BASE <= p_paddr < XIP_BASE + 0x01000000) else p_vaddr
        seg_hi = seg_lo + p_filesz
        ov_lo = max(start_va, seg_lo)
        ov_hi = min(end_va, seg_hi)
        if ov_hi > ov_lo:
            src_off = p_offset + (ov_lo - seg_lo)
            dst_off = ov_lo - start_va
            out[dst_off:dst_off + (ov_hi - ov_lo)] = data[src_off:src_off + (ov_hi - ov_lo)]
    return bytes(out)


def check_kernel_secrets_partition(elf_path: str, test_name, errors: list):
    syms = parse_symbols(elf_path)
    user_fl_entry = syms.get("__magenta_user_flash_end__")
    sec_start_entry = syms.get("__magenta_kernel_secrets_start__")
    sec_end_entry = syms.get("__magenta_kernel_secrets_end__")

    if user_fl_entry is None or sec_start_entry is None or sec_end_entry is None:
        errors.append("FLASH-PARTITION-MISSING: __magenta_user_flash_end__ / __magenta_kernel_secrets_* symbols missing!")
        return
    user_fl_end = user_fl_entry[0]
    sec_start = sec_start_entry[0]
    sec_end = sec_end_entry[0]

    if (user_fl_end & 31) != 0:
        errors.append(f"FLASH-PARTITION-ALIGN: __magenta_user_flash_end__=0x{user_fl_end:08x} is not 32-byte aligned!")
    if sec_start < user_fl_end or sec_end < sec_start:
        errors.append(
            f"FLASH-PARTITION-ORDER: secrets [0x{sec_start:08x}, 0x{sec_end:08x}) "
            f"not placed strictly after __magenta_user_flash_end__=0x{user_fl_end:08x}!"
        )
        return

    if test_name == "L3":
        for sym_name in ("g_wifi_password_secret", "g_ssh_hostkey_priv_secret", "g_ssh_password_secret"):
            entry = syms.get(sym_name)
            if entry is None:
                errors.append(f"SECRET-SYMBOL-MISSING (L3): `{sym_name}` not found in ELF!")
            elif not (sec_start <= entry[0] < sec_end):
                errors.append(
                    f"SECRET-OUTSIDE-PARTITION (L3): `{sym_name}` @ 0x{entry[0]:08x} "
                    f"is NOT inside .magenta_kernel_secrets [0x{sec_start:08x}, 0x{sec_end:08x})!"
                )
    elif test_name == "L4":
        entry = syms.get("g_l4_kernel_secret")
        if entry is None:
            errors.append("SECRET-SYMBOL-MISSING (L4): `g_l4_kernel_secret` not found in ELF!")
        elif not (sec_start <= entry[0] < sec_end):
            errors.append(
                f"SECRET-OUTSIDE-PARTITION (L4): `g_l4_kernel_secret` @ 0x{entry[0]:08x} "
                f"is NOT inside .magenta_kernel_secrets [0x{sec_start:08x}, 0x{sec_end:08x})!"
            )

    if sec_end > sec_start:
        user_flash_bytes = read_elf_vaddr_slice(elf_path, XIP_BASE, user_fl_end)
        # Check every sized symbol inside .magenta_kernel_secrets individually (immune to section padding),
        # stripping at the first NUL byte. Never print secret byte values in diagnostics!
        checked_any = False
        for sym_name, (saddr, ssize) in sorted(syms.items(), key=lambda kv: kv[1][0]):
            if sym_name.startswith("__magenta_"):
                continue
            if sec_start <= saddr < sec_end and ssize > 0:
                checked_any = True
                raw = read_elf_vaddr_slice(elf_path, saddr, min(saddr + ssize, sec_end))
                payload = raw.split(b"\x00", 1)[0]
                if len(payload) >= 8 and payload in user_flash_bytes:
                    errors.append(
                        f"SECRET-LEAK-IN-USER-FLASH: symbol `{sym_name}` ({len(payload)} B) from "
                        f".magenta_kernel_secrets also appears inside User Flash "
                        f"[0x{XIP_BASE:08x}, 0x{user_fl_end:08x})!"
                    )
        # Fallback chunk check if an anonymous/unsized object was placed in .magenta_kernel_secrets
        if not checked_any:
            secret_bytes = read_elf_vaddr_slice(elf_path, sec_start, sec_end)
            for idx, chunk in enumerate(secret_bytes.split(b"\x00")):
                if len(chunk) >= 8 and chunk in user_flash_bytes:
                    errors.append(
                        f"SECRET-LEAK-IN-USER-FLASH: chunk#{idx} ({len(chunk)} B) from .magenta_kernel_secrets "
                        f"also appears inside User Flash [0x{XIP_BASE:08x}, 0x{user_fl_end:08x})!"
                    )


def main():
    parser = argparse.ArgumentParser(description="MagentaRTOS post-build ELF static verification")
    parser.add_argument("--test", choices=("L1", "L2", "L3", "L4"), default=None,
                        help="Build test target to enforce mandatory User-Mode root symbols")
    parser.add_argument("elf", help="Path to Magenta.elf")
    args = parser.parse_args()

    elf_path = args.elf
    funcs = parse_disasm(elf_path)
    syms = parse_symbols(elf_path)
    ud_start = syms.get("__magenta_user_domains_start__", (0, 0))[0]
    ud_end = syms.get("__magenta_user_domains_end__", (0, 0))[0]
    # Build sorted list of (addr, end, name) inside .magenta_user_domains for L4 allowlist lookup
    ud_syms = []
    if ud_end > ud_start:
        for sname, (saddr, ssize) in syms.items():
            if not sname.startswith("__magenta_") and ud_start <= saddr < ud_end:
                ud_syms.append((saddr, saddr + max(ssize, 1), sname))
    errors = []

    # 1. Verify CLZ instruction in OS_Scheduler
    if "OS_Scheduler" not in funcs:
        errors.append("Symbol OS_Scheduler not found in ELF!")
    else:
        has_clz = any("\tclz\t" in l or "\tclz " in l for l in funcs["OS_Scheduler"]["lines"])
        if not has_clz:
            errors.append("ARM Thumb-2 `clz` instruction NOT found in OS_Scheduler!")

    # 2. Check mandatory User-Mode symbols for the selected target
    if args.test is not None:
        for req in MANDATORY_ROOTS[args.test]:
            present = any(name == req or name.startswith(req + ".") for name in funcs)
            if not present:
                errors.append(f"MANDATORY-ROOT-MISSING ({args.test}): expected symbol `{req}` not found in ELF!")

    # 3. Transitive closure from User-Mode roots
    roots = [name for name in funcs if name.startswith(SHELL_COMMAND_PREFIX)
             or any(name == p or name.startswith(p + ".") for p in USER_ROOT_PREFIXES)]
    if not roots:
        errors.append("No User-Mode root symbols found in ELF!")

    visited = {}
    queue = [(r, [r]) for r in roots]
    while queue:
        fn, path = queue.pop(0)
        if fn in visited or fn not in funcs:
            continue
        visited[fn] = path
        info = funcs[fn]

        # 3a. Check function address itself is NOT in SRAM
        if SRAM_LO <= info["addr"] < SRAM_HI:
            errors.append(
                f"USER-SRAM-EXEC: User code reaches SRAM function `{fn}` @ 0x{info['addr']:08x} "
                f"(call chain: {' -> '.join(path)})"
            )

        # 3b. Check literal pool .word values for veneers or SRAM data references
        for waddr, wval in info["words"]:
            if SRAM_LO <= wval < SRAM_HI:
                if fn in ALLOW_STACK_SYM_LITERAL:
                    continue
                if args.test == "L4" and ud_start <= wval < ud_end:
                    matched_sym = None
                    for slo, shi, sname in ud_syms:
                        if slo <= wval < shi:
                            matched_sym = sname
                            break
                    if matched_sym is not None and (fn, matched_sym) in L4_ALLOWED_USER_DOMAIN_REFS:
                        continue
                errors.append(
                    f"USER-SRAM-REF: `{fn}` @ 0x{waddr:08x} has literal .word 0x{wval:08x} in SRAM "
                    f"(call chain: {' -> '.join(path)})"
                )

        # 3c. Check forbidden coprocessor instructions (p0, p4, p7)
        if fn not in ALLOW_CP0_TEST:
            for line in info["lines"]:
                im = INSN_RE.match(line)
                if not im:
                    continue
                mnem = im.group(2)
                ops = im.group(3) or ""
                if CP_INSN_RE.match(mnem):
                    first_op = ops.split(",")[0].strip().lower()
                    if first_op in ("0", "p0", "4", "p4", "7", "p7"):
                        errors.append(
                            f"USER-FORBIDDEN-CP: `{fn}` executes `{mnem} {ops}` "
                            f"(call chain: {' -> '.join(path)})"
                        )

        for callee in sorted(info["calls"]):
            if callee not in visited:
                queue.append((callee, path + [callee]))

    # 4. Verify .magenta_kernel_secrets Flash partition & zero secret leakage into User Flash
    check_kernel_secrets_partition(elf_path, args.test, errors)

    if errors:
        print(f"[ELF-CHECK] FAILED ({len(errors)} violation(s)) on {elf_path}:", file=sys.stderr)
        for e in errors:
            print("  -", e, file=sys.stderr)
        sys.exit(1)

    tag = f" ({args.test})" if args.test else ""
    print(
        f"[ELF-CHECK] PASS{tag} on {elf_path}: CLZ verified in OS_Scheduler; "
        f"{len(visited)} transitive User-Mode functions clean (0 SRAM refs/veneers, 0 CP0/CP4/CP7)."
    )


if __name__ == "__main__":
    main()
