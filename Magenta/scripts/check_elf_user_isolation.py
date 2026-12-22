#!/usr/bin/env python3
"""
Post-build ELF static verification for MagentaRTOS Phase 1:
  1. Verifies that OS_Scheduler emits the ARM Thumb-2 `clz` instruction.
  2. Computes the transitive call-graph starting from all User-Mode entry functions
     and verifies:
       a) ZERO reachable functions or veneers jump to SRAM (0x20000000..0x20081FFF),
          e.g. libgcc __aeabi_uldivmod or __time_critical_func.
       b) ZERO literal-pool references to SRAM data (0x20000000..0x20081FFF) inside
          User-Mode functions (which would trigger MemManage in Unprivileged mode).
       c) ZERO coprocessor instructions (mcr/mrc/mcrr/mrrc/cdp) targeting p0, p4, or p7
          in User-Mode code (except the explicit negative test `villain_trigger_cp0_fault`).
"""
import re
import subprocess
import sys

SRAM_LO = 0x20000000
SRAM_HI = 0x20082000

# User-Mode root functions (any present in ELF will be checked transitively)
USER_ROOT_PREFIXES = (
    "os_vsnprintf",
    "os_snprintf",
    "os_u64_divmod",
    "OS_SafePrintf",
    "OS_Shell_Run",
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
    "Task_Heart_Func",
    "Task_Period_Func",
    "Task_Shell_Func",
    "Task_NonAdmin_Func",
    "Task_Safe_Func",
)

# Functions allowed to deliberately trigger faults or refer to their own stack symbol
ALLOW_CP0_TEST = {"villain_trigger_cp0_fault"}
ALLOW_STACK_SYM_LITERAL = {"Task_Shell_Func"}

FUNC_HDR_RE = re.compile(r"^([0-9a-fA-F]+)\s+<([^>]+)>:\s*$")
INSN_RE = re.compile(r"^\s*([0-9a-fA-F]+):\s+[0-9a-fA-F ]+\t(\S+)(?:\s+(.*))?$")
BRANCH_TARGET_RE = re.compile(r"<([^+>]+)(?:\+0x[0-9a-fA-F]+)?>")
WORD_RE = re.compile(r"^\s*([0-9a-fA-F]+):\s+([0-9a-fA-F]{8})\s+\.word\s+0x([0-9a-fA-F]+)")
CP_INSN_RE = re.compile(r"^(mcr|mrc|mcrr|mrrc|cdp|mcr2|mrc2|mcrr2|mrrc2|cdp2)\b")
CP_NUM_RE = re.compile(r"\b(?:p|cr)?(0|4|7)\b")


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


def main():
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <path/to/Magenta.elf>", file=sys.stderr)
        sys.exit(2)

    elf_path = sys.argv[1]
    funcs = parse_disasm(elf_path)
    errors = []

    # 1. Verify CLZ instruction in OS_Scheduler
    if "OS_Scheduler" not in funcs:
        errors.append("Symbol OS_Scheduler not found in ELF!")
    else:
        has_clz = any("\tclz\t" in l or "\tclz " in l for l in funcs["OS_Scheduler"]["lines"])
        if not has_clz:
            errors.append("ARM Thumb-2 `clz` instruction NOT found in OS_Scheduler!")

    # 2. Transitive closure from User-Mode roots
    roots = [name for name in funcs if any(name == p or name.startswith(p + ".") for p in USER_ROOT_PREFIXES)]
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

        # 2a. Check function address itself is NOT in SRAM
        if SRAM_LO <= info["addr"] < SRAM_HI:
            errors.append(
                f"USER-SRAM-EXEC: User code reaches SRAM function `{fn}` @ 0x{info['addr']:08x} "
                f"(call chain: {' -> '.join(path)})"
            )

        # 2b. Check literal pool .word values for veneers or SRAM data references
        for waddr, wval in info["words"]:
            if SRAM_LO <= wval < SRAM_HI:
                if fn in ALLOW_STACK_SYM_LITERAL:
                    continue
                errors.append(
                    f"USER-SRAM-REF: `{fn}` @ 0x{waddr:08x} has literal .word 0x{wval:08x} in SRAM "
                    f"(call chain: {' -> '.join(path)})"
                )

        # 2c. Check forbidden coprocessor instructions (p0, p4, p7)
        if fn not in ALLOW_CP0_TEST:
            for line in info["lines"]:
                im = INSN_RE.match(line)
                if not im:
                    continue
                mnem = im.group(2)
                ops = im.group(3) or ""
                if CP_INSN_RE.match(mnem):
                    # First operand is coprocessor number (e.g. `0, ...` or `p0, ...`)
                    first_op = ops.split(",")[0].strip().lower()
                    if first_op in ("0", "p0", "4", "p4", "7", "p7"):
                        errors.append(
                            f"USER-FORBIDDEN-CP: `{fn}` executes `{mnem} {ops}` "
                            f"(call chain: {' -> '.join(path)})"
                        )

        for callee in sorted(info["calls"]):
            if callee not in visited:
                queue.append((callee, path + [callee]))

    if errors:
        print(f"[ELF-CHECK] FAILED ({len(errors)} violation(s)) on {elf_path}:", file=sys.stderr)
        for e in errors:
            print("  -", e, file=sys.stderr)
        sys.exit(1)

    print(
        f"[ELF-CHECK] PASS on {elf_path}: CLZ verified in OS_Scheduler; "
        f"{len(visited)} transitive User-Mode functions clean (0 SRAM refs/veneers, 0 CP0/CP4/CP7)."
    )


if __name__ == "__main__":
    main()
