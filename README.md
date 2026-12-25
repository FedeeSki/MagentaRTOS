# MagentaRTOS

[![CI](https://github.com/FedeeSki/MagentaRTOS/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/FedeeSki/MagentaRTOS/actions/workflows/ci.yml)

Preemptive Real-Time Microkernel Operating System (RTOS) engineered for the **Raspberry Pi Pico 2 W / WH (RP2350)** with native ARMv8-M (Cortex-M33) hardware isolation, PMSAv8 MPU domains, Fault Containment without reboot, Wi-Fi CYW43439, native `lwIP NO_SYS=0`, and an embedded **Post-Quantum SSHv2 server (`magenta_sshd`, `mlkem768x25519-sha256`)**.

<img src="https://docs.sunfounder.com/projects/pico-2w-kit/en/latest/_images/pin_pic3.png" alt="Pi Pico 2" width="50%"/>


## Roadmap

![Layer 1](https://img.shields.io/badge/Layer_1%3A_Microkernel_Core_O(1)-COMPLETED-brightgreen?style=for-the-badge)  

![Layer 2](https://img.shields.io/badge/Layer_2%3A_IPC_%26_Synchronization_(User_Mode_SVC)-COMPLETED-brightgreen?style=for-the-badge)  

![Phase 3](https://img.shields.io/badge/Phase_3%3A_Wi--Fi_CYW43_%2B_lwIP_%2B_PQ_SSHv2-COMPLETED-brightgreen?style=for-the-badge)  

![Layer 3](https://img.shields.io/badge/Layer_3%3A_MPU_Domains%2C_Capabilities_%26_Fault_Containment-COMPLETED-brightgreen?style=for-the-badge)  

![Phase 5A](https://img.shields.io/badge/Phase_5A%3A_Flash_FS%2C_POSIX_Shell%2C_Nano_%26_C_Runtime-COMPLETED-brightgreen?style=for-the-badge)  

![Phase 5B](https://img.shields.io/badge/Phase_5B%3A_User--Space_Drivers%2C_Tickless_%26_Watchdog-NEXT-blue?style=for-the-badge)  


## Contents
1. [Overview](#overview)
2. [Study Book & Architecture Docs](#study-book--architecture-docs)
3. [Milestone: Layer 1 (Microkernel Core O(1))](#milestone-layer-1-microkernel-core-o1)
4. [Milestone: Layer 2 (IPC & Synchronization)](#milestone-layer-2-ipc--synchronization)
5. [Milestone: Phase 3 (Wi-Fi CYW43439, lwIP & Post-Quantum SSHv2)](#milestone-phase-3-wi-fi-cyw43439-lwip--post-quantum-sshv2)
6. [Milestone: Layer 3 (MPU Domains, Capabilities & Fault Containment)](#milestone-layer-3-mpu-domains-capabilities--fault-containment)
7. [Milestone: Phase 5A (Flash File System, Shell, Nano & C Runtime)](#milestone-phase-5a-flash-file-system-shell-nano--c-runtime)
8. [What Comes Next](#what-comes-next)
9. [Observational Notes](#observational-notes)
10. [Prerequisites](#prerequisites)
11. [Building, Testing & Flashing](#building-testing--flashing)
12. [Serial Console & SSH Access](#serial-console--ssh-access)

---

## Overview
MagentaRTOS provides a deterministic **O(1) priority preemptive + Round-Robin** execution environment engineered specifically for the **RP2350 (ARM Cortex-M33 / ARMv8-M)** architecture. It combines hardware stack-limit enforcement (`PSPLIM` / `MSPLIM`), multi-region PMSAv8 MPU isolation (`REG 2..5`), per-task capabilities & IPC quotas, RP2350 coprocessor hardening (`CPACR`), Lazy FPU stacking with selective FPU register scrubbing, **Fault Containment & Task Recovery without reboot**, a validated `SVC` syscall gatekeeper (`0..51`), full **User-Mode IPC & Synchronization** via opaque kernel handles, native **CYW43439 Wi-Fi + `lwIP NO_SYS=0`**, and an embedded **Post-Quantum SSHv2 server (`magenta_sshd`, `mlkem768x25519-sha256`)** connected directly to the **Unprivileged User-Mode Magenta Shell**. A power-safe Flash file system, the `nano` editor and an isolated C compiler + VM let you write and run C programs on the board itself.

## Study Book & Architecture Docs
All theoretical foundations, ARMv8-M / RP2350 hardware details, architectural decisions (ADRs), and real silicon measurements are documented in the **[MagentaRTOS Study Book](docs/book/README.md)**:
* [Chapter 0 — Genesis, History & Microkernel Vision](docs/book/00_storia_e_visione.md)
* [Chapter 1 — Hardware Foundations: ARMv8-M (Cortex-M33) & RP2350](docs/book/01_architettura_rp2350_armv8m.md)
* [Chapter 2 — Microkernel Core, Porting & O(1) Scheduler](docs/book/02_kernel_core_e_scheduler_o1.md)
* [Chapter 3 — Synchronization, IPC & Message Passing in User Mode](docs/book/03_ipc_e_sincronizzazione.md)
* [Chapter 4 — Hardware Isolation, Capabilities & Fault Containment](docs/book/04_isolamento_mpu_capability_e_fault_recovery.md)
* [Chapter 5 — Embedded Networking, Wi-Fi CYW43439 & Post-Quantum SSHv2 Server](docs/book/05_networking_wifi_lwip_e_ssh.md)
* [Chapter 6 — Persistent File System, POSIX Shell, `nano` & C Runtime](docs/book/06_filesystem_shell_nano_e_runtime_c.md)
* ADRs: [ADR-0001](docs/book/adr/ADR-0001-microkernel-architecture.md) · [ADR-0002](docs/book/adr/ADR-0002-o1-scheduler-32-priorities.md) · [ADR-0003](docs/book/adr/ADR-0003-kernel-object-handles-and-ipc.md) · [ADR-0004](docs/book/adr/ADR-0004-networking-lwip-cyw43-and-sshv2.md) · [ADR-0005](docs/book/adr/ADR-0005-mpu-domains-capabilities-and-fault-containment.md) · [ADR-0006](docs/book/adr/ADR-0006-post-quantum-sshv2-mlkem768x25519.md) · [ADR-0007](docs/book/adr/ADR-0007-magentafs-nano-and-userland-c-runtime.md) · [ADR-0008](docs/book/adr/ADR-0008-per-task-ipc-access-list.md)

A second book, **[Sistemi operativi e real-time](docs/libro/README.md)** (in Italian, HTML), teaches operating system and RTOS theory from the ground up, with diagrams, interactive simulators, solved exercises and comparisons with Unix/Linux. It uses the MagentaRTOS sources as its running example. It is being written; to read it, open `docs/libro/index.html` in a browser from a local copy of the repository.

## Milestone: Layer 1 (Microkernel Core O(1))

### Architecture & Scheduling
* **O(1) Real-Time Scheduler**: 32 priority levels (`0` reserved for Idle, `1..31` for tasks) using a `uint32_t` priority bitmap + single-instruction ARM Thumb-2 `CLZ`, backed by per-priority circular doubly-linked ready queues (Round-Robin within equal priority). Turns are measured on the CPU time actually received (1 ms), so equal-priority tasks share the CPU evenly even when a more urgent task keeps interrupting them.
* **64-bit Time & Zero-Drift Delays**: 1 ms `SysTick` with `uint64_t` tick counter (`os_tick_t`), doubly-linked sorted sleep/timeout queue (`O(1)` early removal), relative `OS_Delay`, and drift-free periodic `OS_DelayUntil` (`OS_ERR_OVERRUN`).
* **Task Lifecycle & Accounting**: `READY`, `RUNNING`, `BLOCKED`, `SLEEPING`, `TERMINATED` states, optional task argument (`OS_TaskCreateWithArg`), clean `OS_TaskExit()` with owned-mutex release, microsecond CPU accounting (`timer0_hw->timerawl`), and `0xA5A5A5A5` stack high-water mark.
* **User-Mode Magenta Shell**: Runs unprivileged over non-blocking TX/RX kernel ring buffers (`Task_Console`, `0 ms` tick drift under load) with `help`, `ps`, `ipc`, `net`, `uptime`, `mem`, `faults`, `reboot`, `exit`, and on-demand `villain` hardware security self-tests.

### Hardware Porting (ARM Cortex-M33 / RP2350)
* **Context Switching**: `PendSV` handler with Lazy FPU stacking (`EXC_RETURN[4]`), bilateral `PSP` bounds guard, `EXC_RETURN` validation before `BX LR`, and compile-time `_Static_assert` ABI checks.
* **Nestable Critical Sections**: ARMv8-M `MSR BASEPRI_MAX` (`0xA0`) with strict NVIC hierarchy (`SVCall=0xA0`, `IO_IRQ_BANK0=0xA0`, `SysTick=0xC0`, `PendSV=0xE0`), keeping higher-priority hardware IRQs (e.g., USB at `0x80`) responsive.
* **Static Allocation**: 32-byte MPU-aligned task stacks (`OS_TASK_STACK_DEFINE`) and 8-byte aligned TCBs (`OS_TASK_TCB_DEFINE`), zero dynamic allocation in the kernel.

## Milestone: Layer 2 (IPC & Synchronization)

### Opaque Kernel Object Table & User-Mode SVC ABI (`12..32`)
* **Zero-Malloc Static Pools** (`ADR-0003`, compile-time configurable): `OS_MAX_SEMS=16`, `OS_MAX_MUTEXES=16`, `OS_MAX_QUEUES=8` (`8 × 512 B = 4096 B` zero-fragmentation static storage), `OS_MAX_EVENTS=8` (overridden to `24/20/12/12` only on `TEST=L3`).
* **Bit-Packed Opaque Handles**: `os_handle_t` `[0 | type:3 | gen:20 | idx:8]` with generation counter incremented on every `Destroy` (use-after-free protection) and global **Named IPC Registry** (`OS_IpcFind`, strict `< 16`-byte validation without truncation).
* **Unified Wait + Timeout**: Doubly-linked `sleep_list`, single atomic wakeup path `OS_Kernel_WakeTask` with safe stacked-`R0` writeback (`wait_ret_slot`), uniform `OS_ERR_TIMEOUT` across all four primitives, and dynamic priority-ordered wakeup (FIFO tie-break).
* **Semaphores & Event Flags**: Binary/Counting Semaphores, 32-bit Event Flags (`WAIT_ANY`, `WAIT_ALL`, `CLEAR_ON_EXIT`, broadcast), and `FromISR` variants guarded by `OS_Port_IsSafeFromISR()`.
* **Recursive Mutexes**: Timeout, circular deadlock detection (`OS_ERR_DEADLOCK`), and **3-level Transitive Priority Inheritance** up to `OS_MAX_MUTEXES` hops, verified live on Pico 2 W/WH in **100% User Mode** (`TEST=L2`, 0 privileged app tasks).
* **Message Queues (`os_fifo`)**: Thread-safe ring buffers with direct handoff, atomic FIFO sender promotion on `Recv`, timeout, `Destroy` waking send & recv waiters, and `OS_QueueSendFromISR`.

## Milestone: Phase 3 (Wi-Fi CYW43439, lwIP & Post-Quantum SSHv2)

### Native Networking & Post-Quantum Embedded SSHv2 (`TEST=L3`, `ADR-0004`, `ADR-0006`)
* **CYW43439 Driver (`async_context_magenta`)**: Hooks `pico_cyw43_arch` via `PICO_CYW43_ARCH_HEADER=cyw43_arch_magenta.h`. `IO_IRQ_BANK0` (GPIO 24 `WL_HOST_WAKE`) runs at `OS_BASEPRI_KERNEL (0xA0)` and wakes `Task_Cyw43` via `OS_EventSetFromISR()` (verified live over WPA2-AES with `0` ISR errors).
* **Native `lwIP NO_SYS=0` Port**: `sys_sem_t`, `sys_mutex_t`, `sys_mbox_t` (over `os_fifo`), `sys_thread_new`, and `pico_lwip_custom_lock_tcpip_core` (sharing `cyw43_mtx`), plus a pure reconnection FSM (`10s → 20s → 40s` backoff, `LEAVE` + `500 ms` settle on stall, `SO_KEEPALIVE 30s/10s/3`).
* **Post-Quantum Embedded SSHv2 Server (`magenta_sshd`)**: Built with zero external dependencies on **Mbed TLS 3.6.6** (`pico-sdk`), **RP2350 Hardware SHA-256 (`0x400F8000`, `MBEDTLS_SHA256_ALT`, MMIO direct)**, **`pico_rand`**, and a pure-C99 constant-time zero-malloc **FIPS 202 + ML-KEM-768 (FIPS 203)** engine (`8,960 B` `.text`, `0 data`, `0 bss` under ARM `-O3`).
  * Negotiates **`mlkem768x25519-sha256`** (`draft-ietf-sshm-mlkem-hybrid-kex`) out-of-the-box with **`OpenSSH_10.2p1`** (**zero post-quantum warnings**, verified live OTA on Pico 2 W/WH), with automatic RFC 4253 §7.1 fallback to `curve25519-sha256`, `ecdsa-sha2-nistp256` (persistent host key + publickey auth), `aes128-ctr`, `hmac-sha2-256`, lossless `rx_pend[1024]` flow control, complete TX drain post-`DONE`, and pipe-safe `CHANNEL_EOF`.
  * Disables `MBEDTLS_ENTROPY_C` to avoid permanent `BOOTROM_LOCK_SHA_256` deadlocks, enforces single-SHA-256-context serialization via `g_crypto_mutex`, and confines all Mbed TLS allocations to a deterministic **32 KB static pool** (measured peak: **`3912 B`**, `0 B` leaks).
* **User-Mode SSH Shell**: Multi-channel console (`SYSCALL_GET_NET_INFO = 33`, `SYSCALL_CONSOLE_SESSION = 34` with `acked_gen`) connects `magenta_sshd` to `Task_SshShell` running in **100% Unprivileged User Mode (`CONTROL = 3`)** with KEX telemetry (`pq` / `classic` counters in `net`).
* **Mandatory On-Silicon Self-Test (Fail-Closed)**: On boot, `Task_NetSsh` verifies RP2350 hardware crypto + ML-KEM-768 KATs and runs a full dual-KEX lwIP loopback (`127.0.0.1:22`) SSHv2 self-test (PQ `exec "uptime"` + classic revoked-key check, `~1.27 s`) before opening `0.0.0.0:22`.
* **Live Over-the-Air Measurements on Pico 2 W/WH** (Phase 3 build, before the file system: `478 KB` Flash, `204 KB / 520 KB` static SRAM, `~315 KB` free): verified live over 2.4 GHz WPA2-AES Wi-Fi + DHCP + real `OpenSSH_10.2p1` PQ & classic fallback sessions (`Task_NetSsh 2608/8192 B`, `Task_SshSelfTest 3216/6144 B`, `Task_Cyw43 620/4096 B`, `tcpip_thread 720/4096 B`, `tx_drop=0`, `drift=0 ms`, `0 faults`).

## Milestone: Layer 3 (MPU Domains, Capabilities & Fault Containment)

### Full Microkernel Hardening (`TEST=L4`, `ADR-0005`)
* **Multi-Region PMSAv8 MPU (`REG 2..5`)**: Per-task private domains (`USER_RW_DATA`, `USER_RO_DATA`, allowlisted 4 KB `USER_DEVICE_MMIO` via `MAIR Attr1`), strict 32-byte alignment & overlap validation, automatic `rlar = 0` cleanup on context switch, and `.magenta_kernel_secrets` linker-section isolation keeping kernel secrets unreadable from User Mode.
* **Per-Task Capabilities, IPC Quotas & `KERNEL_ONLY` ACLs**: Fine-grained capability bitmask (`OS_CAP_*`), per-task `allowed_gpio_mask`, IPC creation quotas with privileged reserve pools (`OS_IPC_PRIV_RESERVE`), and automatic `OS_IPC_FLAG_KERNEL_ONLY` protection preventing User tasks from touching kernel/driver IPC handles (`OS_ERR_PERM`). A per-task access list makes guessed handles useless: User tasks can only operate on objects they created or found by name.
* **Fault Containment & Task Recovery Without Reboot**: Separates unprivileged User Faults from Kernel Faults. Contained User Faults clear `CFSR`, disarm `FPCCR.LSPACT`, record diagnostics in a live FNV-1a-protected **Fault Ring Buffer**, release owned mutexes with transitive PI recalculation (`OS_ERR_OWNER_DEAD`), scrub private MPU domains + FPU registers (`S0–S31` + `FPSCR`), support controlled `OS_TASK_FLAG_RESTARTABLE` recovery with anti-crash-loop quarantine, and tail-chain directly to `PendSV` while USB, Wi-Fi, and SSH stay alive at `drift = 0 ms`.
* **Stack, Coprocessor & Syscall Guards**: `PSPLIM = stack_base + 104`, `MSPLIM = __StackBottom`, `CPACR` hardening (`CP0` GPIO, `CP4` double, `CP7` RCP restricted to Privileged-Only), deferred-write defense (`OS_Syscall_ValidateBlockingOut`), and automated post-build ELF isolation checks (`--test L1|L2|L3|L4`).
* **Adversarial & Red-Team Verification**: Host verification pipeline (ASan + UBSan + `gcov` coverage gate + 896-iteration SSHv2 pre/post-`NEWKEYS` fuzzer + ARM Cortex-M33 constant-time disassembly gate `[ARM-CT-DISASM]` with negative mutation test) plus live silicon verification (`TEST=L4` & OTA SSH quarantine on `TEST=L3`).

## Milestone: Phase 5A (Flash File System, Shell, Nano & C Runtime)

### Write and Run C on the Board (`TEST=L3`, `ADR-0007`, syscalls `37..51`)
* **MagentaFS**: Copy-on-Write file system on the on-board Flash. Data and metadata are written to free blocks first and published by a single superblock, so a power loss leaves either the old or the new version of a file.
* **POSIX-like Shell** over USB and SSH: working directory, history on the arrow keys, `>` and `>>` redirection. The code lives in [`Magenta/shell/`](Magenta/shell/), one file per command family and a single command table.
* **`nano`**: full-screen editor with automatic indentation, search, undo, clipboard and paste; unsaved text is kept in `<file>.save` if the connection drops.
* **`mcc`**: single-pass C-subset compiler + bytecode VM, running in the isolated `Task_UserApp`. A faulty program is stopped or contained without touching the shell that started it.
* **Footprint** (`TEST=L3`): about `549 KB` Flash and `259 KB / 520 KB` static SRAM; no `malloc` in kernel, file system, editor or compiler.

## What Comes Next
* **Phase 5B**: User-Space drivers with IRQ forwarding (`USER_DEVICE_MMIO` already works), Tickless Idle / low power, hardware TRNG (`0x400F0000`), 24/7 watchdog, programs started at boot.
* **Later, not planned yet**: private home automation.

---

## Observational Notes

### Execution Jitter & Phase Drift
During early multi-tasking tests with relative `OS_Delay(250)`, a cumulative phase drift ($T_{\text{real}} = T + C + J$) was observed; Layer 1 provides `OS_DelayUntil` for zero-drift periodic scheduling, verified at `drift=0 ms` against `timer0_hw`.

### Acoustic Feedback (Capacitor Squeal)
The hardware emits a faint ~1 kHz tone during idle cycles due to MLCC piezoelectric resonance across `WFI ↔ Active` transitions at 1000 Hz, motivating Tickless Idle in Phase 5B.

---

## Prerequisites
* **Toolchain**: `arm-none-eabi-gcc` (ARM GCC Compiler), `cmake`, `ninja-build` (or `make`).
* **Pico SDK**: Pico SDK 2.x with `PICO_SDK_PATH` configured for `rp2350` (includes `cyw43-driver`, `lwip`, and `mbedtls 3.6.6`).
* **Flashing / Serial / SSH**: `picotool`, `picocom`, and `ssh` (`OpenSSH`).

## Building, Testing & Flashing

1. **Run All 15 Host Verification Stages**:
   ```bash
   ./Magenta/scripts/run_host_tests.sh            # Everything
   ./Magenta/scripts/run_host_tests.sh suites     # Tests only (ASan + UBSan)
   ./Magenta/scripts/run_host_tests.sh coverage   # gcov gate only (11 modules)
   ```
   Covers kernel, IPC, isolation, ML-KEM-768 (FIPS 202/203 KATs), SSH against a real `OpenSSH` client, SSHv2 fuzzing, file system with power cuts, `nano`, `mcc`, the shell, an SSH + file system end-to-end run, `[NO-PRINTF-NET]`, the ELF checker self-test and `[ARM-CT-DISASM]` + `[ARM-CT-NEG-TEST]`. `suites` and `coverage` are independent and can run side by side.

   **On GitHub**, every push and pull request runs the same stages and builds the four firmware images ([`ci.yml`](.github/workflows/ci.yml)). No secrets are needed. [`Magenta/scripts/ci/setup.sh`](Magenta/scripts/ci/setup.sh) lists the exact packages and Pico SDK version used, and also prepares a clean Ubuntu 26.04 machine.

2. **Configure Local Wi-Fi & SSH Secrets for `TEST=L3`** *(excluded from git)*:
   ```bash
   ssh-keygen -t ecdsa -b 256 -f ~/.ssh/id_magenta_ecdsa
   python3 Magenta/scripts/gen_ssh_secrets.py \
     --ssid "YOUR_2.4GHZ_WIFI" \
     --pass "YOUR_WIFI_PASSWORD" \
     --pubkey ~/.ssh/id_magenta_ecdsa.pub
   ```
   *(If `Magenta/config/wifi_secrets.h` is omitted, `TEST=L3` still initializes CYW43439 and passes all hardware crypto, ML-KEM-768 & loopback SSH self-tests in `UNCONFIGURED` mode.)*

3. **Build for Raspberry Pi Pico 2 W / WH (RP2350)**. `TEST` selects one of four firmware images. Each has a descriptive name and a historical one; they are interchangeable. **`L1..L4` number the images, not the Layers**: Layer 3 is `isolation` (`L4`), while `L3` is the network image.

   | `TEST=` | Same as | Milestone | Contents | Entry point |
   |---|---|---|---|---|
   | `core` | `L1` | Layer 1 | Microkernel, IPC, USB shell | `tests/main.c` |
   | `ipc` | `L2` | Layer 2 | User-Mode IPC suite: transitive PI, queues, event flags | `tests/test_sync.c` |
   | `net` | `L3` | Phase 3 + 5A | **The complete system**: Wi-Fi, SSH, file system, `nano`, C runtime | `tests/test_net_ssh.c` |
   | `isolation` | `L4` | Layer 3 (Phase 4) | MPU, capabilities and fault containment suite | `tests/test_isolation.c` |

   ```bash
   cmake -G Ninja -S Magenta -B build_l3 -DTEST=net && cmake --build build_l3
   ```
   *(Use a separate build directory per image: `build`, `build_l2`, `build_l3`, `build_l4`. Every build ends with the ELF isolation check, `Magenta/scripts/check_elf_user_isolation.py`.)*

4. **Flash via `picotool`**:
   ```bash
   picotool load -f -x build_l3/Magenta.uf2   # Same for build, build_l2 and build_l4
   ```

---

## Serial Console & SSH Access

### USB CDC Serial Console
```bash
picocom -b 115200 /dev/ttyACM0       # Linux
picocom -b 115200 /dev/cu.usbmodem101 # macOS
```
*(Exit `picocom` with `Ctrl+A` then `Ctrl+Q`.)*

### Post-Quantum SSH Over Wi-Fi (`TEST=L3`)
Check the assigned IPv4 address and persistent host-key fingerprint via `net` on USB CDC, then connect:
```bash
ssh -i ~/.ssh/id_magenta_ecdsa magenta@<PICO_IP>
```

### Shell Commands
The same shell runs on USB and SSH; `help` prints this list with the arguments.

| Group | Commands |
|---|---|
| System | `help` `ps` `caps` `ipc` `net` `uptime` `mem` `faults` `reboot` `exit` |
| Files *(`TEST=net`)* | `pwd` `cd` `ls` `mkdir` `rmdir` `touch` `cat` `rm` `mv` `cp` `echo` `df` `mkfs` `clear` |
| Programs *(`TEST=net`)* | `nano` `check` `run` `jobs` `kill` |
| Isolation self-tests | `villain <timer\|resets\|gpio\|stkof\|stkedge\|spbad\|bkpt\|syscall\|ipc_sp>` |
