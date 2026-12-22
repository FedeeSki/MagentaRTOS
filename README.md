# MagentaRTOS

Preemptive Real-Time Microkernel Operating System (RTOS) engineered for the **Raspberry Pi Pico 2 W / WH (RP2350)** with native ARMv8-M (Cortex-M33) hardware isolation, Wi-Fi CYW43439, native `lwIP NO_SYS=0`, and an embedded **SSHv2 server (`magenta_sshd`)**.

<img src="https://docs.sunfounder.com/projects/pico-2w-kit/en/latest/_images/pin_pic3.png" alt="Pi Pico 2" width="50%"/>


## Roadmap

![Layer 1](https://img.shields.io/badge/Layer_1%3A_Microkernel_Core_O(1)-COMPLETED-brightgreen?style=for-the-badge)  

![Layer 2](https://img.shields.io/badge/Layer_2%3A_IPC_%26_Synchronization_(User_Mode_SVC)-COMPLETED-brightgreen?style=for-the-badge)  

![Phase 3](https://img.shields.io/badge/Phase_3%3A_Wi--Fi_CYW43_%2B_lwIP_%2B_SSHv2-COMPLETED-brightgreen?style=for-the-badge)  

![Layer 3](https://img.shields.io/badge/Phase_4%3A_Full_MPU_Driver_Isolation-HARDENED_%2F_NEXT-blue?style=for-the-badge)  

![Layer 4](https://img.shields.io/badge/Phase_5%3A_Low_Power_Tickless_%26_Domotics-PLANNED-lightgrey?style=for-the-badge)  


## Contents
1. [Overview](#overview)
2. [Study Book & Architecture Docs](#study-book--architecture-docs)
3. [Milestone: Layer 1 (Microkernel Core O(1))](#milestone-layer-1-microkernel-core-o1)
4. [Milestone: Layer 2 (IPC & Synchronization)](#milestone-layer-2-ipc--synchronization)
5. [Milestone: Phase 3 (Wi-Fi CYW43439, lwIP & SSHv2)](#milestone-phase-3-wi-fi-cyw43439-lwip--sshv2)
6. [Milestone: Protection & Safety (MPU / CPACR / SVC)](#milestone-protection--safety-mpu--cpacr--svc)
7. [Observational Notes](#observational-notes)
8. [Prerequisites](#prerequisites)
9. [Building, Testing & Flashing](#building-testing--flashing)
10. [Serial Console & SSH Access](#serial-console--ssh-access)

---

## Overview
MagentaRTOS provides a deterministic **O(1) priority preemptive + Round-Robin** execution environment engineered specifically for the **RP2350 (ARM Cortex-M33 / ARMv8-M)** architecture. It combines hardware stack-limit enforcement (`PSPLIM` / `MSPLIM`), PMSAv8 MPU isolation, RP2350 coprocessor hardening (`CPACR`), Lazy FPU stacking, a validated `SVC` syscall gatekeeper (`0..34`), full **User-Mode IPC & Synchronization** via opaque kernel handles, native **CYW43439 Wi-Fi + `lwIP NO_SYS=0`**, and an embedded **SSHv2 server (`magenta_sshd`)** connected directly to the **Unprivileged User-Mode Magenta Shell**.

## Study Book & Architecture Docs
All theoretical foundations, ARMv8-M / RP2350 hardware details, architectural decisions (ADRs), and real silicon measurements are documented in the **[MagentaRTOS Study Book](docs/book/README.md)**:
* [Chapter 0 — Genesis, History & Microkernel Vision](docs/book/00_storia_e_visione.md)
* [Chapter 1 — Hardware Foundations: ARMv8-M (Cortex-M33) & RP2350](docs/book/01_architettura_rp2350_armv8m.md)
* [Chapter 2 — Microkernel Core, Porting & O(1) Scheduler](docs/book/02_kernel_core_e_scheduler_o1.md)
* [Chapter 3 — Synchronization, IPC & Message Passing in User Mode](docs/book/03_ipc_e_sincronizzazione.md)
* [Chapter 5 — Embedded Networking, Wi-Fi CYW43439 & SSHv2 Server](docs/book/05_networking_wifi_lwip_e_ssh.md)
* ADRs: [ADR-0001](docs/book/adr/ADR-0001-microkernel-architecture.md) · [ADR-0002](docs/book/adr/ADR-0002-o1-scheduler-32-priorities.md) · [ADR-0003](docs/book/adr/ADR-0003-kernel-object-handles-and-ipc.md) · [ADR-0004](docs/book/adr/ADR-0004-networking-lwip-cyw43-and-sshv2.md)

## Milestone: Layer 1 (Microkernel Core O(1))

### Architecture & Scheduling
* **O(1) Real-Time Scheduler**: 32 priority levels (`0` reserved for Idle, `1..31` for tasks) using a `uint32_t` priority bitmap + single-instruction ARM Thumb-2 `CLZ`, backed by per-priority circular doubly-linked ready queues (Round-Robin within equal priority).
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

## Milestone: Phase 3 (Wi-Fi CYW43439, lwIP & SSHv2)

### Native Networking & Embedded SSHv2 (`TEST=L3`, `ADR-0004`)
* **CYW43439 Driver (`async_context_magenta`)**: Hooks `pico_cyw43_arch` via `PICO_CYW43_ARCH_HEADER=cyw43_arch_magenta.h`. `IO_IRQ_BANK0` (GPIO 24 `WL_HOST_WAKE`) runs at `OS_BASEPRI_KERNEL (0xA0)` and wakes `Task_Cyw43` via `OS_EventSetFromISR()` (verified live over WPA2-AES with `0` ISR errors).
* **Native `lwIP NO_SYS=0` Port**: `sys_sem_t`, `sys_mutex_t`, `sys_mbox_t` (over `os_fifo`), `sys_thread_new`, and `pico_lwip_custom_lock_tcpip_core` (sharing `cyw43_mtx`), plus a pure reconnection FSM (`10s → 20s → 40s` backoff, `LEAVE` + `500 ms` settle on stall, `SO_KEEPALIVE 30s/10s/3`).
* **Embedded SSHv2 Server (`magenta_sshd`)**: Built with zero external dependencies on **Mbed TLS 3.6.6** (`pico-sdk`) + **RP2350 Hardware SHA-256 (`0x400F8000`, `MBEDTLS_SHA256_ALT`, MMIO direct)** + **`pico_rand`**.
  * Disables `MBEDTLS_ENTROPY_C` to avoid permanent `BOOTROM_LOCK_SHA_256` deadlocks, enforces single-SHA-256-context serialization via `g_crypto_mutex`, and confines all Mbed TLS allocations to a deterministic **32 KB static pool** (measured peak: **`3912 B`**, `0 B` leaks).
  * Negotiates modern RFC 4251–4254 + RFC 8731/5656/4344/6668 algorithms out-of-the-box with **`OpenSSH_10.2p1`**: `curve25519-sha256`, `ecdsa-sha2-nistp256` (persistent host key + publickey auth), `aes128-ctr`, `hmac-sha2-256`, lossless `rx_pend[1024]` flow control, complete TX drain post-`DONE`, and pipe-safe `CHANNEL_EOF`.
* **User-Mode SSH Shell**: Multi-channel console (`SYSCALL_GET_NET_INFO = 33`, `SYSCALL_CONSOLE_SESSION = 34` with `acked_gen`) connects `magenta_sshd` to `Task_SshShell` running in **100% Unprivileged User Mode (`CONTROL = 3`)**.
* **Mandatory On-Silicon Self-Test (Fail-Closed)**: On boot, `Task_NetSsh` verifies RP2350 hardware crypto KATs and runs a full lwIP loopback (`127.0.0.1:22`) SSHv2 `exec "uptime"` test against User-Mode `Task_SshShell` + ephemeral key revocation check (`~1.27 s`) before opening `0.0.0.0:22`.
* **Live Over-the-Air Measurements on Pico 2 W/WH** (`TEST=L3`: `454 KB` Flash, `178 KB / 520 KB` static SRAM): verified live over home 2.4 GHz WPA2-AES Wi-Fi + DHCP + real `OpenSSH_10.2p1` interactive session (`Task_Cyw43 620/4096 B`, `tcpip_thread 720/4096 B`, `Task_NetSsh 3128/8192 B`, `Task_SshShell 936/2048 B`, `tx_drop=0`, `drift=0 ms`, `0 faults`).

## Milestone: Protection & Safety (MPU / CPACR / SVC)

### Hardening Active & Next Phases
* **PMSAv8 MPU**: Zero direct MMIO and NULL-page protection in User Mode (only physical Flash RO+Exec and dynamic per-task Stack RW+XN).
* **Deferred-Write Syscall Defense**: `OS_Syscall_ValidateBlockingOut` enforces output buffers strictly above `frame + hw_frame_size` (`32 B` / `104 B` FPU) on `QueueRecv` and `EventWait`.
* **Stack & Coprocessor Guards**: `PSPLIM = stack_base + 104`, `MSPLIM = __StackBottom`, and `CPACR` hardening (`CP0` GPIO, `CP4` double, `CP7` RCP restricted to Privileged-Only).
* **Stateless User Formatter & ELF Verification**: `os_fmt` + automated post-build ELF check (`--test L1|L2|L3`) verifying `CLZ` and zero transitive SRAM/coprocessor calls from User Mode (`49` clean functions on `L3`).
* **Anti-Lockup Fault Recorder + Emergency Fault Stack**: `FAULT_TRAMPOLINE` pivots onto a dedicated 512 B `os_fault_stack`, arms `watchdog_reboot` first, records `CFSR`/`HFSR`/`MMFAR`/`BFAR`/task in `.uninitialized_data`, and reports diagnostics on reboot.
* **Next (Phase 4 & 5)**: Isolate network/console drivers into unprivileged MPU domains + per-task IPC capabilities/quotas (Phase 4), then Tickless Idle / Low Power, Secure Boot/OTP secret storage, and 24/7 home-automation tasks (Phase 5).

---

## Observational Notes

### Execution Jitter & Phase Drift
During early multi-tasking tests with relative `OS_Delay(250)`, a cumulative phase drift ($T_{\text{real}} = T + C + J$) was observed; Layer 1 provides `OS_DelayUntil` for zero-drift periodic scheduling, verified at `drift=0 ms` against `timer0_hw`.

### Acoustic Feedback (Capacitor Squeal)
The hardware emits a faint ~1 kHz tone during idle cycles due to MLCC piezoelectric resonance across `WFI ↔ Active` transitions at 1000 Hz, motivating Tickless Idle in Phase 5.

---

## Prerequisites
* **Toolchain**: `arm-none-eabi-gcc` (ARM GCC Compiler), `cmake`, `ninja-build` (or `make`).
* **Pico SDK**: Pico SDK 2.x with `PICO_SDK_PATH` configured for `rp2350` (includes `cyw43-driver`, `lwip`, and `mbedtls 3.6.6`).
* **Flashing / Serial / SSH**: `picotool`, `picocom`, and `ssh` (`OpenSSH`).

## Building, Testing & Flashing

1. **Run All Host Unit & Real OpenSSH E2E Tests (ASan + UBSan + `[NO-PRINTF-NET]`)**:
   ```bash
   ./Magenta/scripts/run_host_tests.sh
   ```
   Runs `[NO-PRINTF-NET]`, `test_kernel_host` (6/6), `test_ipc_host -DMAGENTA_TEST_SYS_ARCH` (10/10), and `test_ssh_host` (5/5 blocks including 6 real `OpenSSH` E2E scenarios, 1-bit MAC/ciphertext flip, 64 B backpressure drain, and 21.6 KB lossless shell streaming).

2. **Configure Local Wi-Fi & SSH Secrets for `TEST=L3`** *(excluded from git)*:
   ```bash
   ssh-keygen -t ecdsa -b 256 -f ~/.ssh/id_magenta_ecdsa
   python3 Magenta/scripts/gen_ssh_secrets.py \
     --ssid "YOUR_2.4GHZ_WIFI" \
     --pass "YOUR_WIFI_PASSWORD" \
     --pubkey ~/.ssh/id_magenta_ecdsa.pub
   ```
   *(If `Magenta/config/wifi_secrets.h` is omitted, `TEST=L3` still initializes CYW43439 and passes all hardware crypto & loopback SSH self-tests in `UNCONFIGURED` mode.)*

3. **Build for Raspberry Pi Pico 2 W / WH (RP2350)**:
   * **Layer 1 (Microkernel + IPC + USB Shell, `tests/main.c`):**
     ```bash
     cmake -G Ninja -S Magenta -B build -DTEST=L1 && cmake --build build
     ```
   * **Layer 2 (100% User-Mode Transitive PI + `os_fifo` + Event Flags, `tests/test_sync.c`):**
     ```bash
     cmake -G Ninja -S Magenta -B build_l2 -DTEST=L2 && cmake --build build_l2
     ```
   * **Phase 3 (CYW43439 Wi-Fi + `lwIP NO_SYS=0` + `magenta_sshd` + User-Mode SSH Shell, `tests/test_net_ssh.c`):**
     ```bash
     cmake -G Ninja -S Magenta -B build_l3 -DTEST=L3 && cmake --build build_l3
     ```
   *(Every build automatically runs `Magenta/scripts/check_elf_user_isolation.py --test ${TEST}` on `Magenta.elf`.)*

4. **Flash via `picotool`**:
   ```bash
   picotool load -f -x build/Magenta.uf2      # Layer 1 + Shell
   picotool load -f -x build_l2/Magenta.uf2   # Layer 2 Full User-Mode IPC Suite
   picotool load -f -x build_l3/Magenta.uf2   # Phase 3 Wi-Fi + lwIP + SSHv2
   ```

---

## Serial Console & SSH Access

### USB CDC Serial Console
```bash
picocom -b 115200 /dev/ttyACM0       # Linux
picocom -b 115200 /dev/cu.usbmodem101 # macOS
```
*(Exit `picocom` with `Ctrl+A` then `Ctrl+Q`.)*

### SSH Over Wi-Fi (`TEST=L3`)
Check the assigned IPv4 address and persistent host-key fingerprint via `net` on USB CDC, then connect:
```bash
ssh -i ~/.ssh/id_magenta_ecdsa magenta@<PICO_IP>
```

Available commands in the User-Mode shell (both USB and SSH): `help`, `ps`, `ipc`, `net`, `uptime`, `mem`, `faults`, `reboot`, `exit`, and `villain <timer|resets|gpio|stkof|stkedge|spbad|syscall|ipc_sp>`.
