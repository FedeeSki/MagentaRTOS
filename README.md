# MagentaRTOS

Preemptive Real-Time Microkernel Operating System (RTOS) engineered for the **Raspberry Pi Pico 2 W / WH (RP2350)** with native ARMv8-M (Cortex-M33) hardware isolation.

<img src="https://docs.sunfounder.com/projects/pico-2w-kit/en/latest/_images/pin_pic3.png" alt="Pi Pico 2" width="50%"/>


## Roadmap

![Layer 1](https://img.shields.io/badge/Layer_1%3A_Microkernel_Core_O(1)-COMPLETED-brightgreen?style=for-the-badge)  

![Layer 2](https://img.shields.io/badge/Layer_2%3A_IPC_%26_Synchronization_(User_Mode_SVC)-COMPLETED-brightgreen?style=for-the-badge)  

![Layer 3](https://img.shields.io/badge/Layer_3%3A_Protection_%26_Safety_(MPU%2FCPACR%2FSVC)-HARDENED_%2F_WIP-blue?style=for-the-badge)  

![Layer 4](https://img.shields.io/badge/Layer_4%3A_Wi--Fi%2FSSH_%26_Low_Power_Drivers-PLANNED-lightgrey?style=for-the-badge)  


## Contents
1. [Overview](#overview)
2. [Study Book & Architecture Docs](#study-book--architecture-docs)
3. [Milestone: Layer 1 (Microkernel Core O(1))](#milestone-layer-1-microkernel-core-o1)
4. [Milestone: Layer 2 (IPC & Synchronization)](#milestone-layer-2-ipc--synchronization)
5. [Milestone: Layer 3 (Protection & Safety)](#milestone-layer-3-protection--safety)
6. [Observational Notes](#observational-notes)
7. [Prerequisites](#prerequisites)
8. [Building, Testing & Flashing](#building-testing--flashing)
9. [Serial Monitoring & Magenta Shell](#serial-monitoring--magenta-shell)

---

## Overview
MagentaRTOS provides a deterministic **O(1) priority preemptive + Round-Robin** execution environment engineered specifically for the **RP2350 (ARM Cortex-M33 / ARMv8-M)** architecture. It combines hardware stack-limit enforcement (`PSPLIM` / `MSPLIM`), PMSAv8 MPU isolation, RP2350 coprocessor hardening (`CPACR`), Lazy FPU stacking, a validated `SVC` syscall gatekeeper (`0..32`), full **User-Mode IPC & Synchronization** via opaque kernel handles, and an interactive **User-Mode Magenta Shell** over USB CDC.

## Study Book & Architecture Docs
All theoretical foundations, ARMv8-M / RP2350 hardware details, architectural decisions (ADRs), and real silicon measurements are documented in the **[MagentaRTOS Study Book](docs/book/README.md)**:
* [Chapter 0 — Genesis, History & Microkernel Vision](docs/book/00_storia_e_visione.md)
* [Chapter 1 — Hardware Foundations: ARMv8-M (Cortex-M33) & RP2350](docs/book/01_architettura_rp2350_armv8m.md)
* [Chapter 2 — Microkernel Core, Porting & O(1) Scheduler](docs/book/02_kernel_core_e_scheduler_o1.md)
* [Chapter 3 — Synchronization, IPC & Message Passing in User Mode](docs/book/03_ipc_e_sincronizzazione.md)
* [ADR-0001 — Strict Microkernel Architecture](docs/book/adr/ADR-0001-microkernel-architecture.md) · [ADR-0002 — O(1) 32-Priority Bitmap + CLZ Scheduler](docs/book/adr/ADR-0002-o1-scheduler-32-priorities.md) · [ADR-0003 — Kernel Object Table, Opaque Handles & IPC via SVC](docs/book/adr/ADR-0003-kernel-object-handles-and-ipc.md)

## Milestone: Layer 1 (Microkernel Core O(1))

### Architecture & Scheduling
* **O(1) Real-Time Scheduler**: 32 priority levels (`0` reserved for Idle, `1..31` for tasks) using a `uint32_t` priority bitmap + single-instruction ARM Thumb-2 `CLZ`, backed by per-priority circular doubly-linked ready queues (Round-Robin within equal priority).
* **64-bit Time & Zero-Drift Delays**: 1 ms `SysTick` with `uint64_t` tick counter (`os_tick_t`), doubly-linked sorted sleep/timeout queue (`O(1)` early removal), relative `OS_Delay`, and drift-free periodic `OS_DelayUntil` (`OS_ERR_OVERRUN`).
* **Task Lifecycle & Accounting**: `READY`, `RUNNING`, `BLOCKED`, `SLEEPING`, `TERMINATED` states, optional task argument (`OS_TaskCreateWithArg`), clean `OS_TaskExit()` with owned-mutex release, microsecond CPU accounting (`timer0_hw->timerawl`), and `0xA5A5A5A5` stack high-water mark.
* **User-Mode Magenta Shell**: Runs unprivileged over non-blocking TX/RX kernel ring buffers (`Task_Console`, `0 ms` tick drift under load) with `help`, `ps`, `ipc`, `uptime`, `mem`, `faults`, `reboot`, and on-demand `villain` hardware security self-tests.

### Hardware Porting (ARM Cortex-M33 / RP2350)
* **Context Switching**: `PendSV` handler with Lazy FPU stacking (`EXC_RETURN[4]`), bilateral `PSP` bounds guard, `EXC_RETURN` validation before `BX LR`, and compile-time `_Static_assert` ABI checks.
* **Nestable Critical Sections**: ARMv8-M `MSR BASEPRI_MAX` (`0xA0`) with strict NVIC hierarchy (`SVCall=0xA0 < SysTick=0xC0 < PendSV=0xE0`), keeping hardware IRQs (`< 0xA0`, e.g. USB at `0x80`) responsive.
* **Static Allocation**: 32-byte MPU-aligned task stacks (`OS_TASK_STACK_DEFINE`) and 8-byte aligned TCBs (`OS_TASK_TCB_DEFINE`), zero dynamic allocation in the kernel.

## Milestone: Layer 2 (IPC & Synchronization)

### Opaque Kernel Object Table & User-Mode SVC ABI (`12..32`)
* **Zero-Malloc Static Pools** (`ADR-0003`, compile-time configurable): `OS_MAX_SEMS=16`, `OS_MAX_MUTEXES=16`, `OS_MAX_QUEUES=8` (`8 × 512 B = 4096 B` zero-fragmentation static storage), `OS_MAX_EVENTS=8`.
* **Bit-Packed Opaque Handles**: `os_handle_t` `[0 | type:3 | gen:20 | idx:8]` with generation counter incremented on every `Destroy` (use-after-free protection) and global **Named IPC Registry** (`OS_IpcFind`, strict `< 16`-byte validation without truncation).
* **Unified Wait + Timeout**: Doubly-linked `sleep_list`, single atomic wakeup path `OS_Kernel_WakeTask` with safe stacked-`R0` writeback (`wait_ret_slot`), uniform `OS_ERR_TIMEOUT` across all four primitives, and dynamic priority-ordered wakeup (FIFO tie-break).
* **Semaphores**: Binary and Counting Semaphores with timeout, `Destroy` (`OS_ERR_DESTROYED`), and `OS_SemPostFromISR`.
* **Recursive Mutexes**: Timeout, circular deadlock detection (`OS_ERR_DEADLOCK`), and **3-level Transitive Priority Inheritance** up to `OS_MAX_MUTEXES` hops (recalculated on unlock, timeout, and `OS_TaskExit`), verified live on Pico 2 W/WH in **100% User Mode** (`TEST=L2`, 0 privileged app tasks) under an active CPU-bound disturber (`TaskH` acquires `M2` in `120 ms` vs `650 ms` disturber spin).
* **Message Queues (`os_fifo`)**: Thread-safe ring buffers with direct handoff, atomic FIFO sender promotion on `Recv`, timeout, `Destroy` waking send & recv waiters, and `OS_QueueSendFromISR`.
* **Event Flags**: 32-bit bitmasks supporting `WAIT_ANY`, `WAIT_ALL`, `CLEAR_ON_EXIT`, multi-waiter broadcast, `Destroy`, and `OS_EventSetFromISR` (all `FromISR` APIs guarded by `OS_Port_IsSafeFromISR()`).

## Milestone: Layer 3 (Protection & Safety)

### Hardening Already Active
* **PMSAv8 MPU**: Zero direct MMIO and NULL-page protection in User Mode (only physical Flash RO+Exec and dynamic per-task Stack RW+XN).
* **Deferred-Write Syscall Defense**: `OS_Syscall_ValidateBlockingOut` enforces output buffers strictly above `frame + hw_frame_size` (`32 B` / `104 B` FPU) on `QueueRecv` and `EventWait`, preventing deferred kernel writes from overwriting `EXC_RETURN` saved by `PendSV` (backed by `EXC_RETURN` verification in `isr_pendsv`).
* **Stack & Coprocessor Guards**: `PSPLIM = stack_base + 104`, `MSPLIM = __StackBottom`, and explicit `CPACR` hardening (`CP0` GPIO, `CP4` double, `CP7` RCP restricted to Privileged-Only).
* **Stateless User Formatter & ELF Verification**: `os_fmt` (`os_u64_divmod` in Flash) + automated post-build ELF check (`--test L1|L2` with mandatory root symbols) verifying `CLZ` and zero transitive SRAM/coprocessor calls from User Mode.
* **Anti-Lockup Fault Recorder + Emergency Fault Stack**: `FAULT_TRAMPOLINE` captures the original `MSP`/`PSP`, clears `MSPLIM`, and pivots onto a dedicated 512 B `os_fault_stack` before entering `OS_Fault_Handler`, which arms `watchdog_reboot` first, records `CFSR`/`HFSR`/`MMFAR`/`BFAR`/task in `.uninitialized_data`, and prints diagnostics on reboot.
* **Next (Phase 3)**: CYW43439 Wi-Fi driver, `lwIP` port over Layer 2 IPC, hardware TRNG/SHA-256 + `wolfSSH` server for private home-automation shell access.

---

## Observational Notes

### Execution Jitter & Phase Drift
During early multi-tasking tests with relative `OS_Delay(250)`, a cumulative phase drift ($T_{\text{real}} = T + C + J$) was observed; Layer 1 provides `OS_DelayUntil` for zero-drift periodic scheduling, verified at `drift=0 ms` against `timer0_hw`.

### Acoustic Feedback (Capacitor Squeal)
The hardware emits a faint ~1 kHz tone during idle cycles due to MLCC piezoelectric resonance across `WFI ↔ Active` transitions at 1000 Hz, motivating Tickless Idle in Layer 4.

---

## Prerequisites
* **Toolchain**: `arm-none-eabi-gcc` (ARM GCC Compiler), `cmake`, `ninja-build` (or `make`).
* **Pico SDK**: Pico SDK 2.x with `PICO_SDK_PATH` configured for `rp2350`.
* **Flashing / Serial**: `picotool` and `picocom`.

## Building, Testing & Flashing

1. **Run Host Unit Tests (with AddressSanitizer & UBSan)**:
   ```bash
   # Layer 1 Core & Syscall Validator suite (6/6)
   gcc -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -DMAGENTA_HOST_TEST \
     -IMagenta/rtos/inc -IMagenta/rtos/port \
     Magenta/rtos/src/os_kernel.c Magenta/rtos/src/os_time.c \
     Magenta/rtos/src/os_sync.c Magenta/rtos/src/os_fifo.c \
     Magenta/rtos/src/os_fmt.c Magenta/rtos/src/os_syscall.c Magenta/rtos/src/os_mpu.c \
     Magenta/tests/host/test_kernel_host.c -o /tmp/test_kernel_host && /tmp/test_kernel_host

   # Layer 2 IPC, Transitive PI, os_fifo, Event Flags & SVC Dispatch suite (8/8)
   gcc -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -DMAGENTA_HOST_TEST \
     -IMagenta/rtos/inc -IMagenta/rtos/port \
     Magenta/rtos/src/os_kernel.c Magenta/rtos/src/os_time.c \
     Magenta/rtos/src/os_sync.c Magenta/rtos/src/os_fifo.c \
     Magenta/rtos/src/os_fmt.c Magenta/rtos/src/os_syscall.c Magenta/rtos/src/os_mpu.c \
     Magenta/tests/host/test_ipc_host.c -o /tmp/test_ipc_host && /tmp/test_ipc_host
   ```

2. **Build for Raspberry Pi Pico 2 W / WH (RP2350)**:
   * **Layer 1 (Microkernel + IPC + Magenta Shell, `tests/main.c`):**
     ```bash
     cmake -G Ninja -S Magenta -B build -DTEST=L1
     cmake --build build
     ```
   * **Layer 2 (100% User-Mode Transitive PI + `os_fifo` + Event Flags, `tests/test_sync.c`):**
     ```bash
     cmake -G Ninja -S Magenta -B build_l2 -DTEST=L2
     cmake --build build_l2
     ```
   *(Every build automatically runs `Magenta/scripts/check_elf_user_isolation.py --test ${TEST}` on `Magenta.elf`.)*

3. **Flash via `picotool`**:
   ```bash
   picotool load -f -x build/Magenta.uf2      # Layer 1 + Shell
   picotool load -f -x build_l2/Magenta.uf2   # Layer 2 Full User-Mode IPC Suite
   ```

---

## Serial Monitoring & Magenta Shell

Connect to the Pico 2 USB CDC console with `picocom` and press `Enter` for the `magenta>` prompt:

```bash
picocom -b 115200 /dev/ttyACM0       # Linux
picocom -b 115200 /dev/cu.usbmodem101 # macOS
```

Available commands in the User-Mode shell: `help`, `ps`, `ipc`, `uptime`, `mem`, `faults`, `reboot`, and `villain <timer|resets|gpio|stkof|stkedge|spbad|syscall|ipc_sp>`.

*(To exit `picocom`: press `Ctrl+A` followed by `Ctrl+Q`.)*
