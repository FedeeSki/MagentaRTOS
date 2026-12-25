# MagentaRTOS — Libro di Studio

> **Architettura, Teoria e Implementazione di un Microkernel Real-Time su ARMv8-M (Raspberry Pi Pico 2 WH / RP2350)**

Questo libro accompagna passo dopo passo lo sviluppo di **MagentaRTOS**, documentando sia i **principi teorici** di Sistemi Operativi e Architettura degli Elaboratori, sia l'**evoluzione storica** e le **decisioni ingegneristiche (ADR)** prese sul silicio reale RP2350 — fino all'obiettivo finale di un microkernel privato, isolato via hardware e accessibile via SSH per la domotica domestica.

Questo è il diario tecnico del progetto. Per la teoria spiegata da zero, con schemi, simulatori ed esercizi, c'è il libro [Sistemi operativi e real-time](../libro/README.md).

---

## Indice dei Capitoli

| Cap. | Titolo | Stato | Layer / Tema |
|---:|---|---|---|
| 0 | [Genesi, Evoluzione Storica e Visione Microkernel](00_storia_e_visione.md) | Completo | Storia del progetto, osservazioni fisiche, diagnosi v0.x, roadmap |
| 1 | [Fondamenti Hardware: ARMv8-M (Cortex-M33) e RP2350](01_architettura_rp2350_armv8m.md) | Completo | Modalità CPU, MSP/PSP, PSPLIM, NVIC, Lazy FPU, Memory Map RP2350, PMSAv8 |
| 2 | [Microkernel Core, Porting ARMv8-M e Scheduler Real-Time $O(1)$](02_kernel_core_e_scheduler_o1.md) | Completo | TCB ABI, `BASEPRI_MAX`, `PSPLIM+104`, `CPACR`, Bitmap+`CLZ`, Time 64-bit, Fault Recorder, Magenta Shell |
| 3 | [Sincronizzazione, IPC e Message Passing in User Mode](03_ipc_e_sincronizzazione.md) | Completo | Opaque Handles, Named Registry, Semaphores, Mutex PI transitiva & Deadlock, `os_fifo`, Event Flags, `SVC 12..32` |
| 4 | [Isolamento Hardware, Capability e Fault Containment](04_isolamento_mpu_capability_e_fault_recovery.md) | Completo | Capability & Quote IPC, `KERNEL_ONLY`, Linker `.magenta_kernel_secrets`, MPU `REG 2..5`, FPU Scrubbing, Fault Containment senza reboot |
| 5 | [Networking Embedded, Wi-Fi CYW43439 e Server SSHv2](05_networking_wifi_lwip_e_ssh.md) | Completo | `async_context_magenta` (`IO_IRQ_BANK0@0xA0`), `lwIP NO_SYS=0`, SHA-256 HW RP2350, `magenta_sshd` (Mbed TLS 3.6.6 + **Post-Quantum `mlkem768x25519-sha256` / ML-KEM-768**), Shell SSH User Mode |
| 6 | [Filesystem Persistente, Shell POSIX, Editor `nano` e Runtime C](06_filesystem_shell_nano_e_runtime_c.md) | Completo | MagentaFS Copy-on-Write power-safe, VFS `SVC 37..51`, shell e `nano` su PTY SSH, `mcc` (compilatore + VM C) isolato in `Task_UserApp` |
| 7 | BSP User-Space, Tickless Low Power e Watchdog H24 *(in arrivo — Fase 5B)* | Pianificato | Driver User-Mode (`USER_DEVICE_MMIO` + IRQ forwarding), Tickless Idle, TRNG HW 192-bit, Watchdog H24, avvio automatico dei programmi |

---

## Architecture Decision Records (ADR)

Ogni decisione progettuale rilevante è registrata con contesto, alternative valutate, scelta adottata e conseguenze:

- [ADR-0001: Architettura Microkernel rigoroso (User-Mode Services & Drivers)](adr/ADR-0001-microkernel-architecture.md)
- [ADR-0002: Scheduler Real-Time $O(1)$ a 32 priorità con Bitmap + `CLZ`](adr/ADR-0002-o1-scheduler-32-priorities.md)
- [ADR-0003: Kernel Object Table, Opaque Handles e Semantica IPC via `SVC`](adr/ADR-0003-kernel-object-handles-and-ipc.md)
- [ADR-0004: Networking Wi-Fi CYW43439, Port `lwIP NO_SYS=0` e Server SSHv2 (`magenta_sshd`)](adr/ADR-0004-networking-lwip-cyw43-and-sshv2.md)
- [ADR-0005: Domini MPU PMSAv8, Capability per-Task, FPU Scrubbing e Fault Containment](adr/ADR-0005-mpu-domains-capabilities-and-fault-containment.md)
- [ADR-0006: Scambio Chiavi SSHv2 Post-Quantum Ibrido `mlkem768x25519-sha256`](adr/ADR-0006-post-quantum-sshv2-mlkem768x25519.md)
- [ADR-0007: MagentaFS, Shell POSIX, Editor `nano` e Runtime C in User Mode](adr/ADR-0007-magentafs-nano-and-userland-c-runtime.md)
- [ADR-0008: Lista di Accesso IPC per Task](adr/ADR-0008-per-task-ipc-access-list.md)

---

## Convenzioni del Libro

- Ogni concetto teorico è collegato direttamente al codice sorgente in [`Magenta/rtos/`](../../Magenta/rtos/) e verificato sperimentalmente su hardware **Raspberry Pi Pico 2 WH (RP2350)**.
- I riferimenti hardware (registri, indirizzi di memoria, comportamento delle eccezioni) sono verificati contro la **ARMv8-M Architecture Reference Manual** e il **datasheeet / SDK ufficiale RP2350**.
- Il formato Markdown è compatibile con GitHub e strutturato per poter generare un sito/PDF con `mdBook` o `Pandoc` in qualsiasi momento.
