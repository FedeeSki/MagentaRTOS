# Capitolo 1 — Fondamenti Hardware: ARMv8-M (Cortex-M33) e RP2350

Per capire *perché* MagentaRTOS è progettato in un certo modo, bisogna prima capire con precisione cosa fa il silicio sotto il codice C e Assembly. Il **Raspberry Pi Pico 2 WH** monta il SoC **RP2350** (Raspberry Pi), equipaggiato con:

- **2 core ARM Cortex-M33** (architettura **ARMv8-M Mainline**, clock tipico 150 MHz) con FPU singola precisione (`FPv5-SP-D16`), DSP e **MPU PMSAv8 a 8 regioni** per core.
- **520 KB di SRAM** su 10 banchi (8 banchi striped da 64 KB + 2 scratch bank da 4 KB) e **4 MB di Flash QSPI** esterna (mappata XIP).
- **Periferiche di sicurezza hardware** preziose per un microkernel e per SSH: **TRNG** (True Random Number Generator) e acceleratore **SHA-256**.
- **Modulo wireless Infineon CYW43439** (Wi-Fi 4 802.11n + Bluetooth 5.2) collegato via PIO-SPI.

---

## 1.1 Modello di Esecuzione ARMv8-M: Modalità e Privilegi

Su Cortex-M33 convivono due dimensioni ortogonali:

| Dimensione | Stati possibili | Chi ci gira in MagentaRTOS |
|---|---|---|
| **Execution Mode** | `Thread Mode` / `Handler Mode` | Task in `Thread Mode`; eccezioni/ISR (`SysTick`, `SVC`, `PendSV`, IRQ) in `Handler Mode` |
| **Privilege Level** | `Privileged` / `Unprivileged` | `Handler Mode` è **sempre Privileged**. In `Thread Mode`, il privilegio dipende dal bit `CONTROL.nPRIV` (`0` = Privileged, `1` = Unprivileged) |

### Il registro `CONTROL` (3 bit chiave)
- **Bit 0 (`nPRIV`)**: `0` = Privileged, `1` = Unprivileged (User Mode). Una volta passato a `1`, il codice in Thread Mode **non può più azzerarlo** da solo: l'unico modo per rientrare in modalità Privileged è generare un'eccezione (in particolare `SVC`).
- **Bit 1 (`SPSEL`)**: `0` = usa `MSP` (Main Stack Pointer), `1` = usa `PSP` (Process Stack Pointer). In `Handler Mode` la CPU usa sempre `MSP`.
- **Bit 2 (`FPCA`)**: impostato automaticamente dall'hardware quando il task esegue almeno un'istruzione FPU; controlla il Lazy FPU Stacking.

In MagentaRTOS:
- Il **Microkernel** (boot + `Handler Mode`) usa `MSP` in modalità **Privileged**.
- I **Task utente** (inclusi driver e servizi user-space) usano ciascuno il proprio `PSP` in modalità **Unprivileged** (`CONTROL = 0b11`, cioè `nPRIV=1, SPSEL=1`).
- Solo l'`Idle Task` (o l'invocazione di `WFI` tramite syscall dedicata) richiede privilegio se esegue istruzioni di power management — nel modello microkernel evoluto, anche l'idle o la sleep passeranno attraverso un'interfaccia controllata.

---

## 1.2 Doppio Stack Pointer e Protezione Hardware `PSPLIM`

Una delle differenze più importanti tra **ARMv7-M** (Cortex-M3/M4) e **ARMv8-M** (Cortex-M33) è la presenza dei registri hardware **`MSPLIM`** e **`PSPLIM`**.

```
Indirizzi alti   ┌───────────────────────────────┐ ◄── stack_top (allineato a 8 byte)
                 │  Hardware Frame (R0-R3,R12,   │
                 │  LR, PC, xPSR [+ S0-S15])     │
                 ├───────────────────────────────┤
                 │  Software Frame (R4-R11,      │
                 │  R12, EXC_RETURN [+ S16-S31]) │
                 ├───────────────────────────────┤ ◄── PSP (cresce verso il basso)
                 │        Spazio libero          │
                 │              ▼                │
                 ├───────────────────────────────┤ ◄── PSPLIM = stack_base + 104
                 │  Riserva SW frame (104 B max) │
Indirizzi bassi  └───────────────────────────────┘ ◄── stack_base (allineato a 32 byte)
```

- **Come funziona `PSPLIM` (e il suo limite fondamentale)**: ad ogni context switch, il kernel carica il limite inferiore dello stack dentro `PSPLIM`.
  - Attenzione architetturale: in ARMv8-M, `PSPLIM` protegge gli aggiornamenti di `SP` e lo **stacking hardware** delle eccezioni, ma **non protegge gli store basati su `R0`** (`VSTMDBEQ R0!`, `STMDB R0!`) eseguiti dal kernel in `isr_pendsv`! Per questo MagentaRTOS imposta **`PSPLIM = stack_base + 104`** (`OS_CTX_SW_FRAME_MAX`, riservando sempre 40 B core + 64 B FPU `S16–S31` al salvataggio software) abbinato a un **guard bilaterale** in `isr_pendsv` e `isr_svcall` (vedi Capitolo 2).
- Se `SP` tenta di scendere sotto `PSPLIM`, l'hardware blocca l'operazione **prima della corruzione** e lancia immediatamente un **`UsageFault` con bit `STKOF` (Stack Overflow)**!
- Anche lo stack del kernel (`MSP`) è protetto caricando **`MSPLIM = __StackBottom`** all'inizializzazione (`OS_Init()`).

---

## 1.3 Modello delle Eccezioni, `EXC_RETURN` e Lazy FPU Stacking

Quando scatta un'eccezione (`SysTick`, `SVC`, `PendSV`, IRQ) mentre è in esecuzione un task su `PSP`:

1. **Stacking hardware automatico**: la CPU salva su `PSP` il frame base di **8 registri** (32 byte):
   `R0, R1, R2, R3, R12, LR, ReturnAddress (PC), xPSR`.
   Se `FPCCR.ASPEN=1` e `FPCCR.LSPEN=1` (Lazy Stacking abilitato) e il task aveva usato la FPU (`CONTROL.FPCA=1`), l'hardware **riserva** spazio per `S0–S15` + `FPSCR` senza però copiarli subito in RAM finché l'ISR non esegue davvero un'istruzione FPU — azzerando la latenza per gli ISR puramente interi!
2. **Valore speciale in `LR` (`EXC_RETURN`)**: l'hardware carica in `LR` un codice magico (es. `0xFFFFFFFD` per ritorno a Thread Mode su PSP senza FPU, oppure `0xFFFFFFED` con FPU attiva).
   - Il **bit 4** (`0x10`) indica se lo stack frame contiene il contesto FPU (`0` = FPU presente, `1` = solo intero).
   - Ecco perché in `isr_pendsv` basta `TST LR, #0x10` per decidere se eseguire `VSTMDBEQ` / `VLDMIAEQ` su `S16–S31`.
3. **Priorità NVIC obbligatorie in un RTOS Cortex-M**:
   Su ARM Cortex-M, **un numero più piccolo indica una priorità più alta**. Su RP2350 `NVIC_IPR` espone 4 bit (`0xF0`), mentre `SHPR2`/`SHPR3` in `m33.h` documentano campi a 3 bit (`0xE0`) e il default degli IRQ SDK è `PICO_DEFAULT_IRQ_PRIORITY = 0x80`. Usando **multipli di `0x20`**, la gerarchia di MagentaRTOS è deterministica sia su 3 sia su 4 bit:

   ```
   Priorità ALTA  (0x00..0x80) ──► IRQ hardware critici (USB default 0x80, DMA, PIO/CYW43)
   Priorità MEDIA (0xA0)       ──► SVCall (System Calls sincrone da User Mode)
   Priorità BASSA (0xC0)       ──► SysTick (tick di sistema 1 ms)
   Priorità MINIMA (0xE0)      ──► PendSV (Context Switch differito)
   ```

   **Perché `PendSV` DEVE essere strettamente la priorità più bassa?**
   Perché il context switch può avvenire *solo* quando nessun altro ISR è attivo. Se `SysTick` e `PendSV` avessero la stessa priorità (come nella versione v0.4), `SysTick` non potrebbe mai prelazionare un `PendSV` in coda o viceversa in modo deterministico; inoltre `SVCall` (`0xA0`) deve avere priorità superiore a `PendSV` (`0xE0`) affinché una syscall possa impostare `PENDSVSET` e completare pulitamente il proprio ritorno prima che `PendSV` esegua il cambio di contesto via tail-chaining.

4. **Sezioni Critiche con `BASEPRI_MAX` vs `PRIMASK`**:
   - `CPSID I` / `CPSIE I` agisce su `PRIMASK`: blocca **tutti** gli interrupt (tranne NMI e HardFault), degradando la latenza degli interrupt hardware ad alta priorità e non gestendo l'annidamento.
   - Su ARMv8-M Mainline usiamo **`MSR BASEPRI_MAX, #0xA0`**: blocca `SVCall` (`0xA0`), `SysTick` (`0xC0`) e `PendSV` (`0xE0`) **lasciando comunque servire gli IRQ hardware ad alta priorità (`< 0xA0`, es. USB a `0x80`)**, ed è **naturalmente annidabile** salvando/ripristinandone il valore precedente. *Regola ferrea*: nessun ISR hardware a priorità `< 0xA0` può invocare API dello scheduler, del time manager o di `os_sync`.

---

## 1.4 Memory Map Reale dell'RP2350 (e differenze critiche con RP2040)

Uno degli errori più frequenti migrando codice da RP2040 a RP2350 è assumere che gli indirizzi delle periferiche siano identici. **Non lo sono.** Gli indirizzi ufficiali verificati da `rp2350/hardware_regs/include/hardware/regs/addressmap.h` sono:

| Area | Indirizzo Base | Fine / Dimensione | Note di sicurezza MPU |
|---|---|---|---|
| **Boot ROM** | `0x00000000` | — | ROM di sistema RP2350 (RO/RX se necessaria a helper SDK, **non** alias NS della Flash!) |
| **Flash XIP (Cached)** | `0x10000000` | `0x13FFFFFF` | Codice e costanti `const` del firmware (`RO + Exec` per i task) |
| **SRAM (520 KB)** | `0x20000000` | `0x20081FFF` | **Default NO-ACCESS** in User Mode; esposte solo finestre dinamiche per-task (Stack + Data/BSS privata + eventuale buffer IPC) |
| **SYSINFO / SYSCFG** | `0x40000000` | `0x4000FFFF` | Solo Kernel |
| **CLOCKS / PSM / RESETS** | `0x40010000` | `0x40027FFF` | **CRITICO — SOLO KERNEL!** (Un task utente non deve mai poter resettare periferiche o fermare i clock!) |
| **IO_BANK0** | `0x40028000` | `0x4002FFFF` | Solo driver GPIO (o Kernel) |
| **IO_QSPI / PADS_QSPI** | `0x40030000` / `0x40040000` | — | **CRITICO — SOLO KERNEL!** (Controlla i pin fisici della Flash XIP!) |
| **PADS_BANK0** | `0x40038000` | `0x4003FFFF` | Solo driver GPIO |
| **ACCESSCTRL / BUSCTRL** | `0x40060000` | `0x4006FFFF` | **CRITICO — SOLO KERNEL!** (Controlla accessi bus/DMA/Core) |
| **UART0 / UART1** | `0x40070000` / `0x40078000` | 32 KB ciascuno | Assegnabile chirurgicamente al solo Driver Task UART |
| **SPI0 / SPI1 / I2C0 / I2C1** | `0x40080000` – `0x4009FFFF` | 32 KB ciascuno | Assegnabili ai rispettivi Driver Task |
| **ADC / PWM** | `0x400A0000` / `0x400A8000` | 32 KB ciascuno | Sensori / attuatori domotica |
| **TIMER0 / TIMER1** | `0x400B0000` / `0x400B8000` | 32 KB ciascuno | Solo Kernel / Driver Timer (su RP2040 era `0x40054000`) |
| **WATCHDOG / POWMAN / TICKS** | `0x400D8000` / `0x40100000` | — | **CRITICO — SOLO KERNEL!** |
| **TRNG / SHA256** | `0x400F0000` / `0x400F8000` | 32 KB ciascuno | Acceleratori crypto hardware per SSH e sicurezza! |
| **DMA / USBCTRL / PIO0–2** | `0x50000000` / `0x50100000` / `0x50200000` | — | Solo Kernel o Driver dedicati (es. PIO per CYW43 Wi-Fi) |
| **SIO (Single-Cycle IO)** | `0xD0000000` | `0xD000FFFF` | GPIO veloci, FIFO inter-core, spinlock: in un microkernel va concesso solo al Driver GPIO (non a tutti i task!) |
| **PPB (Private Peripheral Bus)** | `0xE0000000` | `0xE00FFFFF` | NVIC, SysTick, SCB, MPU: **hardware-protected**, accessibile sempre solo in modalità Privileged |

> **Nota storica**: nella versione `v0.4`, `REG_UART` copriva `0x40010000–0x4003FFFF`, che su RP2350 includeva `CLOCKS`, `PSM`, `RESETS` e `IO_QSPI` lasciando fuori `UART0` (`0x40070000`). Correggere questa mappa in Fase 4 è fondamentale per rendere davvero impenetrabile il microkernel.

---

## 1.5 La MPU PMSAv8 (ARMv8-M)

Rispetto alla vecchia MPU ARMv7-M (che imponeva dimensioni potenze di 2 e allineamenti rigidi), la **PMSAv8** del Cortex-M33 è enormemente più flessibile per un microkernel:

- **8 regioni hardware** (`RNR = 0..7`), definite da una coppia **`RBAR` (Base Address)** e **`RLAR` (Limit Address)** con granularità di **32 byte** (i 5 bit bassi di `RBAR` sono attributi, i 5 bit bassi di `RLAR` sono implicitamente `0x1F` — quindi il limite effettivo è `(RLAR & ~0x1F) | 0x1F`).
- **Regola ferrea**: due regioni abilitate **NON devono mai sovrapporsi**, altrimenti qualsiasi accesso nella zona sovrapposta scatena un **`MemManage Fault` immediato**.
- **Attributi memoria (`MAIR0`)**:
  - `Attr 0 = 0xFF`: Normal Memory, Inner/Outer Write-Back Read/Write Allocate (Flash e SRAM).
  - `Attr 1 = 0x04`: Device-nGnRE (periferiche MMIO, nessun riordino/caching).
- **`MPU_CTRL.PRIVDEFENA = 1`**: abilita la *Background Region* **solo per codice Privileged**. Il microkernel vede tutto senza sprecare regioni MPU; i task Unprivileged non vedono *nulla* se non le loro regioni esplicite (principio del minimo privilegio).

### Budget delle 8 Regioni MPU per il Microkernel MagentaRTOS

Con 8 regioni hardware per core, il layout implementato in Fase 4 ([ADR-0005](adr/ADR-0005-mpu-domains-capabilities-and-fault-containment.md)) assegna le regioni PMSAv8 come segue:

| Slot | Tipo | Scopo | Permessi User |
|---:|---|---|---|
| `0` | Statica (`REG_FLASH_XIP`) | Flash User XIP `[XIP_BASE, __magenta_user_flash_end__ - 1]` (esclude `.magenta_kernel_secrets`) | `RO`, `Exec` |
| `1` | Dinamica (`REG_STACK`) | **Stack del task attivo** (abbinato a `PSPLIM = stack_base + 104`) | `RW`, `XN` |
| `2` | Dinamica (per-task) | **Dominio 0** (`USER_RW_DATA`, `USER_RO_DATA` in `.magenta_user_domains` o `USER_DEVICE_MMIO` allowlisted) | `RW`/`RO`, `XN` |
| `3` | Dinamica (per-task) | **Dominio 1** (es. buffer condiviso asimmetrico `RW|SHARED` / `RO|SHARED`) | `RW`/`RO`, `XN` |
| `4` | Dinamica (per-task) | **Dominio 2** (es. finestra MMIO non-critica da 4 KB come `UART0`, `I2C0`, `SPI0`, `ADC`, `PWM`, `TIMER1`) | `RW` Device, `XN` |
| `5` | Dinamica (per-task) | **Dominio 3** (quarto slot per-task; disabilitato con `RLAR = 0` se inutilizzato) | `RW`/`RO`/Device, `XN` |
| `6` | Riservata | Disabilitata (`RLAR = 0`) — espansione futura | Nessuno |
| `7` | Riservata | Disabilitata (`RLAR = 0`) — espansione futura | Nessuno |

Questa partizione in **1 regione statica + 5 regioni dinamiche per-task (zero-first a ogni context switch)** isola la pagina NULL (`0x00000000`), la SRAM kernel, i segreti Flash (`.magenta_kernel_secrets`) e tutte le periferiche critiche (`TIMER0`, `RESETS`, `WATCHDOG`, `DMA`, `SIO`, `PPB`, `IO_BANK0`) al di fuori della vista dei task Unprivileged.
