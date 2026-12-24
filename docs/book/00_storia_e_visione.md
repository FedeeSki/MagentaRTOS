# Capitolo 0 — Genesi, Evoluzione Storica e Visione Microkernel

Questo capitolo preserva la memoria tecnica di come è nato **MagentaRTOS**, documentando le scelte fatte nella prima fase di prototipazione (Dicembre 2025 – Aprile 2026), le osservazioni sperimentali reali sul Raspberry Pi Pico 2 e il passaggio dalla versione prototipale (`v0.x`) all'architettura **Microkernel Real-Time** definitiva.

---

## 0.1 Perché scrivere un RTOS da zero

Scrivere un sistema operativo real-time da zero su un microcontrollore moderno come l'**RP2350** (ARM Cortex-M33, ARMv8-M) obbliga ad affrontare di prima mano i meccanismi che nei sistemi general-purpose (Linux, macOS, Windows) sono nascosti da milioni di righe di codice:

- Come la CPU passa da un flusso di esecuzione a un altro salvando esattamente lo stato architetturale su stack diversi (`MSP` vs `PSP`).
- Cosa significa *determinismo temporale* rispetto al *throughput* medio.
- Come l'hardware impone i confini di sicurezza (privilegio `nPRIV`, `PSPLIM`, regioni MPU `RBAR`/`RLAR`) e come un programma non privilegiato chiede servizi al kernel attraverso un'eccezione sincrona (`SVC`).
- Perché un'astrazione di sincronizzazione mal progettata genera *priority inversion* o deadlock.

L'obiettivo pratico finale di MagentaRTOS è altrettanto concreto: **eseguire nodi di domotica domestica totalmente privati** su Raspberry Pi Pico 2 WH — senza dipendenze cloud, con isolamento hardware tra i servizi, accesso amministrativo cifrato via **SSH locale** e funzionamento continuo H24.

---

## 0.2 Cronologia delle scelte originali (`v0.1` → `v0.4`)

Dall'analisi storica del repository (commit `3efb969` → `fb5542b`), il progetto ha attraversato quattro tappe chiare:

### Tappa 1 — Porting Layer & Round-Robin puro (Dic 2025 – Feb 2026)
- **Scelta originale**: lista circolare singolarmente concatenata di `os_tcb_t`, quantum fisso a **1 ms** tramite `SysTick`, context switch in `PendSV` (`os_port_asm.s`).
- **Scelte di qualità già presenti fin dall'inizio**:
  - **Lazy FPU Stacking** controllato via bit 4 di `EXC_RETURN` (`TST LR, #0x10`): se un task non usa istruzioni floating-point, i registri `S16–S31` non vengono salvati né ripristinati, risparmiando 64 byte di stack e decine di cicli ad ogni switch.
  - **Allineamento EABI a 8 byte**: software stack frame da 10 registri (`R4-R11, R12, LR`), così da mantenere lo stack pointer allineato a 8 byte secondo la AAPCS (ARM Architecture Procedure Call Standard).
  - **Idle Task con `WFI`**: evita busy-wait al 100% della CPU quando nessun task applicativo è pronto.

### Tappa 2 — Allocazione Statica & TCB ottimizzato per MPU (Mar 2026)
- **Scelta originale**: abbandono di qualsiasi `malloc` nel kernel a favore di macro di allocazione statica (`OS_TASK_STACK_DEFINE`, `OS_TASK_TCB_DEFINE`), con stack allineati a **32 byte** (`__attribute__((aligned(32)))`) come richiesto dalle regioni MPU ARMv8-M.
- **Layout del TCB (40 byte)**: campi a 32 bit raggruppati in testa (`stackPtr` a offset `0`, `stack_base` a offset `16`, `stack_size` a offset `20`) e byte di controllo compattati in coda (`flags` a offset `35`), così che l'assembly in `isr_pendsv` possa accedervi con singoli `LDR`/`LDRB` a offset fissi e deterministici.

### Tappa 3 — Priority Scheduling & Priority Inheritance multipla (Apr 2026)
- **Scelta originale**: passaggio da Round-Robin piatto a **Priority Preemptive + Round-Robin a parità di priorità**.
- **Sincronizzazione**: introduzione di semafori (FIFO) e **Mutex ricorsivi** con coda d'attesa ordinata per priorità e lista `owned_mutexes` per task, così che al rilascio di un mutex la priorità del proprietario venga ricalcolata correttamente sul massimo tra `base_priority` e tutti gli altri mutex ancora detenuti (*Multiple Priority Inheritance*).

### Tappa 4 — Architettura MPU "Isolated Windows" v2.0 & SVC (Apr 2026)
- **Scelta originale**: abilitazione della MPU con **`PRIVDEFENA = 1`** ("Kernel Stealth"): il kernel in modalità Privileged eredita la mappa di memoria di default (vede tutta la RAM, TCB, code e periferiche), mentre i task in modalità Unprivileged vivono in un *default deny* totale e possono accedere solo alle finestre MPU esplicitamente aperte.
- **Protezione stack hardware**: aggiornamento dinamico di **`PSPLIM`** e della **Region 4 (TASK_STACK)** in `isr_pendsv` ad ogni cambio di contesto.
- **Gatekeeper `SVC`**: introduzione di `isr_svcall` e `OS_Syscall_Handler` per mediare `OS_Yield`, `OS_Delay` e `OS_SafePrintf`.

---

## 0.3 Osservazioni fisiche di laboratorio (v0.x)

Due fenomeni fisici osservati realmente sul Pico 2 durante i primi test meritano di restare nel libro perché collegano la teoria dei sistemi operativi alla fisica dell'hardware:

### 1. Phase Drift nei task periodici con `OS_Delay`
In un test con task sincronizzati da `OS_Delay(250)` si è osservato uno slittamento progressivo di fase (*phase drift*) tra i LED.
- **Spiegazione teorica**: chiamare un delay *relativo* (`OS_Delay(T)`) dopo un lavoro di durata $C$ (es. `printf` su UART/USB) produce un periodo reale:
  $$T_{\text{reale}} = T + C + J_{\text{sched}}$$
  dove $C$ è il tempo di esecuzione e $J_{\text{sched}}$ il jitter di scheduling. L'errore si accumula ad ogni ciclo!
- **Soluzione da RTOS serio** (che implementeremo in Fase 1): accanto a `OS_Delay(ticks)` (relativo), introdurre **`OS_DelayUntil(last_wake_tick, period)`** (periodico assoluto), che garantisce media a drift zero nel lungo periodo.

### 2. Acoustic Feedback (Capacitor Squeal a ~1 kHz)
Durante il funzionamento in Idle, la scheda emetteva un leggero fischio udibile attorno a **1 kHz**.
- **Spiegazione fisica**: i condensatori ceramici multistrato (MLCC) presentano effetto piezoelettrico inverso. La transizione ripetuta `Active ↔ WFI` al ritmo esatto del `SysTick` (1000 Hz) genera rapidi transienti di corrente sul rail di alimentazione, facendo vibrare meccanicamente gli MLCC a 1 kHz.
- **Significato ingegneristico**: conferma fisica della stabilità del tick a 1 ms e motivazione concreta per la modalità **Tickless Idle** (Layer 4): sopprimendo i tick inutili durante lunghi periodi di inattività si eliminano sia lo spreco energetico sia lo squeal a 1 kHz.

---

## 0.4 Diagnosi tecnica di partenza (cosa emerso dall'audit)

Prima di costruire le milestone successive, un'analisi riga per riga del codice `v0.4` ha individuato 9 punti critici da risolvere per portare MagentaRTOS a livello *production-grade*:

1. **Complessità $O(N)$ nello scheduler e in `OS_Time_Update`** — sostituzione con bitmap a 32 priorità + `CLZ` ($O(1)$) e delta/sorted sleep queue.
2. **`printf()` dentro `isr_systick`** — violazione della rientranza e latenza non deterministica in ISR.
3. **Sezioni critiche non annidabili (`CPSID`/`CPSIE`)** — sostituzione con salvataggio/ripristino di `PRIMASK`/`BASEPRI`.
4. **Priorità NVIC identiche per `SysTick` e `PendSV` (`0xFF`)** — gerarchia rigorosa `SVCall > SysTick > PendSV`.
5. **Disallineamento stack in `isr_svcall`** — `PUSH {LR}` (4 byte) invece di `PUSH {R4, LR}` (8 byte AAPCS).
6. **Incompatibilità tra Layer 2 (`os_sync.c`) e Layer 3 (User Mode)** — le primitive di sincronizzazione eseguivano istruzioni privilegiate direttamente dal chiamante invece di attraversare `SVC`.
7. **Mappa periferiche RP2040 invece di RP2350 in `os_mpu.c` e `Task_Villain`** — su RP2350 `UART0` è a `0x40070000` e `TIMER0` a `0x400B0000`; la regione `0x40010000..0x4003FFFF` esponeva accidentalmente `CLOCKS`, `PSM`, `RESETS` e `IO_QSPI` allo spazio utente!
8. **Allineamento limite MPU e validazione puntatori nelle syscall** — `OS_SafePrintf` e le future syscall devono validare i puntatori utente contro le regioni autorizzate del task chiamante.
9. **Diagnostica dei fault limitata al lampeggio LED** — serve un Fault Decoder completo (`CFSR`, `MMFAR`, `BFAR`, `PC`, `LR`, `task_id`) e isolamento del fault al singolo task.

---

## 0.5 Visione Finale: Microkernel Impenetrabile + SSH + Domotica Privata

La direzione scelta per completare MagentaRTOS è quella di un **Microkernel Real-Time rigoroso**:

```mermaid
flowchart TB
    subgraph US["User Space (Unprivileged Thread Mode + MPU per-task)"]
        direction LR
        D1["Driver Task: UART / USB"]
        D2["Driver Task: CYW43 Wi-Fi"]
        N1["Service Task: lwIP TCP/IP"]
        S1["Service Task: magenta_sshd (PQ) + Shell"]
        A1["App Task: Domotica / Sensori"]
    end

    subgraph MK["Microkernel (Privileged / Handler Mode)"]
        direction LR
        SC["O(1) Scheduler + CLZ"]
        TM["Time & Tickless Manager"]
        IP["IPC: Msg Queue / Sync / IRQ Forward"]
        MP["MPU & Capability Manager"]
        SV["SVC Gatekeeper & Pointer Validator"]
        FT["Fault Isolator & Recovery"]
    end

    US -->|"SVC (Syscall ABI)"| SV
    SV --> SC & TM & IP & MP
    FT -.->|"Contiene / riavvia solo il task guasto"| US
```

Ogni blocco viene costruito e validato sul Pico 2 WH reale secondo questa sequenza:
1. **Fase 0 *(Completata)***: Toolchain ARM, Pico SDK 2.x, `picotool`, permessi seriale/USB, prima build verificata.
2. **Fase 1 — Layer 1 *(Completata)***: Microkernel Core $O(1)$ + fix di tutti i bug di porting + Magenta Shell su USB.
3. **Fase 2 — Layer 2 *(Completata)***: IPC & Sync completi in User Mode via `SVC` (Mutex/Sem con timeout e `FromISR`, Priority Inheritance transitiva, Message Queues `os_fifo`, Event Flags).
4. **Fase 3 — Networking & SSHv2 Post-Quantum *(Completata)***: Stack Wi-Fi CYW43439 (`async_context_magenta` + `IO_IRQ_BANK0@0xA0`), `lwIP NO_SYS=0` nativo su IPC Layer 2 e server SSHv2 embedded `magenta_sshd` (su Mbed TLS 3.6.6 + SHA-256 hardware RP2350 + KEX Post-Quantum ibrido **`mlkem768x25519-sha256`**, vedi [ADR-0004](adr/ADR-0004-networking-lwip-cyw43-and-sshv2.md) e [ADR-0006](adr/ADR-0006-post-quantum-sshv2-mlkem768x25519.md)) collegato alla Magenta Shell in User Mode sul Pico 2 W/WH.
5. **Fase 4 — Layer 3 *(Completata)***: Blindatura Microkernel completa (domini MPU PMSAv8 `REG 2..5`, capability & quote IPC, protezione `KERNEL_ONLY`, FPU Register Scrubbing, Fault Containment & Task Recovery senza reboot, fuzzing SSHv2 e verifica adversarial — vedi [ADR-0005](adr/ADR-0005-mpu-domains-capabilities-and-fault-containment.md)).
6. **Fase 5A — Filesystem e programmi C *(Completata)***: filesystem persistente su Flash (MagentaFS), shell POSIX, editor `nano` e runtime C isolato in User Mode, tutto utilizzabile via USB e SSH (vedi il [Capitolo 6](06_filesystem_shell_nano_e_runtime_c.md) e [ADR-0007](adr/ADR-0007-magentafs-nano-and-userland-c-runtime.md)).
7. **Fase 5B — Layer 4 *(Prossima)***: driver in User Mode con inoltro degli IRQ, Tickless Low Power, TRNG hardware, watchdog H24 e avvio automatico dei programmi.

La domotica privata resta l'obiettivo di lungo periodo: non fa parte della Fase 5B e non ha ancora un piano.

> I nomi `TEST=L1..L4` numerano le immagini firmware, non i Layer: il Layer 3 si compila con `TEST=isolation` (`L4`), la rete e il filesystem con `TEST=net` (`L3`). La tabella completa è nel [README principale](../../README.md#building-testing--flashing).
