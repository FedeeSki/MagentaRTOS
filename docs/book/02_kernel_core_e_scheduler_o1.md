# Capitolo 2 — Microkernel Core, Porting ARMv8-M e Scheduler Real-Time $O(1)$

Questo capitolo spiega nel dettaglio la teoria e l'implementazione della **Fase 1** di MagentaRTOS su Raspberry Pi Pico 2 W/WH (**RP2350 / Cortex-M33**), coprendo il layout binario del TCB, il context switch blindato in `PendSV`, le sezioni critiche annidabili con `BASEPRI_MAX`, lo scheduler $O(1)$ con `CLZ`, la gestione del tempo a 64 bit senza *phase drift*, il fault recorder anti-lockup e la prima **Magenta Shell** in User Mode.

---

## 2.1 Il Task Control Block (TCB) e il Contratto ABI C ↔ Assembly

In un RTOS, il **Task Control Block** (`os_tcb_t` in [`Magenta/rtos/inc/os_types.h`](../../Magenta/rtos/inc/os_types.h)) è la struttura dati centrale che rappresenta un task. Poiché `isr_pendsv` e `isr_svcall` sono scritte in Assembly Thumb-2 ([`os_port_asm.s`](../../Magenta/rtos/port/os_port_asm.s)), i primi 16 byte del TCB formano un **contratto ABI fisso** verificato a compile-time tramite `_Static_assert` sotto `#if defined(__arm__)` in [`os_kernel.c`](../../Magenta/rtos/src/os_kernel.c):

```
Offset  Dimensione  Campo              Usato da Assembly?
------  ----------  -----------------  ------------------------------------------
0x00    4 byte      stackPtr           Sì — salvataggio/ripristino PSP in PendSV
0x04    4 byte      stack_base         Sì — PSPLIM+104, MPU_RBAR, guard bilaterale
0x08    4 byte      stack_size_bytes   Sì — MPU_RLAR, guard bilaterale (sempre in byte!)
0x0C    1 byte      flags              Sì — bit 0 (OS_TASK_FLAG_PRIVILEGED) -> CONTROL
0x0D    1 byte      state              No (READY / RUNNING / BLOCKED / SLEEPING / TERMINATED)
0x0E    1 byte      priority           No (priorità effettiva dinamica 0..31)
0x0F    1 byte      base_priority      No (priorità nominale per Priority Inheritance)
0x10+   ...         task_id, name[16], wake_tick (64b), cpu_time_us (64b), puntatori liste disgiunte
```

### Perché quattro puntatori di lista disgiunti?
Un errore classico nei kernel didattici è riutilizzare lo stesso puntatore `next` per liste diverse (lista globale, ready queue, sleep queue, wait list). In MagentaRTOS ogni lista ha il proprio campo dedicato (`all_next`, `ready_next/ready_prev`, `sleep_next`, `wait_next`):
- La lista globale `all_tasks` resta sempre integra (fondamentale per `ps` e per prevenire la doppia registrazione di uno stesso TCB).
- Le ready queue per priorità sono **circolari doppiamente linkate** (`ready_next`, `ready_prev`), così la rimozione di un task arbitrario — ad esempio quando cambia priorità dinamica o termina — è sempre **$O(1)$**.
- `OS_TASK_TCB_DEFINE` impone `__attribute__((aligned(8)))` per rispettare l'allineamento naturale dei campi `uint64_t` (`wake_tick`, `cpu_time_us`).

### Allocazione Statica e Stack Watermark (`0xA5A5A5A5`)
Nessuna `malloc` è usata nel microkernel. `OS_TASK_STACK_DEFINE(name, words)` impone a compile-time:
1. `__attribute__((aligned(32)))` (requisito PMSAv8 ARMv8-M per `MPU_RBAR`).
2. `stack_size_bytes >= OS_TASK_MIN_STACK_BYTES` (`256` byte) e `stack_size_bytes % 32 == 0`.
3. `OS_TaskCreate` ripete tutte le verifiche **anche a runtime** (incluso controllo anti-wraparound e `priority ∈ [1..31]`), poi dipinge l'intero stack con la sentinella `0xA5A5A5A5` prima di costruire il frame iniziale. Per misurare il picco di utilizzo (**High-Water Mark**, mostrato da `ps`), `OS_Kernel_ComputeStackHwm` conta quante parole dal fondo dello stack non sono mai state sovrascritte.

> **Nota pratica sul dimensionamento stack**: la funzione user-space `OS_SafePrintf` (che formatta su un buffer locale di 160 byte + frame chiamate `os_vsnprintf`) consuma circa 520–560 byte oltre ai frame di eccezione. Un task che usa `OS_SafePrintf` dovrebbe quindi allocare almeno `384`–`512` parole (`1536`–`2048` byte), mentre task puri senza formattazione possono usare `256` parole (`1024` byte) o meno.

---

## 2.2 Gerarchia NVIC e Sezioni Critiche Annidabili con `BASEPRI_MAX`

Su RP2350 gli header ufficiali `hardware/regs/m33.h` mostrano 4 bit di priorità su `NVIC_IPR` (`0xF0`) e campi documentati a 3 bit su `SHPR2`/`SHPR3` (`0xE0`), con priorità di default degli IRQ SDK pari a `PICO_DEFAULT_IRQ_PRIORITY = 0x80`.

Scegliendo **multipli di `0x20` strettamente maggiori di `0x80`**, la gerarchia è garantita su hardware sia a 3 sia a 4 bit:

| Eccezione | Valore Numerico | Ruolo |
|---|---:|---|
| IRQ hardware SDK (USB, DMA, PIO) | `0x80` (default) | Prelazionano anche le sezioni critiche del kernel |
| `SVCall` | `0xA0` | System call sincrone da User Mode |
| `SysTick` | `0xC0` | Tick di sistema a 1 kHz |
| `PendSV` | `0xE0` | Context switch differito (strettamente la più bassa) |

Le sezioni critiche del kernel in [`os_port.h`](../../Magenta/rtos/port/os_port.h) usano `MSR BASEPRI_MAX, #0xA0` (che in hardware alza la maschera **solo se più restrittiva** del valore corrente, salvando il vecchio `BASEPRI` in una variabile locale su stack):

- **Annidabili senza bug**: una funzione critica che ne chiama un'altra ripristina esattamente il livello del chiamante.
- **Latenza IRQ hardware preservata**: gli IRQ a priorità `< 0xA0` (come l'USB CDC a `0x80`) non vengono mai bloccati dallo scheduler.
- **Regola ferrea di concorrenza**: poiché gli IRQ con priorità `< 0xA0` possono prelazionare una sezione critica del kernel, **nessun ISR hardware a priorità `< 0xA0` può mai chiamare API dello scheduler, del time manager o di `os_sync`** (dovrà usare una priorità $\ge 0xA0$ oppure segnalare il microkernel attraverso un meccanismo dedicato nelle Fasi 2–3).

---

## 2.3 Context Switch Blindato in `PendSV` e `SVCall`

### Il tranello sottile di `PSPLIM`
In ARMv8-M, il registro hardware **`PSPLIM`** controlla le istruzioni che decrementano `SP` e lo **stacking hardware** delle eccezioni — **NON controlla gli store basati su un registro generico come `STMDB R0!` o `VSTMDBEQ R0!`** eseguiti dal kernel in `isr_pendsv`!

Se `PSPLIM` fosse impostato al mero `stack_base`, un task User malevolo potrebbe portare `SP` a `stack_base + 32`, caricare valori arbitrari in `R4–R11` e `S16–S31`, invocare `SVC #0` e far scrivere dal kernel Privileged **fino a 104 byte sotto `stack_base`**, corrompendo lo stack del task adiacente (o di `Idle`).

```
Indirizzi alti   ┌─────────────────────────────────┐ ◄── stack_base + stack_size_bytes
                 │   Stack operativo del task      │
                 │            ▼                    │
                 │   HW frame (32B o 104B FPU)     │
                 ├─────────────────────────────────┤ ◄── PSPLIM = stack_base + 104
                 │   Zona riservata al SW frame    │     (OS_CTX_SW_FRAME_MAX)
                 │   (40B core + 64B S16-S31)      │
Indirizzi bassi  └─────────────────────────────────┘ ◄── stack_base (aligned 32B)
```

MagentaRTOS chiude completamente questa classe di attacchi con **tre livelli di difesa**:
1. **`PSPLIM = stack_base + 104`** (`OS_CTX_SW_FRAME_MAX = 40 + 64`) caricato ad ogni context switch dopo `MSR PSP, R0`. L'hardware garantisce che rimangano sempre 104 byte liberi per il salvataggio software.
2. **Guard bilaterale in `isr_pendsv` e `isr_svcall`**: prima di leggere o scrivere qualsiasi parola via `R0`, l'assembly verifica l'allineamento a 4 byte, il limite inferiore (`R0 - sw_frame >= stack_base`) e il limite superiore (`stack_top - R0 >= hw_frame`, evitando qualsiasi manipolazione di `SP` verso l'alto).
3. **Allineamento AAPCS 8 byte in `isr_svcall`**: `PUSH {R4, LR}` / `POP {R4, LR}` mantiene `MSP` allineato a 8 byte prima di chiamare `OS_Syscall_Handler` in C.

### Limite noto del Lazy FPU Stacking
Quando un task entrante ha `EXC_RETURN[4] == 1` (frame senza FPU), i registri `S0–S31` non vengono azzerati per preservare la latenza zero del Lazy FPU. Un task User potrebbe teoricamente leggere valori residui lasciati nei registri FPU da un altro task. Questo è documentato come **limite noto di Fase 1** e verrà chiuso con *FPU register scrubbing* prima della **Fase 3 (`wolfSSH`)**, quando in quei registri potrà transitare materiale crittografico.

---

## 2.4 Scheduler Real-Time $O(1)$: Bitmap a 32 Priorità + `CLZ`

Come stabilito in [`ADR-0002`](adr/ADR-0002-o1-scheduler-32-priorities.md), lo scheduler mantiene:
- `uint32_t ready_bitmap`: il bit `p` vale `1` **se e solo se** `ready_heads[p] != NULL`.
- `os_tcb_t *ready_heads[32]`: teste di 32 code circolari doppiamente linkate.
- **Invariante di stato**: un task appartiene a `ready_heads[p]` **sse** `state == READY || state == RUNNING`. `Idle` (priorità `0`) è sempre pronto, garantendo `ready_bitmap != 0`.

```mermaid
flowchart LR
    A["PendSV Entry<br/>(BASEPRI_MAX = 0xA0)"] --> B["Contabilizza cpu_time_us<br/>via timer0_hw->timerawl"]
    B --> C{"currentTCB è<br/>RUNNING?"}
    C -->|Sì| D["state = READY<br/>Ruota head solo se il turno è finito<br/>e head == currentTCB"]
    C -->|No| E["Salta rotazione"]
    D & E --> F["highest = 31 - CLZ(ready_bitmap)<br/>(1 istruzione ARM!)"]
    F --> G["next = ready_heads[highest]<br/>next->state = RUNNING"]
    G --> H["OS_MPU_Switch + PSP + PSPLIM+104<br/>+ CONTROL + ripristino BASEPRI"]
```

La compilazione ARM di `OS_Scheduler` è verificata automaticamente ad ogni build dallo script [`check_elf_user_isolation.py`](../../Magenta/scripts/check_elf_user_isolation.py) per garantire la reale emissione dell'istruzione hardware `clz`.

### Contabilità CPU ad alta risoluzione (`cpu_time_us`)
Contare i tick nel `SysTick` produce aliasing sistematico per i task che si svegliano sul tick e completano in meno di 1 ms (apparirebbero sempre a `0`). In `OS_Scheduler` accumuliamo invece il delta a 32 bit di `timer0_hw->timerawl` (1 µs/tick) dentro `uint64_t cpu_time_us`: costo $O(1)$, risoluzione al microsecondo.

### Uscita pulita: `OS_TaskExit()`
In `OS_Port_StackInit`, lo stacked `LR` iniziale punta a `OS_TaskExit()` (`SVC #4`) invece che a `0xDEADBEEF`. Quando un task ritorna dalla propria funzione:
1. `OS_Internal_TaskExit()` rifiuta l'uscita di `Idle` (`OS_ERR_PERM`).
2. Rilascia ordinatamente tutti gli `owned_mutexes`, passando ciascun mutex al waiter a priorità più alta (`OS_Sync_ReleaseAllOwnedMutexes`).
3. Rimuove il task dalla ready queue, imposta `OS_TASK_STATE_TERMINATED` e pende `PendSV`.

---

## 2.5 Gestione del Tempo a 64 bit e Zero Phase Drift (`OS_DelayUntil`)

- `os_tick_t` è `uint64_t` (a 1 kHz dura ~584 milioni di anni: nessun wrap-around).
- I task in stato `SLEEPING` sono collegati in `sleep_list_head` **ordinati per `wake_tick` assoluto crescente**.
- In `isr_systick` (privo di `printf`!), `OS_Time_Update()` incrementa `system_ticks` e ispeziona solo la testa della lista: nel 99% dei tick in cui nessuno scade il costo è **$O(1)$ puro**. Inoltre pende `PendSV` solo se si è svegliato un task più prioritario o se il task corrente condivide la propria priorità con altri peer pronti (time-slice Round-Robin di 1 ms).
- **`OS_DelayUntil(os_tick_t *last_wake, uint32_t period)`**: avanza sempre `*last_wake += period`. Se la scadenza è futura, il task dorme fino all'istante assoluto eliminando il *phase drift* osservato nella v0.x; se la scadenza è già passata, ritorna subito `OS_ERR_OVERRUN` senza dormire.

---

## 2.6 Confini di Sicurezza Fase 1: MPU, Coprocessori `CPACR`, Linker SRAM e Fault Recorder

### 1. Chiusura MMIO + NULL-Page & il caso TinyUSB EP0
Durante i test sul silicio reale RP2350, la nostra MPU ha scoperto un dettaglio prezioso: nel Pico SDK, TinyUSB (`rp2040_usb.c:184`, `hw_endpoint_start_next_buffer`) scrive `*ep->endpoint_control = ep_ctrl` anche sull'endpoint di controllo **EP0**, dove `endpoint_control == NULL (0x00000000)`. Mappando `0x00000000` come `RO` (anche per Privileged) scattava un `MemManage DACCVIOL` ad ogni `SET_LINE_CODING` USB!

La soluzione adottata in [`os_mpu.c`](../../Magenta/rtos/src/os_mpu.c) migliora **contemporaneamente** sicurezza e compatibilità:
- **Regioni MPU attive in Fase 1**: solo **Region 0 (`REG_FLASH_XIP`, 4 MB RO+Exec)** e **Region 1 (`REG_STACK`, dinamica RW+XN)**.
- Nessuna regione MMIO (`REG_UART`, `REG_SIO`) e nessuna regione sulla pagina `0x00000000`: i task User ottengono **zero MMIO diretto e NULL-page protection**, mentre il kernel/TinyUSB Privileged usa la Background Region (`PRIVDEFENA=1`) dove la Boot ROM ignora la scrittura EP0.

### 2. Il Confine dei Coprocessori RP2350 (`CPACR`)
Su RP2350, la MPU protegge gli accessi *in memoria*, ma **non intercetta le istruzioni verso coprocessori**! Sul Pico 2 W/WH abbiamo misurato al boot `CPACR initial = 0x00F0C303`: la bootrom/SDK lascia abilitati in User Mode:
- **`CP0`** (GPIO Coprocessor — `MCRR p0` piloterebbe qualsiasi pin bypassando la MPU!),
- **`CP4`** (Double-Precision Coprocessor — il suo stato interno non è salvato nel context switch),
- **`CP7`** (Redundancy Coprocessor — `rcp_panic` può fermare il core).

In `OS_Port_ConfigureCoprocessors()` scriviamo esplicitamente `CPACR = 0x00F04101`: `CP10/11 = 0b11` (FPU per tutti), `CP0/CP4/CP7 = 0b01` (**Privileged Only**), altri `0b00`. Qualsiasi tentativo da User Mode scatena `UsageFault` con bit **`NOCP`**. (Di conseguenza, l'aritmetica `double` su `CP4` non è abilitata in User Mode in Fase 1.)

### 3. La trappola del Linker SRAM (`__aeabi_uldivmod` & `lazy_vsnprintf`)
Il linker script del Pico SDK sposta `libgcc.a` (inclusa `__aeabi_uldivmod` per divisioni `uint64_t`) in **SRAM (`0x2000xxxx`)**, e `pico_printf` usa una variabile statica `lazy_vsnprintf` in RAM — entrambi inaccessibili ai task Unprivileged!
Per garantire che la Shell e `OS_SafePrintf` girino al 100% in User Mode:
- [`os_fmt.c`](../../Magenta/rtos/src/os_fmt.c) implementa un micro-formattatore 100% stateless in Flash e una divisione `os_u64_divmod` shift-subtract a 32 bit (zero chiamate `libgcc`).
- [`check_elf_user_isolation.py`](../../Magenta/scripts/check_elf_user_isolation.py) viene eseguito ad ogni build calcolando la **chiusura transitiva** del call-graph dai simboli User (inclusi veneer `ldr.w pc, [pc]` + literal `.word 0x2000xxxx` e coprocessori `p0/p4/p7`).

### 4. Console Non Bloccante (`Task_Console`) e ABI Syscall `0..11`
Scrivere su USB/UART dentro `isr_svcall` (`0xA0`) maschererebbe `SysTick` (`0xC0`), perdendo tick. Per questo `SYSCALL_CONSOLE_WRITE` e `SYSCALL_CONSOLE_GETC` operano esclusivamente su due ring buffer statici nel kernel (TX `1024` B, RX `128` B) in `< 2 µs`, drenati in Thread Mode dal solo `Task_Console` (priorità `4`, Privileged temporaneo fino a Fase 4/5). I puntatori passati dalle syscall sono validati contro overflow e limiti reali (`[stack_base + 104, stack_top)` per scritture; stack o `[XIP_BASE, __flash_binary_end)` per letture) e copiati byte-per-byte (`os_byte_copy`) da struct kernel azzerate per evitare `LDRD`/`STRD` disallineati e leak di padding.

### 5. Fault Recorder Anti-Lockup in `.uninitialized_data`
Tutti e 4 i fault (`HardFault`, `MemManage`, `BusFault`, `UsageFault`, più `StackCorrupt`) convergono in `OS_Fault_Handler` con un ordine rigoroso anti-lockup:
1. Arma subito `watchdog_reboot(0, 0, 50)` prima di qualsiasi accesso rischioso.
2. Salva `CFSR`, `HFSR`, `MMFAR`, `BFAR`, `task_id` e `task_name` in `.uninitialized_data` (`NOLOAD`, sopravvive al watchdog reset!).
3. Legge `PC`/`LR`/`xPSR` dal frame **solo se** non sono attivi `MSTKERR`/`STKERR`/`STKOF` e `frame_ptr` ricade nello stack valido (`[__StackBottom, __StackTop)` per MSP, `[stack_base, stack_top)` per PSP); altrimenti imposta `frame_valid = 0`.
4. Commit atomico di `checksum` + `magic` (`0xFA17C0DE`). Al boot successivo `OS_Init()` stampa il report, ne tiene copia per il comando `faults` e invalida subito il `magic`.

> **Nota evolutiva (risolto in Fase 2)**: in Fase 1, con `MSPLIM = __StackBottom` attivo, un eventuale overflow dello stack del kernel (`MSP`) avrebbe potuto colpire il prologo C di `OS_Fault_Handler`. Questo limite è stato chiuso in Fase 2 introducendo lo stack di emergenza statico dedicato `os_fault_stack` (512 B) con azzeramento di `MSPLIM` e pivot su `os_fault_stack_top` prima del salto a `OS_Fault_Handler` (vedi [Capitolo 3, §3.4](03_ipc_e_sincronizzazione.md#34-sicurezza-delle-scritture-differite-e-difesa-di-pendsv-e-fault)).

---

## 2.7 Risultati Sperimentali Misurati sul Pico 2 W/WH (RP2350)

Tutti i test sono stati eseguiti sul silicio reale (`/dev/ttyACM0`) e verificati anche su host con AddressSanitizer + UBSan:

| Verifica | Risultato Misurato su RP2350 |
|---|---|
| `CPACR` boot → hardened | `0x00F0C303` → `0x00F04101` (`CP0/CP4/CP7` bloccati a User) |
| Drift tick sotto stress (`5x ps` + 15.9 s) | `ticks=15906, hw_ms=15906, drift=0 ms`, `TX dropped=0` |
| Stack HWM (`Console`, `Task_Shell`) & MSP size | `Console HWM: 384/2048 B`, `Shell HWM: 832/2048 B`, `Kernel MSP size: 2048 B` (`MSPLIM` attivo) |
| `Task_NonAdmin` (`OS_Reboot`, `OS_GpioSet(23)`, exit) | `PASS` (`OS_ERR_PERM = -4` su entrambi, transizione a `EXIT` via `OS_TaskExit`) |
| `villain syscall` (NULL, overflow, SRAM, unaligned `DelayUntil`, GPIO 23) | `PASS` (tutti respinti senza crash; puntatore disallineato gestito byte-safe) |
| `villain stkedge` (`SP = stack_base + 208` con FPU attiva + `Yield`) | `PASS` (tutti i 24 registri `R4–R11` e `S16–S31` preservati; integrità sotto `stack_base` garantita da `PSPLIM+104` e guard bilaterale) |
| `villain timer` (`0x400B0000`) / `resets` (`0x40020000`) | `MemManage CFSR=0x00000082 (DACCVIOL)` con `MMFAR` esatto + watchdog recovery (Fase 1–3) / Fault Containment (Fase 4) |
| `villain gpio` (`MCRR p0`) | `UsageFault CFSR=0x00080000 (NOCP)` + watchdog recovery (Fase 1–3) / Fault Containment (Fase 4) |
| `villain stkof` (SP < `PSPLIM`) | `UsageFault CFSR=0x00100000 (STKOF)`, `valid=0` + watchdog recovery (Fase 1–3) / Fault Containment (Fase 4) |
| `villain spbad` (`SP = 0x30000000` + `SVC`) | `MemManage CFSR=0x00000010 (MSTKERR)`, `valid=0`, zero lockup + watchdog recovery (Fase 1–3) / Fault Containment (Fase 4) |
| `TEST=L2` Priority Inheritance live | `TaskL: 5 → 25` (da `SLEEPING`!) → `TaskH (25)` acquisisce → `TaskL: 5` |

> **Nota evolutiva (Fase 4)**: a partire dalla Fase 4 ([Capitolo 4](04_isolamento_mpu_capability_e_fault_recovery.md), [ADR-0005](adr/ADR-0005-mpu-domains-capabilities-and-fault-containment.md)), i fault originati in Unprivileged User Mode (inclusi `villain timer`, `resets`, `gpio`, `stkof`, `spbad`, `bkpt`) sono **contenuti dal vivo senza watchdog reboot**, registrati nel Fault Ring (`faults`) e — per task `RESTARTABLE` come la shell — riavviati automaticamente mantenendo `drift = 0 ms`. Il watchdog recovery rimane attivo per i fault Privileged/Kernel, `HardFault` e `BusFault` imprecisi.
