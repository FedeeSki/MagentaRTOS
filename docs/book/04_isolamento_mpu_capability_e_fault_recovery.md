# Capitolo 4 — Isolamento Hardware, Capability e Fault Containment

> **Dal microkernel cooperativo a un sistema capace di sopravvivere ai guasti applicativi senza riavviare la scheda**

Nei capitoli precedenti abbiamo costruito il motore real-time $O(1)$ ([Capitolo 2](02_kernel_core_e_scheduler_o1.md)), le primitive IPC via `SVC` ([Capitolo 3](03_ipc_e_sincronizzazione.md)) e lo stack di rete Wi-Fi + SSHv2 ([Capitolo 5](05_networking_wifi_lwip_e_ssh.md)). Tuttavia, fino alla Fase 3 esistevano ancora quattro vulnerabilità strutturali tipiche di molti RTOS embedded:

1. Un task applicativo in errore (puntatore nullo, accesso a periferiche vietate, stack overflow) provocava il **watchdog reboot dell'intera scheda**, abbattendo USB, Wi-Fi e SSH.
2. Tutti i task User condividevano l'accesso in lettura all'intera Flash XIP da 4 MB — incluse le credenziali Wi-Fi e la chiave privata SSH — e potevano toccare gli handle IPC interni di `CYW43` e `lwIP`.
3. Non esistevano **domini dati isolati** per-task né finestre MMIO chirurgiche oltre allo stack del singolo task.
4. I registri dell'unità FPU (`S0–S31`, `FPSCR`) potevano fungere da canale laterale tra un task FPU e un task User non-FPU successivo.

Questo capitolo spiega la teoria e l'implementazione della **Fase 4** ([ADR-0005](adr/ADR-0005-mpu-domains-capabilities-and-fault-containment.md)), che chiude tutti e quattro i fronti sul silicio **RP2350 (ARM Cortex-M33)**.

---

## 4.1 Confine della Trusted Computing Base (TCB) e Modello a Capability

In un microkernel, la sicurezza non dipende dalla complessità del codice ma dalla **dimensione e dalla chiarezza del confine di fiducia**:

- **Modalità Privileged (Handler Mode + Trusted Service Layer)**: microkernel (`OS_Scheduler`, `os_time`, `os_sync`, `os_fifo`, `os_mpu`, `os_syscall`, `os_port`), più i task di servizio che pilotano hardware complesso del `pico-sdk` (`Task_Console`/TinyUSB, `Task_Cyw43`, `tcpip_thread`, `Task_NetSsh`/Mbed TLS/SHA-256 HW).
- **Modalità Unprivileged (`CONTROL = 3`, User Mode)**: **tutti** i task applicativi, i moduli domotici e entrambe le shell interattive (`Task_Shell` su USB CDC e `Task_SshShell` su SSH PTY/`exec`).

Ogni autorizzazione lato syscall dipende da un'unica bitmask nel TCB (`os_tcb_t::caps`, definita in [`os_types.h`](../../Magenta/rtos/inc/os_types.h)) configurabile **solo prima di `OS_Start()`** tramite `OS_Kernel_SetTaskCaps()` (dopo l'avvio i setter restituiscono `OS_ERR_PERM`):

| Capability | Bit | Operazioni autorizzate |
|---|---|---|
| `OS_CAP_IPC_CREATE` | `0` | Creazione di semafori, mutex, code ed event flags |
| `OS_CAP_IPC_LOOKUP` | `1` | Ricerca nel registro nomi (`OS_IpcFind`) |
| `OS_CAP_IPC_ADMIN` | `2` | Distruzione di oggetti IPC creati da altri task User (mai oggetti kernel/boot) |
| `OS_CAP_GPIO` | `3` | `OS_GpioSet` ristretto ai soli pin presenti in `tcb->allowed_gpio_mask` |
| `OS_CAP_NET_INFO` | `4` | Telemetria rete/SSH (`OS_GetNetInfo`) |
| `OS_CAP_REBOOT` | `5` | Riavvio controllato della scheda (`OS_Reboot`) |
| `OS_CAP_FAULT_VIEW` | `6` | Lettura capability (`OS_GetTaskCaps`), Fault Ring live (`OS_GetFaultRing`) e fault pre-reboot (`OS_GetLastFault`) |

### Protezione anti-DoS e `OS_IPC_FLAG_KERNEL_ONLY`

Per impedire a un task applicativo difettoso o compromesso di bloccare lo stack di rete o la console:

1. **Quota per-task**: ogni task User può possedere al massimo `OS_IPC_DEFAULT_USER_QUOTA = 4` oggetti IPC contemporanei (personalizzabile prima di `OS_Start()`), mentre i task Privileged hanno quota illimitata (`0xFF`).
2. **Riserva Privileged per-pool**: gli ultimi `OS_IPC_PRIV_RESERVE = 4` slot di ciascun pool statico (`sem`/`mutex`/`queue`/`event`) sono riservati a creatori Privileged/boot.
3. **Prefissi riservati**: i nomi che iniziano con `cyw43_`, `ssh_`, `lwip_` o `kern_` sono vietati ai creatori User (`OS_ERR_PERM`), impedendo il *name-squatting* prima dell'inizializzazione di rete.
4. **ACL `OS_IPC_FLAG_KERNEL_ONLY`**: ogni oggetto creato da un task Privileged dopo `OS_Start()` (come `cyw43_mtx`, `cyw43_ev`, `ssh_crypto_mtx` e tutte le mailbox `lwIP`) viene marcato automaticamente `KERNEL_ONLY`. Qualsiasi operazione da User Mode — anche da un task con `OS_CAP_IPC_ADMIN` che conosca l'handle numerico esatto — fallisce con `OS_ERR_PERM`; inoltre `OS_Ipc_GetInfo()` maschera l'handle a `0x00000000` nella shell `ipc`.
5. **Immunità delle ISR (`FromISR`)**: le varianti `OS_SemPostFromISR`, `OS_QueueSendFromISR` e `OS_EventSetFromISR` passano esplicitamente `caller = NULL` alle funzioni interne di [`os_sync.c`](../../Magenta/rtos/src/os_sync.c) e [`os_fifo.c`](../../Magenta/rtos/src/os_fifo.c), garantendo che un interrupt hardware (`IO_IRQ_BANK0` del CYW43439) che interrompa un task User non erediti mai le restrizioni ACL del task interrotto.

### Reclaim Automatico, Mutex Orfani e Robust Mutex (`OS_ERR_OWNER_DEAD`)

Quando un task termina (`OS_TaskExit`) oppure subisce un fault contenuto (`OS_Kernel_HandleUserFault`), il kernel esegue due pulizie atomiche:

- **Rilascio di tutti i mutex posseduti (`OS_Sync_ReleaseAllOwnedMutexes`)**: in caso di fault (`from_fault = true`), il mutex passa al waiter di priorità più alta con stato **`OS_ERR_OWNER_DEAD (-14)`** (segnalando che la risorsa protetta potrebbe trovarsi in uno stato inconsistente ma che l'ownership è stata trasferita). Se non ci sono waiter al momento del crash, il flag `OS_IPC_FLAG_OWNER_DEAD` persiste sul mutex finché il primo chiamante successivo invoca `OS_MutexLock()`, acquisisce il mutex ricevendo `OS_ERR_OWNER_DEAD` e azzera il flag.
- **Reclaim degli oggetti creati (`OS_Ipc_ReclaimTaskObjectsLocked`)**: semafori, code, event flags e mutex liberi creati dal task vengono distrutti subito (svegliando eventuali waiter con `OS_ERR_DESTROYED`). Se un mutex creato dal task morto è attualmente detenuto da un **terzo task**, viene marcato `OS_IPC_FLAG_ORPHANED`: il suo nome viene rimosso immediatamente dal registro (consentendo la creazione di un nuovo oggetto omonimo) e lo slot si autodistrugge all'ultimo `OS_MutexUnlock()`.

---

## 4.2 Partizionamento Linker e MPU PMSAv8 Multi-Regione (`REG 2..5`)

Su ARMv8-M (PMSAv8) le 8 regioni hardware per core hanno granularità di **32 byte** e non richiedono dimensioni potenze di 2, ma impongono il divieto assoluto di sovrapposizione tra regioni abilitate.

```
Flash XIP (0x10000000)                          SRAM 520 KB (0x20000000)
+-----------------------------------+           +-----------------------------------+
| .text + .rodata (User RO + Exec)  |  REG 0    | Kernel .data/.bss + Fault Ring    | (Solo PRIVDEFENA)
|   ...                             |           | + Task Stacks (isolati 1 per 1)   |  REG 1 (attivo)
+-----------------------------------+           +-----------------------------------+
| __magenta_user_flash_end__ (32B)  |           | __magenta_user_domains_start__    |
+===================================+           +-----------------------------------+
| .magenta_kernel_secrets (FILL 0)  |  Solo     | Domini User (.magenta_user_dom..) |  REG 2..5
|  - g_wifi_password_secret         |  Priv     |  - USER_RW_DATA (privato <= 4 KB) |  (per-task,
|  - g_ssh_hostkey_priv_secret      |  (PRIV-   |  - USER_RO_DATA (PRO/URO)         |   zero-first
|  - g_ssh_password_secret          |  DEFENA)  +-----------------------------------+   ad ogni
+-----------------------------------+           | __magenta_user_domains_end__      |   context
| .embedded_end_block + binary_end  |           +-----------------------------------+   switch)
+-----------------------------------+
```

### Separazione Fisica dei Segreti in Flash XIP

Attraverso gli override ufficiali del linker Pico SDK ([`Magenta/linker/section_flash_end.incl`](../../Magenta/linker/section_flash_end.incl) e [`section_extra_post_data.incl`](../../Magenta/linker/section_extra_post_data.incl)), il simbolo `__magenta_user_flash_end__` (allineato a 32 byte) taglia la Flash XIP immediatamente prima della sezione `.magenta_kernel_secrets`:

- `REG_FLASH_XIP (0)` termina a `__magenta_user_flash_end__ - 1`.
- `OS_Port_FlashEnd()` restituisce `__magenta_user_flash_end__`, bloccando con `OS_ERR_PARAM` anche tentativi indiretti come `OS_ConsoleWrite(ptr_segreto, ...)` (*confused deputy*).
- Una lettura diretta da codice User provoca un `MemManage` immediato (`CFSR = 0x00000082`).
- Lo script post-build [`check_elf_user_isolation.py`](../../Magenta/scripts/check_elf_user_isolation.py) verifica a ogni build (tramite `nm -S -n`) che i simboli segreti risiedano dentro `.magenta_kernel_secrets` e che nessun segreto non vuoto ($\ge 8$ byte) compaia duplicato nella Flash User (verificato anche da un test negativo dedicato in [`run_host_tests.sh`](../../Magenta/scripts/run_host_tests.sh)).

### Commutazione Zero-First, Allowlist MMIO e Contratto `USER_RO_DATA`

In [`os_mpu.c`](../../Magenta/rtos/src/os_mpu.c), `OS_MPU_AddTaskRegion(tcb, base, size, attr, allow_shared)` valida rigidamente ogni regione prima di `OS_Start()`:
- Allineamento a 32 byte di `base` e `size`, nessun wraparound, massimo `4` regioni (`REG 2..5`).
- Per `USER_RW_DATA` e `USER_RO_DATA`: l'intervallo deve cadere interamente in `.magenta_user_domains`, con cap di `4096 B` sui domini RW privati; nessun overlap con il proprio stack o con regioni proprie; nessun overlap tra task diversi a meno che **entrambi** abbiano dichiarato `allow_shared = true`.
- Per `USER_DEVICE_MMIO` (`MAIR Attr1 = Device-nGnRE`): finestra contenuta entro un blocco da 4 KB della allowlist RP2350 non-critica (`UART0/1`, `SPI0/1`, `I2C0/1`, `ADC`, `PWM`, `TIMER1`). Periferiche di sistema (`TIMER0`, `RESETS`, `WATCHDOG`, `DMA`, `SIO`, `PPB`, `IO_BANK0`) sono sempre rifiutate con `OS_ERR_PERM`.

Ad ogni context switch, `OS_MPU_Switch(const os_tcb_t *tcb)` applica l'**invariante zero-first**: disabilita prima `RLAR = 0` su tutte le regioni `REG 1..5`, quindi programma `REG 1` e le regioni attive `REG 2..5` del task entrante, seguite da `DSB; ISB`.

> **Invariante critico su `USER_RO_DATA` (`MPU_RBAR_AP_PRO_URO`)**: su ARMv8-M, una regione programmata `PRO_URO` è in sola lettura **anche per codice Privileged** mentre la mappa MPU di quel task è attiva (`PRIVDEFENA` vale solo sugli indirizzi non coperti da alcuna regione). Per questo motivo:
> 1. La condivisione asimmetrica (produttore `RW|SHARED`, consumatore `RO|SHARED`) è sicura per accessi diretti e syscall sincrone.
> 2. `OS_Syscall_ValidateBlockingOut()` (`QueueRecv`, `EventWait`) accetta **solo domini `USER_RW_DATA` privati (`!SHARED`)** (o stack sicuro sopra il frame hardware): essendo disgiunti da qualsiasi regione altrui, la scrittura differita eseguita dal kernel quando un altro task o un'ISR sveglia il destinatario cade sempre nella mappa `PRIVDEFENA` RW di background, evitando qualsiasi `MemManage` in Handler Mode.

---

## 4.3 Selective FPU Register Scrubbing (`FPv5-SP-D16`)

Con `CP10/CP11 = 0b11` e *Lazy Stacking* (`FPCCR.ASPEN = 1`, `LSPEN = 1`), un task User che esegue calcoli in virgola mobile lascia i propri valori nei registri fisici `S0–S31` e `FPSCR`. Se lo scheduler passa a un altro task User che non aveva ancora usato la FPU (frame basico da 32 byte, `EXC_RETURN = 0xFFFFFFFD`), il ripristino hardware non tocca `S0–S31`: il secondo task potrebbe leggere i float residui del primo.

In [`os_port_asm.s`](../../Magenta/rtos/port/os_port_asm.s) e [`os_port.c`](../../Magenta/rtos/port/os_port.c) il problema è risolto in modo selettivo e a costo zero sul caso comune:

1. Al boot viene abilitato `M33_FPCCR_CLRONRET_BITS (0x10000000)`.
2. Nel salvataggio di `isr_pendsv`, se il task uscente ha frame esteso (`(LR & 0x10) == 0`), viene salvato `S16–S31`, impostato `OS_TASK_FLAG_FPU_ACTIVE` e registrato `g_fpu_last_owner = outgoing_tcb`.
3. Nel ripristino di un task Unprivileged non-FPU (`(LR & 0x10) != 0`), se `g_fpu_last_owner != NULL` e `g_fpu_last_owner != incoming_tcb` (incluso il sentinella `OS_FPU_OWNER_DIRTY = 1` dopo un fault contenuto), `isr_pendsv` carica 32 zeri da `g_fpu_zeros` in `S0–S15` e `S16–S31`, azzera `FPSCR`, pone `g_fpu_last_owner = NULL` e incrementa `g_fpu_scrub_count`.
4. Nei switch successivi tra task non-FPU (`g_fpu_last_owner == NULL`), il controllo costa solo poche istruzioni (`LDRB/TST/BNE`, `LDR/LDR/CMP/BEQ`), senza alcun accesso ai registri FPU.

La verifica con controllo negativo sul silicio RP2350 (`-DOS_DISABLE_FPU_SCRUB_FOR_TEST=ON`) conferma la validità della misura: senza scrubbing il task non-FPU osserva effettivamente `0x41424344` nei registri FPU del task precedente; con scrubbing attivo osserva `0x00000000` su tutti i 32 registri e `FPSCR`.

---

## 4.4 Fault Containment ARMv8-M e Task Recovery senza Reboot

La separazione tra **fault applicativo** (contenibile) e **fault di kernel** (fatale, watchdog reboot anti-lockup) è il cuore della resilienza di Fase 4:

```mermaid
flowchart TD
    F["Eccezione Hardware / Guard\nMemManage | BusFault | UsageFault\nDebugMon | SecureFault | SVC/PendSV PSP"] --> CHK{"Criteri User Fault?\n1. reentry == 0\n2. OS avviato\n3. fault != HardFault\n4. EXC_RETURN[3:2] == 0b11\n5. CFSR.IMPRECISERR == 0 (post-DSB)\n6. currentTCB valido, !Idle, !Priv"}
    CHK -- "NO (Kernel / Priv / Imprecise / HardFault)" --> REB["fault_pivot_to_emergency_stack\nMSPLIM=0, MSP=os_fault_stack\nwatchdog_reboot(50ms) + .uninitialized_data"]
    CHK -- "SÌ (Unprivileged User Fault)" --> CLN["Pulizia Hardware\nW1C CFSR/DFSR/SFSR\nClear SHCSR pending faults & SVCALLPENDED\nClear FPCCR.LSPACT, FPU_OWNER=DIRTY"]
    CLN --> REC["OS_Kernel_HandleUserFault\n1. Rilascio mutex (OS_ERR_OWNER_DEAD)\n2. Reclaim IPC + Orphan mutexes\n3. Abort SSH (exit=139, active=0)\n4. Finestra 10s: burst <= max_restarts?"]
    REC -- "RESTARTABLE & entro budget" --> RST["Zero domini RW privati (!SHARED)\nRe-init stack + backoff 50ms * burst\nState = SLEEPING"]
    REC -- "Non-restartable o burst > cap" --> QUAR["Quarantena: State = TERMINATED\nstackPtr = NULL"]
    RST --> EXIT["fault_contained_exit\nPSPLIM=0, CONTROL=2 (Priv+PSP)\nPSP=&g_fault_dummy_frame[8]\ng_pendsv_skip_save=1, BX LR -> PendSV"]
    QUAR --> EXIT
    EXIT --> PSV["isr_pendsv\nSalta save morto, OS_Scheduler()\nOS_MPU_Switch(), ripristina CONTROL\nSistema vivo con drift=0 ms!"]
```

### Dettagli Critici Verificati sul Silicio RP2350

1. **Perché `fault_contained_exit` usa `CONTROL = 2` e `g_fault_dummy_frame` (lezione dal silicio)**:
   Su Cortex-M33, scrivere `PSP = 0` (o puntare `PSP` a una variabile in `.bss` kernel mantenendo `CONTROL.nPRIV = 1`) prima di `BX LR` scatena **`MMFSR.MUNSTKERR (CFSR = 0x00000008)`**: durante l'unstacking verso Thread/PSP l'hardware applica i permessi MPU di `CONTROL.nPRIV`. Impostando `PSPLIM = 0`, `CONTROL = 2` (Privileged Thread + PSP), `PSP = &g_fault_dummy_frame[8]` (un frame basico valido da 8 word in SRAM) e `LR = 0xFFFFFFFD` prima di `BX LR`, `PendSV` subentra immediatamente senza alcun `MUNSTKERR` né `STKOF` (anche quando il task morto aveva `SP = 0x30000000` o `SP < PSPLIM`), vede `g_pendsv_skip_save == 1`, salta il salvataggio e carica `CONTROL` (`3` o `2`) del task successivo.
2. **Fault coincidenti (`MemManage` + `STKOF`)**:
   Quando un task User con `SP = PSPLIM + 8` (spazio insufficiente per un frame hardware da 32 byte) tenta una lettura vietata su `TIMER0_BASE`, il silicio RP2350 imposta simultaneamente `UFSR.STKOF` (`0x00100000`) e `MMFSR.MMARVALID | DACCVIOL` (`0x82`), producendo `CFSR = 0x00100082`. Azzerando in `SHCSR` anche `MEMFAULTPENDED | BUSFAULTPENDED | USGFAULTPENDED | SECUREFAULTPENDED` (oltre a `SVCALLPENDED`, e sempre dopo aver ricontrollato `IMPRECISERR` post-`DSB`), il contenimento resta pulito in un singolo evento (`28 µs`, `cnt = 1`, zero reboot).
3. **Percorso `pendsv_save_stack_corrupt` vs `pendsv_restore_corrupt`**:
   Se un task User sposta `SP` nel proprio dominio `USER_RW_DATA` senza invocare `SVC`, la guardia bilaterale in `isr_pendsv` lo intercetta alla prima prelazione `SysTick`. `pendsv_save_stack_corrupt` preserva `R3 = prev_basepri` sullo stack MSP, contiene il task e salta direttamente a `pendsv_skip_save` (così `BASEPRI` torna a `0` e il sistema continua a scandire i tick); al contrario, una corruzione di `LR` durante il ripristino (`pendsv_restore_corrupt`) indica corruzione di memoria kernel ed escala sempre a watchdog reboot.
4. **Abort atomico delle sessioni SSH e quarantena**:
   Quando `Task_SshShell` subisce un fault (es. `villain timer` eseguito da SSH), `OS_Console_SshAbortSession(139)` imposta atomicamente sia `done = true` con `exit_code = 139` sia `active = false / acked_gen = 0`, evitando che la shell appena riavviata ri-esegua il comando `exec` prima che `magenta_sshd` chiuda il canale. Se `Task_SshShell` accumula più di `max_restarts = 3` fault consecutivi, ciascuno a meno di `10 s` dal precedente, entra in quarantena (`TERMINATED`) e `OS_Console_SshStartSession()` restituisce subito `0` così il client riceve un fallimento immediato invece di attendere il timeout di inattività; il ripristino della shell in quarantena richiede un reboot.

---

## 4.5 Verifica Sperimentale: Host (ASan+UBSan + Fuzzer SSHv2) e Silicio RP2350

### 1. Suite Host e Fuzzer SSHv2 a 2 Livelli (`./Magenta/scripts/run_host_tests.sh`)

Tutte e 6 le fasi host passano con `-Wall -Wextra -Werror -fsanitize=address,undefined`:

| Fase | Contenuto verificato | Esito |
|---:|---|---|
| `1/6` | Gate `[NO-PRINTF-NET]` su `Magenta/net/` | PASS |
| `2/6` | Gate `[ELF-CHECK-NEG-TEST]`: rileva segreto duplicato in `.rodata` (`SECRET-LEAK-IN-USER-FLASH`) senza stampare byte segreti | PASS |
| `3/6` | `test_kernel_host`: 9 suite incl. capability, `allowed_gpio_mask`, setter congelati post-`OS_Start`, MPU `REG 2..5` & MMIO allowlist, `ValidateBlockingOut` su `SHARED` vs privato, fault recovery, backoff, finestra 10 s, SSH abort & quarantena | 9/9 PASS |
| `4/6` | `test_ipc_host`: 11 suite incl. quote, riserva `OS_IPC_PRIV_RESERVE`, prefissi riservati, `KERNEL_ONLY` + `FromISR`, reclaim, mutex orfani, `OS_ERR_OWNER_DEAD`, `lwIP sys_arch` | 11/11 PASS |
| `5/6` | `test_ssh_host`: crittografia, concorrenza single-SHA, protocollo negativo, contratto `os_shell.c`, 6 test E2E con `OpenSSH_10.2p1` reale | 5/5 PASS |
| `6/6` | `test_ssh_fuzz_host` (`Seed=0x4D41473453534832`, 600 iterazioni): Livello 1 wire/KEX + Livello 2 cifrato/HMAC post-`NEWKEYS` | PASS (`0` crash, `0 B` leak) |

Copertura minima verificata direttamente **lato server** in `ssh_server.c` (`#ifdef MAGENTA_HOST_TEST`):
- **Livello 1 da solo** (prima di avviare il Livello 2): `banner >= 150`, `kexinit >= 100`, `kex_ecdh >= 50`.
- **Totale 12 categorie parser** (tutte `>= 50`): `banner >= 50`, `kexinit >= 50`, `kex_ecdh >= 50`, `service_req >= 50`, `userauth >= 50`, `channel_open >= 50`, `channel_req >= 50`, `channel_data >= 50`, `window_adjust >= 50`, `global_req >= 50`, `rekey >= 50`, `window_exceeded >= 50`. Picco heap statico Mbed TLS: `3912 B / 32768 B`, residuo finale `0 B`.

### 2. Verifica Live su Silicio Raspberry Pi Pico 2 WH (`TEST=L4` + Regressione `L1`–`L3`)

Tutti e 4 i firmware ARM Cortex-M33 (`L1`, `L2`, `L3`, `L4`) compilano con **0 warning** e `[ELF-CHECK] PASS` (rispettivamente 45, 26, 51 e 68 funzioni User-Mode transitive verificate).

Risultati misurati dal vivo su `TEST=L4` (`DEMCR = 0x00110000`, `SDME = 1`, `SHCSR = 0x000F0000`):

| Scenario `TEST=L4` | Comportamento osservato su RP2350 | Latenza contenimento | Esito |
|---|---|---:|---|
| **S1** — MPU `REG 2..5` + `TIMER1` MMIO + `.magenta_kernel_secrets` | `Task_DomA` accede a RW privato, RW condiviso e `TIMER1` (`0x400B8028`), `QueueRecv` su `SHARED` rifiutata (`OS_ERR_PARAM`); `Task_DomB` (cross-domain), `Task_DomRoWrite` (scrittura RO) e `Task_SecretProbe` (Flash segreti) contenuti via `MemManage` (`CFSR=0x00000082`) | `32–62 µs` | PASS |
| **S2** — FPU Scrubbing (`S0–S31 + FPSCR`) | Switch normale + post-fault (`FPCCR.LSPACT` disarmato, `OS_FPU_OWNER_DIRTY`): residuo `0x0`, `scrubs = 3`. Controllo negativo (`-DOS_DISABLE_FPU_SCRUB_FOR_TEST=ON`): fuga reale `leaked_or = 0x41424344`, `scrubs = 0` | `35 µs` | PASS |
| **S3** — Capability, GPIO mask, Quote, `KERNEL_ONLY`, Robust Mutex | `kern_priv_mtx` negato (`OS_ERR_PERM`) sia per nome sia per handle esatto; `GPIO14=OK`, `GPIO15=ERR_PERM`; quota `2` applicata; crash di `Task_MutexCrasher` consegna `OS_ERR_OWNER_DEAD` a `Task_MutexWaiter` e riuso immediato del nome orfano | `69 µs` | PASS |
| **S4** — `RESTARTABLE` Recovery & Quarantena | 2 riavvii automatici (`50 ms`, `100 ms`) con azzeramento del dominio RW privato e conservazione del dominio `SHARED`, quarantena al 3° crash (`max_restarts = 2`) | `50–80 µs` | PASS |
| **S5** — Stack Corrupt (`SVC`, `PendSV`, `spbad`) | `Task_SpInDom` (`svcall_stack_corrupt`, `41 µs`), `Task_SpInDomPendsv` senza SVC (`pendsv_save_stack_corrupt`, `28 µs`, tick e `BASEPRI` preservati), `Task_SpBad` (`MSTKERR`, `18 µs`, `fault_total = 1`) | `18–41 µs` | PASS |
| **S6a / S6b** — `BKPT #0` & Coincidente `SP=PSPLIM+8` + `TIMER0` | `DebugMonitor` contenuto (`type=6`, `29 µs`); fault coincidente `MemManage + STKOF` (`CFSR=0x00100082`, `cnt=1`) contenuto senza reboot (`28 µs`) | `28–29 µs` | PASS |
| **S7** — Escalation Kernel/Privileged (`Task_PrivFlt`) | Watchdog reboot controllato + verifica su Boot #2 del record in `.uninitialized_data` (`UsageFault`, `Task_PrivFlt`, `contained = 0`), ingresso pulito in shell senza reboot loop | — | PASS |
| **Metriche live** | `ContainedRing = 8`, latenza `18–80 µs`, **`drift = 0 ms`** (`ticks = 730`, `hw_ms = 730`) | `18–80 µs` | PASS |

Regressione live verificata su RP2350 anche per gli altri target:
- **`TEST=L1`**: `[SELFTEST] NonAdmin: reboot=-4 gpio23=-4 ksem_del=-4 -> PASS`, comando `caps` operativo.
- **`TEST=L2`**: `ALL 6 USER-MODE IPC SCENARIOS PASSED (0 PRIVILEGED APP TASKS)`.
- **`TEST=L3`**: `CYW43439` UP (`FromISR ok=179 err=0`), `crypto_hw=PASS`, `loopback_ssh=PASS (1284 ms)`, `ipc` maschera tutti gli 11 handle `KERNEL_ONLY` a `0x00000000`. Verifiche live di contenimento senza reboot:
  - Da USB CDC: `villain timer` (`MemManage`, `89 µs`), `villain gpio` (`UsageFault NOCP CFSR=0x00080000`, `90 µs`), `villain stkof` (`UsageFault STKOF CFSR=0x00100000`, `64 µs`) — tutti contenuti con riavvio automatico di `Task_Shell`.
  - Da sessione **SSH reale over-the-air (`OpenSSH_10.2p1`)**: `ssh ... "villain timer"` contiene il `MemManage` di `Task_SshShell` in **`109 µs`**, restituisce al client il codice di uscita **`139`**, riavvia `Task_SshShell` e serve immediatamente le connessioni successive (`ssh ... "faults"` -> `rc = 0`, `ssh ... "uptime"` -> `rc = 0`, `drift = 0 ms`, `sessions = 3`, `auth_ok = 3`, `tx_drop = 0`).
