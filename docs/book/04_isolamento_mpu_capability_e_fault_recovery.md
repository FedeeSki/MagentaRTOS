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
| `OS_CAP_IPC_LOOKUP` | `1` | Ricerca nel registro nomi (`OS_IpcFind`) ed enumerazione IPC (`OS_GetIpcInfo`, concessa anche con `OS_CAP_IPC_ADMIN`) |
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
4. **ACL `OS_IPC_FLAG_KERNEL_ONLY`**: ogni oggetto creato da un task Privileged dopo `OS_Start()` (come `cyw43_mtx`, `cyw43_ev`, `ssh_crypto_mtx` e tutte le mailbox `lwIP`) viene marcato automaticamente `KERNEL_ONLY`. Qualsiasi operazione da User Mode — anche da un task con `OS_CAP_IPC_ADMIN` che conosca l'handle numerico esatto — fallisce con `OS_ERR_PERM`; inoltre `OS_Ipc_GetInfo()` richiede `OS_CAP_IPC_LOOKUP` o `OS_CAP_IPC_ADMIN` per chiamanti Unprivileged e maschera comunque a `0x00000000` tutti gli handle `KERNEL_ONLY`. Gli handle di oggetti User (non `KERNEL_ONLY`) restano descrittori generazionali anti-UAF piuttosto che capability crittografiche per-task: la rimozione di `OS_CAP_IPC_LOOKUP` limita la scoperta via nome/enumerazione, mentre `OS_IPC_FLAG_KERNEL_ONLY` costituisce il confine di accesso rigido verso le risorse del kernel.
5. **Immunità delle ISR (`FromISR`)**: le varianti `OS_SemPostFromISR`, `OS_QueueSendFromISR` e `OS_EventSetFromISR` passano esplicitamente `caller = NULL` alle funzioni interne di [`os_sync.c`](../../Magenta/rtos/src/os_sync.c) e [`os_fifo.c`](../../Magenta/rtos/src/os_fifo.c), garantendo che un interrupt hardware (`IO_IRQ_BANK0` del CYW43439) che interrompa un task User non erediti mai le restrizioni ACL del task interrotto.

### Reclaim Automatico, Mutex Orfani e Robust Mutex (`OS_ERR_OWNER_DEAD`)

Quando un task termina (`OS_TaskExit`) oppure subisce un fault contenuto (`OS_Kernel_HandleUserFault`), il kernel esegue tre pulizie atomiche:

- **Scollegamento difensivo dalle liste di attesa (`OS_Ipc_DetachBlockedTaskLocked`)**: rimuove il TCB da tutte e 5 le `wait_list` IPC (`sem`, `mutex`, `queue_send`, `queue_recv`, `event`) ricalcolando la Priority Inheritance dei mutex eventualmente contesi (lo stesso helper è invocato anche in `OS_Ipc_OnTaskTimeout`), azzerando ogni possibilità di puntatori pendenti in `wait_list` o `sleep_list`.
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

La separazione tra **fault applicativo** (contenibile) e **fault di kernel** (fatale, watchdog reboot anti-lockup) è il cuore della resilienza di Fase 4. Tutta la logica decisionale pura (i 5 predicati progressivi `OS_Fault_PreGate`, `OS_Fault_CfsrContainable`, `OS_Fault_TcbPtrValid`, `OS_Fault_TaskContainable`, `OS_Fault_FrameBoundsValid`, la checksum FNV-1a `OS_Fault_RecordChecksum` e la gestione del Fault Ring circolare) è separata in [`os_fault_core.h`](../../Magenta/rtos/inc/os_fault_core.h) / [`os_fault_core.c`](../../Magenta/rtos/src/os_fault_core.c), così da essere testata white-box al `100%` di righe e branch su host mentre [`os_port.c`](../../Magenta/rtos/port/os_port.c) governa l'esatta sequenza di barriere (`DSB; ISB`) e registri MMIO Cortex-M33:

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

## 4.5 Verifica Sperimentale: Host (ASan+UBSan, Fuzzing, `gcov`) e Silicio RP2350

### 1. Suite Host, Fuzzer Stateful/SSHv2 e Gate di Copertura (`./Magenta/scripts/run_host_tests.sh`)

Tutte e **8 le fasi** host compilano ed eseguono con `-Wall -Wextra -Werror -fsanitize=address,undefined` senza lasciare artefatti nel repository:

| Fase | Contenuto verificato | Esito |
|---:|---|---|
| `1/8` | Gate `[NO-PRINTF-NET]` su `Magenta/net/` | PASS |
| `2/8` | Gate `[ELF-CHECK-NEG-TEST]`: rileva segreto duplicato in `.rodata` (`SECRET-LEAK-IN-USER-FLASH`) senza stampare byte segreti | PASS |
| `3/8` | `test_kernel_host`: 9 suite incl. capability, `allowed_gpio_mask`, setter congelati post-`OS_Start`, MPU `REG 2..5` & MMIO allowlist, `ValidateBlockingOut` su `SHARED` vs privato, fault recovery, backoff, finestra 10 s, SSH abort & quarantena | 9/9 PASS |
| `4/8` | `test_ipc_host`: 11 suite incl. quote, riserva `OS_IPC_PRIV_RESERVE`, prefissi riservati, `KERNEL_ONLY` + `FromISR`, reclaim, mutex orfani, `OS_ERR_OWNER_DEAD`, `lwIP sys_arch` | 11/11 PASS |
| `5/8` | `test_l3_adversarial_host`: white-box 100% su `os_fault_core.c` (tutti i gate, wraparound Fault Ring, FNV-1a); detach su tutte e 5 le `wait_list`; PI transitiva a 3 livelli + `OWNER_DEAD` non conteso via `HandleUserFault`; forging handle & gate `OS_Ipc_GetInfo`; esaurimento simultaneo dei 4 pool vs `OS_IPC_PRIV_RESERVE`; tutte le 9 basi MMIO allowlisted vs 12 periferiche critiche RP2350 + attacchi puntatore syscall; **fuzzer stateful del microkernel** (`852` episodi, `100,000` operazioni attive con verifica bidirezionale degli invarianti di `sleep_list`, `wait_list`, mutex e code dopo ogni operazione) | PASS (`0` errori) |
| `6/8` | `test_ssh_host`: crittografia, concorrenza single-SHA, protocollo negativo, contratto `os_shell.c`, 6 test E2E con `OpenSSH_10.2p1` reale | 5/5 PASS |
| `7/8` | `test_ssh_fuzz_host` (`Seed=0x4D41473453534832`, **881 iterazioni**, **19 stati server**): Livello 1 wire/KEX + Livello 2A–2G (violazioni di stato pre-auth `Expected SERVICE_REQUEST` e `KEXINIT` rekey, mutazioni cifrate post-`NEWKEYS` incl. 32 bit-flip su `pkt_len`, bad MAC, bit-flip ciphertext, bad padding, desync sequence number, timeout pacchetto troncato, 24 boundary di troncamento, protezione `CHANNEL_EOF`/`CHANNEL_CLOSE` con `recip != 0`, 5 test negativi auth-bypass e difese `max_auth_attempts`, `idle_timeout`, `RX buffer full`) | PASS (`0` crash, `0 B` leak) |
| `8/8` | **Coverage Gate `gcov`** (isolato in directory temporanea con `-O0 -g --coverage -fprofile-update=atomic`, aggregando tutte e 5 le suite host su `.o` condivisi) | 6/6 PASS |

Risultati del **Coverage Gate `gcov`** sui moduli critici di sicurezza:

| Modulo | Copertura Righe | Soglia Righe | Copertura Branch | Soglia Branch |
|---|---:|---:|---:|---:|
| [`os_fault_core.c`](../../Magenta/rtos/src/os_fault_core.c) | **100.00%** | `100.0%` | **100.00%** | `100.0%` |
| [`os_mpu.c`](../../Magenta/rtos/src/os_mpu.c) | **98.68%** | `96.0%` | **93.75%** | `93.0%` |
| [`os_sync.c`](../../Magenta/rtos/src/os_sync.c) | **97.84%** | `94.0%` | **86.30%** | `84.0%` |
| [`os_fifo.c`](../../Magenta/rtos/src/os_fifo.c) | **97.19%** | `92.0%` | **85.89%** | `80.0%` |
| [`os_syscall.c`](../../Magenta/rtos/src/os_syscall.c) | **79.63%** | `76.0%` | **72.16%** | `68.0%` |
| [`ssh_server.c`](../../Magenta/net/ssh/ssh_server.c) | **90.78%** | `88.0%` | **74.34%** | `72.0%` |

Contatori lato server verificati nel fuzzer SSHv2 (`#ifdef MAGENTA_HOST_TEST`): tutte e 12 le categorie principali del parser `>= 50` (con `banner >= 150`, `kexinit >= 100`, `kex_ecdh >= 50` già al solo Livello 1), più tutti e 7 i contatori adversarial (`preauth_bad_svc_rx`, `preauth_rekey_rx`, `preauth_bad_userauth_rx`, `enc_bad_pkt_len_rx`, `enc_bad_mac_rx`, `enc_bad_pad_rx`, `enc_timeout_rx` tutti `> 0`). Picco heap statico Mbed TLS: `3912 B / 32768 B`, residuo finale `0 B`.

### 2. Verifica Live su Silicio Raspberry Pi Pico 2 WH (`TEST=L4` S1–S11 + `TEST=L3` Quarantena & Soak)

Tutti e 4 i firmware ARM Cortex-M33 (`L1`, `L2`, `L3`, `L4`) compilano con **0 warning** e `[ELF-CHECK] PASS` (rispettivamente `45`, `26`, `51` e `77` funzioni User-Mode transitive verificate).

Risultati misurati dal vivo su **3 cicli completi Boot #1 + Boot #2** di `TEST=L4` (`DEMCR = 0x00110000`, `SDME = 1`, `SHCSR = 0x000F0000`):

| Scenario `TEST=L4` | Comportamento osservato su RP2350 | Latenza contenimento | Esito |
|---|---|---:|---|
| **S1** — MPU `REG 2..5` + `TIMER1` MMIO + `.magenta_kernel_secrets` | `Task_DomA` accede a RW privato, RW condiviso e `TIMER1` privato (`0x400B8028`), `QueueRecv` su `SHARED` rifiutata (`OS_ERR_PARAM`); `Task_DomB` (cross-domain), `Task_DomRoWrite` (scrittura RO) e `Task_SecretProbe` (Flash segreti) contenuti via `MemManage` (`CFSR=0x00000082`) | `39–72 µs` | PASS |
| **S2** — FPU Scrubbing (`S0–S31 + FPSCR`) | Switch normale + post-fault (`FPCCR.LSPACT` disarmato, `OS_FPU_OWNER_DIRTY`): residuo `0x0`, `scrubs = 3`. Controllo negativo (`-DOS_DISABLE_FPU_SCRUB_FOR_TEST=ON`): fuga reale `leaked_or = 0x41424344`, `scrubs = 0` + verifica reset `[L4-PREV-RUN]` | `36 µs` | PASS |
| **S3** — Capability, GPIO mask, Quote, `KERNEL_ONLY`, Robust Mutex | `kern_priv_mtx` negato (`OS_ERR_PERM`) sia per nome sia per handle esatto; `GPIO14=OK`, `GPIO15=ERR_PERM`; quota `2` applicata; crash di `Task_MutexCrasher` consegna `OS_ERR_OWNER_DEAD` a `Task_MutexWaiter` e riuso immediato del nome orfano | `63–69 µs` | PASS |
| **S4** — `RESTARTABLE` Recovery & Quarantena | 2 riavvii automatici (`50 ms`, `100 ms`) con azzeramento del dominio RW privato e conservazione del dominio `SHARED`, quarantena al 3° crash (`max_restarts = 2`) | `45–73 µs` | PASS |
| **S5** — Stack Corrupt (`SVC`, `PendSV`, `spbad`) | `Task_SpInDom` (`svcall_stack_corrupt`, `39–41 µs`), `Task_SpInDomPendsv` senza SVC (`pendsv_save_stack_corrupt`, `34–35 µs`, tick e `BASEPRI` preservati), `Task_SpBad` (`MSTKERR`, `23–26 µs`, `fault_total = 1`) | `23–41 µs` | PASS |
| **S6a / S6b** — `BKPT #0` & Coincidente `SP=PSPLIM+8` + `TIMER0` | `DebugMonitor` contenuto (`type=6`, `32–33 µs`); fault coincidente `MemManage + STKOF` (`CFSR=0x00100082`, `cnt=1`) contenuto senza reboot (`35–37 µs`) | `32–37 µs` | PASS |
| **S8** — Dereferenziazione `NULL` (`0x00000000`) R/W in ASM | `Task_NullRead` (`37–41 µs`) e `Task_NullWrite` (`35–38 µs`) contenuti con `MemManage + DACCVIOL + MMARVALID`, `mmfar = 0x0` | `35–41 µs` | PASS |
| **S9** — Worst-case Scrubbing **`16 KB` (`4 × 4 KB` RW privati)** | `N = 3` cicli per boot (`9` campioni totali) su `Task_BigScrub` (`RESTARTABLE`) con misura hardware end-to-end da `Task_S9Timer`: cleanup+scrub **`115–132 µs`**, **end-to-end fault-to-resume `271–286 µs`**, pattern azzerato a `0` a ogni riavvio | `115–132 µs` (`271–286 µs` e2e) | PASS |
| **S10** — Wraparound live Fault Ring (`N = 10` fault consecutivi) | `Task_RingFlood` genera `10` `MMFAR` univoci (`TIMER0_BASE + 4*k`): gli `8` slot del ring restituiscono esattamente gli ultimi `8/8` in ordine inverso (`oob = false`) | `46–65 µs` | PASS |
| **S11** — PI Transitiva 3-livelli + `OWNER_DEAD` non conteso + Syscall Probes | Catena PI `9 → 11 → 13` con fault del proprietario (`Task_PiLow`, `60–63 µs`), `OS_ERR_OWNER_DEAD` persistito su mutex non conteso, controlli positivi + 5 sonde syscall adversarial da `Task_SysProbe` (MMIO privato `UART1`, `USER_RO_DATA`, dominio di un altro task, straddling bordo, wraparound) tutte respinte (`pi_mask=0x7`, `sys_probes=1`, `mpu_cfg=1`) | `60–63 µs` | PASS |
| **S7** — Escalation Kernel/Privileged (`Task_PrivFlt`) + Boot #2 | Watchdog reboot controllato + verifica su Boot #2 del record in `.uninitialized_data` (`type=4`, `Task_PrivFlt`, `contained=0`, `fv=1`, `PC=0x100004D2` nel range di `Task_PrivFlt_Func`, `LR=0x1000A311` in Flash), stato `[L4-PREV-RUN]` pulito su hot-reset | — | PASS |
| **Metriche live** | `ContainedRing = 8`, `failed_mask = 0x00000000`, **`drift = 0 ms`** (`ticks = 3956`, `hw_ms = 3956`) su 3/3 cicli | `23–73 µs` (256 B) / `115–132 µs` (16 KB) | PASS |

> **Nota sugli scostamenti di latenza tra baseline ed estensione S1–S11**: confrontando le serie di 3 boot sulla baseline iniziale (scenari S1–S7, `18–77 µs`) con il binario esteso a 11 scenari (`23–73 µs` sui domini da 256 B), task come `Task_Bkpt` (`31–32` vs `32–33 µs`), `Task_SpInDom` (`38–41` vs `39–41 µs`), `Task_FpuCrasher` (`34–38` vs `36 µs`) e `Task_Restartabl` (`48–77` vs `45–73 µs`) restano allineati, mentre gli scostamenti significativi sono in aumento e tre scenari superano di `3–4 µs` il margine `+max(15%, +5 µs)`: `Task_SecretProb` (`35 → 43 µs`), `Task_SpInDomPen` (`26 → 35 µs`) e `Task_CoincStkof` (`29 → 37 µs`). Il fatto che tre scenari siano rientrati in baseline al solo variare del layout di `test_isolation.c` rende la sensibilità alle linee di cache XIP Flash una causa probabile, ma non isolata sperimentalmente: non è quindi escluso un piccolo costo fisso del refactoring di `os_fault_core.c`/`OS_Ipc_DetachBlockedTaskLocked`. Lo scostamento è comunque privo di impatto funzionale (`drift = 0 ms`).

### 3. Verifica Live `TEST=L3` (Quarantena SSH OTA & Soak 180 s) e Regressione `L1`/`L2`

- **`TEST=L1`**: boot pulito su RP2350 con `Task_NonAdmin` completato (`STATE = EXIT`), `drift = 0 ms` (`ticks = 3372`, `hw_ms = 3372`) e shell User Mode operativa.
- **`TEST=L2`**: `ALL 6 USER-MODE IPC SCENARIOS PASSED (0 PRIVILEGED APP TASKS)`.
- **`TEST=L3` — Quarantena SSH Over-The-Air (`OpenSSH_10.2p1`)**:
  1. Singolo crash `ssh ... "villain timer"` -> contenuto con `rc = 139`, seguito da attesa `11.5 s` (`> 10 s`) che verifica il reset della finestra di burst.
  2. `4` crash ravvicinati `villain timer` in `4.84 s` -> al 4° crash `Task_SshShell` entra in quarantena (`STATE = EXIT`).
  3. **Fail-fast verificato**: la 5ª connessione `exec` (`0.99 s`, `exec request failed on channel 0`) e la 6ª connessione `shell` (`0.93 s`, `shell request failed on channel 0`) falliscono immediatamente senza appendere il client, mentre USB CDC, Wi-Fi e `Task_Heart` continuano con `drift = 0 ms` e `FromISR err = 0`.
- **`TEST=L3` — Soak Live (180 s) & Recheck IPC**:
  - `71` sessioni SSH autenticate consecutive (`uptime`, `ps`, `net`, `caps`, `faults`, `ipc`) alternate a `10` fault remoti contenuti (`villain timer` -> `rc = 139`) con riconnessione immediata (telemetria USB CDC `net`/`ps`/`uptime`/`ipc` a inizio e fine prova).
  - Risultato al termine dei `180.1 s`: **`FromISR ok = 2946 err = 0`**, **`tx_drop = 0`**, **`drift = 0 ms`** e stack HWM piatti (`Task_SshShell 928/2048 B`, `Task_NetSsh 3128/8192 B`, `Task_Cyw43 620/4096 B`, `tcpip_thread 720/4096 B`).
  - Recheck IPC dedicato su avvio `L3` pulito (`8` sessioni SSH + `1` fault remoto, uptime `20.8 s`): **`11 -> 11` oggetti IPC** (0 leak, tutti `KERNEL_ONLY` mascherati `0x00000000`, `FromISR err = 0`, `drift = 0 ms`).
