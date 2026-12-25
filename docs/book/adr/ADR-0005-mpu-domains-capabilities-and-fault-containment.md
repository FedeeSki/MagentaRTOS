# ADR-0005 — Domini MPU PMSAv8, Capability per-Task, FPU Scrubbing e Fault Containment

- **Data**: 2026-12-23
- **Stato**: Accettata (emenda [ADR-0001](ADR-0001-microkernel-architecture.md) e [ADR-0004](ADR-0004-networking-lwip-cyw43-and-sshv2.md))
- **Autore**: Federico
- **Dipendenze**: [ADR-0001](ADR-0001-microkernel-architecture.md), [ADR-0002](ADR-0002-o1-scheduler-32-priorities.md), [ADR-0003](ADR-0003-kernel-object-handles-and-ipc.md), [ADR-0004](ADR-0004-networking-lwip-cyw43-and-sshv2.md)

---

## Contesto

Al termine della Fase 3 MagentaRTOS dispone di uno scheduler $O(1)$ a 32 priorità, dell'intero strato IPC User-Mode via `SVC`, dello stack di rete Wi-Fi (`CYW43439` + `lwIP NO_SYS=0`) e di un server SSHv2 (`magenta_sshd`) collegato alla Magenta Shell in User Mode. Restavano però aperti cinque debiti architetturali critici per rendere il microkernel realmente isolato e resiliente ai guasti applicativi:

1. **Protezione degli oggetti IPC del kernel**: un task User poteva accedere a `cyw43_mtx`, `cyw43_ev`, `ssh_crypto_mtx` o alle mailbox di `lwIP` tramite `OS_IpcFind()` o tramite handle numerico, oppure esaurire i pool statici IPC (DoS) o prenotare i nomi riservati dei driver prima dell'inizializzazione di rete.
2. **Isolamento dei segreti in Flash XIP e domini dati per-task**: la regione `REG_FLASH_XIP (0)` esponeva l'intera Flash da 4 MB in lettura ai task User (includendo stringhe di configurazione sensibili come PSK Wi-Fi e chiave privata host SSH), e i task User disponevano solo della regione di stack (`REG 1`) senza domini dati isolati né accesso controllato a periferiche MMIO non critiche.
3. **Canale laterale sui registri FPU**: l'FPU `FPv5-SP-D16` era abilitata per User Mode (`CP10/11 = 0b11`), ma i registri `S0–S31` e `FPSCR` non venivano azzerati nel passaggio da un task FPU a un task User non-FPU diverso.
4. **Resilienza ai fault applicativi**: qualunque violazione MPU, `STKOF`, `BKPT` o stack corrotto di un singolo task User provocava un watchdog reboot dell'intera scheda, interrompendo USB CDC, Wi-Fi, SSH e gli altri task sani.
5. **Verifica sistematica del parser SSHv2**: mancava un fuzzer deterministico a due livelli (wire pre-`NEWKEYS` e payload cifrati/autenticati post-`NEWKEYS`) con copertura misurata lato server.

---

## Emendamento Formale a ADR-0001 e ADR-0004 (Confine TCB di Fase 4)

In [ADR-0001](ADR-0001-microkernel-architecture.md) era prevista la migrazione integrale dei driver SDK (`TinyUSB`, `CYW43`, `lwIP`, `magenta_sshd`) in User Mode già in Fase 4. L'analisi sui sorgenti del `pico-sdk` RP2350 mostra che tali componenti accedono in modo pervasivo a registri e risorse protette (`USBCTRL`, `PIO0`, `DMA`, `IO_BANK0`, `SHA256` tramite `BOOTROM_LOCK_SHA_256`, `TRNG` e `PRIVDEFENA` su `EP0`). Spostarli in User Mode richiederebbe di aprire finestre MPU verso `DMA` e `IO_BANK0` — annullando l'isolamento fisico verso la SRAM del kernel.

**Decisione di confine TCB**:
- Restano task di servizio **Privileged** (Trusted Service Layer): `Idle`, `Task_Console` (`TinyUSB`), `Task_Cyw43` (`CYW43439`), `tcpip_thread` (`lwIP`), `Task_NetSsh` (`magenta_sshd` + Mbed TLS + SHA-256 HW).
- Girano in **100% Unprivileged User Mode (`CONTROL = 3`)**: **tutti** i task applicativi, i sensori/attuatori di domotica, `Task_Shell` (USB CDC) e `Task_SshShell` (SSH PTY/`exec`), confinati con domini MPU PMSAv8 per-task (`REG 2..5`), capability esplicite, quote IPC, segreti Flash inaccessibili e Fault Containment senza reboot.
- La separazione di futuri driver di periferica User-Space (UART/I2C/SPI/ADC/PWM) è abilitata fin da ora tramite la allowlist MMIO non-critica di `OS_MPU_AddTaskRegion()`, lasciando eventuali driver complessi alla Fase 5.

---

## Decisioni Architetturali

### 1. Capability Bitmask, Quote IPC, Riserva Privileged e `OS_IPC_FLAG_KERNEL_ONLY`

- **Single Source of Truth (`tcb->caps`)**: ogni syscall privilegiata verifica esclusivamente `currentTCB->caps` (derivato dai flag in creazione e personalizzabile prima di `OS_Start()` con `OS_Kernel_SetTaskCaps()`):

| Syscall | ID | Capability richiesta | Controlli aggiuntivi |
|---|---:|---|---|
| `SYSCALL_IPC_FIND` | 12 | `OS_CAP_IPC_LOOKUP` | Nega oggetti `OS_IPC_FLAG_KERNEL_ONLY` (`OS_ERR_PERM`) |
| `SYSCALL_GET_IPC_INFO` | 31 | `OS_CAP_IPC_LOOKUP` o `OS_CAP_IPC_ADMIN` | Maschera a `0x00000000` gli handle `KERNEL_ONLY` per User Mode |
| `SYSCALL_*_CREATE` | 13,17,21,26 | `OS_CAP_IPC_CREATE` | Quota `ipc_quota`, riserva `OS_IPC_PRIV_RESERVE`, prefissi riservati |
| `SYSCALL_*_DESTROY` | 14,18,22,27 | Creatore o `OS_CAP_IPC_ADMIN` | Nega `KERNEL_ONLY` e `creator_id == OS_TASK_ID_KERNEL` a User |
| `SYSCALL_GPIO_SET` | 11 | `OS_CAP_GPIO` | `pin < 32` e bit impostato in `tcb->allowed_gpio_mask` |
| `SYSCALL_GET_NET_INFO` | 33 | `OS_CAP_NET_INFO` | Validazione buffer User |
| `SYSCALL_REBOOT` | 9 | `OS_CAP_REBOOT` | — |
| `SYSCALL_GET_LAST_FAULT` | 10 | `OS_CAP_FAULT_VIEW` | Validazione buffer User |
| `SYSCALL_GET_TASK_CAPS` | 35 | `OS_CAP_FAULT_VIEW` | Esporta DTO `os_task_caps_info_t` (nessun puntatore kernel) |
| `SYSCALL_GET_FAULT_RING` | 36 | `OS_CAP_FAULT_VIEW` | Esporta `os_fault_record_t` dal ring live (indice 0 = più recente) |

- **Anti-DoS e Name-Squatting**:
  - Quota default per task User: `OS_IPC_DEFAULT_USER_QUOTA = 4` (illimitata `0xFF` per Privileged).
  - Riserva per-pool: gli ultimi `OS_IPC_PRIV_RESERVE = 4` slot di ciascun pool (`sem`/`mutex`/`queue`/`event`) sono riservati a creatori Privileged/boot.
  - Prefissi IPC riservati a Privileged/boot: `cyw43_`, `ssh_`, `lwip_`, `kern_` (un task User riceve `OS_ERR_PERM`, prevenendo collisioni pre-init contro i driver di rete).
- **`OS_IPC_FLAG_KERNEL_ONLY` e immunità `FromISR`**:
  - Gli oggetti IPC creati da un task Privileged dopo `OS_Start()` vengono marcati automaticamente `OS_IPC_FLAG_KERNEL_ONLY`. Qualsiasi accesso da User Mode (incluso `OS_CAP_IPC_ADMIN` con handle esatto e inclusa `OS_Internal_QueueGetItemSize`) restituisce `OS_ERR_PERM`, e `OS_Ipc_GetInfo()` — riservata ai chiamanti User con `OS_CAP_IPC_LOOKUP` o `OS_CAP_IPC_ADMIN` — maschera l'handle a `0x00000000` per i chiamanti Unprivileged.
  - Per oggetti condivisi intenzionali con User Mode esistono gli helper espliciti `OS_Kernel_{Sem,Mutex,Queue,Event}CreateShared()`.
  - Le primitive `FromISR` (`OS_SemPostFromISR`, `OS_QueueSendFromISR`, `OS_EventSetFromISR`) passano esplicitamente `caller = NULL` alle funzioni interne, così un interrupt hardware che interrompe un task User non viene mai bloccato dall'ACL del task interrotto.
  - **Confine del modello handle vs CSpace**: gli handle opachi di oggetti User (non `KERNEL_ONLY`) restano descrittori generazionali anti-UAF (`[type:3|gen:20|idx:8]`, formato canonico definito in [ADR-0003](ADR-0003-kernel-object-handles-and-ipc.md)), non capability crittografiche per-task: un task User che conosca l'handle numerico di un altro oggetto User può invocarne `Wait`/`Post`/`Send`/`Recv`. La rimozione di `OS_CAP_IPC_LOOKUP` da un task non privilegiato impedisce la scoperta tramite `OS_IpcFind` e `OS_GetIpcInfo`, ma la vera barriera di controllo accessi rigida è `OS_IPC_FLAG_KERNEL_ONLY` (un CSpace per-task è demandato a uno strato futuro). *(Superato da [ADR-0008](ADR-0008-per-task-ipc-access-list.md): conoscere l'handle non basta più.)*
- **Reclaim, Detachment difensivo, Mutex Orfani e Robust Mutex (`OS_ERR_OWNER_DEAD = -14`)**:
  - Alla terminazione (`OS_Internal_TaskExit`), al timeout (`OS_Ipc_OnTaskTimeout`) o al fault (`OS_Kernel_HandleUserFault`), `OS_Ipc_DetachBlockedTaskLocked(tcb)` scollega difensivamente il task da tutte e 5 le `wait_list` IPC (`sem`, `mutex`, `queue_send`, `queue_recv`, `event`) e ricalcola la Priority Inheritance dei mutex interessati, azzerando qualsiasi rischio di puntatori pendenti nelle liste di attesa o nella `sleep_list`.
  - `OS_Ipc_ReclaimTaskObjectsLocked()` distrugge quindi tutti gli oggetti creati dal task (svegliando i waiter con `OS_ERR_DESTROYED`). Se un mutex creato dal task è ancora detenuto da un terzo task, viene marcato `OS_IPC_FLAG_ORPHANED`: il suo nome viene liberato subito nel registro (riutilizzabile immediatamente) e lo slot viene autodistrutto all'ultimo `Unlock`.
  - Se un task subisce un fault mentre detiene un mutex (`OS_Sync_ReleaseAllOwnedMutexes(tcb, true)`), l'ownership passa al waiter di priorità più alta con codice **`OS_ERR_OWNER_DEAD (-14)`** (oppure il flag `OS_IPC_FLAG_OWNER_DEAD` persiste fino al primo `MutexLock` successivo, che acquisisce il mutex ricevendo `OS_ERR_OWNER_DEAD` e poi azzera il flag).

### 2. Partizioni Linker, MPU PMSAv8 Multi-Regione (`REG 2..5`) e Allowlist MMIO

- **Override ufficiali del linker Pico SDK** (`Magenta/linker/section_extra_post_data.incl` e `section_flash_end.incl` collegati via `pico_add_linker_script_override_path`):
  - `.magenta_user_domains (NOLOAD) : ALIGN(32)` in SRAM (`__magenta_user_domains_start__`..`__magenta_user_domains_end__`), azzerata deterministicamente in `OS_Init()`.
  - `.magenta_kernel_secrets : ALIGN(32)` in Flash con `FILL(0x00)`, collocata **strettamente dopo** `__magenta_user_flash_end__` (allineato a 32 byte) e **prima** di `KEEP(*(.embedded_end_block*))` e `__flash_binary_end`.
  - `g_wifi_password_secret`, `g_ssh_hostkey_priv_secret` e `g_ssh_password_secret` (e `g_l4_kernel_secret` in `L4`) risiedono in `.magenta_kernel_secrets`. `OS_Port_FlashEnd()` restituisce `__magenta_user_flash_end__`, quindi `REG_FLASH_XIP (0)` e `OS_Syscall_ValidateUserBuffer()` escludono fisicamente i segreti da User Mode (mentre i task Privileged li leggono via `PRIVDEFENA`).
  - Lo script post-build `check_elf_user_isolation.py` verifica per simbolo (`nm -S -n`) che nessun payload segreto $\ge 8$ byte compaia nella Flash User `[XIP_BASE, __magenta_user_flash_end__)`, senza mai stampare i byte del segreto.
- **Layout MPU PMSAv8 a 8 Regioni**:
  - `REG 0`: Flash User XIP (`RO`, `Exec`, `MAIR Attr0`), `[XIP_BASE, __magenta_user_flash_end__ - 1]`.
  - `REG 1`: Stack dinamico del task attivo (`PRW/URW`, `XN`, `MAIR Attr0`), abbinato a `PSPLIM = stack_base + 104`.
  - `REG 2..5`: Fino a 4 domini per-task configurati prima di `OS_Start()` tramite `OS_MPU_AddTaskRegion(tcb, base, size, attr, allow_shared)` (`OS_MPU_ATTR_USER_RW_DATA`, `OS_MPU_ATTR_USER_RO_DATA`, `OS_MPU_ATTR_USER_DEVICE_MMIO`).
  - `REG 6..7`: Disabilitate (riservate).
  - **Invariante zero-first**: `OS_MPU_Switch(const os_tcb_t *tcb)` disabilita prima tutti gli `RLAR` di `REG 1..5`, poi programma `REG 1` e le regioni attive `REG 2..5`, seguito da `DSB; ISB`, eliminando ogni rischio di overlap transitorio PMSAv8.
  - **Contratto `USER_RO_DATA` e invariante di scrittura cross-task**: una regione `USER_RO_DATA` viene programmata come `MPU_RBAR_AP_PRO_URO` (sola lettura anche per codice Privileged mentre è attiva la mappa MPU del lettore!). Di conseguenza:
    1. La condivisione asimmetrica (produttore `USER_RW_DATA | SHARED`, consumatore `USER_RO_DATA | SHARED`) è consentita per letture/scritture dirette e syscall sincrone.
    2. `OS_Syscall_ValidateBlockingOut()` (scritture differite da un altro task/ISR in `QueueRecv`/`EventWait`) accetta **esclusivamente** domini `USER_RW_DATA` **privati** (`!SHARED`) o stack sicuro sopra il frame hardware, rifiutando domini `SHARED` (`OS_ERR_PARAM`) per impedire che una scrittura differita in Handler Mode colpisca la regione `PRO_URO` di un peer causando un `MemManage` kernel.
    3. Qualunque percorso futuro del kernel che scriva memoria User di un task diverso da `currentTCB` deve rispettare il medesimo invariante.
  - **Allowlist MMIO non-critica RP2350** (blocchi da 4 KB verificati tramite `_Static_assert` contro `hardware/regs/addressmap.h`): `UART0/1`, `SPI0/1`, `I2C0/1`, `ADC`, `PWM`, `TIMER1`. Sono categoricamente negate `TIMER0`, `RESETS`, `WATCHDOG`, `DMA`, `ACCESSCTRL`, `OTP`, `SIO`, `PPB`, `IO_BANK0`, `PADS_BANK0`, `SHA256`, `TRNG`.

### 3. Selective FPU Register Scrubbing

- In `OS_Port_ConfigureCoprocessors()` viene abilitato `M33_FPCCR_CLRONRET_BITS (0x10000000)`.
- `isr_pendsv` traccia l'ultimo proprietario FPU in `g_fpu_last_owner` (e imposta `OS_TASK_FLAG_FPU_ACTIVE`). Quando si passa a un task Unprivileged non-FPU diverso da `g_fpu_last_owner` (o dopo un fault User che ha marcato `g_fpu_last_owner = OS_FPU_OWNER_DIRTY`), `isr_pendsv` carica 32 zeri da `g_fpu_zeros` in `S0–S15` e `S16–S31`, azzera `FPSCR`, azzera `g_fpu_last_owner` e incrementa `g_fpu_scrub_count`.
- Tra task non-FPU consecutivi (`g_fpu_last_owner == NULL`), il controllo costa solo poche istruzioni (`LDRB/TST/BNE`, `LDR/LDR/CMP/BEQ`), senza alcun accesso ai registri FPU sul percorso comune.

### 4. Fault Containment ARMv8-M & Task Recovery senza Reboot

- **Separazione rigorosa User vs Kernel Fault**:
  - `isr_hardfault (1)` e `pendsv_restore_corrupt` (contesto salvato dal kernel corrotto) escalano **sempre** a `OS_Fault_Handler` su `os_fault_stack` con `watchdog_reboot(0, 0, 50)`.
  - `isr_memmanage (2)`, `isr_busfault (3)`, `isr_usagefault (4)`, `isr_debugmonitor (6)` (`DEMCR.MON_EN = 1`), `isr_securefault (7)` (`SHCSR.SECUREFAULTENA = 1`), `svcall_stack_corrupt` e `pendsv_save_stack_corrupt` invocano `OS_Fault_TryContainUserFault()`.
  - **Architettura decisionale pura (`os_fault_core.h/.c`)**: i predicati di ammissibilità del contenimento (`OS_Fault_PreGate`, `OS_Fault_CfsrContainable`, `OS_Fault_TcbPtrValid`, `OS_Fault_TaskContainable`, `OS_Fault_FrameBoundsValid`), la checksum FNV-1a (`OS_Fault_RecordChecksum`) e le operazioni sul Fault Ring circolare (`OS_Fault_RingReset/Push/Get/Count`) sono isolati in un modulo C puro senza dipendenze hardware ARM, verificato con `_Static_assert` contro `M33_CFSR_*` del Pico SDK e coperto al `100%` di righe e branch su host (ASan+UBSan), mentre `os_port.c` mantiene intatta la sequenza delle barriere (`DSB; ISB`) e dei registri MMIO Cortex-M33.
  - Il contenimento è autorizzato **solo se** tutte le condizioni sono vere: `g_contain_reentry_count == 0` (ripristinata a `0` in `OS_Scheduler()`), `OS_Kernel_IsStarted()`, `fault_type != HARDFAULT`, `(exc_return & 0x0C) == 0x0C` (Thread Mode + PSP), `(cfsr & M33_CFSR_BFSR_IMPRECISERR_BITS) == 0` (ricontrollato dopo `DSB; ISB`), e `currentTCB` valido in SRAM, non-Idle e Unprivileged.
  - **Pulizia hardware**: write-1-to-clear su `CFSR`, `DFSR`, `SFSR`; azzeramento in `SHCSR` di `SVCALLPENDED | MEMFAULTPENDED | BUSFAULTPENDED | USGFAULTPENDED | SECUREFAULTPENDED` (preservando `HARDFAULTPENDED`) così un fault secondario coincidente (es. `MemManage` + `STKOF`) non rientra prima di `PendSV`; disarmo di `FPCCR.LSPACT`; marcatura `g_fpu_last_owner = OS_FPU_OWNER_DIRTY`.
  - **Uscita sicura su Cortex-M33 (`fault_contained_exit`)**: la prova su silicio RP2350 ha dimostrato che impostare `PSP = 0` (o puntare `PSP` in `.bss` kernel lasciando `CONTROL.nPRIV = 1`) prima di `BX LR` scatena `MMFSR.MUNSTKERR (0x08)` perché ARMv8-M applica i permessi MPU di `CONTROL.nPRIV` durante l'unstacking verso Thread/PSP. `fault_contained_exit` imposta quindi `PSPLIM = 0`, `CONTROL = 2` (Privileged Thread + PSP), `PSP = &g_fault_dummy_frame[8]` (frame basico valido a 8 word in SRAM), `LR = 0xFFFFFFFD` e `g_pendsv_skip_save = 1` prima di `BX LR`: `PendSV` subentra immediatamente, azzera `g_pendsv_skip_save`, salta il salvataggio del task morto e ripristina `CONTROL` (`3` per User / `2` per Privileged) del task successivo.
  - **`pendsv_save_stack_corrupt`**: salva `{R0, R1, R2, R3, R4, LR}` preservando `R3 = prev_basepri` e gli argomenti esatti del fault; se contenuto salta direttamente a `pendsv_skip_save` (ripristinando `BASEPRI` al termine); se escalato ripristina `R0..R2` e pivota allo stack di emergenza.
  - **Politica di recovery (`OS_Kernel_HandleUserFault`)**: rilascio mutex (`OS_ERR_OWNER_DEAD`), reclaim IPC, abort atomico della sessione SSH (`OS_Console_SshAbortSession(139)` che imposta sia `done=true/139` sia `active=false/acked_gen=0` impedendo ri-esecuzioni di `exec` crashati); finestra di reset da `10 s` misurata dall'ultimo fault (`OS_TASK_RESTART_WINDOW_MS`) con budget `max_restarts` (default `3`), scrubbing dei soli domini `USER_RW_DATA` privati (`!SHARED`), re-init stack e backoff lineare `50 ms * crash_burst_count`; oltre `max_restarts` fault consecutivi distanziati meno di `10 s` dal precedente il task entra in quarantena (`OS_TASK_STATE_TERMINATED`). Se `Task_SshShell` entra in quarantena, `OS_Console_SshStartSession()` fallisce subito (`return 0`) per evitare client appesi; il ripristino richiede un reboot.
  - **Fault Ring live**: buffer circolare statico da `8` record (`OS_FAULT_RING_SIZE`), interrogabile via `SYSCALL_GET_FAULT_RING (36)` e comando shell `faults` insieme all'eventuale record fatale pre-reboot.

---

## Limiti Noti Accettati

1. **BusFault impreciso (`BFSR.IMPRECISERR`)**: un errore di bus asincrono non è attribuibile con certezza al task corrente; per scelta fail-closed causa sempre watchdog reboot.
2. **`BKPT #0` e `DEMCR.SDME`**: `villain bkpt` è instradato a `isr_debugmonitor` solo quando `DEMCR.SDME == 1` (verificato `= 1` su RP2350) e nessun debugger SWD ha preso il controllo dell'halt; altrimenti `BKPT` escala a `HardFault` (reboot).
3. **Quarantena della shell**: una shell (`Task_Shell` o `Task_SshShell`) che accumula più di `max_restarts = 3` fault consecutivi, ciascuno a meno di `10 s` dal precedente, resta `TERMINATED` fino al riavvio del sistema.
4. **Copertura del fuzzer SSHv2**: il fuzzer a 2 livelli (881 iterazioni su 19 stati server, incluse violazioni di stato pre-auth `Expected SERVICE_REQUEST` e `KEXINIT` rekey pre-auth, mutazioni cifrate post-`NEWKEYS` su `pkt_len`/HMAC/ciphertext/padding/sequence-number/timeout, suite di boundary truncation, protezione `CHANNEL_EOF`/`CHANNEL_CLOSE` con `recip != 0`, suite negativa auth-bypass e difese `max_auth_attempts`, `idle_timeout` e `RX buffer full`) raggiunge il `90.78%` di righe e il `74.34%` di branch su `ssh_server.c` (`0` leak Mbed TLS). Restano non esercitati in test host, secondo `gcov`: il limite di volume `SSH_MAX_SESSION_BYTES = 64 MiB`, la scadenza del `login_deadline` durante il backoff tra tentativi di autenticazione, i guasti interni di Mbed TLS/TRNG e i fallimenti di scrittura sul socket (`write_all`) in uscita.
5. **Isolamento tra handle IPC User non-`KERNEL_ONLY`**: senza un CSpace per-task, un handle User valido noto per valore numerico rimane invocabile da un altro task User; la protezione contro accessi non autorizzati alle risorse di sistema poggia su `OS_IPC_FLAG_KERNEL_ONLY`, mentre la separazione stretta tra task applicativi ostili sulla stessa istanza IPC richiede CSpace per-task in una fase futura. *(Risolto da [ADR-0008](ADR-0008-per-task-ipc-access-list.md).)*

---

## Conseguenze

- **Pro**: un fault in un task applicativo o nella shell (USB o SSH — verificato live su `L3` con `ssh ... "villain timer"` -> `rc = 139` e quarantena dopo 4 crash ravvicinati con fail-fast `< 1 s` su `exec` e `shell`) viene contenuto in `18–77 µs` nella baseline su domini da `256 B` (`23–73 µs` dopo l'estensione a 11 scenari, con scostamenti in aumento fino a `+8–9 µs` su tre scenari — probabili effetti di cache XIP Flash non isolati sperimentalmente, senza escludere un piccolo costo residuo del refactoring) e in **`115–132 µs` cleanup+scrub (`271–286 µs` end-to-end fault-to-resume)** nel caso peggiore da **`16 KB` (`4 × 4 KB`)** di domini RW privati; il sistema mantiene `drift = 0 ms`, zero cadute di Wi-Fi/USB/SSH (verificato in un soak di 180 s con 71 sessioni SSH, 10 fault remoti contenuti, `FromISR err = 0`, `tx_drop = 0`, e in un recheck dedicato da 8 sessioni + 1 fault remoto con `11 -> 11` oggetti IPC, 0 leak), ripristino automatico dei task `RESTARTABLE`, segreti Flash fisicamente inaccessibili da User Mode e fuga FPU eliminata a costo minimo tra task non-FPU.
- **Contro / Trade-off**: ~`1 KB` di SRAM aggiuntiva per il Fault Ring live e i campi TCB di capability/MPU, più `18,464 B` (`0x4820`) di domini `.magenta_user_domains` nella suite estesa `L4` (includendo i 4 domini da `4 KB` dello stress test worst-case S9); vincolo statico di configurare capability e regioni MPU esclusivamente prima di `OS_Start()`.
