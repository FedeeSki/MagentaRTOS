# Capitolo 5 — Networking Embedded, Wi-Fi CYW43439 e Server SSHv2

> *"Mettere uno stack TCP/IP e un server SSHv2 moderno dentro un microkernel da 520 KB di SRAM significa trasformare ogni astrazione studiata nei capitoli precedenti — priorità NVIC, `BASEPRI`, IPC opache, `os_fifo`, Event Flags e isolamento MPU — in un sistema reale connesso alla rete."*

---

## 5.1 Obiettivi della Fase 3 e Visione d'Insieme

Nei Capitoli 2 e 3 abbiamo costruito il nucleo di **MagentaRTOS**: uno scheduler real-time $O(1)$ a 32 priorità con clock a 64 bit, isolamento hardware PMSAv8 (`CONTROL = 3`) e un Layer 2 IPC completo (`OS_Sem`, `OS_Mutex` con Priority Inheritance transitiva, `os_fifo`, `OS_Event`) interamente accessibile tramite `SVC`.

In questo capitolo portiamo il sistema sul banco di prova più severo per un RTOS embedded: **il networking reale sul Raspberry Pi Pico 2 W/WH (RP2350 + radio Infineon CYW43439)** e un **server SSHv2 nativo (`magenta_sshd`)** compatibile out-of-the-box con `OpenSSH 10+`, collegato alla **Magenta Shell in 100% Unprivileged User Mode**.

Tutte le decisioni architetturali sono formalizzate in [ADR-0004](adr/ADR-0004-networking-lwip-cyw43-and-sshv2.md). L'architettura complessiva della build `TEST=L3` è riassunta nel diagramma seguente:

```mermaid
flowchart TD
    HW["CYW43439 Radio (PIO SPI + GPIO 24 HOST_WAKE)"]
    IRQ["IO_IRQ_BANK0 (NVIC prio 0xA0 = OS_BASEPRI_KERNEL)"]
    CYW["Task_Cyw43 (Prio 14, Privileged)<br/>async_context_magenta"]
    TCPIP["tcpip_thread (Prio 12, Privileged)<br/>lwIP NO_SYS=0"]
    NETSSH["Task_NetSsh (Prio 6, Privileged)<br/>net_manager + magenta_sshd"]
    CRYPTO["ssh_crypto (g_crypto_mutex)<br/>Mbed TLS 3.6.6 (32 KB static heap)<br/>RP2350 SHA-256 HW (0x400F8000) + pico_rand"]
    CH1["Kernel Console Channel 1<br/>RX 128 B / TX 2048 B + acked_gen"]
    SSHSHELL["Task_SshShell (Prio 3, USER MODE CONTROL=3)<br/>OS_Shell_RunChannel(ch=1)"]
    USBSHELL["Task_Shell (Prio 3, USER MODE CONTROL=3)<br/>OS_Shell_RunChannel(ch=0)"]

    HW -->|"Falling/Level IRQ"| IRQ
    IRQ -->|"OS_EventSetFromISR(cyw43_ev)"| CYW
    CYW <-->|"cyw43_mtx + eth frames"| TCPIP
    TCPIP <-->|"lwIP BSD sockets (sys_arch IPC)"| NETSSH
    NETSSH <--> CRYPTO
    NETSSH <-->|"rx_pend[1024] + OS_Console_Ssh*"| CH1
    CH1 <-->|"SVC 5/6/33/34"| SSHSHELL
    USBSHELL -.->|"Channel 0 (USB CDC)"| CH1
```

Un principio fondamentale di MagentaRTOS resta intatto anche in Fase 3: **nessun byte di footprint extra viene imposto a `TEST=L1` o `TEST=L2`**. Tutto lo stack di rete e SSH è compilato condizionalmente sotto `TEST=L3` (`MAGENTA_NET_ENABLED=1`).

---

## 5.2 Driver Wi-Fi CYW43439 e `async_context_magenta`

### 5.2.1 Come dialoga l'RP2350 con il chip radio CYW43439

Sul Raspberry Pi Pico 2 W/WH, il controller Wi-Fi/BLE **Infineon CYW43439** non è connesso a un bus SDIO dedicato ma a un'interfaccia **gSPI a 3 fili emulata tramite PIO** (`cyw43_bus_pio_spi.pio`) sui GPIO 23 (power), 24 (DATA/IRQ), 25 (CS) e 29 (CLK). Il pin **GPIO 24** ha un doppio ruolo: quando la transazione SPI è inattiva funge da linea `WL_HOST_WAKE`, generando un interrupt hardware **`IO_IRQ_BANK0`** verso il Cortex-M33 ogni volta che il chip radio ha frame Ethernet ricevuti o eventi di stato pronti.

Il `pico-sdk` astrae il loop di eventi del driver CYW43 tramite il pattern `async_context` e offre un hook ufficiale per RTOS custom: definendo `PICO_CYW43_ARCH_HEADER=cyw43_arch_magenta.h` in [`Magenta/CMakeLists.txt`](../../Magenta/CMakeLists.txt), `pico_cyw43_arch` include direttamente [`Magenta/net/cyw43/cyw43_arch_magenta.h`](../../Magenta/net/cyw43/cyw43_arch_magenta.h).

### 5.2.2 Gerarchia NVIC e `OS_EventSetFromISR()` sul silicio

Nel Capitolo 2 abbiamo imposto la regola d'oro di ARMv8-M per le sezioni critiche `BASEPRI`: **qualunque ISR che invoca una primitiva `OS_*FromISR()` deve avere priorità numerica NVIC `>= OS_BASEPRI_KERNEL (0xA0)`** (cioè priorità logica uguale o inferiore alla soglia mascherata dal kernel), così da non poter mai interrompere una sezione critica del microkernel.

In [`Magenta/net/cyw43/async_context_magenta.c`](../../Magenta/net/cyw43/async_context_magenta.c):
1. All'inizializzazione impostiamo esplicitamente `irq_set_priority(IO_IRQ_BANK0, OS_BASEPRI_KERNEL)` (`0xA0`), mantenendo coerente la gerarchia di [`os_port.h`](../../Magenta/rtos/port/os_port.h) (Capitolo 2): `SVCall = 0xA0`, `SysTick = 0xC0` e `PendSV = 0xE0`. Avendo `IO_IRQ_BANK0` la stessa priorità numerica di `SVCall` (`0xA0`), nessuna delle due eccezioni può mai fare preemption sull'altra, ed entrambe sono mascherate durante le sezioni critiche `BASEPRI = 0xA0`.
2. L'ISR fisica di GPIO 24 richiama `async_context_magenta_set_work_pending()`, che — rilevando `OS_Port_InISR()` via registro `IPSR` — invoca **`OS_EventSetFromISR(cyw43_ev, ASYNC_BIT_WORK_TASK | ASYNC_BIT_WORK_WAITER)`**.
3. `OS_EventSetFromISR()` verifica `OS_Port_IsSafeFromISR()` (controllando la priorità effettiva dell'eccezione corrente nell'NVIC) prima di toccare la `wait_list` dell'evento e accodare `PendSV`. I contatori `irq_from_isr_ok` e `irq_from_isr_err` tracciano ogni singola invocazione reale sul silicio e sono ispezionabili dal vivo tramite il comando `net`.

### 5.2.3 Due bit di evento per evitare *lost wakeups*

`async_context_magenta` usa un `OS_Mutex` ricorsivo (`cyw43_mtx`) per serializzare l'accesso al bus PIO/SPI e un `OS_Event` (`cyw43_ev`) per coordinare il worker `Task_Cyw43` (prio `14`) con eventuali chiamanti in `wait_for_work_until()`.

Se entrambi i consumatori aspettassero sullo stesso bit con `OS_EVENT_CLEAR_ON_EXIT`, il primo risveglio azzererebbe il bit prima che il secondo riesca a vederlo (*lost wakeup*). Per questo utilizziamo **due bit disgiunti**:
- `ASYNC_BIT_WORK_TASK` (`1 << 0`): atteso e azzerato esclusivamente da `Task_Cyw43`.
- `ASYNC_BIT_WORK_WAITER` (`1 << 1`): atteso e azzerato esclusivamente dai chiamanti di `wait_for_work_until()`.

Inoltre disabilitiamo i log diretti del driver radio (`PICO_CYW43_LOGGING_ENABLED = 0`), garantendo che `Task_Cyw43` non chiami mai `printf()` su `stdio_usb` e non contenda mai il mutex di `Task_Console` (verificato dal gate `[NO-PRINTF-NET]` in [`Magenta/scripts/run_host_tests.sh`](../../Magenta/scripts/run_host_tests.sh)).

---

## 5.3 Port Nativo `lwIP NO_SYS = 0` su IPC Layer 2

### 5.3.1 Mappatura diretta di `sys_arch` sulle primitive opache

A differenza del modo bare-metal `NO_SYS = 1`, la modalità **`NO_SYS = 0`** esegue lo stack TCP/IP in un thread dedicato (`tcpip_thread`, prio `12`, stack `4096 B`) ed espone l'API completa **BSD Sockets** (`lwip_socket`, `lwip_bind`, `lwip_listen`, `lwip_accept`, `lwip_select`, `lwip_recv`, `lwip_send`) indispensabile per un server SSHv2 pulito.

Il port in [`Magenta/net/lwip/arch/sys_arch.h`](../../Magenta/net/lwip/arch/sys_arch.h) e [`Magenta/net/lwip/arch/sys_arch.c`](../../Magenta/net/lwip/arch/sys_arch.c) mappa ogni astrazione richiesta da lwIP direttamente sugli handle opachi di Fase 2:

| Astrazione `lwIP` | Primitiva MagentaRTOS (Layer 2) | Note implementative |
|---|---|---|
| `sys_sem_t` | `OS_SemCreate` / `Wait` / `Post` / `Destroy` | Ritorna `SYS_ARCH_TIMEOUT` su `OS_ERR_TIMEOUT`; supporta `OS_SemPostFromISR` |
| `sys_mutex_t` | `OS_MutexCreate` / `Lock` / `Unlock` / `Destroy` | Mutex ricorsivo con Priority Inheritance transitiva |
| `sys_mbox_t` | `OS_QueueCreate(..., sizeof(void*), size)` | Ogni coda usa uno slot fisso `512 B` di `os_fifo` (fino a 128 puntatori `void*`); `trypost_fromisr` usa `OS_QueueSendFromISR` |
| `sys_thread_new` | `OS_TaskCreatePrivilegedWithArg` | Pool statico di `TCB` e stack allineati a 32 byte (`4096 B`), zero `malloc` |
| `sys_arch_protect` | `OS_ENTER_CRITICAL` / `OS_EXIT_CRITICAL` | `BASEPRI_MAX` annidabile, sicuro anche da ISR (`OS_Port_InISR()`) |
| `LOCK_TCPIP_CORE` | `pico_lwip_custom_lock_tcpip_core` | Condivide il mutex ricorsivo `cyw43_mtx` di `async_context_magenta`, eliminando inversioni d'ordine di lock tra CYW43 e lwIP |

Per supportare simultaneamente CYW43, `tcpip_thread`, i socket BSD e `ssh_crypto` senza toccare il footprint di `L1`/`L2`, `CMakeLists.txt` sovrascrive a compile-time solo per `TEST=L3` le dimensioni dei pool IPC (`OS_MAX_SEMS=24`, `OS_MAX_MUTEXES=20`, `OS_MAX_QUEUES=12`, `OS_MAX_EVENTS=12`).

### 5.3.2 Macchina a stati Wi-Fi e resilienza alle disconnessioni

In [`Magenta/net/net_manager.c`](../../Magenta/net/net_manager.c), la logica di riconnessione Wi-Fi STA è isolata nella funzione pura **`OS_Net_EvalWifiFsm()`**, testabile in isolamento sull'host senza dipendere dall'hardware radio:
- **Link `UP`**: pubblica IPv4/netmask/gateway in `os_net_info_t` e azzera `retry_count`.
- **Link `DOWN (0)` o errore (`< 0`, es. `FAIL`, `NONET`, `BADAUTH`)**: azzera immediatamente l'IPv4 stantio e applica un backoff esponenziale limitato **`10 s → 20 s → 40 s`**.
- **Stallo in `JOIN (1)` o `NOIP (2)` oltre `30 s`**: emette `OS_WIFI_ACT_LEAVE` (`cyw43_wifi_leave`), attende una finestra di assestamento di **`500 ms`** (`OS_WIFI_LEAVE_SETTLE_MS`) affinché un eventuale evento tardivo `CYW43_EV_DISASSOC` non azzeri il tentativo successivo, e poi avvia un nuovo `OS_WIFI_ACT_JOIN`.
- **Continuità durante sessioni SSH**: `lwip_io_read_some()` continua a invocare `OS_Net_PollWifi()` ogni `500 ms` anche mentre una sessione SSH è aperta, e ogni socket pubblico imposta `SO_KEEPALIVE` breve (`TCP_KEEPIDLE = 30 s`, `TCP_KEEPINTVL = 10 s`, `TCP_KEEPCNT = 3`) per rilevare la caduta del peer o dell'AP in ~60 s anziché nelle 2 ore di default di lwIP.

---

## 5.4 Crittografia su RP2350: Mbed TLS 3.6.6, SHA-256 Hardware e Zero-Deadlock

### 5.4.1 Perché `MBEDTLS_ENTROPY_C` manda in deadlock l'RP2350

L'RP2350 include un acceleratore hardware **SHA-256** mappato a **`0x400F8000`** (`SHA256_BASE`) e un generatore casuale hardware **TRNG** mappato a **`0x400F0000`** (`TRNG_BASE`). Nel `pico-sdk`, l'accelerazione Mbed TLS (`MBEDTLS_SHA256_ALT` in `pico_mbedtls.c`) avvolge `pico_sha256_start_blocking()`, il quale acquisisce il lock hardware globale **`BOOTROM_LOCK_SHA_256`** fino alla chiamata di `mbedtls_sha256_free()`.

Qui si nasconde una trappola insidiosa: se si abilita il modulo standard `MBEDTLS_ENTROPY_C`, `mbedtls_entropy_init()` inizializza lo stato con `accumulator_started = 0`, ma al **primo aggiornamento dell'entropia** (`mbedtls_md_starts()` in `entropy.c`) apre un contesto accumulatore SHA-256 e lo tiene aperto per l'intera vita del contesto di entropia, trattenendo in modo permanente `BOOTROM_LOCK_SHA_256`. Alla prima operazione SHA-256 successiva (per esempio il calcolo dell'exchange hash `H` o del primo HMAC), `pico_sha256_start_blocking()` resta bloccato **per sempre** in attesa del lock hardware!

In [`Magenta/net/ssh/magenta_mbedtls_config.h`](../../Magenta/net/ssh/magenta_mbedtls_config.h) e [`Magenta/net/ssh/ssh_crypto.c`](../../Magenta/net/ssh/ssh_crypto.c) risolviamo il problema alla radice con quattro garanzie strutturali:

1. **Rimozione di `MBEDTLS_ENTROPY_C`**: il generatore CSPRNG `MBEDTLS_CTR_DRBG_C` (AES-256) è seminato tramite una callback dedicata che legge da `pico_rand::get_rand_64()` (un PRNG `xoroshiro128**` che mescola il TRNG/ROSC hardware dell'RP2350 a ogni chiamata).
2. **Invariante Single-SHA-256-Context + `g_crypto_mutex`**: ogni funzione pubblica di `ssh_crypto.c` acquisisce `g_crypto_mutex`, apre-aggiorna-finalizza-chiude un solo contesto SHA-256 per volta (anche per **HMAC-SHA2-256**, implementato in due passaggi strettamente sequenziali `inner` → `close` → `outer` senza mai clonare contesti!) e rilascia il mutex prima di tornare. Sulle build host, uno shim atomico (`atomic_int g_sha256_active_contexts`) esegue `assert(prev == 0)` a ogni avvio SHA-256, rendendo impossibile introdurre regressioni concorrenti.
3. **MMIO diretto senza contesa DMA (`PICO_MBEDTLS_SHA256_ALT_USE_DMA = 0`)**: i blocchi SSH (`<= 4 KB`) vengono scritti direttamente sui registri `SHA256->WDATA` a 150 MHz senza allocare canali DMA condivisi con il driver PIO SPI del CYW43439.
4. **Heap statico deterministico da `32 KB`**: `MBEDTLS_MEMORY_BUFFER_ALLOC_C` confina tutte le allocazioni temporanee di bignum/ECP in un array statico `g_mbedtls_heap[32768]` in BSS. Sull'intera suite di test (inclusa concorrenza a 2 thread e `OpenSSH_10.2p1`), il picco misurato è di appena **`3912 B`** (`11.9%` del budget) con **`0 B`** residui a riposo.

### 5.4.2 Primitive verificate con Known-Answer Tests (KAT)

All'avvio del sistema, prima di aprire qualsiasi porta di rete, `ssh_crypto_selftest()` esegue quattro test noti direttamente sull'hardware RP2350:
- **SHA-256** (NIST FIPS 180-4, vettore `"abc"` sull'acceleratore `0x400F8000`).
- **HMAC-SHA2-256** (RFC 4231 Test Case 2, `"Jefe"` / `"what do ya want for nothing?"`).
- **X25519** (RFC 7748 §6.1, con clamping `decodeScalar25519` §5 e verifica esatta dell'ordine little-endian dei 32 byte sul filo + rigetto di segreti all-zero da punti di basso ordine).
- **ECDSA NIST P-256** (generazione chiave effimera, firma formato wire RFC 5656, verifica positiva e verifica negativa su messaggio alterato).

---

## 5.5 Il Server SSHv2 (`magenta_sshd`) e la Shell in User Mode

### 5.5.1 Macchina a stati del protocollo (RFC 4251–4254)

[`Magenta/net/ssh/ssh_server.c`](../../Magenta/net/ssh/ssh_server.c) implementa il protocollo SSHv2 completo in modo indipendente dal trasporto tramite l'interfaccia `ssh_io_t`, così da poter eseguire **esattamente lo stesso codice** sia sui socket POSIX dell'host (contro il vero `OpenSSH_10.2p1`) sia sui socket BSD di lwIP sull'RP2350:

```mermaid
sequenceDiagram
    participant C as Client (OpenSSH 10 / SelfTest)
    participant S as magenta_sshd (Task_NetSsh)
    participant SH as Task_SshShell (USER MODE)

    C->>S: Banner SSH-2.0-... & KEXINIT (I_C <= 2048 B)
    S->>C: Banner SSH-2.0-MagentaRTOS_0.3 & KEXINIT (I_S)
    C->>S: KEX_ECDH_INIT (Q_C X25519)
    S->>C: KEX_ECDH_REPLY (K_S P-256, Q_S, Sig(H)) + NEWKEYS
    C->>S: NEWKEYS (attiva AES-128-CTR + HMAC-SHA2-256)
    C->>S: SERVICE_REQUEST("ssh-userauth") -> SERVICE_ACCEPT
    C->>S: USERAUTH_REQUEST("publickey", ecdsa-sha2-nistp256)
    S->>C: USERAUTH_PK_OK / USERAUTH_SUCCESS
    C->>S: CHANNEL_OPEN("session") -> OPEN_CONFIRMATION (win=1024 B)
    C->>S: CHANNEL_REQUEST("pty-req" | "shell" | "exec")
    S->>SH: OS_Console_SshStartSession(mode, cmd) [gen++]
    SH-->>S: SYSCALL_CONSOLE_SESSION(POLL) -> acked_gen = gen
    loop Sessione attiva (poll 5..20 ms)
        C->>S: CHANNEL_DATA -> rx_pend[1024] -> OS_Console_SshRxPush -> WINDOW_ADJUST
        SH->>S: SVC CONSOLE_WRITE(ch=1) -> OS_Console_SshTxPop -> CHANNEL_DATA
    end
    SH-->>S: SYSCALL_CONSOLE_SESSION(DONE, gen, exit_code)
    S->>C: Drain TX fino a tx_available()==0 -> exit-status + EOF + CLOSE
```

Punti chiave dell'implementazione:
- **Compatibilità `OpenSSH_10.2p1`**: il pacchetto `KEXINIT` di OpenSSH 10 supera `1024 B` a causa degli algoritmi post-quantum annunciati nella lista; `ssh_session_work_t` alloca `i_c[2048]` per conservarlo integro nel calcolo dell'exchange hash `H`. Inoltre, la gestione di `SSH_MSG_CHANNEL_REQUEST` applica rigorosamente la regola RFC 4254 sul flag `want_reply`: richieste non supportate con `want_reply = 0` (come `-o SendEnv=LANG`, attivo di default su Ubuntu/Debian) non generano `CHANNEL_FAILURE` indesiderati.
- **Zero-stack-bloat & zeroize garantito**: tutti i buffer di pacchetto (`rx_pkt`, `tx_pkt`), i buffer temporanei delle 6 chiavi derivate RFC 4253 §7.2 (`'A'..'F'`), la coda `rx_pend[1024]` e i buffer TX risiedono dentro `ssh_session_work_t` (allocata staticamente in BSS) e vengono azzerati da `ssh_crypto_zeroize()` su **ogni** percorso di uscita, inclusi errori di rete, timeout o MAC invalidi.
- **Flow control lossless in ingresso e in uscita**:
  - **RX**: il ring kernel del canale 1 ha capacità `128 B`, ma `magenta_sshd` annuncia `SSH_LOCAL_WINDOW_SIZE = 1024 B` accoppiata alla FIFO di sessione `rx_pend[1024]`. Ogni `CHANNEL_DATA` che sfora `local_window` chiude la connessione per errore di protocollo; i byte validi entrano in `rx_pend` e vengono spinti progressivamente verso `OS_Console_SshRxPush()`, emettendo `WINDOW_ADJUST` **solo** per i byte realmente accettati. In questo modo anche un incolla o una pipe di oltre `20 KB` non perde mai un singolo carattere.
  - **TX**: dopo che la shell segnala `DONE`, il server continua a drenare il ring TX e ad accettare `WINDOW_ADJUST` dal client, inviando `exit-status`, `EOF` e `CLOSE` **solo** quando `OS_Console_SshTxAvailable() == 0` (con watchdog di `5 s` contro client bloccati).
  - **EOF da pipe**: alla ricezione di `SSH_MSG_CHANNEL_EOF` in modalità `shell`, il server non chiude prematuramente il canale ma accoda `0x04` (`Ctrl-D`) dietro la coda `rx_pend`. In `os_shell.c`, `0x04` esegue anche un'eventuale riga non terminata da newline prima di chiudere con `OS_ConsoleSessionDone()` (nota per uso interattivo: premere `Ctrl-D` a metà riga esegue quella riga parziale prima del logout).

### 5.5.2 Console Multi-Canale e Isolamento User Mode

In [`Magenta/rtos/src/os_syscall.c`](../../Magenta/rtos/src/os_syscall.c) e [`Magenta/rtos/src/os_shell.c`](../../Magenta/rtos/src/os_shell.c), ogni TCB dispone del campo `console_channel`:
- `OS_CONSOLE_CH_USB (0)`: `Task_Shell` su USB CDC, con budget di scrittura invariato (`10 × 1 ms`).
- `OS_CONSOLE_CH_SSH (1)`: `Task_SshShell` (**Unprivileged User Mode, `CONTROL = 3`**), che esegue la medesima `OS_Shell_RunChannel()` ma dialoga con il kernel tramite `SYSCALL_CONSOLE_SESSION (34)` (`POLL` / `DONE`).

Il meccanismo di **generazione confermata (`acked_gen`)** elimina ogni race condition su disconnessioni brusche o riconnessioni rapide: `OS_Console_SshStartSession()` incrementa `g_ssh_session_gen` e svuota i ring RX/TX; finché `Task_SshShell` non ha effettuato `POLL` sulla nuova generazione (`acked_gen == gen`), qualunque `Write`, `GetChar` o `DONE` appartenente alla sessione precedente viene respinto con `OS_ERR_DESTROYED` e non può mai inquinare o chiudere la nuova sessione. Sotto backpressure TX sul solo canale 1, `SYSCALL_CONSOLE_WRITE` restituisce `OS_ERR_RESOURCE_BUSY` e `OS_SafePrintf` estende il proprio budget fino a `~2 s` senza mai alterare il comportamento del canale USB.

---

## 5.6 Verifica Sperimentale: Host (`OpenSSH_10.2p1`) e Silicio RP2350

### 5.6.1 Test Host con ASan + UBSan e vero `OpenSSH_10.2p1`

Tutte e tre le suite host e il gate `[NO-PRINTF-NET]` sono riproducibili con un singolo comando tramite [`Magenta/scripts/run_host_tests.sh`](../../Magenta/scripts/run_host_tests.sh) (`-Wall -Wextra -Werror -fsanitize=address,undefined`, zero leak, zero UB):
- `test_kernel_host`: **6/6 PASS** (scheduler, MPU/syscall validator, console multi-canale).
- `test_ipc_host -DMAGENTA_TEST_SYS_ARCH`: **10/10 PASS** (IPC Layer 2, port `lwIP sys_arch`, macchina a stati Wi-Fi con backoff `10/20/40 s` e settle `500 ms` dopo `LEAVE`).
- `test_ssh_host` (collegata ai veri `ssh_crypto.c`, `ssh_server.c`, `os_shell.c`, `os_syscall.c` e Mbed TLS 3.6.6):
  - **Crypto KAT + heap statico**: PASS — picco heap Mbed TLS **`3912 B / 32768 B`**, residuo **`0 B`**.
  - **Concorrenza 2-thread con shim single-SHA-256 + revoca chiave**: PASS (accettazione loopback, rigetto post-revoca, rigetto chiave loopback con `peer_is_loopback = false`).
  - **Protocol negative & integrità crittografica**: PASS — silent peer timeout, `SSH-1.99`, `pkt_len > 4096`, `pad < 4`, framing 1 byte per chiamata, rigetto `exec >= 64` char senza troncamento, **flip di 1 singolo bit sul MAC HMAC-SHA256 → `SSH_SRV_ERR_CRYPTO`**, **flip di 1 singolo bit sul ciphertext oltre il blocco 0 → `SSH_SRV_ERR_CRYPTO`**, persistenza `consec_auth_fails` tra connessioni e reset su login riuscito.
  - **Contratto `os_shell.c` + backpressure**: PASS — propagazione exit code `1` e `127`, disconnect a metà riga senza byte residui, rigetto `DONE` su `acked_gen` obsoleta, **small-window `64 B` TX drain** con corrispondenza byte-per-byte su tutti i `579 B` di `help`.
  - **Interoperabilità reale contro `OpenSSH_10.2p1`**:
    1. `LANG=C.UTF-8 ssh -o StrictHostKeyChecking=yes -o SendEnv=LANG ... 'uptime'` → `rc=0`, output pulito senza banner né prompt.
    2. Riavvio server con stessa host key persistente + `StrictHostKeyChecking=yes` + `exec 'net'` → `rc=0`.
    3. PTY interattivo (`ssh -tt` via `openpty()`) con `help` + `exit` → `rc=0`.
    4. Chiave client non autorizzata → `rc=255` (negato).
    5. Stdin da pipe (`printf 'uptime\n' | ssh -T` e `printf 'uptime' | ssh -T` senza newline) → `rc=0`, `"Uptime:"` presente.
    6. Streaming continuo di **`21.6 KB` (`360` righe × `60 B`, > 20× la local window)** in modalità `shell` → **360/360 righe integre e in ordine perfetto**.

### 5.6.2 Verifica LIVE sul silicio RP2350 (Raspberry Pi Pico 2 W/WH)

Tutti e tre i target (`L1`, `L2`, `L3`) sono stati compilati con **0 warning**, verificati staticamente da `[ELF-CHECK] PASS` e **flashati ed eseguiti dal vivo** sul Raspberry Pi Pico 2 W/WH:

| Target | Flash (`.text`) | SRAM statica (`.bss`) | `[ELF-CHECK]` | Esito live su RP2350 |
|---|---:|---:|---|---|
| `L1` (`build/Magenta.elf`) | `64 144 B` | `19 712 B` (+0 B) | PASS (43 fn User) | `NonAdmin PASS`, `drift=0 ms`, `villain timer` → `MemManage` `0x400B0000` salvato post-reboot, `reboot` OK |
| `L2` (`build_l2/Magenta.elf`) | `58 312 B` | `28 240 B` (+0 B) | PASS (26 fn User) | **6/6 scenari IPC User-Mode PASS** (PI transitiva, `os_fifo`, Event Flags), 0 fault |
| `L3` (`build_l3/Magenta.elf`) | `454 612 B` (~11%) | `178 280 B` (~33.5%) | PASS (49 fn User) | **HW Crypto PASS**, **CYW43439 PASS**, **Loopback SSH PASS (`1275 ms`)**, `drift=0 ms`, 0 fault |

Output reale catturato su `/dev/ttyACM0` durante il boot di `TEST=L3` sul Pico 2 W/WH:

```text
[SSH] Crypto HW self-test (SHA-256 0x400F8000 + X25519 + P-256): PASS
[SSH] WARNING: using EPHEMERAL host key (run gen_ssh_secrets.py for persistent key)
[NET] Initializing CYW43439 + lwIP (NO_SYS=0, IO_IRQ_BANK0=0xA0)...
[NET] CYW43439 ready | MAC=88:A2:9E:12:40:9D | FromISR ok=2 err=0
[NET] Wi-Fi credentials unconfigured (create Magenta/config/wifi_secrets.h)
[SSH] Loopback 127.0.0.1:22 self-test: PASS (exec=OK revoked_deny=OK 1275ms)
[SSH] Listening on 0.0.0.0:22 (user=magenta, auth=publickey)
```

Misure di stack High-Water Mark (HWM) rilevate tramite `ps` sul silicio **durante una sessione SSH reale over-the-air** (`OpenSSH_10.2p1` su LAN Wi-Fi 2.4 GHz WPA2-AES + DHCP + `CYW43 IRQ: FromISR ok=92 err=0`, `tx_drop=0`, `Idle 95.9% CPU`, `drift=0 ms`, `0 fault`):

| Task | Priorità | Modalità | Stack HWM / Allocato | Margine |
|---|---:|---|---:|---:|
| `Task_Cyw43` | 14 | Privileged | `620 / 4096 B` (sotto traffico Wi-Fi/SSH) | `3476 B` |
| `tcpip_thread` | 12 | Privileged | `720 / 4096 B` (sotto traffico TCP/DHCP) | `3376 B` |
| `Task_NetSsh` | 6 | Privileged | `3128 / 8192 B` (KEX + ECDSA + sessione) | `5064 B` |
| `Task_SshSelfTest` | 5 (`EXIT`) | Privileged | `3328 / 6144 B` | `2816 B` |
| `Task_Shell` (USB) | 3 | **User (`CONTROL=3`)** | `1040 / 2048 B` | `1008 B` |
| `Task_SshShell` (SSH) | 3 | **User (`CONTROL=3`)** | `936 / 2048 B` | `1112 B` |

### 5.6.3 Perimetro verificato

- **Verificato live sul silicio RP2350 (incluso Wi-Fi over-the-air)**: inizializzazione fisica CYW43439 (MAC `88:A2:9E:12:40:9D`, LED `WL_GPIO_0`), associazione WPA2-AES su rete domestica 2.4 GHz + DHCP IPv4, interrupt `IO_IRQ_BANK0@0xA0` + `OS_EventSetFromISR` (`ok=92 err=0` durante sessione SSH attiva), acceleratore SHA-256 `0x400F8000` + `pico_rand`, self-test loopback `127.0.0.1:22` + revoca chiave effimera (`1275 ms`), login interattivo reale con **`OpenSSH_10.2p1`** (`curve25519-sha256` + `ecdsa-sha2-nistp256` persistente con verifica fingerprint `SHA256:...` + `aes128-ctr` + `hmac-sha2-256`) direttamente dentro `Task_SshShell` in **User Mode (`UAS`)** con `tx_drop=0`, `drift=0 ms` e `0 fault`, e zero regressioni live su `L1` e `L2`.
- **Verificato su host con vero `OpenSSH_10.2p1` (ASan+UBSan)**: `exec` con `SendEnv=LANG`, persistenza host key dopo riavvio, stdin da pipe, streaming lossless `21.6 KB` (`360/360` righe), backpressure `64 B` e rigetto su manipolazione 1-bit di MAC e ciphertext.
- **Scenari di stress opzionali futuri**: test prolungati di caduta/riconnessione AP over-the-air e fuzzing strutturato del parser pacchetti prima dell'isolamento dei driver in Fase 4.

---

## 5.7 Guida Rapida: Collegarsi via SSH al proprio Pico 2 W/WH

1. Generare (o riutilizzare) la propria chiave client ECDSA P-256 sul PC:
   ```bash
   ssh-keygen -t ecdsa -b 256 -f ~/.ssh/id_magenta_ecdsa
   ```
2. Generare `Magenta/config/wifi_secrets.h` (escluso da git, permessi `0600`, con host key P-256 persistente generata automaticamente):
   ```bash
   python3 Magenta/scripts/gen_ssh_secrets.py \
       --ssid "NOME_WIFI" \
       --pass "PASSWORD_WIFI" \
       --pubkey ~/.ssh/id_magenta_ecdsa.pub
   ```
3. Compilare e flashare `TEST=L3`:
   ```bash
   cmake -S Magenta -B build_l3 -G Ninja -DTEST=L3 && cmake --build build_l3
   picotool load -f -x build_l3/Magenta.uf2
   ```
4. Leggere l'indirizzo IP e il fingerprint `SHA256:...` dal comando `net` sulla console USB CDC, quindi collegarsi via SSH:
   ```bash
   ssh -i ~/.ssh/id_magenta_ecdsa magenta@<IP_DEL_PICO>
   ```
