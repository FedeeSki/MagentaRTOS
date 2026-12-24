# ADR-0004 — Networking Wi-Fi CYW43439, Port `lwIP NO_SYS=0` e Server SSHv2 (`magenta_sshd`)

- **Data**: 2026-12-22
- **Stato**: Accettata (integrata con partizione `.magenta_kernel_secrets`, `OS_IPC_FLAG_KERNEL_ONLY` e abort SSH in [ADR-0005](ADR-0005-mpu-domains-capabilities-and-fault-containment.md))
- **Autore**: Federico
- **Dipendenze**: [ADR-0001](ADR-0001-microkernel-architecture.md), [ADR-0002](ADR-0002-o1-scheduler-32-priorities.md), [ADR-0003](ADR-0003-kernel-object-handles-and-ipc.md)

---

## Contesto

Completato il microkernel $O(1)$ (Fase 1) e l'intera infrastruttura IPC User-Mode via `SVC` (Fase 2), la Fase 3 introduce la connettività di rete reale sul **Raspberry Pi Pico 2 W/WH (RP2350 + radio Wi-Fi Infineon CYW43439)** e un **server SSHv2 embedded** collegato direttamente alla Magenta Shell isolata via MPU.

Questo passo richiede di risolvere cinque problemi architetturali critici su un microcontrollore con `520 KB` di SRAM, nessun MMU, un'unica interfaccia radio condivisa PIO/SPI + GPIO IRQ (`IO_IRQ_BANK0`), e un acceleratore hardware SHA-256 (`0x400F8000`) protetto da un singolo lock globale nel Bootrom (`BOOTROM_LOCK_SHA_256`):

1. Come integrare il driver `cyw43-driver` del `pico-sdk` senza busy-polling né deadlock di priorità IRQ.
2. Come adattare lo stack TCP/IP `lwIP` in modalità multithread nativa (`NO_SYS = 0`) sulle primitive IPC statiche di Layer 2 senza alterare il footprint delle build `L1`/`L2`.
3. Quale stack SSHv2 e libreria crittografica adottare con zero dipendenze esterne e memoria deterministica.
4. Come collegare la Magenta Shell in **100% Unprivileged User Mode** sia a USB CDC (canale 0) sia a SSH PTY/`exec` (canale 1) senza corrompere sessioni concorrenti o perdere caratteri sotto backpressure.
5. Quale modello di minaccia, politica di self-test e gestione credenziali adottare prima della Fase 4 (isolamento driver) e della Fase 5 (Secure Boot / Flash Encryption).

---

## Alternative Valutate

### 1. Integrazione del driver Wi-Fi CYW43439
- **Opzione A — `pico_cyw43_arch_lwip_poll`**: richiede polling periodico dal loop applicativo, spreca cicli CPU, aumenta la latenza dei pacchetti TCP e non esercita `OS_EventSetFromISR()` da un'ISR hardware reale.
- **Opzione B — `async_context_magenta` dedicato con `IO_IRQ_BANK0` a `OS_BASEPRI_KERNEL (0xA0)`**: sfrutta l'hook ufficiale `PICO_CYW43_ARCH_HEADER=cyw43_arch_magenta.h` del `pico-sdk`. L'interrupt fisico di `CYW43_PIN_WL_HOST_WAKE` (GPIO 24) gira a priorità NVIC `0xA0` (sotto `BASEPRI` critico del kernel) e notifica `Task_Cyw43` (prio 14) tramite `OS_EventSetFromISR()`.

### 2. Stack SSHv2 e Libreria Crittografica
- **Opzione A — Dipendenza esterna (`wolfSSH` / `libssh2` / `Dropbear`)**: richiede submodule esterni aggiuntivi, build system separati, allocazione dinamica heap difficilmente prevedibile e adattamento manuale per l'acceleratore hardware RP2350.
- **Opzione B — Server SSHv2 nativo (`magenta_sshd`) sopra `pico_mbedtls` (Mbed TLS 3.6.6 già incluso nel `pico-sdk`) + `pico_sha256` + `pico_rand`**: zero dipendenze esterne, pieno controllo sullo stack di protocollo RFC 4251–4254, compatibilità nativa con `OpenSSH_10.2p1`, uso diretto dell'acceleratore SHA-256 hardware RP2350 e memoria confinata in un pool statico deterministico da `32 KB`.

### 3. Gestione dell'Acceleratore Hardware SHA-256 (`MBEDTLS_SHA256_ALT`) e dell'Entropia
- **Opzione A — Abilitare `MBEDTLS_ENTROPY_C` standard di Mbed TLS**: **incompatibile con RP2350 `MBEDTLS_SHA256_ALT`**. `entropy.c` mantiene aperto un contesto accumulatore SHA-256 per l'intera durata del contesto di entropia, trattenendo in modo permanente `BOOTROM_LOCK_SHA_256` (`pico_sha256/sha256.c`) e mandando in **deadlock** qualsiasi operazione SHA-256 successiva (HMAC, exchange hash `H`, derivazione chiavi).
- **Opzione B — Disabilitare `MBEDTLS_ENTROPY_C`, seminare `CTR_DRBG` tramite `pico_rand::get_rand_64()`, serializzare con `g_crypto_mutex` e usare MMIO diretto (`PICO_MBEDTLS_SHA256_ALT_USE_DMA = 0`)**:
  - `get_rand_64()` di `pico_rand` è un PRNG `xoroshiro128**` in cui viene mescolato il TRNG/ROSC hardware di RP2350 a ogni chiamata.
  - Ogni operazione SHA-256 apre, aggiorna, finalizza e chiude il contesto hardware strettamente all'interno di `g_crypto_mutex` (mai tenuto durante I/O di rete), con invariante **single-SHA-256-context** verificato a runtime su host tramite shim atomico (`assert(g_sha256_active_contexts == 0)`).
  - `PICO_MBEDTLS_SHA256_ALT_USE_DMA = 0` scrive direttamente su `SHA256->WDATA` (`0x400F8000`) senza allocare canali DMA contesi con PIO/SPI del CYW43439.

### 4. Politica di Apertura del Listener SSH su Fallimento del Self-Test
- **Opzione A — Fail-open con warning**: apre `0.0.0.0:22` anche se il self-test crittografico o loopback fallisce.
- **Opzione B — Fail-closed con stato tri-stato (`PENDING` / `PASS` / `FAIL`)**: il listener pubblico viene aperto **esclusivamente** se sia `ssh_crypto_selftest()` sia il self-test end-to-end su loopback `127.0.0.1:22` (compresa la verifica di revoca della chiave effimera) restituiscono `PASS`. In caso di `FAIL`, SSH resta disabilitato fino al riavvio; la diagnosi e il recupero (`net`, `faults`, `reboot`) rimangono sempre accessibili dalla console USB CDC locale.

---

## Decisione

1. **`async_context_magenta` e Gerarchia IRQ (`Magenta/net/cyw43/`)**:
   - `Task_Cyw43` (prio `14`, stack `4096 B`) esegue `async_context_magenta_task()` (che invoca `process_under_lock()` con `.poll = NULL` nella vtable) protetto da un `OS_Mutex` ricorsivo (`cyw43_mtx`, lo stesso usato da `pico_lwip_custom_lock_tcpip_core`) e svegliato da un `OS_Event` (`cyw43_ev`) con due bit distinti (`ASYNC_BIT_WORK_TASK = bit 0` per il worker e `ASYNC_BIT_WORK_WAITER = bit 1` per i chiamanti bloccati in `wait_for_work_until`, evitando lost wakeups su `CLEAR_ON_EXIT`).
   - `IO_IRQ_BANK0` è configurato a priorità NVIC `OS_BASEPRI_KERNEL (0xA0)` così l'ISR `CYW43_PIN_WL_HOST_WAKE` rispetta `OS_Port_IsSafeFromISR()` e invoca `OS_EventSetFromISR()` in sicurezza.
   - `PICO_CYW43_LOGGING_ENABLED = 0` elimina ogni chiamata diretta a `printf()` dai driver radio, impedendo contese sul mutex `stdio_usb` di `Task_Console`.

2. **Port Nativo `lwIP NO_SYS = 0` su IPC Layer 2 (`Magenta/net/lwip/`)**:
   - `sys_sem_t`, `sys_mutex_t`, `sys_mbox_t` (su `os_fifo` con `item_size = sizeof(void*)` + `OS_QueueSendFromISR`) e `sys_thread_new` (su `OS_TaskCreatePrivilegedWithArg`) mappano integralmente lo stack TCP/IP sulle primitive statiche di Fase 2.
   - I pool IPC vengono ampliati a compile-time **solo** per `TEST=L3`: `OS_MAX_SEMS = 24`, `OS_MAX_MUTEXES = 20`, `OS_MAX_QUEUES = 12`, `OS_MAX_EVENTS = 12`, lasciando `TEST=L1` e `TEST=L2` completamente invariati nel footprint BSS.
   - Macchina a stati Wi-Fi (`OS_Net_EvalWifiFsm`): backoff esponenziale `10 s → 20 s → 40 s` su `LINK_DOWN`/errore; se `JOIN`/`NOIP` stalla oltre `30 s`, invia `OS_WIFI_ACT_LEAVE` seguito da `500 ms` di settle prima del nuovo `OS_WIFI_ACT_JOIN` (evitando che un `CYW43_EV_DISASSOC` tardivo annulli il nuovo join). Il polling prosegue ogni `500 ms` anche durante sessioni SSH aperte, abbinato a `SO_KEEPALIVE` (`TCP_KEEPIDLE = 30 s`, `TCP_KEEPINTVL = 10 s`, `TCP_KEEPCNT = 3`).

3. **Server SSHv2 (`magenta_sshd`) e Layer Crittografico (`Magenta/net/ssh/`)**:
   - Configurazione `magenta_mbedtls_config.h` (rinominata per evitare collisioni con `mbedtls/include/mbedtls/mbedtls_config.h`), `MBEDTLS_MEMORY_BUFFER_ALLOC_C` su pool statico da `32 KB`, zero `malloc` libc.
   - Algoritmi negoziati (RFC 4251–4254 + RFC 8731/5656/4344/6668):
     - KEX: `curve25519-sha256` (clamping RFC 7748 §5, rigetto segreto all-zero, buffer `i_c[2048]` per compatibilità con i `KEXINIT > 1 KB` di `OpenSSH_10.2p1`).
     - Host Key & User Auth: `ecdsa-sha2-nistp256` (chiave host persistente da `wifi_secrets.h` o fallback effimero con warning esplicito; password auth opzionale disabilitata di default).
     - Cipher & MAC: `aes128-ctr` + `hmac-sha2-256` (due passaggi SHA-256 sequenziali senza clone/overlap, verifica constant-time `ssh_ct_memeq`).
   - Sicurezza di sessione e risorse: `SSH_MAX_PACKET_SIZE = 4096 B`, limite `64 MB` per sessione, rekey `KEXINIT` post-`NEWKEYS` chiuso con `DISCONNECT`, login deadline `30 s`, idle timeout `300 s`, max 5 tentativi auth + max 16 probe `has_sig = 0`, backoff lineare persistente tra connessioni `min(500 ms × fails, 5000 ms)` azzerato su login riuscito, azzeramento garantito di tutta la `ssh_session_work_t` (inclusi buffer KEX e chiavi derivate) via `ssh_crypto_zeroize()` su ogni percorso d'uscita.
   - Flow control lossless: `SSH_LOCAL_WINDOW_SIZE = 1024 B` accoppiata a una FIFO di sessione `rx_pend[1024]` off-stack (evita perdite sul ring RX kernel da `128 B` durante incolla/pipe > 127 B); accredito `WINDOW_ADJUST` solo sui byte realmente consegnati al ring RX; drenaggio completo del TX ring prima di `exit-status` + `EOF` + `CLOSE` (`tx_available == 0`, watchdog `5 s`).

4. **Console Multi-Canale in User Mode (`os_syscall.c`, `Magenta/shell/`)**:
   - Ogni TCB possiede `console_channel` (`0 = USB CDC`, `1 = SSH PTY`). `Task_SshShell` gira in **100% Unprivileged User Mode** (`CONTROL = 3`, verificato da `[ELF-CHECK]`) con `OS_TASK_FLAG_SYS_ADMIN` e gestisce sessioni multiple tramite `SYSCALL_CONSOLE_SESSION (34)` (`POLL`/`DONE`) con generazione confermata (`acked_gen`): scritture o `DONE` su generazioni obsolete ritornano `OS_ERR_DESTROYED`.
   - `SYSCALL_GET_NET_INFO (33)` espone al comando `net` lo stato di rete, MAC fisico, IPv4, fingerprint completo a 32 byte `SHA256:<base64>`, contatori `FromISR`, stato tri-stato dei self-test e metriche SSH.
   - In modalità `shell`, `SSH_MSG_CHANNEL_EOF` inietta un `0x04` (`Ctrl-D`) dietro la coda `rx_pend` per supportare stdin da pipe (`echo uptime | ssh -T ...`); un `Ctrl-D` su riga parziale esegue prima la riga e poi chiude pulitamente la sessione.

5. **Gestione Credenziali e Self-Test Obbligatorio sul Silicio**:
   - `Magenta/config/wifi_secrets.h` è escluso da git (`.gitignore`) e generabile localmente con `Magenta/scripts/gen_ssh_secrets.py` (che riusa la host key esistente salvo `--rotate-hostkey` e scrive il file con permessi `0600`).
   - All'avvio `Task_NetSsh` esegue `ssh_crypto_selftest()` e `run_loopback_ssh_selftest()` su `127.0.0.1:22` con una chiave effimera valida **solo** per peer `127.0.0.1`, verifica `exec "uptime"` sul vero `Task_SshShell` User Mode, revoca e zeroizza la chiave effimera, e verifica che una seconda connessione con la stessa chiave venga respinta (`SSH_CLI_ERR_AUTH_DENIED`) prima di aprire `0.0.0.0:22`.

---

## Modello di Minaccia, Limiti Noti e Roadmap

- **Servizi di rete temporaneamente Privileged**: `Task_Cyw43`, `tcpip_thread` e `Task_NetSsh` operano con `OS_TASK_FLAG_PRIVILEGED` in Fase 3 perché il `pico-sdk` accede direttamente ai registri PIO/DMA/GPIO/SHA-256. **Tutto il codice shell (`Task_Shell` e `Task_SshShell`) rimane rigorosamente in Unprivileged User Mode (`CONTROL = 3`)**. La separazione dei driver in domini MPU dedicati è pianificata per la Fase 4.
- **Autorizzazione dell'utente SSH (`SYS_ADMIN`)**: `Task_SshShell` possiede `OS_TASK_FLAG_SYS_ADMIN`, per cui un utente autenticato via SSH può eseguire `reboot` o i comandi diagnostici `villain` da remoto. Questa scelta rispecchia l'uso previsto di console amministrativa privata su LAN domestica fidata.
- **Segreti in chiaro in Flash**: `WIFI_PASSWORD` e `SSH_HOST_KEY_P256_PRIV_HEX` sono compilati nel binario `.uf2`. Chi dispone di accesso fisico alla scheda o al file `.uf2` può estrarli; la protezione hardware tramite OTP / Secure Boot / Flash Encryption di RP2350 è fuori perimetro di Fase 3 (Fase 5).
- **Server single-connection**: `magenta_sshd` serve una connessione TCP alla volta. Un client non autenticato su LAN può occupare lo slot fino a `login_deadline_ms = 30 s` prima di essere disconnesso. Il modello di minaccia assume una rete locale privata/domestica non esposta direttamente su Internet.
- **Perimetro di verifica**: la radio CYW43439, l'associazione Wi-Fi 2.4 GHz WPA2-AES + DHCP su LAN domestica, l'IRQ `IO_IRQ_BANK0@0xA0` (`FromISR ok=92 err=0`), l'acceleratore SHA-256 `0x400F8000`, il loopback TCP lwIP e una sessione SSH interattiva reale con `OpenSSH_10.2p1` dentro `Task_SshShell` in User Mode (`tx_drop=0`, `drift=0 ms`, `0 fault`) sono stati verificati live sul silicio RP2350; i test di protocollo negativi, streaming `21.6 KB` e backpressure `64 B` sono verificati su host con ASan+UBSan.

---

## Conseguenze

- **Pro**:
  - Zero dipendenze esterne oltre al `pico-sdk`; build riproducibile su `L1`, `L2` e `L3` senza aggiungere un singolo byte di BSS a `L1` (`19712 B`) e `L2` (`28240 B`).
  - Footprint L3 contenuto e deterministico: `454612 B` di Flash (`~11%` dei 4 MB) e `178280 B` di SRAM statica (`~33.5%` dei 520 KB), con picco heap Mbed TLS di soli `3912 B` su `32768 B` e ampi margini sugli stack misurati live sotto traffico Wi-Fi/SSH reale (`Task_NetSsh 3128/8192 B`, `Task_Cyw43 620/4096 B`, `tcpip_thread 720/4096 B`, `Task_SshShell 936/2048 B`).
  - Accesso SSH moderno out-of-the-box da qualsiasi client `OpenSSH 10+` verso una shell isolata in User Mode hardware.
- **Contro**:
  - Una sola sessione SSH attiva alla volta; nessun port-forwarding o SFTP.
  - Con la politica fail-closed, un fallimento transitorio del self-test a boot disabilita SSH fino a un riavvio (recuperabile via console USB CDC).
