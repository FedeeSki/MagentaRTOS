# ADR-0007 — MagentaFS, Shell POSIX, Editor `nano` e Runtime C in User Mode

- **Data**: 2026-12-24
- **Stato**: Accettata (estende [ADR-0004](ADR-0004-networking-lwip-cyw43-and-sshv2.md) e [ADR-0005](ADR-0005-mpu-domains-capabilities-and-fault-containment.md))
- **Autore**: Federico
- **Dipendenze**: [ADR-0004](ADR-0004-networking-lwip-cyw43-and-sshv2.md), [ADR-0005](ADR-0005-mpu-domains-capabilities-and-fault-containment.md)

---

## Contesto

Fino alla Fase 4 MagentaRTOS non conservava nulla tra un riavvio e l'altro: per cambiare comportamento bisognava ricompilare il firmware e ricaricarlo. La Fase 5A chiude questo cerchio: un filesystem persistente, una shell con i comandi POSIX di base, un editor a schermo intero utilizzabile via SSH e un compilatore C residente che esegue programmi scritti direttamente sulla scheda.

I vincoli ereditati restano validi: zero `malloc` nel kernel e nei componenti nuovi, MSP da `2048 B`, domini MPU privati da `4096 B` al massimo, `OS_CAP_DEFAULT_USER` invariata e zero byte extra su `L1`, `L2` e `L4`.

---

## Decisioni Architetturali

### 1. MagentaFS: Copy-on-Write con anello di 8 superblock

- **Partizione**: `512 KB` a `0x37F000..0x3FEFFF` (`128` settori da `4096 B`). L'ultimo settore della Flash resta libero perché il workaround dell'errata **RP2350-E10** nei file UF2 lo può cancellare. Al boot `flash_hal_init()` verifica che il firmware non si sovrapponga alla partizione.
- **Metadati**: un superblock da `4096 B` contiene l'intera tabella (`64` inode, mappa dei blocchi, CRC-32). Ogni commit scrive il superblock **successivo** dell'anello con `seq + 1`: un'interruzione di corrente lascia sempre valido quello precedente.
- **Dati**: `120` settori con intestazione da `16 B` (`inode_id`, `data_len`, `commit_seq`, CRC-32) e `4080 B` utili. Un blocco in uso non viene mai sovrascritto. File fino a `32640 B`.
- **Mount fail-closed**: la formattazione automatica avviene solo se tutti gli 8 slot sono interamente `0xFF`. In ogni altro caso senza superblock valido lo stato è `CORRUPT`, senza scritture, e serve `mkfs --force`.
- **Un solo scrittore** alla volta in tutto il sistema; chi trova la risorsa occupata riceve `OS_ERR_RESOURCE_BUSY`.
- **Chiusura in 2 SVC**: `FS_FLUSH` (51) scrive l'ultimo blocco dati, `FS_CLOSE` (38) il superblock. Tra le due lo scheduler e la rete possono girare. `FS_CLOSE` con `R1 = 1` annulla la transazione e lascia intatto il file precedente.
- **Protezione della Flash**: i task senza `OS_CAP_FS_ADMIN` hanno al massimo `4` descrittori e un token bucket sulle cancellazioni (`16` gettoni, uno nuovo ogni `500 ms`).

### 2. Shell POSIX ed editor `nano` in User Mode

- Ogni shell riceve in `R0` un `os_shell_mem_t` composto da **due domini MPU da `4096 B`** (stato e testo dell'editor). Nessun buffer passato a una SVC attraversa il confine tra i due.
- `nano` parla solo attraverso una tabella di callback (`os_nano_io_t`): lo stesso codice gira sul target con le SVC e sull'host con un terminale simulato.
- Le dimensioni del terminale arrivano da `pty-req` e `window-change` e si leggono con `SVC 48`. Tornano a `80×24` all'inizio di ogni connessione e alla fine di ogni sessione.
- Annulla (`840 B`) e appunti (coda libera del buffer di testo) stanno negli stessi due domini: nessuna SRAM in più. Non esiste il ripristino di un passo annullato, e un taglio più grande del registro si recupera solo incollandolo.
- L'indentazione automatica è fissa a 4 colonne e non si applica al testo incollato (*bracketed paste*). Con un terminale che non lo supporta, il testo incollato viene reindentato.
- Un terminale fermo **non** chiude l'editor: solo la perdita della console (`OS_ERR_DESTROYED`) lo termina.

### 3. `mcc`: compilatore C a singola passata e macchina virtuale

- Compilatore e VM (`Magenta/user/mcc.c`) sono codice puro, senza dipendenze dal kernel. Il ponte verso le SVC è separato (`Magenta/user/os_userapp.c`).
- **Bytecode a 32 bit** (8 bit di opcode, 24 di operando), costanti grandi in un pool da `64` voci.
- **Riferimenti con limiti incorporati**: array e stringhe sono valori che contengono tipo, base e lunghezza, ricontrollati a ogni accesso. Un intero falsificato può al massimo raggiungere altri dati della VM, mai la memoria del task.
- **Nessun comportamento indefinito**: `+`, `-` e `*` operano modulo $2^{32}$; divisione per zero, `INT_MIN / -1`, shift fuori da `0..31` e indici fuori limite fermano il programma indicando la riga.
- **Annidamento limitato** (`MCC_MAX_NEST_DEPTH = 12`), condiviso tra espressioni e istruzioni: è ciò che rende calcolabile lo stack massimo del parser ricorsivo.
- **Interrompibile**: ogni `64` salti all'indietro, chiamate o ritorni la VM cede la CPU e controlla la richiesta di stop; `delay()` lo fa ogni `20 ms`.

### 4. `Task_UserApp`: un solo task isolato per i programmi utente

- Priorità `2`, stack `4096 B`, tre domini MPU privati da `4096 B`, riavvio controllato. Capability: `OS_CAP_DEFAULT_USER | OS_CAP_FS_READ | OS_CAP_FS_WRITE`, senza `OS_CAP_APP_EXEC` né privilegi amministrativi.
- `check`, `run` e `run -bg` passano **tutti** da qui: la shell non esegue mai codice dell'utente nel proprio dominio.
- **Canale console dedicato** (`OS_CONSOLE_CH_USERAPP`). La destinazione dell'output è uno stato del kernel letto solo da `CONSOLE_WRITE`; `CONSOLE_GETC` e `CONSOLE_SESSION` sono negate. Un fault del programma non può quindi chiudere la sessione SSH che lo ha lanciato, e un programma rimasto da una sessione precedente non può scrivere in quella nuova (`OS_ERR_DESTROYED`).
- `SVC 49` (`USERAPP_CTL`) multipla otto operazioni: avvio, stop e stato richiedono `OS_CAP_APP_EXEC`; le altre verificano l'**identità del TCB** registrato al boot, non una capability.
- Dopo la quarantena `START` risponde subito `OS_ERR_DESTROYED`, così la shell non resta in attesa.

---

## Alternative Valutate

| Area | Alternativa scartata | Motivo |
|---|---|---|
| Filesystem | Libreria esterna (es. LittleFS) | Dipendenza in più nel kernel privilegiato; il formato proprio è piccolo e verificabile per intero |
| Workspace | Un unico dominio MPU da `8` o `12 KB` | Avrebbe richiesto di alzare il limite di `4096 B` fissato in ADR-0005 |
| Esecuzione `run` | Programma in primo piano dentro la shell | Un fault del programma avrebbe abbattuto la shell e la sessione SSH |
| Output del programma | Assegnare a `Task_UserApp` il canale SSH | Avrebbe ereditato anche la proprietà della sessione e la logica di abort |
| Parser | Una funzione per ogni livello di precedenza | Stack molto maggiore a parità di annidamento |

---

## Limiti Noti Accettati

1. **Un solo scrittore**: un task può trattenere il lucchetto di scrittura finché tiene aperto il file. Uscita, fault e fine sessione lo rilasciano sempre.
2. **Modifiche non salvate**: se la connessione SSH cade mentre `nano` è aperto (anche per i 5 minuti di inattività), il testo viene scritto in `<file>.save`, o in `/home/nano.save` se il nome è troppo lungo. Un riavvio o un calo di tensione lo perde comunque. Se due sessioni modificano lo stesso file, vince l'ultimo salvataggio.
3. **Cronologia condivisa**: la shell SSH conserva la cronologia tra una sessione e l'altra. Gli utenti autorizzati condividono comunque lo stesso account.
4. **Comandi `ssh host "..."` fino a 63 caratteri** (`OS_SSH_EXEC_CMD_MAX`): oltre, la richiesta è rifiutata, non troncata.
5. **Scheda già usata**: se la partizione contiene dati estranei, il primo avvio mostra `CORRUPT` e serve `mkfs --force`.
6. **Un programma alla volta**, sorgente fino a `4095 B`, `768` istruzioni, `192` parole di globali. Ogni elemento di array, anche `char`, occupa `4 B`.
7. **Sottoinsieme del C**: niente `struct`, `switch`, virgola mobile, aritmetica sui puntatori o macro con parametri.
8. **Interrupt mascherati durante la cancellazione**: ogni settore blocca gli IRQ per la durata dell'erase (massimo misurato `36,6 ms`). L'orologio viene riallineato al timer hardware a fine SVC, ma un task real-time può perdere scadenze in quella finestra.
9. **Nessuna cifratura né permessi per file**: chi ha `OS_CAP_FS_READ` legge tutto il filesystem. Le chiavi restano in `.magenta_kernel_secrets`.

---

## Conseguenze

- **Pro**: programmi scritti, controllati ed eseguiti sulla scheda via SSH, senza ricompilare il firmware; dati che sopravvivono a reboot e riflash UF2; `L1`, `L2` e `L4` con `text`/`data`/`bss` identici alla baseline.
- **Contro**: su `L3` la Flash sale da `478.452` a `552.724 B` di `text` e la `.bss` da `204.676` a `258.920 B`.
- **Misure sul silicio**: picco MSP `768 / 2048 B`, picco dello stack di `Task_UserApp` `2336 / 4096 B`, SVC di scrittura più lunga `49,5 ms`. I dettagli sono nel [Capitolo 6](../06_filesystem_shell_nano_e_runtime_c.md).
