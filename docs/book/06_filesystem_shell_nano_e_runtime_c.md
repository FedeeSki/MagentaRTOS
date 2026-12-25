# Capitolo 6 — Filesystem Persistente, Shell POSIX, Editor `nano` e Runtime C

> *"Un sistema operativo diventa davvero tuo quando puoi scrivere un programma dentro il sistema stesso, eseguirlo, sbagliarlo, e ritrovarlo ancora lì dopo aver staccato la corrente."*

---

## 6.1 Obiettivi della Fase 5A

Nei capitoli precedenti abbiamo costruito un microkernel isolato e raggiungibile via SSH, ma senza memoria: ogni riavvio ripartiva da zero e ogni modifica richiedeva un nuovo firmware. In questo capitolo aggiungiamo quattro pezzi che lavorano insieme:

1. **MagentaFS**, un filesystem su Flash che resiste alle interruzioni di corrente.
2. Una **shell POSIX** con directory corrente, cronologia e redirezioni.
3. **`nano`**, un editor a schermo intero che funziona su un PTY SSH reale.
4. **`mcc`**, un compilatore C con macchina virtuale, che gira in un task isolato.

Le decisioni sono formalizzate in [ADR-0007](adr/ADR-0007-magentafs-nano-and-userland-c-runtime.md).

```mermaid
flowchart TD
    SSH["OpenSSH client"] <-->|"PTY + window-change"| NET["Task_NetSsh (prio 6)<br/>magenta_sshd"]
    NET <-->|"canale 1"| SH["Task_SshShell (prio 3, User Mode)<br/>shell + nano, 2 domini da 4 KB"]
    USB["USB CDC"] <-->|"canale 0"| USH["Task_Shell (prio 3, User Mode)<br/>shell + nano, 2 domini da 4 KB"]
    SH -->|"SVC 49: START / STOP / STATUS"| CTL["g_userapp (kernel)"]
    USH -->|"SVC 49"| CTL
    CTL -->|"POLL_JOB"| APP["Task_UserApp (prio 2, User Mode)<br/>mcc + VM, 3 domini da 4 KB"]
    APP -->|"CONSOLE_WRITE instradata dal kernel"| CTL
    SH -->|"SVC 37..47, 50, 51"| FS["MagentaFS (kernel)"]
    USH --> FS
    APP -->|"FS_READ / FS_WRITE"| FS
    FS --> FL["Flash XIP<br/>512 KB a 0x37F000"]
```

---

## 6.2 MagentaFS: non sovrascrivere mai ciò che serve ancora

### 6.2.1 Il problema fisico

La Flash NOR ha due regole scomode: si può scrivere solo portando i bit da `1` a `0`, e per tornare a `1` bisogna cancellare un intero settore da `4096 B`. Se la corrente manca tra la cancellazione e la riscrittura, il vecchio contenuto è già perso e il nuovo non c'è ancora.

La soluzione è il **Copy-on-Write**: scriviamo sempre in un posto libero e solo alla fine cambiamo il riferimento. Il cambio di riferimento deve però essere anch'esso atomico.

### 6.2.2 L'anello di superblock

I primi 8 settori della partizione sono altrettante copie della tabella del filesystem. Ogni commit scrive quella successiva con un numero di sequenza più alto:

```
slot:   0     1     2     3     4     5     6     7
seq:    41    42    43    36    37    38    39    40
                    ^ attivo: seq massimo con CRC valido
```

Al boot il kernel esamina gli 8 slot e monta quello valido con `seq` maggiore. Se la corrente manca durante la scrittura dello slot 3, il suo CRC non torna e resta attivo lo slot 2: il file appare com'era **prima** della modifica, mai a metà. L'anello ha un secondo vantaggio: distribuisce l'usura dei metadati su 8 settori.

Ogni blocco dati porta con sé il `commit_seq` che lo ha creato. Se il mount ripiega su un superblock vecchio, un blocco riutilizzato da un commit più recente viene riconosciuto e la lettura fallisce con `OS_ERR_IO`, invece di restituire dati di un altro file. Il mount registra questi settori in `lost_map` (128 bit nel superblock, prima riservati): il confronto tra sequenze da solo scadrebbe appena i nuovi commit raggiungono quel `commit_seq`. Un settore esce dalla mappa quando il file viene riscritto o cancellato.

### 6.2.3 Scrivere in Flash mentre si esegue dalla Flash

Il codice di MagentaRTOS gira direttamente dalla Flash (XIP). Durante una cancellazione la Flash non risponde, quindi quella routine deve stare in SRAM con gli interrupt mascherati. Per limitare l'effetto sul resto del sistema:

- le pagine da `256 B` vengono programmate una alla volta, riabilitando gli interrupt tra l'una e l'altra;
- la chiusura di un file è divisa in **due SVC**, così rete e scheduler girano tra la scrittura dei dati e quella del superblock;
- a fine SVC `OS_Time_SyncToHwMs()` recupera i tick persi leggendo il timer hardware. Per questo `uptime` continua a mostrare `drift=0 ms`.

---

## 6.3 La shell e `nano`

### 6.3.1 Comandi

| Comando | Effetto |
|---|---|
| `pwd`, `cd`, `ls [-l]` | Navigazione |
| `mkdir`, `rmdir`, `touch`, `rm`, `mv`, `cp`, `cat` | Gestione dei file |
| `echo testo > file`, `echo testo >> file` | Scrittura e aggiunta |
| `df`, `mkfs --force` | Stato del filesystem e formattazione |
| `nano file` | Editor |
| `check file.c`, `run [-bg] file.c`, `jobs`, `kill` | Runtime C |

In `echo`, `\n` diventa un a capo e `\\` una barra rovesciata: per scrivere `\n` dentro una stringa C si usa quindi `\\n`. Le frecce su e giù scorrono la cronologia.

`cp` è un buon esempio di transazione: se la lettura della sorgente fallisce a metà, la scrittura viene **annullata** con `OS_FsAbort()` e una destinazione già esistente resta com'era.

#### Com'è organizzato il codice

La shell sta in [`Magenta/shell/`](../../Magenta/shell/), un file per responsabilità:

| File | Contenuto |
|---|---|
| `shell.c` | Tabella dei comandi, ricerca ed esecuzione, sessioni USB e SSH |
| `shell_line.c` | Lettura della riga e cronologia |
| `shell_util.c` | Stringhe, argomenti, percorsi, scrittura sul terminale |
| `cmd_system.c`, `cmd_net.c`, `cmd_fs.c`, `cmd_apps.c`, `cmd_villain.c` | I comandi, divisi per tema |

Per aggiungere un comando si scrive la funzione, la si dichiara con `SHELL_COMMAND(nome)` in `shell_internal.h` e si aggiunge una riga alla tabella: `help` e il messaggio d'uso si aggiornano da soli. I comandi sono chiamati tramite puntatore, che un grafo delle chiamate non può seguire. Per questo la macro assegna a tutti il prefisso `shell_cmd_`, che il controllo ELF usa come punto di partenza.

### 6.3.2 Un editor su un terminale remoto

`nano` ridisegna solo le righe cambiate, confrontando un hash per riga. Due dettagli si imparano solo con un terminale vero:

- **La riga piena**: dopo aver scritto l'ultima colonna, il cursore resta "sospeso" su di essa. Inviare `ESC[K` in quel momento cancella l'ultimo carattere, quindi sulle righe a piena larghezza va omesso.
- **La rete lenta**: se il client SSH smette di leggere, il buffer si riempie. L'editor aspetta e poi ridisegna tutto. Solo la chiusura della sessione lo termina: in quel caso il testo non salvato finisce in `<file>.save`, e alla riapertura del file un messaggio lo segnala.

| Tasto | Effetto |
|---|---|
| `^S` (o `^O`), `^X` | Salva, esce |
| `^Z` (o `Alt+U`) | Annulla |
| `^K`, `^U` | Taglia la riga (più volte di seguito per tagliarne diverse), incolla |
| `^W` (o `^F`), `^_` (o `Alt+G`) | Cerca, va alla riga |
| `Tab`, `Shift+Tab` | Aumenta o riduce l'indentazione di 4 colonne |
| `Ctrl+←/→`, `Ctrl+Home/End` | Parola precedente o successiva, inizio o fine del file |
| `Alt+N`, `^G` | Numeri di riga, aiuto |

### 6.3.3 Indentazione automatica

Premendo Invio, la nuova riga riparte dall'indentazione di quella corrente. Le regole aggiunte sono poche:

- dopo una `{` rimasta aperta si entra di un livello, e una `}` scritta a inizio riga si allinea alla riga della sua `{`;
- dopo `if (...)`, `for (...)`, `while (...)`, `else` o `do` senza graffa si entra di un livello per una sola istruzione, poi si torna indietro;
- Invio tra `{` e `}` apre il blocco su tre righe;
- le graffe dentro stringhe, caratteri e commenti non contano.

Il testo **incollato** non va reindentato, altrimenti ogni riga slitterebbe più a destra della precedente. L'editor attiva il *bracketed paste* (`ESC[?2004h`): il terminale racchiude il testo tra `ESC[200~` e `ESC[201~`, e tutto ciò che sta in mezzo viene inserito com'è, come un unico passo da annullare.

### 6.3.4 Annulla e appunti senza memoria aggiuntiva

Tutto sta nei due domini MPU già assegnati alla shell:

- il **registro di annullamento** (`840 B`) salva solo i byte cancellati, la posizione e la lunghezza inserita. Quando è pieno perde i passi più vecchi;
- gli **appunti** vivono nella coda inutilizzata del buffer di testo. Tagliare `n` byte ne libera esattamente `n`, quindi un taglio trova sempre posto. Lo spostamento avviene sul posto, con una rotazione fatta di tre inversioni.

---

## 6.4 `mcc`: compilare C dentro un microcontrollore

### 6.4.1 Dal testo al bytecode in una sola passata

Non c'è spazio per un albero sintattico: `mcc` emette istruzioni mentre legge. Le espressioni usano il **precedence climbing**, una sola funzione ricorsiva che riceve la precedenza minima accettabile:

```
parse_expr(min):
    sinistra = parse_unary()
    finché l'operatore corrente ha precedenza p >= min:
        destra = parse_expr(p + 1)
        emetti l'operatore
```

`1+2*3` funziona perché, letto il `+`, la chiamata ricorsiva accetta solo precedenze più alte e si prende tutto `2*3`. Le costanti vengono calcolate subito: `N*2` con `#define N 4` diventa direttamente `8`.

La ricorsione consuma stack, e un sorgente ostile può annidare migliaia di parentesi. Un contatore condiviso ferma tutto oltre 12 livelli: `12` parentesi compilano, `13` danno `code nested too deeply`.

### 6.4.2 Una macchina virtuale che non si fida del proprio bytecode

La VM è a stack. Ogni istruzione controlla che ci siano gli operandi, che gli indici siano validi e che resti spazio, anche se il compilatore è corretto: un difetto del compilatore non deve diventare un accesso arbitrario.

Un array non è un indirizzo ma un valore che contiene tipo, base e lunghezza:

```
bit 31..30   29..28   27..14   13..0
    tag      tipo     base     lunghezza
```

`a[i]` confronta `i` con la lunghezza prima di toccare la memoria, anche quando l'array è stato passato a una funzione:

```
/home/test/oob.c:1: runtime error: array index out of bounds
```

### 6.4.3 Il linguaggio disponibile

`int`, `char`, `void`, variabili globali e locali, array a una dimensione, parametri array e stringa, prototipi e ricorsione, `if`, `while`, `do`, `for`, `break`, `continue`, `return`, tutti gli operatori interi, `#define` senza parametri. Le righe `#include` vengono ignorate.

| Funzione | Effetto |
|---|---|
| `print(fmt, ...)`, `printf`, `puts`, `putchar` | Output (`%d %u %x %c %s`, con larghezza) |
| `getchar()` | Tasto premuto, oppure `-1` se non c'è: non blocca |
| `delay(ms)`, `ticks()`, `millis()` | Tempo |
| `gpio(pin, valore)` | Uscita digitale, solo sui pin concessi al task |
| `rand()`, `srand(n)`, `strlen(s)`, `exit(n)` | Utilità |
| `read_file`, `write_file`, `append_file` `(percorso, buffer)` | File interi; ritornano i byte o un errore negativo |

---

## 6.5 `Task_UserApp`: eseguire codice altrui senza rischiare la sessione

L'idea più semplice sarebbe eseguire il programma dentro la shell. Ma nel Capitolo 4 abbiamo stabilito che un fault termina il **task** che lo provoca: cadrebbe la shell, e con lei la sessione SSH.

Per questo ogni programma gira in un task dedicato, con i propri domini MPU e capability ridotte. La shell chiede l'avvio e poi osserva:

```mermaid
sequenceDiagram
    participant S as Shell (APP_EXEC)
    participant K as Kernel (g_userapp)
    participant A as Task_UserApp
    S->>K: START(run, /home/test/blink.c)
    K-->>S: id del job
    A->>K: POLL_JOB
    K-->>A: modo e percorso
    A->>A: carica, compila, esegue
    A->>K: CONSOLE_WRITE("b0")
    K->>K: la sessione SSH è ancora quella giusta?
    S->>K: STOP (Ctrl+C)
    A->>K: CHECK_STOP
    K-->>A: 1
    A->>K: FINISH(risultato)
    S->>K: STATUS
    K-->>S: codice di uscita, riga, messaggio
```

Il punto delicato è l'**output**. Il programma non sa dove scrive: decide il kernel, che ricorda la generazione della sessione SSH di partenza. Se quella sessione è finita, la scrittura fallisce con `OS_ERR_DESTROYED` e non compare mai nella sessione di qualcun altro. L'output dei job in background resta in un piccolo registro che `jobs` mostra su richiesta.

Codici di uscita, visibili anche da `ssh host "run file.c"; echo $?`:

| Codice | Significato |
|---:|---|
| `0..255` | Valore restituito da `main` (modulo 256) |
| `1` | File illeggibile o errore di compilazione |
| `2` | Errore durante l'esecuzione |
| `130` | Fermato con Ctrl+C, `kill` o chiusura della sessione |
| `139` | Fault contenuto dal kernel |

I codici `1`, `2`, `130` e `139` possono anche essere restituiti dal programma stesso: il messaggio a schermo toglie l'ambiguità.

---

## 6.6 Verifica Sperimentale

### 6.6.1 Sull'host

`Magenta/scripts/run_host_tests.sh` esegue 15 stadi. Le metà `suites` e `coverage` sono indipendenti e possono girare in parallelo. Le suite nuove, tutte con ASan e UBSan:

| Suite | Cosa verifica |
|---|---|
| `test_fs_host` | Tagli di corrente, blocchi difettosi, usura, disco pieno, ACL, fuzz |
| `test_nano_host` | Editing, indentazione, incolla, annulla, UTF-8, salvataggi falliti, terminale bloccato, `1.500` sessioni con tasti casuali |
| `test_mcc_host` | Linguaggio, limiti, diagnostica, `60.000` sorgenti e `60.000` bytecode mutati |
| `test_shell_host` | Shell e `Task_UserApp` reali: isolamento, fault, quarantena, output bloccato |
| `test_ssh_fs_e2e_host` | OpenSSH reale: PTY 200×60, `nano`, incolla da circa `4 KB`, caduta della connessione, `run`, Ctrl+C, persistenza |

`host_svc_harness.h` merita una nota. Ogni chiamata del codice utente costruisce un vero frame SVC a 32 bit e passa da `OS_Syscall_Handler`: capability e puntatori sono quindi controllati come sul chip. I task sono eseguiti uno alla volta con un orologio virtuale, perciò ogni esecuzione è identica alla precedente.

Gli stessi stadi e la compilazione dei quattro firmware girano su GitHub a ogni push ([`ci.yml`](../../.github/workflows/ci.yml)). Le versioni degli strumenti contano: `[ARM-CT-DISASM]` controlla i salti generati da un preciso compilatore, perciò la CI usa Ubuntu 26.04 come l'ambiente di sviluppo.

| Modulo | Righe coperte | Rami coperti |
|---|---:|---:|
| `magenta_fs.c` | `87,3%` | `73,5%` |
| `os_nano.c` | `96,3%` | `85,4%` |
| `mcc.c` | `97,6%` | `93,3%` |
| `os_userapp.c` | `100%` | `85,7%` |

### 6.6.2 Sul silicio RP2350 (Raspberry Pi Pico 2 W/WH)

| Misura | Valore |
|---|---|
| JEDEC ID | `EF4016` |
| Cancellazione di un settore | `1,4 .. 36,6 ms` |
| SVC di scrittura più lunga | `49,5 ms` |
| Picco dello stack kernel (MSP) | `768 / 2048 B` |
| Picco dello stack di `Task_UserApp` | `2336 / 4096 B` |
| Picco dello stack di `Task_SshShell` con `nano` | `1944 / 3072 B` |
| `fib(20)` ricorsivo in `mcc` | `72 ms` |
| Deriva dell'orologio dopo le scritture | `0 ms` |
| `CYW43 IRQ FromISR err` | `0` |
| Fault registrati | `0` |

Verificati inoltre: persistenza dopo `reboot` e dopo il riflash UF2; annidamento 12 accettato e 13 rifiutato; `run -bg`, `jobs`, `kill` e Ctrl+C; codici di uscita via SSH; `nano` su PTY con ridimensionamento; scritture in Flash durante sessioni SSH `mlkem768x25519-sha256`.

### 6.6.3 Perimetro verificato

- Il taglio di corrente è provato **solo sull'host**, interrompendo la simulazione della Flash in punti scelti. Non è stata tolta fisicamente l'alimentazione alla scheda durante una scrittura.
- Il contenimento dei fault e la quarantena di `Task_UserApp` sono provati sull'host. Sul silicio nessun programma `mcc` ha prodotto un fault hardware.
- Le misure vengono da sessioni brevi, non da una prova di durata.

---

## 6.7 Guida Rapida

```
$ ssh magenta@<ip-del-pico>
magenta:/home> mkdir test
magenta:/home> cd test
magenta:/home/test> nano blink.c
```

```c
#define LED 15
int main() {
    int i;
    for (i = 0; i < 10; i++) {
        gpio(LED, i % 2);
        print("giro %d\n", i);
        delay(250);
    }
    return 0;
}
```

```
magenta:/home/test> check blink.c
/home/test/blink.c: OK
magenta:/home/test> run blink.c
giro 0
giro 1
...
magenta:/home/test> run -bg blink.c
[2] started in background
magenta:/home/test> jobs
```

Se al primo avvio `df` mostra `CORRUPT`, la partizione conteneva dati di un firmware precedente: `mkfs --force` la inizializza **cancellandone il contenuto**.
