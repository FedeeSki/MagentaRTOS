# Capitolo 3 — Sincronizzazione, IPC e Message Passing in User Mode

> **Obiettivo del capitolo**: progettare e implementare il **Layer 2** di MagentaRTOS — Semaphores, Recursive Mutexes con **Priority Inheritance transitiva** e rilevazione di deadlock, **Message Queues (`os_fifo`)**, **Event Flags** e API `FromISR` — interamente fruibile da **Unprivileged Thread Mode** tramite l'ABI `SVC`, chiudendo i vettori di attacco legati alle scritture differite sullo stack utente e verificando il comportamento sul silicio reale RP2350.

---

## 3.1 Perché l'IPC in un Microkernel è Diversa da un RTOS Monolitico

In un RTOS monolitico classico (come FreeRTOS in configurazione base), un semaforo o un mutex è una struct allocata nello spazio dati del programma e passata per puntatore (`xSemaphoreTake(&sem, ...)`). Questa soluzione è semplice, ma è radicalmente incompatibile con un microkernel isolato via hardware ([ADR-0001](adr/ADR-0001-microkernel-architecture.md)):

1. **Integrità dello stato del kernel**: se `os_mutex_t` vivesse in RAM accessibile a User Mode, un task difettoso o malevolo potrebbe alterare `owner`, corrompere i puntatori della `wait_list` o forzare il kernel a dereferenziare indirizzi arbitrari durante `PendSV` o `SysTick`.
2. **Isolamento tra task**: un task non deve mai poter leggere lo stack di un altro task per scambiare dati. Ogni trasferimento di messaggi tra spazi isolati deve attraversare il kernel (o un buffer gestito dal kernel).
3. **Sicurezza temporale (use-after-free)**: se un oggetto IPC viene distrutto e lo stesso indirizzo viene riutilizzato per un nuovo oggetto, un vecchio riferimento non deve mai agire sul nuovo oggetto.

Per risolvere tutti e tre i problemi in modo deterministico e senza `malloc()`, la Fase 2 introduce la **Kernel Object Table con Opaque Handles (`os_handle_t`)** definita in [ADR-0003](adr/ADR-0003-kernel-object-handles-and-ipc.md).

---

## 3.2 Kernel Object Table, Opaque Handles e Named IPC Registry

Tutti gli oggetti IPC risiedono in quattro pool statici in RAM privata del kernel (`g_sems`, `g_mutexes`, `g_events` in [`os_sync.c`](../../Magenta/rtos/src/os_sync.c) e `g_queues` + `g_queue_storage` in [`os_fifo.c`](../../Magenta/rtos/src/os_fifo.c)), protetti dalla MPU PMSAv8 da qualsiasi lettura o scrittura in User Mode.

### Encoding Bit-Packed di `os_handle_t`

Un handle valido è un intero positivo `int32_t` (`os_handle_t > 0`; `OS_HANDLE_INVALID = -1`), così che i codici di errore negativi `os_status_t` restino univocamente distinguibili sullo stesso valore di ritorno `R0`:

```text
 31   30   28 27                                     8 7             0
+---+--------+----------------------------------------+---------------+
| 0 | type:3 |                gen:20                  |     idx:8     |
+---+--------+----------------------------------------+---------------+
      1=SEM    1 .. 1,048,575 (incrementata ad ogni     0 .. 254
      2=MUTEX  Destroy, mai 0)                          indice O(1)
      3=QUEUE                                           nel pool
      4=EVENT
```

La validazione di un handle in una syscall avviene in tempo costante $O(1)$ dentro una sezione critica (`BASEPRI_MAX = 0xA0`):
1. Controllo `h > 0` e corrispondenza del campo `type` con la primitiva invocata (`SEM`, `MUTEX`, `QUEUE`, `EVENT`).
2. Controllo `idx < OS_MAX_*` (con `_Static_assert` in [`os_sync.h`](../../Magenta/rtos/inc/os_sync.h) che vincola ogni pool a `1..255`).
3. Controllo `pool[idx].in_use && pool[idx].gen == gen`.
4. Per i task non privilegiati, controllo della **lista di accesso** del chiamante (`tcb->ipc_access`, un bit per slot): l'oggetto dev'essere stato creato dal task o trovato con `OS_IpcFind()`, altrimenti `OS_ERR_PERM` ([ADR-0008](adr/ADR-0008-per-task-ipc-access-list.md)).

Quando un oggetto viene distrutto, il kernel incrementa `pool[idx].gen` (saltando lo `0` al wrap-around). Qualunque task conservi ancora il vecchio handle ottiene immediatamente `OS_ERR_INVALID_HANDLE` anche se lo stesso slot di memoria è già stato riassegnato a un nuovo oggetto.

### Named IPC Registry e Autorizzazione su `Destroy`

Poiché i task User Mode non condividono variabili globali `.bss`, hanno bisogno di un meccanismo per scoprire gli handle di oggetti condivisi (ad esempio creati a boot dal kernel o da un servizio di sistema). Ogni oggetto IPC può essere registrato con un nome univoco fino a 15 caratteri (`OS_IPC_NAME_MAX = 16`, incluso il terminatore `'\0'`) e ritrovato tramite `OS_IpcFind("nome")`.

- **Nessun troncamento silenzioso**: sia `OS_Ipc_NameValid()` lato kernel sia `os_copy_user_name()` nel dispatcher `SVC` rifiutano con `OS_ERR_PARAM` qualunque stringa priva di terminatore `'\0'` entro 16 byte. Un troncamento silenzioso permetterebbe infatti collisioni tra nomi diversi e renderebbe irrecuperabili gli oggetti appena creati.
- **Oggetti creati a boot (`OS_TASK_ID_KERNEL`)**: gli oggetti creati in `main()` prima di `OS_Start()` tramite `OS_Kernel_SemCreate`, `OS_Kernel_MutexCreate`, `OS_Kernel_QueueCreate` e `OS_Kernel_EventCreate` registrano `creator_id = OS_TASK_ID_KERNEL (0xFFFFFFFF)`, distinto da `task_id = 0` dell'Idle Task.
- **Regola di autorizzazione `Destroy`** *(aggiornato in Fase 4 — vedi [Capitolo 4](04_isolamento_mpu_capability_e_fault_recovery.md) e [ADR-0005](adr/ADR-0005-mpu-domains-capabilities-and-fault-containment.md))*: in Fase 2 un task poteva distruggere un oggetto con `PRIVILEGED`, `SYS_ADMIN` o se era il creatore; dalla Fase 4 gli oggetti con `OS_IPC_FLAG_KERNEL_ONLY` o `creator_id == OS_TASK_ID_KERNEL` (creati al boot, condivisi o orfani) **non** sono più distruggibili da alcun task User, mentre `OS_CAP_IPC_ADMIN` consente di distruggere solo oggetti creati da altri task User.

---

## 3.3 Motore Unificato di Attesa, Timeout e Writeback Sicuro su `R0`

Nella Fase 1, `sleep_list` era una lista singolarmente linkata usata solo per `OS_Delay()` e `OS_DelayUntil()`. In Fase 2 un task bloccato su una primitiva IPC con timeout finito (`timeout_ms != OS_NO_WAIT && timeout_ms != OS_WAIT_FOREVER`) appartiene contemporaneamente a **due liste**:
1. La **`wait_list`** dell'oggetto IPC (`sem`, `mutex`, `queue` o `event`).
2. La **`sleep_list`** globale ordinata per `wake_tick` ([`os_time.c`](../../Magenta/rtos/src/os_time.c)).

### Rimozione $O(1)$ e Punto Unico di Sblocco Atomico

Se l'oggetto IPC diventa disponibile *prima* della scadenza del timeout, il task deve essere estratto immediatamente dalla `sleep_list` (anche se si trova nel mezzo o in coda) per impedire un futuro falso risveglio. A questo scopo il TCB estende `sleep_next` con `sleep_prev` e `in_sleep_list`, rendendo `OS_Time_SleepRemove(tcb)` una rimozione $O(1)$.

Tutte le transizioni da `BLOCKED` a `READY` — che derivino da risveglio normale (`OS_OK`), scadenza timeout (`OS_ERR_TIMEOUT`) o distruzione dell'oggetto (`OS_ERR_DESTROYED`) — passano da un **unico punto atomico** dentro sezione critica: `OS_Kernel_WakeTask(os_tcb_t *tcb, os_status_t result)` in [`os_kernel.c`](../../Magenta/rtos/src/os_kernel.c):

```mermaid
flowchart LR
    A["Risveglio IPC (Post/Unlock/Send/Set)"] --> W["OS_Kernel_WakeTask(tcb, result)"]
    B["Scadenza Timeout in OS_Time_Update"] --> T["OS_Ipc_OnTaskTimeout(tcb)"]
    T --> W
    C["Destroy Oggetto IPC"] --> W
    W --> S1["1. OS_Time_SleepRemove(tcb) [O(1)]"]
    S1 --> S2["2. Scrivi *wait_ret_slot = result (stacked R0)"]
    S2 --> S3["3. Azzera wait_obj_type/blocked_mutex/wait_buf/wait_ret_slot"]
    S3 --> S4["4. state = READY & OS_Kernel_ReadyInsert(tcb) [O(1)]"]
```

### Come il Risultato di una Syscall Bloccante Torna in `R0`

Quando un task User Mode esegue `svc #15` (`OS_SemWait`), la CPU salva automaticamente `R0..R3, R12, LR, PC, xPSR` sullo stack utente (`PSP`). Il valore di ritorno della chiamata C in ABI ARM (`AAPCS`) è ciò che si trova in `frame[0]` (lo stacked `R0`) al momento in cui il task riprenderà l'esecuzione.

- Se la risorsa è subito disponibile (o scatta un errore immediato / `OS_NO_WAIT`), `OS_Internal_*` ritorna un `os_status_t <= 0` e `OS_Syscall_Handler` scrive `frame[0] = result`.
- Se il task deve bloccarsi, `OS_Internal_*` salva `currentTCB->wait_ret_slot = &frame[0]`, triggera `PendSV` e ritorna il valore sentinella positivo **`OS_INTERNAL_BLOCKED (1)`**.
- Vedendo `OS_INTERNAL_BLOCKED`, **`OS_Syscall_Handler` NON tocca `frame[0]`**. Solo quando `OS_Kernel_WakeTask` risveglierà il task, scriverà atomicamente `*(tcb->wait_ret_slot) = (uint32_t)result` (`OS_OK`, `OS_ERR_TIMEOUT` o `OS_ERR_DESTROYED`) e azzererà `wait_ret_slot = NULL`. Quando `PendSV` ripristinerà il contesto del task, la CPU farà `unstack` di `frame[0]` direttamente in `R0`!

---

## 3.4 Sicurezza delle Scritture Differite e Difesa di `PendSV` e `Fault`

L'introduzione di syscall IPC che scrivono dati nello stack di un task **mentre quel task è bloccato** (`OS_QueueRecv` e `OS_EventWait`) apre un vettore d'attacco sottilissimo tipico dei microkernel reali su Cortex-M.

### Il Problema: Sovrascrittura di `EXC_RETURN` sul Contesto Salvato

Quando un task chiama `svc #24` (`OS_QueueRecv`) e si blocca, il layout del suo stack (`PSP`) diventa il seguente:

```text
Indirizzi alti (stack_top)
  +---------------------------------------------+
  | Variabili locali del chiamante (es. out)    |  <-- ZONA SICURA (>= frame + hw_frame_size)
  +---------------------------------------------+  <-- frame + hw_frame_size (32B o 104B FPU)
  | Hardware Exception Frame salvato da SVC     |
  | (R0..R3, R12, LR, PC, xPSR [+ S0..S15])     |
  +---------------------------------------------+  <-- frame (PSP all'ingresso di SVC)
  | Software Context salvato da PendSV          |  <-- ZONA CRITICA! Contiene LR = EXC_RETURN!
  | ({R4-R11, R12, LR=0xFFFFFFFD/ED} [+ S16-31])|
  +---------------------------------------------+  <-- tcb->stackPtr
  | ... spazio libero ...                       |
  +---------------------------------------------+  <-- stack_base + 104 (PSPLIM)
  | Guard zone 104 B (OS_CTX_SW_FRAME_MAX)      |
  +---------------------------------------------+  <-- stack_base
Indirizzi bassi
```

Un validatore standard come `OS_Syscall_ValidateUserBuffer` verifica solo che il puntatore cada in `[stack_base + 104, stack_top)`. Se un task malevolo passasse un puntatore **sotto il proprio `SP` corrente** (ad esempio `SP - 48`), quel puntatore risulterebbe dentro `[stack_base + 104, stack_top)`, ma coinciderebbe esattamente con la zona dove `PendSV` salverà `{R4-R11, R12, LR/EXC_RETURN}`! Al risveglio, il kernel scriverebbe il payload della coda sopra lo `EXC_RETURN` salvato; al successivo `PendSV`, l'istruzione `BX LR` potrebbe tornare in **Handler Mode o su `MSP`**, compromettendo l'isolamento.

### Doppia Difesa Implementata

1. **Validazione rigorosa sopra lo hardware frame (`OS_Syscall_ValidateBlockingOut`)**:
   - `isr_svcall` passa anche `LR` (`exc_return`) in `R2` a `OS_Syscall_Handler(id, frame, exc_return)`.
   - Prima di ogni `QueueRecv` (con la `item_size` reale) e di ogni `EventWait` (con `sizeof(os_event_wait_req_t)`), **anche** quando `timeout_ms == OS_NO_WAIT`, il kernel calcola:
     ```c
     size_t hw_frame_size = ((exc_return & 0x10U) != 0U) ? 32U : 104U;
     uintptr_t min_allowed = (uintptr_t)frame + hw_frame_size;
     ```
     e rifiuta con `OS_ERR_PARAM` qualsiasi puntatore con `ptr < min_allowed`.
2. **Difesa in profondità in `isr_pendsv` (`os_port_asm.s`)**:
   - Prima dell'istruzione `BX LR` che ripristina un task, `isr_pendsv` verifica esplicitamente che il valore `LR` appena caricato dallo stack sia **`0xFFFFFFFD`** (Thread/PSP base) oppure **`0xFFFFFFED`** (Thread/PSP FPU). Qualsiasi altro valore dirotta immediatamente l'esecuzione verso `pendsv_stack_corrupt`.

### Emergency Fault Stack (`MSPLIM = 0` + `os_fault_stack[512]`)

Nella Fase 1 `OS_Init()` ([`os_kernel.c`](../../Magenta/rtos/src/os_kernel.c)) impostava `MSPLIM = __StackBottom` a boot, ma `FAULT_TRAMPOLINE` non azzerava `MSPLIM` prima di chiamare `OS_Fault_Handler`. In caso di overflow dello stack del kernel (`MSP`) in Handler Mode, l'ingresso nel gestore di fault avrebbe causato un secondo `STKOF` immediato (lockup).

In Fase 2 è stato introdotto uno stack di emergenza statico dedicato **`os_fault_stack[512]`** (allineato a 8 byte, definito in [`os_port_asm.s`](../../Magenta/rtos/port/os_port_asm.s) nella sezione `.bss.os_fault_stack`):
- `FAULT_TRAMPOLINE` (`os_port_asm.s`) cattura **per prima cosa** in `R1` il puntatore `MSP` o `PSP` originale del contesto in errore, poi salta a `fault_pivot_to_emergency_stack`, dove azzera `MSPLIM = 0`, sposta `MSP = os_fault_stack_top`, esegue `ISB` e salta a `OS_Fault_Handler`.
- In questo modo, anche per un fault in Handler Mode, il frame originale su `MSP` non viene mai sovrascritto dal prologo C di `OS_Fault_Handler`.

---

## 3.5 Semaphores e Recursive Mutexes con Priority Inheritance Transitiva

### Ordine di Risveglio Dinamico

Tutte le code di attesa di Semaphores, Mutexes e Message Queues usano l'inserimento FIFO (`os_wait_list_append_fifo`) abbinato all'estrazione dinamica del waiter a priorità massima (`os_wait_list_remove_highest` con confronto stretto `>`). Perché non tenere una lista pre-ordinata all'inserimento? Perché un task bloccato su un semaforo o su un mutex **può cambiare priorità mentre dorme** (ad esempio per Priority Inheritance su un altro mutex che già possiede). Valutare le priorità *al momento del risveglio* garantisce sempre il rispetto rigoroso della priorità effettiva corrente, preservando l'ordine FIFO a parità di priorità.

### Priority Inheritance Transitiva e Rilevazione di Deadlock Circolare

Nel caso classico a 2 livelli, un task `H` si blocca su un mutex `M1` posseduto da `L`, innalzando `L` alla priorità di `H`. Nei sistemi reali, però, i mutex sono spesso annidati lungo catene:

```mermaid
sequenceDiagram
    participant L as TaskL (prio 5)
    participant Mid as TaskMidOwn (prio 12)
    participant D as TaskDisturb (prio 18, CPU-bound)
    participant H as TaskH (prio 25)

    L->>L: Lock(M1) [prio 5]
    Mid->>Mid: Lock(M2) [prio 12]
    Mid->>L: Lock(M1) -> bloccato su M1 (TaskL sale a 12)
    H->>Mid: Lock(M2) -> bloccato su M2
    Note over L,H: PI TRANSITIVA: Mid sale 12->25 e propaga via blocked_mutex -> TaskL sale 12->25!
    D->>D: Spin CPU-bound 400ms (t=250..650ms)
    L->>D: TaskL (prio 25 > 18) PREEMPTA Disturb al tick 300!
    L->>Mid: Unlock(M1) -> TaskL torna 5, Mid eredita M1 (resta 25 per M2)
    Mid->>H: Unlock(M2) -> Mid torna 12, H acquisisce M2 al tick 320!
```

Per supportare la propagazione transitiva senza cicli infiniti, il TCB mantiene il puntatore diretto `blocked_mutex` verso il mutex su cui il task è attualmente bloccato:

1. **Rilevazione deadlock circolare (`OS_ERR_DEADLOCK`)**: prima di bloccare `currentTCB` su `M`, `mutex_would_deadlock_locked()` percorre la catena `cur = cur->owner->blocked_mutex` per al più `OS_MAX_MUTEXES` passi. Se incontra `currentTCB`, significa che `currentTCB` possiede già (direttamente o indirettamente) una risorsa attesa dalla catena di `M`: la chiamata rifiuta immediatamente con **`OS_ERR_DEADLOCK`** senza bloccare il task.
2. **Propagazione verso l'alto (`mutex_propagate_pi_locked`)**: quando un task ad alta priorità `P` si blocca su `M`, la priorità `P` viene propagata lungo `M->owner`, poi lungo `M->owner->blocked_mutex->owner`, e così via fino a `OS_MAX_MUTEXES` passi, aggiornando le ready queue $O(1)$ per ogni task `READY` nella catena.
3. **Ricalcolo esatto in uscita (`mutex_recalculate_chain_locked`)**: il ricalcolo della priorità effettiva (massimo tra `base_priority` e le priorità di tutti i waiter su tutti i mutex in `owned_mutexes`) viene propagato verso l'alto in **tre casi**:
   - al rilascio finale di un mutex (`OS_Internal_MutexUnlock`), dove `PendSV` viene richiesto solo se `(OS_Kernel_GetReadyBitmap() >> currentTCB->priority) > 1U` (evitando preemption superflue verso task di pari priorità);
   - allo scadere del timeout di un waiter (`OS_Ipc_OnTaskTimeout`);
   - alla terminazione del task (`OS_Sync_ReleaseAllOwnedMutexes` in `OS_Internal_TaskExit`).

---

## 3.6 Message Queues (`os_fifo`) ed Event Flags

### Message Queues Thread-Safe (`Magenta/rtos/inc/os_fifo.h`, `os_fifo.c`)

Le code circolari implementano il classico **Bounded Buffer** con copie byte-safe (`os_ipc_byte_copy`, immuni da accessi non allineati `LDRD`/`STRD` su buffer utente):

- **Storage statico senza frammentazione**: `g_queue_storage[OS_MAX_QUEUES][OS_QUEUE_SLOT_BYTES]` (`8 × 512 B = 4096 B`). `OS_QueueCreate` verifica `capacity <= OS_QUEUE_SLOT_BYTES / item_size` in modo immune da overflow di moltiplicazione.
- **Direct Handoff su `Send`**: se la coda è vuota e esiste almeno un receiver bloccato, il dato viene copiato direttamente in `receiver->wait_buf` senza transitare nel ring buffer, svegliando il receiver a priorità più alta.
- **Promozione atomica FIFO su `Recv`**: se la coda era piena e ha sender bloccati, `OS_Internal_QueueRecv` estrae l'elemento in testa al ring buffer e **nella stessa sezione critica** copia in coda al ring buffer l'elemento del sender bloccato più prioritario, svegliandolo con `OS_OK`. In questo modo nessun altro task può scavalcare il sender appena svegliato e l'ordine FIFO dei messaggi resta rigorosamente preservato.
- **`OS_QueueDestroy`**: sveglia tutti i waiter sia su `recv_wait_list` sia su `send_wait_list` con `OS_ERR_DESTROYED`, poi invalida l'handle incrementando `gen`.

### Event Flags 32-bit (`os_sync.c`)

Gli Event Flags consentono sincronizzazioni *many-to-many* tramite una maschera a 32 bit per oggetto (`g_events[OS_MAX_EVENTS]`):
- **Modalità di attesa**: `OS_EVENT_WAIT_ANY` (almeno un bit della maschera è a `1`) o `OS_EVENT_WAIT_ALL` (tutti i bit della maschera sono a `1`), combinabili con `OS_EVENT_CLEAR_ON_EXIT`. Maschere nulle (`wait_mask == 0`) o bit di opzione sconosciuti vengono rifiutati con `OS_ERR_PARAM`.
- **Broadcast su `OS_EventSet`**: una singola chiamata risveglia **tutti** i waiter la cui condizione diventa vera; i bit marcati `CLEAR_ON_EXIT` vengono accumulati in `clear_mask` e azzerati **dopo** aver consegnato `matched_bits` a tutti i waiter soddisfatti, evitando che il primo waiter tolga i bit agli altri risvegliati dallo stesso evento.
- **Wrapper ABI `OS_EventWait`**: poiché accetta 5 parametri, il wrapper User Mode in Flash impacchetta `os_event_wait_req_t` sul proprio stack locale (garantito sopra lo hardware frame di `SVC`) e invoca `OS_EventWaitRaw(&req)` (`svc #30`).

### Regola `FromISR` e Gerarchia `BASEPRI = 0xA0`

Le tre varianti interrupt-safe — `OS_SemPostFromISR`, `OS_QueueSendFromISR` e `OS_EventSetFromISR` — sono progettate per l'IRQ Forwarding della Fase 3 (driver Wi-Fi CYW43439 e `lwIP`). Poiché le sezioni critiche del kernel mascherano le interruzioni con `BASEPRI_MAX = 0xA0`, un ISR con priorità numerica `< 0xA0` potrebbe preemptare una sezione critica del kernel. Per questo ogni API `FromISR` verifica a runtime `OS_Port_IsSafeFromISR()` (che controlla `IPSR` e `NVIC_IPR[irq] >= OS_BASEPRI_KERNEL`) e ritorna `OS_ERR_PERM` se violata.

---

## 3.7 Tabella Completa dell'ABI `SVC` di Fase 2 (`12..32`)

Alle 12 syscall di Fase 1 (`0..11`) si aggiungono 21 nuove syscall IPC e di introspezione ([`os_syscall.h`](../../Magenta/rtos/inc/os_syscall.h)):

| ID | Syscall | Argomenti (`R0..R2`) | Ritorno (`R0`) | Note di Sicurezza |
|---:|---|---|---|---|
| `12` | `SYSCALL_IPC_FIND` | `name` | `os_handle_t` | `os_copy_user_name` byte-by-byte, no truncation |
| `13` | `SYSCALL_SEM_CREATE` | `name, init, max` | `os_handle_t` | `name == NULL` ammesso (anonimo) |
| `14` | `SYSCALL_SEM_DESTROY` | `handle` | `os_status_t` | Creator / `OS_CAP_IPC_ADMIN` (non kernel/boot, [Cap. 4](04_isolamento_mpu_capability_e_fault_recovery.md)) |
| `15` | `SYSCALL_SEM_WAIT` | `handle, timeout_ms` | `os_status_t` | Bloccante (`wait_ret_slot = &frame[0]`) |
| `16` | `SYSCALL_SEM_POST` | `handle` | `os_status_t` | Risveglio priority-ordered |
| `17` | `SYSCALL_MUTEX_CREATE` | `name` | `os_handle_t` | Pool `OS_MAX_MUTEXES` |
| `18` | `SYSCALL_MUTEX_DESTROY` | `handle` | `os_status_t` | Rifiuta occupati (`OS_ERR_RESOURCE_BUSY`) |
| `19` | `SYSCALL_MUTEX_LOCK` | `handle, timeout_ms` | `os_status_t` | Bloccante + PI transitiva + `OS_ERR_DEADLOCK`; Fase 4: **`OS_ERR_OWNER_DEAD`** (acquisisce comunque l'ownership, richiede `Unlock` — vedi [Cap. 4](04_isolamento_mpu_capability_e_fault_recovery.md)) |
| `20` | `SYSCALL_MUTEX_UNLOCK` | `handle` | `os_status_t` | Ricalcolo catena PI + `PendSV` solo se prio `>` |
| `21` | `SYSCALL_QUEUE_CREATE` | `name, item_size, cap` | `os_handle_t` | Check `cap <= 512 / item_size` |
| `22` | `SYSCALL_QUEUE_DESTROY` | `handle` | `os_status_t` | Sveglia send+recv con `OS_ERR_DESTROYED` |
| `23` | `SYSCALL_QUEUE_SEND` | `handle, item, tmo` | `os_status_t` | `ValidateUserBuffer(read)` + bloccante |
| `24` | `SYSCALL_QUEUE_RECV` | `handle, out, tmo` | `os_status_t` | **`ValidateBlockingOut`** sopra HW frame |
| `25` | `SYSCALL_QUEUE_STATS` | `handle, *cnt, *spc` | `os_status_t` | Puntatori opzionali validati |
| `26` | `SYSCALL_EVENT_CREATE` | `name` | `os_handle_t` | Pool `OS_MAX_EVENTS` |
| `27` | `SYSCALL_EVENT_DESTROY` | `handle` | `os_status_t` | Sveglia tutti i waiter (`OS_ERR_DESTROYED`) |
| `28` | `SYSCALL_EVENT_SET` | `handle, bits` | `os_status_t` | Broadcast + `CLEAR_ON_EXIT` atomico |
| `29` | `SYSCALL_EVENT_CLEAR` | `handle, bits` | `os_status_t` | Pulizia maschera bit |
| `30` | `SYSCALL_EVENT_WAIT` | `os_event_wait_req_t*` | `os_status_t` | **`ValidateBlockingOut`** su tutta la struct |
| `31` | `SYSCALL_GET_IPC_INFO` | `index, os_ipc_info_t*` | `os_status_t` | Usata dal comando shell `ipc` |
| `32` | `SYSCALL_GET_SELF_INFO` | `os_task_info_t*` | `os_status_t` | Legge la propria priorità dinamica senza RAM kernel |

*(Inoltre `OS_Port_StackInit` supporta ora un parametro opzionale `uintptr_t arg` caricato nello stacked `R0`, esposto tramite `OS_TaskCreateWithArg`.)*

---

## 3.8 Risultati Sperimentali e Verifiche su RP2350 (Pico 2 W/WH)

### 1. Unit Test Host con AddressSanitizer + UBSan (`-Werror`)

- [`test_kernel_host.c`](../../Magenta/tests/host/test_kernel_host.c): **6/6 suite PASS** (regressione Fase 1 + `OS_TaskCreateWithArg` + `OS_Kernel_GetSelfInfo` + `OS_Syscall_ValidateBlockingOut` 32B/104B).
- [`test_ipc_host.c`](../../Magenta/tests/host/test_ipc_host.c): **8/8 suite PASS** (handle/gen/permessi, nomi 15 vs 16 caratteri, `sleep_list` middle/tail removal + `wait_ret_slot`, Sem timeout/destroy/slot-reuse/dynamic-PI-wake, PI transitiva a 3 livelli + deadlock circolare `OS_ERR_DEADLOCK` + timeout unwind, `os_fifo` bounds/direct-handoff/atomic-promotion/destroy/`FromISR`, Event Flags broadcast/clear/timeout/destroy/`FromISR`, semantica preemption `PendSV` via `g_pendsv_count`, e dispatch completo `OS_Syscall_Handler` con stack mappato sotto 4 GB via `MAP_32BIT`).

### 2. Build, Dimensioni e Verifica Statica ELF (`L1` e `L2`)

Lo script post-build [`check_elf_user_isolation.py`](../../Magenta/scripts/check_elf_user_isolation.py) verifica `--test L1|L2` con simboli radice obbligatori, presenza di `clz` in `OS_Scheduler` e assenza di riferimenti SRAM/CP0/CP4/CP7 nella chiusura transitiva di tutto il codice User Mode:

| Target | `text` (Flash) | `bss` (SRAM) | `[ELF-CHECK]` | Task Applicativi Privileged |
|---|---:|---:|---|---:|
| `build/Magenta.elf` (`TEST=L1`) | `62 288 B` | `19 712 B` | **PASS** (`CLZ` OK, 36 funzioni User pulite) | `0` |
| `build_l2/Magenta.elf` (`TEST=L2`) | `57 944 B` | `28 240 B` | **PASS** (`CLZ` OK, 26 funzioni User pulite) | **`0`** |

### 3. Verifica Hardware Live — `TEST=L2` 100% User Mode sul Pico 2 W/WH

Tutti e 7 i task di [`tests/test_sync.c`](../../Magenta/tests/test_sync.c) sono eseguiti in Unprivileged Thread Mode (`CONTROL = 3`). Nello Scenario 1, `TaskDisturb` (priorità `18`) esegue un **ciclo attivo CPU-bound di 400 ms** da `t=250` a `t=650 ms`. Log catturato via USB CDC (`/dev/ttyACM0`):

```text
[L2-PI] TaskL acquired M1 (prio=5/5)
[L2-PI] TaskMidOwn(12) acquired M2, blocking on M1...
[L2-PI] TaskH(25) requesting M2 at tick=200 (triggers transitive PI)...
[L2-PI] TaskL preempted Disturb(18), releasing M1 at prio=25 (exp 25)
[L2-PI] TaskH result: PASS (lk=0 un=0 wait=120 ms, exp <300ms)
[L2-PI] TaskDisturb(18) finished 400ms CPU spin at tick=650
[L2-PI] TaskMidOwn result: PASS (holdM2=25 afterM2=12)
[L2-PI] TaskL result: PASS (init=5 boost=25 after=5)
[L2-Q]  TaskProd result: PASS (full_tmo=-8 blk_send=0)
[L2-Q]  TaskCons result: PASS (empty_tmo=-8 bad_sp=-1)
[L2-EV] TaskEvt result: PASS (tmo=-8 bad_sp=-1 wait=0 bits=0x3 clr=-8)

[L2-SUMMARY] ALL 6 USER-MODE IPC SCENARIOS PASSED (0 PRIVILEGED APP TASKS)!
```

Si noti il risultato quantitativo della PI transitiva: `TaskH` richiede `M2` al tick `200` e lo acquisisce dopo esattamente **`120 ms`** (100 ms residui dello sleep di `TaskL` + 20 ms di lavoro CPU-bound di `TaskL` che preempta `TaskDisturb` a priorità `25 > 18`), mentre `TaskDisturb` termina il proprio busy-loop solo al tick `650`. Senza PI transitiva, `TaskH` avrebbe atteso almeno `450 ms`.

### 4. Verifica Hardware Live — `TEST=L1` (Shell `ipc`, `villain ipc_sp` & Fault Trampoline)

Output live catturato dalla Magenta Shell su `/dev/ttyACM0`:

```text
magenta> ipc
HANDLE     TYPE  NAME            DETAIL               WAIT
---------- ----- --------------- -------------------- ----
0x10000100 SEM   heartbeat       cnt=0/10             0
0x40000100 EVENT sys_evt         bits=0x00000001         0

magenta> uptime
Uptime: 0:00:03.041 (ticks=3041, hw_ms=3041, drift=0 ms)

magenta> villain ipc_sp
[VILLAIN] ipc_sp checks: PASS (q_recv=-1 ev_wait=-1)

magenta> villain stkedge
[VILLAIN] Running FPU stkedge at SP=0x20002190 (base+208)...
[VILLAIN] stkedge result: PASS (all R4-R11 & S16-S31 preserved)
```

#### Verifica Live del Nuovo Emergency Fault Stack (`fault_pivot_to_emergency_stack`)

Tutti e 4 i fault da Thread Mode hanno attraversato il nuovo `FAULT_TRAMPOLINE` (`MSPLIM = 0`, `MSP = os_fault_stack_top`), salvato il record diagnostico in `.uninitialized_data` ed eseguito il reboot automatico via watchdog:

| Comando Shell | Fault Catturato (`faults` post-reboot) | `CFSR` / `MMFAR` | `frame_valid` & `PC` (risolto via `addr2line`) |
|---|---|---|---|
| `villain timer` | `MemManage` (`Task_Shell`) | `0x00000082` (`DACCVIOL`), `MMFAR=0x400B0000` | `valid=1`, `PC=0x10005B94` (`cmd_villain`, `os_shell.c:336`) |
| `villain gpio` | `UsageFault` (`Task_Shell`) | `0x00080000` (`NOCP`) | `valid=1`, `PC=0x10005908` (`villain_trigger_cp0_fault`, `os_shell.c:237`) |
| `villain stkof` | `UsageFault` (`Task_Shell`) | `0x00100000` (`STKOF`) | `valid=0`, `PC=0x00000000` |
| `villain spbad` | `MemManage` (`Task_Shell`) | `0x00000010` (`MSTKERR`), `FRAME=0x2FFFFFE0` | `valid=0` (hardware stacking fault prima di `isr_svcall`) |

### Perimetro delle Verifiche Statiche vs Live

Per rigore ingegneristico è importante distinguere ciò che è stato esercitato dal vivo sul silicio da ciò che in Fase 2 è verificato staticamente (disassemblaggio/host) e verrà esercitato live nelle fasi successive:
- **Verificato staticamente (disassemblaggio `arm-none-eabi-objdump` / host)**:
  - Il caso di overflow dello stack `MSP` in Handler Mode in `fault_pivot_to_emergency_stack` (verificata la sequenza `MOVS R3,#0; MSR MSPLIM,R3; LDR R3,=os_fault_stack_top; MSR MSP,R3; ISB`).
  - I rami difensivi `svcall_stack_corrupt` (poiché `villain spbad` provoca `MemManage MSTKERR` già sullo stacking hardware) e `pendsv_stack_corrupt` (`EXC_RETURN` guard in `isr_pendsv`).
  - Il controllo runtime `OS_Port_IsSafeFromISR()` (`IPSR`/`NVIC_IPR >= 0xA0`) delle API `FromISR`, che verrà esercitato da veri interrupt hardware nella Fase 3 (driver Wi-Fi CYW43439 + `lwIP`).
