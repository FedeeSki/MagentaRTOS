# ADR-0003 — Kernel Object Table, Opaque Handles e Semantica IPC via `SVC`

- **Data**: 2026-12-22
- **Stato**: Accettata (estesa con capability, quote IPC, `OS_IPC_FLAG_KERNEL_ONLY`, `OS_IPC_FLAG_ORPHANED` e `OS_ERR_OWNER_DEAD` in [ADR-0005](ADR-0005-mpu-domains-capabilities-and-fault-containment.md))
- **Autore**: Federico
- **Dipendenze**: [ADR-0001](ADR-0001-microkernel-architecture.md), [ADR-0002](ADR-0002-o1-scheduler-32-priorities.md)

---

## Contesto

Al termine della Fase 1 il microkernel MagentaRTOS disponeva di uno scheduler $O(1)$ a 32 priorità, isolamento hardware PMSAv8 (`CONTROL = 3`), validazione dei puntatori nelle syscall `0..11` e della Magenta Shell interattiva in User Mode. Le primitive di sincronizzazione (`os_sync.c`), tuttavia, operavano ancora tramite puntatori diretti a strutture in RAM (`os_sem_t *`, `os_mutex_t *`) e costringevano i test di Layer 2 (`tests/test_sync.c`) a girare con il flag temporaneo `OS_TASK_FLAG_PRIVILEGED`.

Per portare il 100% della sincronizzazione e dell'IPC in **Unprivileged Thread Mode** (coerentemente con `ADR-0001`) e preparare i mattoni richiesti dalla Fase 3 (`lwIP sys_arch` e driver Wi-Fi CYW43439), occorre stabilire come un task isolato faccia riferimento a oggetti IPC del kernel e quali contratti di concorrenza, timeout, risveglio e distruzione governino tutte le primitive.

## Alternative Valutate

### 1. Identificazione degli oggetti IPC da User Mode
- **Opzione A — Puntatori a struct allocate dal chiamante (`os_mutex_t *`)**: incompatibile con `ADR-0001`. Un task User Mode dovrebbe mantenere lo stato di sincronizzazione sul proprio stack o in RAM condivisa, potendo corrompere `owner`, `lock_count` o le `wait_list` del kernel.
- **Opzione B — Descrittori opachi (`os_handle_t`) indicizzati in pool statici kernel**: ogni oggetto IPC vive esclusivamente in RAM privata del kernel (inaccessibile da User Mode tramite MPU); il task riceve un intero a 32 bit bit-packed con tipo, contatore di generazione e indice di pool.

### 2. Storage delle Message Queues (`os_fifo`)
- **Opzione A — Allocatore bump/coalescing su arena condivisa da 4 KB**: soggetto a frammentazione esterna dopo cicli ripetuti di `Create`/`Destroy` e a bug di coalescing.
- **Opzione B — Pool statico a slot fissi (`OS_MAX_QUEUES × OS_QUEUE_SLOT_BYTES`, default `8 × 512 B = 4096 B`)**: zero frammentazione esterna, allocazione e rilascio in tempo $O(1)$ deterministico, riutilizzabile all'infinito.

### 3. Passaggio dei 5 parametri di `OS_EventWait` via `SVC`
- **Opzione A — Lettura del 5° argomento dallo stack EABI in `isr_svcall`**: accoppia l'assembly `SVC` all'allineamento dello stack del chiamante (compreso il bit `PSR[9]` di padding a 8 byte).
- **Opzione B — Struct di richiesta `os_event_wait_req_t` sullo stack utente passata in `R0`**: una singola validazione con `OS_Syscall_ValidateBlockingOut`, nessuna dipendenza dall'impilamento EABI oltre `R0..R3`, e writeback di `matched_bits` nello stesso buffer validato.

### 4. Distruzione di oggetti con task in attesa
- **Opzione A — Rifiutare `Destroy` su tutti i tipi se esistono waiter**: complica lo shutdown ordinato di servizi e code producer/consumer.
- **Opzione B — Contratto differenziato tra ownership (Mutex) e segnalazione (Sem/Queue/Event)**:
  - `MutexDestroy` rifiuta con `OS_ERR_RESOURCE_BUSY` se il mutex è attualmente acquisito o ha waiter (semantica POSIX `EBUSY`, preserva l'invariante `owned_mutexes` e le catene di Priority Inheritance).
  - `SemDestroy`, `QueueDestroy` (liste `send` e `recv`) ed `EventDestroy` svegliano **tutti** i waiter nella stessa sezione critica con `OS_ERR_DESTROYED`, poi liberano lo slot e incrementano la generazione.

## Decisione

1. **Kernel Object Pools statici zero-malloc e configurabili a compile-time** (`Magenta/rtos/inc/os_types.h`, protetti da `#ifndef` e vincolati in `1..255` via `_Static_assert` in `os_sync.h`):
   - `OS_MAX_SEMS = 16`
   - `OS_MAX_MUTEXES = 16`
   - `OS_MAX_QUEUES = 8` con `OS_QUEUE_SLOT_BYTES = 512` (`4096 B` totali)
   - `OS_MAX_EVENTS = 8`
2. **Formato Opaque Handle `os_handle_t` (`int32_t`, sempre `> 0` se valido, `OS_HANDLE_INVALID = -1`)**:
   ```text
   Bit:  31   30..28       27..8             7..0
       +----+--------+--------------------+--------+
       |  0 | type:3 |      gen:20        | idx:8  |
       +----+--------+--------------------+--------+
   ```
   - `type` (`1..4`): `OS_OBJ_SEM`, `OS_OBJ_MUTEX`, `OS_OBJ_QUEUE`, `OS_OBJ_EVENT`.
   - `gen` (`1..1048575`, salta lo `0` al wrap): incrementato ad ogni `Destroy`, garantendo protezione contro use-after-free per oltre un milione di riusi dello stesso slot.
   - `idx` (`0..254`): lookup $O(1)$ diretto nel pool corrispondente.
   - **Perimetro di sicurezza esplicito**: in Fase 2 gli handle garantiscono **validità, tipo, integrità temporale (generation) e autorizzazione su `Destroy`** (solo il creatore effettivo non-kernel, `OS_TASK_FLAG_SYS_ADMIN` o `OS_TASK_FLAG_PRIVILEGED`). Un sistema di ACL/capability per-task (limitazione di `Wait`/`Post`/`Send`/`Recv` per singolo task e quote per pool) è rimandato alla Fase 4. *(Quote: [ADR-0005](ADR-0005-mpu-domains-capabilities-and-fault-containment.md). Accesso per singolo task: [ADR-0008](ADR-0008-per-task-ipc-access-list.md).)*
3. **Named IPC Registry globale**:
   - Ogni oggetto può avere un nome univoco tra tutti e 4 i pool (max 15 caratteri + `'\0'`, `OS_IPC_NAME_MAX = 16`) oppure essere anonimo (`NULL` o `""`).
   - Nomi privi di `'\0'` entro `OS_IPC_NAME_MAX` byte sono **rifiutati con `OS_ERR_PARAM`** (mai troncati), sia lato kernel (`OS_Ipc_NameValid`) sia nel confine User→Kernel (`os_copy_user_name`).
   - Gli oggetti creati a boot prima di `OS_Start()` tramite `OS_Kernel_*Create` ricevono `creator_id = OS_TASK_ID_KERNEL (0xFFFFFFFF)`, distinto dall'ID `0` dell'Idle Task, così nessun task utente non privilegiato può distruggerli.
4. **Semantica uniforme di attesa, timeout e risveglio**:
   - **Timeout uniforme**: sia `OS_NO_WAIT (0)` su risorsa non pronta sia la scadenza di un timeout finito ritornano uniformemente **`OS_ERR_TIMEOUT`** su tutte e 4 le primitive.
   - **Ordine di risveglio**: **priority-ordered dinamico con tie-break FIFO** (`os_wait_list_remove_highest`) per Semaphores, Mutexes e Message Queues. La scansione al momento del risveglio garantisce che un task la cui priorità è stata innalzata da Priority Inheritance *mentre era già bloccato* venga comunque servito per primo. Per gli Event Flags il risveglio è **broadcast** a tutti i waiter la cui condizione è soddisfatta.
   - **Message Queues (`os_fifo`)**: su `Send` a coda vuota con consumer in attesa avviene **direct handoff**; su `Recv` da coda piena con sender in attesa, il kernel promuove **nella stessa sezione critica** l'item del sender più prioritario nella coda del ring buffer, preservando rigorosamente l'ordine FIFO dei messaggi.
   - **Mutex**: ricorsivi (con protezione overflow di `lock_count == UINT32_MAX`), con **rilevazione di deadlock circolare (`OS_ERR_DEADLOCK`)** prima del blocco e **Priority Inheritance transitiva** lungo catene fino a `OS_MAX_MUTEXES` passi (con ricalcolo su `Unlock`, timeout del waiter e `OS_TaskExit()`).
5. **Sicurezza delle scritture differite su stack utente (`OS_Syscall_ValidateBlockingOut`)**:
   - Ogni buffer di output scritto dal kernel al risveglio asincrono di un task bloccato (`QueueRecv`, `EventWait`) deve soddisfare `ptr >= (uintptr_t)frame + hw_frame_size` (dove `hw_frame_size` è `32 B` per frame base o `104 B` per frame FPU in base al bit 4 di `EXC_RETURN`). Ciò impedisce che una scrittura differita possa mai sovrascrivere lo hardware frame `SVC` o il contesto `{R4-R11, R12, LR/EXC_RETURN}` salvato da `PendSV` sotto `frame`.

## Conseguenze

- **Pro**:
  - Isolamento microkernel completo: il 100% della suite `TEST=L2` e la Magenta Shell operano senza alcun task applicativo privilegiato e senza alcun accesso a RAM kernel.
  - Zero allocazione dinamica (`malloc`/`free`), zero frammentazione esterna, footprint deterministico misurato sull'ELF ARM (`2112 B` per i descrittori dei 4 pool — `640 B` `g_sems`, `704 B` `g_mutexes`, `288 B` `g_events`, `480 B` `g_queues` — più `4096 B` di `g_queue_storage` = `6208 B` totali).
  - Mappatura diretta verso `lwIP sys_arch` in Fase 3 (`sys_sem_t`, `sys_mutex_t`, `sys_mbox_t` con `item_size = sizeof(void*)` fino a 128 puntatori per coda) e verso l'IRQ Forwarding del driver CYW43439 tramite `OS_*FromISR`.
- **Contro**:
  - Numero massimo di oggetti e dimensione massima di ogni singola coda (`512 B`) fissati a compile-time (facilmente ridefinibili tramite macro `#ifndef` in fase di build).
  - Qualsiasi task User Mode può allocare oggetti fino a esaurire i pool globali finché non verranno introdotte quote e capability per-task in Fase 4.
