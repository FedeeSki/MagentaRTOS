# ADR-0008 — Lista di Accesso IPC per Task

- **Data**: 2026-12-25
- **Stato**: Accettata (supera il «Confine del modello handle vs CSpace» e il limite noto 5 di [ADR-0005](ADR-0005-mpu-domains-capabilities-and-fault-containment.md))
- **Autore**: Federico
- **Dipendenze**: [ADR-0003](ADR-0003-kernel-object-handles-and-ipc.md), [ADR-0005](ADR-0005-mpu-domains-capabilities-and-fault-containment.md)

---

## Contesto

Un handle contiene tipo, generazione e indice. I tipi sono 4, gli indici pochi e la generazione parte da `1`: con i pool predefiniti bastano 48 tentativi per nominare tutti gli oggetti in slot mai riusati. Il kernel controllava solo che l'oggetto esistesse e non fosse `KERNEL_ONLY`. Un task senza alcuna capability poteva quindi leggere le code, segnalare i semafori e bloccare i mutex degli altri task User.

## Alternative Valutate

- **Handle casuali**: un segreto si copia attraverso memoria e messaggi, e il kernel non sa chi lo possiede legittimamente. Scartata.
- **Tabella di handle per task (CSpace)**: handle locali al task, diritti per operazione e delega. Cambia il significato degli handle in tutte le API e costa circa `64 B` per task. Non necessaria finché non servono diritti separati o delega.
- **Lista di accesso a bit nel TCB**: formato degli handle e ABI delle syscall invariati. **Scelta.**

## Decisione

1. **`tcb->ipc_access`**: un bit per ogni slot dei quattro pool (`48` bit di base, `68` con la rete). Un task non privilegiato può operare su un oggetto solo se il bit è acceso; altrimenti riceve `OS_ERR_PERM`.
2. **Concessione**: alla creazione, al solo creatore, e da `OS_IpcFind()` riuscita. L'elenco degli oggetti (`OS_GetIpcInfo`) mostra gli handle ma non concede nulla.
3. **Revoca**: ogni creazione spegne il bit dello slot in tutti i task prima di concederlo al creatore. Così nessun percorso di distruzione deve occuparsene; nel frattempo la generazione respinge gli handle vecchi. La lista si azzera quando il task termina o va in fault.
4. **Esenti**: task privilegiati, contesto di boot e varianti `FromISR`.
5. **`Destroy`** conserva la propria regola: creatore o `OS_CAP_IPC_ADMIN`.

## Conseguenze

- **Pro**: handle indovinati, copiati o ricevuti in un messaggio sono inutilizzabili. Controllo in tempo costante.
- **Contro**: il TCB passa da `200 B` a `208 B` (`216 B` con la rete); la creazione di un oggetto scorre l'elenco dei task.
- **Per chi scrive task User**: un task `RESTARTABLE` deve ripetere `OS_IpcFind()` all'inizio della propria funzione. Un oggetto anonimo è utilizzabile solo dal suo creatore e dal codice privilegiato.

## Limiti Noti Accettati

1. L'accesso è intero: non distingue, per esempio, l'invio dalla ricezione su una coda.
2. `OS_CAP_IPC_LOOKUP` fa parte dei permessi di base: un task che la possiede può trovare qualsiasi oggetto non riservato di cui conosca il nome. Gli oggetti privati vanno creati senza nome.

## Verifica

- `test_l3_adversarial_host`: ogni operazione sui quattro tipi con handle esatto ma non autorizzato, riuso degli slot, perdita dell'accesso dopo un fault; il fuzzer confronta ogni esito con un modello indipendente degli oggetti aperti da ciascun task.
- `TEST=L4`, scenario S3: `Task_CapTest` prova sulla scheda gli handle indovinati di tutti i mutex.
