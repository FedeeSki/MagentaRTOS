# ADR-0002 — Scheduler Real-Time O(1) a 32 Priorità con Bitmap e `CLZ`

- **Data**: 2026-12-22
- **Stato**: Accettata
- **Autore**: Federico

---

## Contesto

Nella versione `v0.4` di MagentaRTOS ([`os_kernel.c`](../../../Magenta/rtos/src/os_kernel.c)), tutti i task risiedono in un'unica lista circolare e `OS_Get_Highest_Priority_Task()` esegue una scansione lineare $O(N)$ ad ogni `PendSV`. Inoltre la priorità è un `uint8_t` (0..255) senza strutture indicizzate.

Per rendere MagentaRTOS realmente deterministico ed efficiente (soprattutto con un'architettura Microkernel in cui gli switch tra task e servizi IPC sono frequenti), la selezione del prossimo task deve avvenire in **tempo costante $O(1)$**.

## Alternative Valutate

1. **Scansione lineare $O(N)$ (stato attuale)**: semplice, ma la latenza di scheduling cresce linearmente col numero di task e il comportamento temporale peggiora al crescere del sistema.
2. **256 priorità con bitmap gerarchica a 2 livelli (tipo µC/OS-II)**: tempo $O(1)$, ma richiede 256 teste di coda (~1–2 KB di RAM solo per la ready table) e due lookup su bitmap, sovradimensionato per un MCU embedded.
3. **32 priorità (`0..31`) con singola bitmap `uint32_t` + istruzione hardware `CLZ`**: tempo $O(1)$ in ~3–5 cicli di clock, occupazione RAM minima (~260 byte per le 32 liste ready).

## Decisione

Adottiamo l'**Opzione 3 — 32 livelli di priorità (`0..31`)**:
- **Priorità `0`**: riservata esclusivamente a `OS_IdleTask`.
- **Priorità `1..31`**: task applicativi, servizi di sistema e driver (dove `31` è la priorità massima).
- **Struttura dati**:
  - `uint32_t ready_bitmap`: il bit `p` è `1` se e solo se esiste almeno un task in stato `READY` o `RUNNING` nella coda `p` (invariante: `bit p == 1 ⇔ ready_heads[p] != NULL`).
  - `os_tcb_t *ready_heads[32]`: coda circolare doppiamente linkata per ciascuna priorità per inserimento/rimozione $O(1)$ e Round-Robin pulito tra task a pari priorità.
  - `slice_us` nel TCB: tempo di CPU usato nel turno corrente. La coda ruota quando il turno raggiunge 1 ms o il task cede la CPU; un task interrotto da uno più urgente conserva il resto del turno e l'eccedenza si addebita al turno successivo.
- **Selezione del task migliore in 1 istruzione ARM**:
  ```c
  // __builtin_clz(ready_bitmap) compila nell'istruzione singola ARM Thumb-2: CLZ Rd, Rm
  uint32_t highest_prio = 31U - (uint32_t)__builtin_clz(ready_bitmap);
  ```
  Con `IdleTask` sempre `READY` al bit `0`, `ready_bitmap` è garantito sempre `!= 0`, eliminando anche il caso indefinito `__builtin_clz(0)`.

## Conseguenze

- **Pro**: latenza di scheduling deterministica $O(1)$ indipendente dal numero di task; costo di qualche ciclo di CPU; impronta RAM minuscola; esempio da manuale di co-design tra algoritmo del kernel e ISA ARM Cortex-M33.
- **Contro**: i vecchi test (es. `test_sync.c` che usava priorità `10`, `50`, `100`) andranno riscalati nell'intervallo `1..31` (es. `5`, `15`, `25`).
- **Impatto su Priority Inheritance**: quando un task cambia priorità dinamica (eredità o ripristino), il kernel lo rimuove in $O(1)$ dalla ready queue della vecchia priorità e lo inserisce in $O(1)$ in quella nuova (se in stato `READY`).
