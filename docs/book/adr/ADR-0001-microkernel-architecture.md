# ADR-0001 — Architettura Microkernel Rigoroso (User-Mode Services & Drivers)

- **Data**: 2026-12-22
- **Stato**: Accettata (emendata per il confine dei driver SDK in [ADR-0005](ADR-0005-mpu-domains-capabilities-and-fault-containment.md))
- **Autore**: Federico

---

## Contesto

MagentaRTOS nasce sia come percorso di studio rigoroso di Sistemi Operativi e Architettura degli Elaboratori su ARMv8-M (RP2350), sia come piattaforma futura per eseguire nodi di **domotica domestica privata** esposti in rete locale (con accesso amministrativo via **SSH**).

Sul Raspberry Pi Pico 2 WH (520 KB SRAM, Cortex-M33 con MPU PMSAv8 a 8 regioni e `PSPLIM`), occorre decidere dove tracciare il confine di fiducia (*Trusted Computing Base — TCB*).

## Alternative Valutate

1. **Kernel monolitico (tutto Privileged)**: massima semplicità (come FreeRTOS standard senza MPU), ma qualsiasi buffer overflow in un parser di rete, driver o task domotico compromette l'intero sistema.
2. **Modello ibrido (Kernel + Wi-Fi/lwIP/SSH Privileged, solo app domotica Unprivileged)**: riduce l'overhead di syscall lato rete, ma include l'intero stack TCP/IP e SSH (la superficie più esposta!) dentro la Trusted Computing Base.
3. **Microkernel rigoroso (User Mode per tutto ciò che sta fuori dal microkernel)**: il microkernel contiene solo scheduling, tempo, IPC, gestione MPU/capability, routing minimale degli interrupt e fault containment. Driver (UART, GPIO, CYW43), stack TCP/IP (`lwIP`), server SSH (`wolfSSH`), Shell e task domotici girano in **Unprivileged Thread Mode**, ciascuno con le proprie regioni MPU esplicite.

## Decisione

Adottiamo l'**Opzione 3 — Microkernel rigoroso**.

### Confine esatto della Trusted Computing Base (TCB)
Restano in modalità **Privileged (Handler Mode)**:
- `OS_Scheduler` e context switch (`PendSV`)
- Gestione del tempo (`SysTick`, sleep/timer queue, Tickless)
- Primitive IPC & Sync (Message Passing, Semaphores, Mutex, Event Flags)
- Gestore MPU & Capability table (configurazione regioni 2–7 ad ogni switch)
- `SVC` Gatekeeper con validazione rigorosa dei puntatori e dei privilegi del chiamante
- Routing minimale degli IRQ hardware (l'ISR del kernel notifica il Driver Task user-space corrispondente via Event/Notification e maschera l'IRQ finché il driver non lo completa)
- Fault Decoder & Task Fault Containment (isolamento/terminazione/riavvio del singolo task in errore)

Girano in **User Space (Unprivileged Thread Mode)**:
- Driver di periferica (con finestre MPU MMIO chirurgiche solo sulle proprie periferiche)
- Stack di rete (`lwIP`) e driver `CYW43`
- Server `wolfSSH` e `Magenta Shell`
- Task applicativi di domotica

### Strategia di implementazione incrementale
Per evitare di restare bloccati dalla complessità fin dal giorno 1:
- **Fasi 1–2**: consolidamento del microkernel core ($O(1)$) e delle primitive IPC/Sync con ABI già disegnata per `SVC`.
- **Fase 3**: porting e messa in funzione di Wi-Fi + `lwIP` + `wolfSSH` + Shell sopra i task/IPC di MagentaRTOS.
- **Fase 4**: attivazione del confinamento MPU rigoroso (tabella capability 8-regioni per ogni task, inclusi i servizi di rete/SSH e i driver, validazione puntatori e fault recovery).

## Conseguenze

- **Pro**: TCB minuscola e verificabile; un bug in SSH, lwIP o in un sensore non può leggere chiavi private di altri task né resettare il chip; altissimo valore didattico per il Libro di Studio.
- **Contro / Trade-off**: costo aggiuntivo di passaggio tramite `SVC` per le operazioni di kernel/IPC e necessità di partizionare esplicitamente sezioni RAM (`.bss`/`.data`/stack) per task tramite attributi linker allineati a 32 byte. Gestibile comodamente sui 150 MHz e 520 KB SRAM dell'RP2350.
