"""Struttura del libro: parti, capitoli e appendici. Un capitolo esiste quando c'è capitoli/capNN.html."""
TITOLO = "Sistemi operativi e real-time"
SOTTOTITOLO = "Teoria, algoritmi e un microkernel vero"
PARTI = [
    ("I", "Fondamenti", [
        (1, "Che cos'è un sistema operativo"),
        (2, "Il calcolatore visto dal kernel"),
        (3, "Dal reset al primo task")]),
    ("II", "Esecuzione", [
        (4, "Processi, thread e task"),
        (5, "Interruzioni, eccezioni e cambio di contesto"),
        (6, "System call e confine tra utente e kernel"),
        (7, "Scheduling"),
        (8, "Scheduling real-time"),
        (9, "Il tempo")]),
    ("III", "Concorrenza", [
        (10, "Corse critiche e sezioni critiche"),
        (11, "Semafori, mutex, monitor, eventi"),
        (12, "Inversione di priorità e deadlock"),
        (13, "Comunicazione tra processi")]),
    ("IV", "Memoria e protezione", [
        (14, "Allocazione, paginazione, memoria virtuale"),
        (15, "MMU e MPU"),
        (16, "Capability e modello di sicurezza"),
        (17, "Guasti: contenimento e recupero")]),
    ("V", "I/O e persistenza", [
        (18, "Driver, DMA e buffering"),
        (19, "File system"),
        (20, "Rete: dal driver ai socket"),
        (21, "Accesso remoto sicuro")]),
    ("VI", "Spazio utente", [
        (22, "Shell, terminali e programmi"),
        (23, "Compilatori e macchine virtuali")]),
    ("VII", "Ingegneria", [
        (24, "Verifica e misura"),
        (25, "AI all'edge su un RTOS")]),
]
APPENDICI = [("asm", "Assembly ARM essenziale"), ("syscall", "Le system call"), ("storia", "Storia e decisioni del progetto"),
             ("glossario", "Glossario italiano–inglese"), ("soluzioni", "Soluzioni degli esercizi"),
             ("bibliografia", "Bibliografia")]
