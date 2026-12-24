from figure import Fig


def apertura():
    """Una scala di stadi, ciascuno più ampio del precedente"""
    f = Fig(520, 250)
    x, y = 10, 210
    for i, w in enumerate((40, 70, 105, 150)):
        f.via(f"M{x} {y}h{w}", "ap2", False)
        if i < 3:
            f.via(f"M{x + w} {y}V{y - 55}", "ap3", False)
        x += w
        y -= 55
    f.linea(0, 236, 510, 236, "ap1")
    return f


def sezioni():
    f = Fig(860, 370)
    f.testo(150, 18, "Flash (immagine)", "tb", "middle")
    f.testo(690, 18, "SRAM (dopo l'avvio)", "tb", "middle")
    y = 34
    for n, d, h in ((".text", "271.684 byte", 90), (".rodata", "265.524 byte", 90), (".data, valori iniziali", "7.112 byte", 50)):
        f.rett(30, y, 240, h, "us", n, d)
        y += h
    f.rett(30, y, 240, 60, "vu", "libera", tcls="tp")
    f.rett(570, 34, 240, 44, "kr", "stack del kernel", "cresce verso il basso")
    f.rett(570, 78, 240, 60, "vu", "libera e domini utente", tcls="tp")
    f.rett(570, 138, 240, 126, "us", ".bss", "229.880 byte")
    f.rett(570, 264, 240, 50, "us", ".data", "7.112 byte")
    f.via("M274 239H420V289H564", "l")
    f.testo(420, 230, "copia", "tb", "middle")
    f.freccia(440, 200, 564, 200)
    f.testo(432, 205, "zeri", "tb", "end")
    f.testo(30, 344, "eseguiti sul posto: LMA = VMA", "tp")
    f.testo(570, 344, ".data: LMA in Flash, VMA in SRAM", "tp")
    return f


def catena():
    f = Fig(860, 270)
    def fila(y, nome, stadi):
        f.testo(0, y - 12, nome, "tb")
        x = 0
        for i, (a, b, c) in enumerate(stadi):
            f.rett(x, y, 178, 58, c, a, b)
            if i < len(stadi) - 1:
                f.freccia(x + 180, y + 29, x + 222, y + 29)
            x += 226
    fila(30, "PC con Linux", (("Firmware UEFI", "nella Flash di sistema", "hw"), ("Bootloader", "sceglie il kernel", "kr"), ("Kernel", "prepara i sottosistemi", "kr"), ("PID 1", "primo processo", "us")))
    fila(140, "Pico 2 W con MagentaRTOS", (("ROM di avvio", "cerca un'immagine", "hw"), ("Runtime C", ".data, .bss, clock", "kr"), ("Kernel", "OS_Init, OS_Start", "kr"), ("Primo task", "il più urgente", "us")))
    f.testo(0, 236, "Ciano: codice fornito con l'hardware. Magenta: codice privilegiato. Grigio: codice utente.", "tp")
    return f


def primo():
    f = Fig(860, 330)
    f.testo(120, 18, "Stack del kernel (MSP)", "tb", "middle")
    f.rett(20, 34, 200, 60, "kr", "main", "variabili locali")
    f.rett(20, 94, 200, 50, "hw", "frame di main", "salvato, mai riletto")
    f.rett(20, 144, 200, 50, "kr", "PendSV", "in esecuzione")
    f.rett(20, 194, 200, 60, "vu", "libero", tcls="tp")
    f.testo(740, 18, "Stack del primo task (PSP)", "tb", "middle")
    f.rett(640, 34, 200, 60, "kr", "frame hardware", "PC = funzione del task")
    f.rett(640, 94, 200, 50, "kr", "R4–R11, R12, LR", "LR = EXC_RETURN")
    f.rett(640, 144, 200, 110, "vu", "libero", tcls="tp")
    f.rett(320, 40, 220, 44, "hw", "1. main sospesa", tcls="t")
    f.rett(320, 104, 220, 44, "kr", "2. PSP = 0: non salvare", tcls="t")
    f.rett(320, 168, 220, 44, "kr", "3. ripristina il task scelto", tcls="t")
    f.rett(320, 232, 220, 44, "hw", "4. ritorno in Thread mode", tcls="t")
    for y in (86, 150, 214):
        f.freccia(430, y, 430, y + 15)
    f.via("M318 62H270V118H224", "lh")
    f.via("M636 118H590V190H544", "lk")
    f.via("M544 254H610V64H636", "lh")
    f.testo(640, 280, "scritto dal kernel alla creazione", "tp")
    f.testo(320, 306, "Il task parte dalla sua prima istruzione, senza privilegi.", "tp")
    return f
