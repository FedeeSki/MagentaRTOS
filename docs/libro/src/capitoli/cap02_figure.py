from figure import Fig


def apertura():
    """Una griglia di banchi di memoria raggiunta da più vie"""
    f = Fig(520, 250)
    for i in range(4):
        y = 40 + i * 57
        f.via(f"M0 {y}H90", "ap2", False)
        for j in range(4):
            yy = 40 + j * 57
            f.linea(110, y, 390, yy, "ap1" if (i + j) % 3 else "ap3")
        f.via(f"M410 {y}H510", "ap2", False)
    return f


def gerarchia():
    f = Fig(860, 330)
    f.testo(0, 18, "PC: dal nanosecondo ai microsecondi", "tb")
    pc = [("Registri", "< 1 ns", 90), ("Cache L1", "~1 ns", 140), ("Cache L2, L3", "~4–40 ns", 215), ("DRAM", "~100 ns", 300), ("SSD", "~50–100 µs", 390)]
    for i, (n, t, w) in enumerate(pc):
        f.rett(0, 34 + i * 52, w, 40, "hw")
        f.testo(w + 12 if i < 2 else 12, 59 + i * 52, f"{n}: {t}" if i < 2 else n, "tb" if i >= 2 else "t")
        if i >= 2:
            f.testo(w - 10, 59 + i * 52, t, "t", "end")
    f.testo(460, 18, "RP2350: valori misurati", "tb")
    rp = [("Registri", "0 cicli in più", 90), ("SRAM, 520 KB", "2 cicli", 170), ("Cache della Flash, 16 KB", "2 cicli", 260), ("Flash, 4 MB", "122 cicli", 390)]
    for i, (n, t, w) in enumerate(rp):
        f.rett(460, 34 + i * 52, w, 40, "hw")
        if i == 0:
            f.testo(460 + w + 12, 59, f"{n}: {t}")
        elif i == 1:
            f.testo(472, 59 + 52, n, "tb")
            f.testo(460 + w + 12, 59 + 52, t)
        else:
            f.testo(472, 59 + i * 52, n, "tb")
            f.testo(460 + w - 10 if i == 3 else 460 + w + 12, 59 + i * 52, t, "t", "end" if i == 3 else "start")
    f.righe(460, 262, ["SRAM e Flash sono affiancate, non sovrapposte:", "la SRAM non è una cache della Flash."], "tp")
    f.testo(0, 318, "Più in basso: più capienza, più tempo", "tp")
    return f


def indirizzo():
    f = Fig(860, 230)
    f.rett(60, 40, 370, 46, "hw", "etichetta", "13 bit")
    f.rett(430, 40, 280, 46, "hw", "insieme", "10 bit")
    f.rett(710, 40, 110, 46, "hw", "scost.", "3 bit")
    for x, t, a in ((64, "25", "start"), (426, "13", "end"), (434, "12", "start"), (706, "3", "end"), (714, "2", "start"), (816, "0", "end")):
        f.testo(x, 30, t, "tm", a)
    f.freccia(245, 90, 245, 140)
    f.testo(245, 160, "confrontata con le etichette", "tp", "middle")
    f.testo(245, 177, "delle due vie", "tp", "middle")
    f.freccia(570, 90, 570, 140)
    f.testo(570, 160, "sceglie uno dei 1024 insiemi", "tp", "middle")
    f.freccia(765, 90, 765, 140)
    f.testo(765, 160, "sceglie il byte", "tp", "middle")
    f.testo(60, 215, "0x10000124 → etichetta 0, insieme 36, scostamento 4", "tm")
    return f


def mappa():
    f = Fig(860, 470)
    f.testo(100, 18, "Spazio di indirizzi", "tb")
    v = [("0xD0000000", "SIO", "GPIO veloci, un ciclo", "hw", 44), ("0x50000000", "Periferiche AHB", "DMA, USB, PIO", "hw", 44),
         ("0x40000000", "Periferiche APB", "timer, UART, reset, clock", "hw", 44), ("0x20000000", "SRAM", "520 KB", "us", 76),
         ("0x10000000", "Flash (XIP)", "4 MB: codice, costanti, file", "us", 60), ("0x00000000", "ROM di avvio", "32 KB", "hw", 44)]
    y = 34
    pos = {}
    for ind, n, d, c, h in v:
        f.rett(100, y, 250, h, c, n, d)
        f.testo(90, y + h - 2, ind, "tm", "end")
        pos[n] = (y, h)
        y += h + 8
    f.rett(100, y, 250, 34, "vu", "Registri del core: 0xE0000000", tcls="tp")
    # SRAM
    f.testo(530, 18, "Uso della SRAM", "tb")
    s = [("Stack del kernel", "2 KB", "kr", 36), ("Non assegnata", "circa 258 KB", "vu", 60), ("Domini utente (MPU)", "28 KB", "us", 44),
         ("Dati del kernel, dei task e della rete", "circa 232 KB", "kr", 96), ("Tabella dei vettori", "272 byte", "hw", 36)]
    y2 = 60
    y0 = y2
    for n, d, c, h in s:
        f.rett(530, y2, 320, h, c, n, d)
        y2 += h
    a, h = pos["SRAM"]
    f.linea(350, a, 530, y0, "lt")
    f.linea(350, a + h, 530, y2, "lt")
    f.testo(530, y0 - 8, "0x20082000", "tm")
    f.testo(530, y2 + 18, "0x20000000", "tm")
    return f


def io():
    f = Fig(860, 330)
    ev = [220, 380, 540, 700]
    f.testo(0, 26, "Dati in arrivo")
    for x in ev:
        f.freccia(x, 10, x, 40, "lh")
    # polling
    f.testo(0, 78, "Polling", "tb")
    f.rett(110, 58, 610, 32, "kr", "interroga di continuo", tcls="tp")
    f.rett(720, 58, 130, 32, "us", "lavoro utile", tcls="tp")
    # interruzioni
    f.testo(0, 148, "Interruzioni", "tb")
    x = 110
    for e in ev:
        f.rett(x, 128, e - x, 32, "us", "lavoro", tcls="tp")
        f.rett(e, 128, 26, 32, "kr")
        x = e + 26
    f.rett(x, 128, 850 - x, 32, "us", "lavoro", tcls="tp")
    # dma
    f.testo(0, 218, "DMA", "tb")
    f.rett(110, 198, 34, 32, "kr")
    f.rett(144, 198, 556, 32, "us", "lavoro utile", tcls="tp")
    f.rett(700, 198, 26, 32, "kr")
    f.rett(726, 198, 124, 32, "us", "lavoro", tcls="tp")
    f.testo(0, 258, "Controller")
    for e in ev:
        f.rett(e - 12, 240, 24, 26, "hw")
    f.testo(110, 290, "prepara il trasferimento", "tp")
    f.testo(713, 290, "blocco completo", "tp", "middle")
    f.freccia(110, 306, 850, 306)
    f.testo(850, 325, "tempo", "tp", "end")
    return f
