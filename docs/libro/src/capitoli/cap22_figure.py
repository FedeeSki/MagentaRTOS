from figure import Fig


def apertura():
    """Un prompt e una pipeline"""
    f = Fig(520, 250)
    f.rett(40, 30, 440, 190, "us")
    f.linea(40, 62, 480, 62, "ap3")
    f.linea(66, 92, 82, 104, "ap2")
    f.linea(82, 104, 66, 116, "ap2")
    f.linea(100, 116, 128, 116, "ap2")
    for i, c in enumerate(("kr", "hw", "kr")):
        f.rett(70 + i * 140, 146, 90, 44, c)
        if i < 2:
            f.linea(160 + i * 140, 168, 210 + i * 140, 168, "ap1")
    return f


def pty():
    f = Fig(860, 240)
    f.testo(200, 24, "computer locale", "tb", "middle")
    f.testo(640, 24, "computer remoto", "tb", "middle")
    f.linea(405, 14, 405, 226, "l")
    f.rett(20, 60, 160, 60, "us", "terminale", "tasti e schermo")
    f.rett(230, 60, 150, 60, "us", "client ssh", "modalità raw")
    f.rett(430, 60, 110, 60, "us", "sshd")
    f.rett(580, 60, 130, 60, "kr", "disciplina", "eco, righe, segnali")
    f.rett(750, 60, 100, 60, "us", "shell")
    for x1, x2 in ((182, 228), (382, 428), (542, 578), (712, 748)):
        f.freccia(x1, 80, x2, 80)
        f.freccia(x2, 102, x1, 102)
    f.via("M560 140V152H730V140", "l", False)
    f.testo(645, 172, "pseudo-terminale, nel kernel", "tp", "middle")
    return f


def avvio():
    f = Fig(860, 300)
    f.rett(20, 40, 170, 60, "us", "shell", "priorità 3")
    f.rett(330, 20, 220, 200, "kr")
    f.testo(440, 44, "kernel", "tb", "middle")
    f.rett(350, 60, 180, 56, "kr", "stato del lavoro", "numero, modo, arresto")
    f.rett(350, 140, 180, 56, "kr", "console", "canale di chi ha avviato")
    f.rett(680, 40, 170, 60, "us", "Task_UserApp", "priorità 2")
    f.rett(20, 200, 170, 50, "hw", "terminale")
    f.freccia(192, 62, 346, 74, "lk")
    f.testo(262, 52, "avvia, ferma, tasti", "tp", "middle")
    f.freccia(346, 100, 192, 88)
    f.testo(262, 116, "esito", "tp", "middle")
    f.freccia(676, 72, 534, 80)
    f.testo(606, 60, "prendi il lavoro", "tp", "middle")
    f.freccia(700, 102, 534, 168, "lk")
    f.testo(650, 152, "output", "tp")
    f.freccia(346, 172, 194, 218, "lh")
    f.freccia(194, 236, 346, 190, "lh")
    f.freccia(346, 150, 150, 104, "lh")
    f.testo(185, 154, "tasti", "tp")
    f.testo(440, 256, "Il programma non sa su quale console scrive.", "tp", "middle")
    return f
