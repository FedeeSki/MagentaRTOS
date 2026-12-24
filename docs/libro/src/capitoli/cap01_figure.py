from figure import Fig


def apertura():
    """Strati sovrapposti: applicazioni, kernel, macchina"""
    f = Fig(520, 250)
    for i in range(5):
        f.via(f"M{20 + i * 100} 50h70", "ap2", False)
        f.via(f"M{55 + i * 100} 62V112", "ap3", False)
    f.via("M20 125H490", "ap2", False)
    for i in range(3):
        f.via(f"M{105 + i * 150} 138V188", "ap3", False)
    f.via("M60 201H450", "ap2", False)
    return f


def strati():
    f = Fig(860, 330)
    for i, n in enumerate(("Shell", "Editor", "Programma A", "Programma B")):
        f.rett(i * 160, 20, 148, 44, "us", n)
    f.rett(0, 78, 628, 40, "us", "Librerie")
    f.linea(0, 146, 640, 146, "lt")
    f.rett(0, 174, 628, 54, "kr", "Kernel", "CPU, memoria, file, rete, dispositivi")
    f.rett(0, 266, 628, 44, "hw", "Processore, memoria, periferiche")
    f.freccia(200, 120, 200, 170, "l")
    f.testo(210, 138, "system call", "tp")
    f.freccia(200, 230, 200, 262, "lk")
    f.testo(210, 251, "istruzioni privilegiate", "tp")
    f.freccia(440, 264, 440, 232, "lh")
    f.testo(450, 251, "interruzioni, guasti", "tp")
    f.graffa(650, 20, 118, ["codice non", "privilegiato"])
    f.graffa(650, 174, 228, ["codice", "privilegiato"])
    f.testo(660, 151, "confine di protezione", "tb")
    return f


def multi():
    f = Fig(860, 330)
    def seq(y, pezzi):
        x = 110
        for w, k in pezzi:
            if k == "c":
                f.rett(x, y, w, 26, "us", "CPU", tcls="tp")
            elif k == "a":
                f.rett(x, y, w, 26, "vu", "attesa", tcls="tp")
            x += w
    f.testo(0, 18, "Un programma alla volta", "tb")
    f.testo(0, 50, "Programma A")
    seq(32, [(60, "c"), (110, "a"), (60, "c"), (110, "a")])
    f.testo(0, 84, "Programma B")
    seq(66, [(340, ""), (60, "c"), (110, "a"), (60, "c"), (110, "a")])
    f.testo(0, 118, "CPU")
    for x in (110, 280, 450, 620):
        f.rett(x, 100, 60, 26, "us")
    f.testo(700, 150, "occupata per 240 unità su 680", "tp", "end")
    f.testo(0, 186, "Multiprogrammazione", "tb")
    f.testo(0, 218, "Programma A")
    seq(200, [(60, "c"), (110, "a"), (60, "c"), (110, "a")])
    f.testo(0, 252, "Programma B")
    seq(234, [(60, ""), (60, "c"), (110, "a"), (60, "c"), (110, "a")])
    f.testo(0, 286, "CPU")
    for x in (110, 170, 280, 340):
        f.rett(x, 268, 60, 26, "us")
    f.testo(520, 286, "occupata per 240 unità su 400", "tp")
    f.freccia(110, 310, 850, 310)
    f.testo(850, 328, "tempo", "tp", "end")
    return f


def strutture():
    f = Fig(860, 330)
    # libreria
    f.testo(125, 18, "Libreria", "tb", "middle")
    f.rett(0, 34, 250, 220, "kr")
    f.rett(16, 50, 218, 52, "vu", "Applicazione")
    f.righe(125, 138, ["scheduler", "driver", "rete e file"], "t", "middle", 26)
    f.testo(125, 236, "tutto nello stesso spazio", "tp", "middle")
    # monolitico
    f.testo(430, 18, "Monolitico", "tb", "middle")
    f.rett(305, 34, 118, 60, "us", "App A")
    f.rett(437, 34, 118, 60, "us", "App B")
    f.rett(305, 134, 250, 120, "kr")
    f.righe(430, 162, ["scheduler, memoria", "file system, rete", "driver"], "t", "middle", 28)
    f.freccia(364, 96, 364, 130)
    f.freccia(496, 96, 496, 130)
    # micro
    f.testo(735, 18, "Microkernel", "tb", "middle")
    for i, n in enumerate(("App", "File", "Driver")):
        f.rett(610 + i * 86, 34, 78, 60, "us", n)
    f.rett(610, 174, 250, 80, "kr", "scheduler, memoria,", "messaggi")
    f.via("M649 96V136H735V98", "l")
    f.via("M752 96V136H821V98", "l")
    f.testo(735, 158, "messaggi attraverso il kernel", "tp", "middle")
    f.rett(0, 276, 860, 40, "hw", "Hardware")
    return f


def utilita():
    f = Fig(860, 240)
    for i, (n, d) in enumerate((("Hard", "M0 0H110V130H210"), ("Firm", "M0 0H110V90H210"), ("Soft", "M0 0H110C140 0 160 80 210 86"))):
        x = 30 + i * 285
        f.testo(x + 105, 18, n, "tb", "middle")
        f.freccia(x, 190, x, 34)
        f.freccia(x, 140, x + 235, 140)
        p = {"Hard": f"M{x} 50H{x+110}V186H{x+215}", "Firm": f"M{x} 50H{x+110}V140H{x+215}",
             "Soft": f"M{x} 50H{x+110}C{x+140} 50 {x+160} 130 {x+215} 134"}[n]
        f.via(p, "lk", False)
        f.linea(x + 110, 44, x + 110, 196, "lt")
        f.testo(x + 110, 214, "D", "tb", "middle")
        f.testo(x + 235, 158, "tempo", "tp", "end")
        f.testo(x + 8, 44, "valore", "tp")
        if n == "Hard":
            f.testo(x + 122, 180, "danno", "tp")
        elif n == "Firm":
            f.testo(x + 122, 132, "nessun valore", "tp")
        else:
            f.testo(x + 158, 84, "degrada", "tp")
    return f


def magenta():
    f = Fig(860, 400)
    f.testo(0, 18, "Task non privilegiati", "tb")
    for i, (a, b) in enumerate((("Shell", "USB e SSH"), ("Editor", "nel task della shell"), ("Programmi C", "macchina virtuale"))):
        f.rett(i * 158, 32, 148, 60, "us", a, b)
    f.testo(500, 18, "Task privilegiati", "tb")
    for i, (a, b) in enumerate((("SSH", "server"), ("Rete", "TCP/IP"), ("Wi-Fi", "driver"))):
        f.rett(500 + i * 122, 32, 112, 60, "kr", a, b)
    f.freccia(230, 96, 230, 148)
    f.testo(240, 126, "SVC: 52 system call", "tp")
    f.freccia(610, 96, 610, 148)
    f.testo(620, 126, "system call e accesso diretto", "tp")
    f.rett(0, 152, 854, 128, "kr")
    f.testo(16, 176, "Kernel (Handler mode, sempre privilegiato)", "tb")
    for i, n in enumerate(("Scheduler", "Comunicazione", "Tempo", "Protezione", "File system", "Console")):
        f.rett(16 + i * 138, 196, 130, 62, "vu", n, tcls="t")
    f.freccia(200, 284, 200, 318, "lk")
    f.freccia(660, 318, 660, 284, "lh")
    f.testo(210, 306, "registri", "tp")
    f.testo(670, 306, "eccezioni", "tp")
    f.rett(0, 322, 854, 56, "hw", "RP2350", "Cortex-M33, MPU, 520 KB di SRAM, Flash, periferiche")
    return f
