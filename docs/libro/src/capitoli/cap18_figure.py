from figure import Fig


def apertura():
    """Arrivi irregolari, uscita regolare"""
    f = Fig(520, 250)
    for x in (30, 44, 52, 110, 118, 124, 132, 176):
        f.linea(x, 95, x, 155, "ap1")
    f.rett(210, 85, 120, 80, "kr")
    for x in range(235, 320, 24):
        f.linea(x, 85, x, 165, "lk")
    for x in range(365, 500, 28):
        f.linea(x, 95, x, 155, "ap2")
    f.linea(10, 200, 510, 200, "ap3")
    return f


def meta():
    f = Fig(860, 290)
    for y, s in ((58, "pacchetti"), (118, "interruzione"), (178, "task del driver"), (238, "altri task")):
        f.testo(130, y + 5, s, "tb", "end")
        f.linea(145, y + 18, 840, y + 18)
    for x, n in ((210, "1"), (330, "2"), (640, "3")):
        f.freccia(x, 28, x, 70, "lh")
        f.testo(x + 9, 44, n, "tb")
    for x in (212, 642):
        f.rett(x, 104, 26, 32, "hw")
    f.rett(240, 164, 110, 32, "kr", "elabora 1")
    f.rett(350, 164, 110, 32, "kr", "elabora 2")
    f.rett(670, 164, 110, 32, "kr", "elabora 3")
    f.rett(148, 224, 62, 32, "us")
    f.rett(462, 224, 178, 32, "us")
    f.rett(782, 224, 56, 32, "us")
    f.via("M242 120H458", "lh", False)
    f.testo(350, 112, "mascherata", "tp", "middle")
    f.via("M672 120H778", "lh", False)
    f.testo(840, 280, "tempo →", "tp", "end")
    return f


def carico():
    f = Fig(860, 340)
    x0, y0, kx, ky = 90, 290, 700 / 35000, 220 / 12000
    X = lambda v: round(x0 + v * kx, 1)
    Y = lambda v: round(y0 - v * ky, 1)
    f.linea(x0, y0, 800, y0)
    f.linea(x0, y0, x0, 50)
    for v in range(0, 35001, 5000):
        f.testo(X(v), y0 + 20, f"{v // 1000}", "tp", "middle")
    for v in (0, 5000, 10000):
        f.testo(x0 - 10, Y(v) + 4, f"{v // 1000}", "tp", "end")
        if v:
            f.linea(x0 - 4, Y(v), x0, Y(v))
    f.via(f"M{X(0)} {Y(0)}L{X(10000)} {Y(10000)}H{X(35000)}", "lk", False)
    f.via(f"M{X(0)} {Y(0)}L{X(10000)} {Y(10000)}L{X(33333)} {Y(0)}H{X(35000)}", "lh", False)
    f.testo(X(26000), Y(10000) - 12, "B: interruzione mascherata, il task interroga", "tb", "middle")
    f.testo(X(24600), Y(4300), "A: un'interruzione per pacchetto", "tb")
    f.testo(x0, 34, "elaborati al secondo (migliaia)", "tp")
    f.testo(800, y0 + 40, "arrivati al secondo (migliaia)", "tp", "end")
    return f


def descrittori():
    f = Fig(860, 230)
    chi = ("hw", "hw", "kr", "kr", "kr", "hw", "hw", "hw")
    for i, c in enumerate(chi):
        x = 50 + i * 95
        f.rett(x, 80, 88, 60, c, f"buffer {i}", "scheda" if c == "hw" else "driver")
    f.freccia(284, 38, 284, 76, "lk")
    f.testo(284, 28, "prossimo da elaborare", "t", "middle")
    f.freccia(569, 38, 569, 76, "lh")
    f.testo(569, 28, "prossimo da riempire", "t", "middle")
    f.via("M806 146V180H94V146", "l")
    f.testo(450, 204, "dopo l'ultimo si torna al primo", "tp", "middle")
    return f


def radio():
    f = Fig(860, 270)
    f.rett(20, 90, 130, 60, "hw", "chip radio", "piedino attivo")
    f.rett(205, 90, 160, 60, "hw", "gestore", "maschera, segnala")
    f.rett(430, 90, 180, 60, "kr", "Task_Cyw43", "priorità 14")
    f.rett(690, 90, 150, 60, "kr", "pila di rete", "tcpip")
    f.freccia(152, 120, 201, 120, "lh")
    f.freccia(367, 120, 426, 120, "lk")
    f.testo(397, 108, "evento", "tp", "middle")
    f.freccia(612, 120, 686, 120, "lk")
    f.testo(649, 108, "coda", "tp", "middle")
    f.via("M490 152V205H70V154", "lh")
    f.testo(280, 224, "preleva con il DMA, poi riabilita la richiesta", "tp", "middle")
    f.via("M398 40V78", "l", False)
    f.via("M398 162V196", "l", False)
    f.testo(388, 52, "interruzione", "tb", "end")
    f.testo(410, 52, "task", "tb")
    return f
