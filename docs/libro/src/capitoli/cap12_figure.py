from figure import Fig


def apertura():
    """Tre livelli: quello di mezzo tiene fermo il primo"""
    f = Fig(520, 250)
    for y in (60, 130, 200):
        f.linea(10, y, 510, y, "ap1")
    f.linea(10, 200, 110, 200, "ap2")
    f.linea(110, 130, 390, 130, "ap2")
    f.linea(390, 200, 450, 200, "ap2")
    f.linea(450, 60, 510, 60, "ap2")
    f.linea(80, 60, 80, 200, "ap3")
    return f


def inversione():
    f = Fig(860, 380)
    x0, u = 60, 68
    cls = {"c": "us", "k": "kr", "h": "hw"}

    def pannello(y0, titolo, righe):
        f.testo(0, y0, titolo, "tb")
        for r, (nome, tratti) in enumerate(righe):
            y = y0 + 14 + r * 40
            f.testo(20, y + 21, nome, "tb")
            f.linea(x0, y + 32, x0 + 11 * u, y + 32, "lg")
            for a, b, c, t in tratti:
                f.rett(x0 + a * u, y, (b - a) * u, 32, cls[c], t)

    pannello(16, "Senza protocollo", (("H", ((10, 11, "h", "lock"),)), ("M", ((1, 7, "c", "lavoro estraneo"),)),
                                      ("L", ((0, 1, "k", "lock"), (7, 10, "k", "resto della sezione")))))
    pannello(186, "Con ereditarietà", (("H", ((4, 5, "h", "lock"),)), ("M", ((5, 11, "c", "lavoro estraneo"),)),
                                       ("L", ((0, 1, "k", "lock"), (1, 4, "k", "alla priorità di H")))))
    f.linea(x0 + u, 24, x0 + u, 356, "lt")
    f.testo(x0 + u, 374, "H chiede il lock", "tp", "middle")
    return f


def attese():
    f = Fig(860, 260)
    for x, y, t, s in ((180, 40, "T1", "possiede A"), (440, 40, "T2", "possiede B"), (310, 180, "T3", "possiede C"), (640, 40, "T4", "")):
        f.rett(x, y, 120, 46, "us", t, s or "nulla")
    f.freccia(302, 63, 436, 63, "lk")
    f.testo(370, 54, "attende B", "tp", "middle")
    f.freccia(480, 90, 414, 176, "lk")
    f.testo(462, 140, "attende C", "tp")
    f.freccia(326, 176, 260, 90, "lk")
    f.testo(278, 140, "attende A", "tp", "end")
    f.freccia(636, 63, 564, 63)
    f.testo(600, 54, "attende B", "tp", "middle")
    f.testo(640, 110, "bloccato, ma fuori dal ciclo", "tp")
    return f
