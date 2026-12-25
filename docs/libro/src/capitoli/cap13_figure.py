from figure import Fig


def apertura():
    """Un passaggio in un muro"""
    f = Fig(520, 250)
    f.linea(260, 10, 260, 95, "ap1")
    f.linea(260, 155, 260, 240, "ap1")
    for x in (40, 110, 180, 330, 400, 470):
        f.linea(x, 125, x + 36, 125, "ap2")
    f.linea(10, 60, 180, 60, "ap3")
    f.linea(340, 190, 510, 190, "ap3")
    return f


def famiglie():
    f = Fig(860, 250)
    for x0, tit in ((0, "Messaggi"), (450, "Memoria condivisa")):
        f.testo(x0, 18, tit, "tb")
        f.rett(x0, 34, 150, 66, "us", "processo A")
        f.rett(x0 + 240, 34, 150, 66, "us", "processo B")
        f.rett(x0, 178, 390, 52, "kr", "kernel")
    f.freccia(75, 104, 75, 172, "lk")
    f.testo(84, 142, "copia", "tp")
    f.freccia(315, 172, 315, 104, "lk")
    f.testo(306, 142, "copia", "tp", "end")
    f.rett(545, 116, 200, 40, "vu", "regione comune")
    f.freccia(510, 104, 560, 114)
    f.freccia(730, 114, 780, 104)
    f.freccia(645, 174, 645, 160, "lt")
    f.testo(655, 172, "solo all'inizio", "tp")
    return f


def anello():
    f = Fig(860, 190)
    x0, w = 110, 80
    for i in range(8):
        pieno = i in (6, 7, 0, 1, 2)
        f.rett(x0 + i * w, 70, w, 50, "kr" if pieno else "vu", "dato" if pieno else None)
        f.testo(x0 + i * w + w / 2, 140, str(i), "tp", "middle")
    for i, n, s in ((6, "letti = 6", "prossimo da leggere"), (3, "scritti = 11", "prossimo da scrivere: 11 mod 8 = 3")):
        x = x0 + i * w + w / 2
        f.testo(x, 24, n, "tb", "middle")
        f.testo(x, 42, s, "tp", "middle")
        f.freccia(x, 48, x, 66)
    f.testo(x0, 170, "posti", "tp")
    return f
