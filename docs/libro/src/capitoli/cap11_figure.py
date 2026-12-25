from figure import Fig


def apertura():
    """Un'asta che si alza al passaggio di un segnale"""
    f = Fig(520, 250)
    f.linea(60, 40, 60, 220, "ap1")
    f.linea(60, 90, 300, 90, "ap2")
    f.linea(60, 90, 268, 210, "ap3")
    for x in (350, 410, 470):
        f.linea(x, 40, x, 220, "ap1")
    return f


def perduto():
    f = Fig(860, 300)
    f.testo(200, 18, "Consumatore", "tb", "middle")
    f.testo(640, 18, "Produttore", "tb", "middle")
    f.linea(200, 28, 200, 220, "lg")
    f.linea(640, 28, 640, 260, "lg")
    for x, y, t, c in ((80, 36, "legge quanti = 0", "us"), (520, 92, "quanti = 1", "us"), (520, 140, "nessuno è sospeso:", "hw"), (80, 220, "si sospende", "kr")):
        f.rett(x, y, 240, 40, c, t if y != 140 else None)
    f.testo(640, 157, "nessuno è sospeso:", "tb", "middle")
    f.testo(640, 173, "non risveglia nessuno", "tp", "middle")
    f.via("M330 56C420 56 420 112 512 112", "lt")
    f.testo(352, 50, "prelazione", "tp")
    f.via("M512 160C420 160 420 240 328 240", "lt")
    f.testo(80, 282, "il dato c'è, ma nessuno invierà più l'avviso", "tp")
    return f
