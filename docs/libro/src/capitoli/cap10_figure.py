from figure import Fig


def apertura():
    """Due fili che si intrecciano e un tratto in cui ne passa uno solo"""
    f = Fig(520, 250)
    f.via("M10 70C90 70 90 180 170 180S250 70 330 70H510", "ap1", False)
    f.via("M10 180C90 180 90 70 170 70S250 180 330 180H370", "ap2", False)
    f.linea(370, 40, 370, 210, "ap3")
    f.linea(470, 40, 470, 210, "ap3")
    return f


def intreccio():
    f = Fig(860, 330)
    for x0, tit, passi, fine in (
            (0, "In sequenza", (("A", "legge 5"), ("A", "somma: 6"), ("A", "scrive 6"), ("B", "legge 6"), ("B", "somma: 7"), ("B", "scrive 7")), "memoria: 7"),
            (450, "Intrecciati", (("A", "legge 5"), ("B", "legge 5"), ("A", "somma: 6"), ("B", "somma: 6"), ("A", "scrive 6"), ("B", "scrive 6")), "memoria: 6, un incremento perduto")):
        f.testo(x0, 18, tit, "tb")
        f.testo(x0 + 95, 44, "flusso A", "tp", "middle")
        f.testo(x0 + 285, 44, "flusso B", "tp", "middle")
        for i, (c, t) in enumerate(passi):
            f.rett(x0 + (0 if c == "A" else 190), 54 + i * 40, 190, 34, "kr" if c == "A" else "hw", t)
        f.testo(x0, 318, fine, "tb")
    return f


def maschera():
    f = Fig(860, 250)
    f.rett(230, 30, 330, 170, "vu")
    f.testo(395, 20, "BASEPRI = 0xA0", "tm", "middle")
    for y, n, p in ((48, "USB", "0x80"), (103, "tick", "0xC0"), (158, "task", "")):
        f.testo(0, y + 14, n, "tb")
        f.testo(0, y + 30, p, "tm")
        f.linea(70, y + 34, 850, y + 34, "lg")
    f.rett(80, 158, 150, 32, "us", "codice normale")
    f.rett(230, 158, 100, 32, "kr", "critica")
    f.rett(330, 48, 80, 32, "hw", "servita")
    f.rett(410, 158, 150, 32, "kr", "critica")
    f.rett(560, 103, 100, 32, "hw", "servito")
    f.rett(660, 158, 180, 32, "us", "codice normale")
    f.freccia(330, 230, 330, 194, "lh")
    f.testo(330, 246, "arriva USB", "tp", "middle")
    f.freccia(470, 230, 470, 194, "lh")
    f.testo(470, 246, "arriva il tick: attende", "tp", "middle")
    return f
