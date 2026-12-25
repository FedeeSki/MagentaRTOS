from figure import Fig


def apertura():
    """Molti mutanti uccisi, qualcuno che passa"""
    f = Fig(520, 250)
    vivi = {3, 11, 16, 27, 34}
    for i in range(40):
        x, y = 90 + (i % 10) * 36, 50 + (i // 10) * 42
        f.rett(x, y, 24, 28, "kr" if i in vivi else "us", r=12)
    f.linea(75, 36, 445, 36, "ap1")
    f.linea(75, 228, 445, 228, "ap3")
    return f


def distribuzione():
    f = Fig(860, 260)
    f.linea(60, 200, 820, 200, "l")
    f.testo(820, 248, "tempo (scala logaritmica)", "tp", "end")
    for i, h in enumerate((150, 96, 34, 14, 8, 4, 3, 3, 2)):
        f.rett(80 + i * 40, 200 - h, 32, h, "us")
    for x, h in ((560, 2), (760, 2)):
        f.rett(x, 200 - h, 32, h, "us")
    for x, s, y in ((96, "minimo", 232), (136, "mediana", 248), (240, "99%", 232), (776, "massimo", 232)):
        f.linea(x, 204, x, y - 14, "l")
        f.testo(x, y, s, "t", "middle")
    f.testo(560, 110, "quasi nulla, ma è qui che si manca una scadenza", "tp", "middle")
    f.freccia(600, 120, 760, 190, "lk")
    return f


def livelli():
    f = Fig(860, 250)
    voci = (("suite sul PC", "logica, sanitizer", "us"), ("fuzzer", "ingressi mai pensati", "us"),
            ("eseguibile", "grafo delle chiamate", "kr"), ("sulla scheda", "MPU, tempi, riavvii", "hw"))
    for i, (a, b, c) in enumerate(voci):
        x = 20 + i * 210
        f.rett(x, 40, 190, 90, c, a, b)
        if i:
            f.freccia(x - 20, 85, x - 2, 85)
    f.linea(20, 160, 630, 160, "l")
    f.testo(325, 182, "automatici, a ogni push", "t", "middle")
    f.linea(650, 160, 840, 160, "l")
    f.testo(745, 182, "a mano", "t", "middle")
    f.freccia(20, 222, 836, 222, "lk")
    f.testo(430, 214, "più vicino all'hardware, più lento da eseguire", "tp", "middle")
    return f
