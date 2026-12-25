from figure import Fig


def apertura():
    """Blocchi di un sistema buddy"""
    f = Fig(520, 250)
    x = 10
    for i, w in enumerate((250, 125, 62, 62)):
        f.linea(x, 70, x + w - 6, 70, "ap1" if i < 2 else "ap2")
        f.linea(x, 180, x + w - 6, 180, "ap3")
        f.linea(x, 70, x, 180, "ap1")
        x += w
    f.linea(x - 6, 70, x - 6, 180, "ap1")
    return f


def buddy():
    f = Fig(860, 150)
    x = 30
    for kb, stato, nome in ((8, "kr", "8 KB"), (8, "vu", "8 KB"), (16, "vu", "16 KB"), (32, "vu", "32 KB")):
        w = kb * 12.5
        f.rett(x, 40, w, 54, stato, nome, "per 5 KB" if stato == "kr" else "libero")
        x += w
    for kb, s in ((0, "0"), (8, "8 K"), (16, "16 K"), (32, "32 K"), (64, "64 K")):
        f.testo(30 + kb * 12.5, 116, s, "tp", "middle")
    f.testo(30, 24, "offset nell'arena", "tb")
    return f


def traduzione():
    f = Fig(860, 290)
    x = 20
    for nome, bit, w in (("livello 4", "9 bit", 150), ("livello 3", "9 bit", 150), ("livello 2", "9 bit", 150),
                         ("livello 1", "9 bit", 150), ("spiazzamento", "12 bit", 220)):
        f.rett(x, 20, w, 48, "us" if nome != "spiazzamento" else "vu", nome, bit)
        x += w
    for i in range(4):
        x0 = 20 + i * 150
        f.rett(x0 + 20, 140, 110, 66, "kr", "tabella", "512 voci")
        f.freccia(x0 + 75, 70, x0 + 75, 136)
        if i:
            f.freccia(x0 - 20, 173, x0 + 16, 173, "lk")
    f.rett(660, 140, 160, 66, "hw", "frame fisico", "4 KB")
    f.freccia(604, 173, 656, 173, "lk")
    f.freccia(730, 70, 730, 136)
    f.testo(95, 256, "registro di base", "tp", "middle")
    f.freccia(95, 240, 95, 210, "lk")
    f.testo(740, 112, "byte nel frame", "tp")
    return f
