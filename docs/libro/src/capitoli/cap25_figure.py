from figure import Fig


def apertura():
    """Una rete a strati che si stringe verso la decisione"""
    f = Fig(520, 250)
    strati = ((60, 6), (180, 5), (300, 3), (420, 2))
    punti = [[(x, 125 + (i - (n - 1) / 2) * 36) for i in range(n)] for x, n in strati]
    for a, b in zip(punti, punti[1:]):
        for x1, y1 in a:
            for x2, y2 in b:
                f.linea(x1, y1, x2, y2, "l")
    for k, colonna in enumerate(punti):
        for i, (x, y) in enumerate(colonna):
            f.rett(x - 11, y - 11, 22, 22, "kr" if (k == 3 and i == 0) else "us", r=11)
    f.linea(450, 107, 495, 107, "ap1")
    return f


def arena():
    f = Fig(860, 270)
    x0, y0, passo, k = 150, 220, 130, 0.19
    for nome, byte, a, b, base, cls in (("ingresso", 128, 0, 0, 480, "us"), ("conv 1", 480, 0, 1, 0, "kr"),
                                        ("conv 2", 448, 1, 2, 480, "hw"), ("media", 16, 2, 3, 0, "us"),
                                        ("uscita", 4, 3, 3, 16, "us")):
        h = max(byte * k, 9)
        y = y0 - base * k - h
        if base and base * k < 9:
            y = y0 - 9 - h          # disegno schematico: non sovrapporre i due tensori minuscoli
        f.rett(x0 + a * passo, y, (b - a + 1) * passo - 6, h, cls, f"{nome}, {byte}" if byte > 100 else "")
    f.linea(x0, y0, x0 + 4 * passo, y0, "l")
    for i in range(4):
        f.testo(x0 + i * passo + passo / 2, y0 + 20, f"passo {i}", "tp", "middle")
    f.testo(x0 + 2 * passo + 4, y0 - 26, "media, 16", "tp")
    f.testo(x0 + 3 * passo + 4, y0 - 26, "uscita, 4", "tp")
    y = y0 - 928 * k
    f.linea(x0, y, x0 + 4 * passo, y, "lk")
    f.testo(x0 + 4 * passo + 12, y + 5, "928 byte", "tp", "start")
    f.testo(x0 - 14, y0 - 4, "indirizzo 0", "tp", "end")
    return f


def catena():
    f = Fig(860, 220)
    f.rett(20, 80, 130, 60, "us", "sensore")
    f.rett(230, 40, 150, 50, "hw", "buffer A", "si riempie")
    f.rett(230, 130, 150, 50, "us", "buffer B", "viene letto")
    f.rett(480, 80, 160, 60, "kr", "inferenza", "priorità bassa")
    f.rett(720, 80, 120, 60, "us", "decisione")
    f.freccia(152, 100, 228, 68)
    f.freccia(382, 155, 478, 120)
    f.freccia(642, 110, 718, 110)
    f.testo(305, 205, "a finestra completa i ruoli si scambiano", "tp", "middle")
    return f
