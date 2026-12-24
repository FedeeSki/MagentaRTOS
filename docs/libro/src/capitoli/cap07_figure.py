from figure import Fig


def apertura():
    """Un diagramma di Gantt"""
    f = Fig(520, 250)
    for y, tratti in ((40, ((10, 90), (330, 500))), (105, ((90, 170), (240, 290))), (170, ((170, 240),)), (235, ((290, 330),))):
        f.linea(10, y, 510, y, "ap1")
        for a, b in tratti:
            f.linea(a, y, b, y, "ap2")
    return f


def gantt():
    f = Fig(860, 300)
    u, x0 = 45, 110
    cls = {"1": "us", "2": "kr", "3": "hw", "4": "vu"}
    righe = (("FIFO", "1111111222234444"), ("SJF", "1111111322224444"), ("SRTF", "1122322444411111"), ("Round Robin", "1122113224411441"))
    for r, (n, s) in enumerate(righe):
        y = 14 + r * 60
        f.testo(0, y + 25, n, "tb")
        i = 0
        while i < len(s):
            j = i
            while j < len(s) and s[j] == s[i]:
                j += 1
            f.rett(x0 + i * u, y, (j - i) * u, 40, cls[s[i]], "P" + s[i])
            i = j
    for t in range(0, 17, 2):
        f.linea(x0 + t * u, 240, x0 + t * u, 248)
        f.testo(x0 + t * u, 266, str(t), "tp", "middle")
    f.linea(x0, 240, x0 + 16 * u, 240)
    f.testo(x0, 292, "Arrivi: P1 a 0, P2 a 2, P3 a 4, P4 a 5", "tp")
    return f


def coda():
    f = Fig(860, 300)
    f.testo(0, 18, "Mappa: bit 20, 10, 4 e 0", "tb")
    pr = [(31, 0), (30, 0), ("…", None), (20, 1), ("…", None), (10, 1), ("…", None), (4, 1), ("…", None), (0, 1)]
    for i, (p, b) in enumerate(pr):
        x = i * 60
        f.testo(x + 30, 44, str(p), "tp", "middle")
        f.rett(x, 52, 60, 38, "vu" if b is None else ("kr" if b else "us"), "" if b is None else str(b))
    f.testo(630, 68, "CLZ = 11", "tb")
    f.testo(630, 86, "31 − 11 = 20", "t")
    for x, col, n in ((180, ("H",), 20), (300, ("A", "B", "C"), 10), (420, ("Console",), 4), (540, ("Idle",), 0)):
        f.freccia(x + 30, 92, x + 30, 116)
        for k, t in enumerate(col):
            f.rett(x - 20, 120 + k * 56, 100, 34, "us", t)
            if k:
                f.freccia(x + 30, 120 + k * 56 - 21, x + 30, 120 + k * 56 - 3)
    f.via("M278 249H262V137H276", "lt")
    f.testo(250, 197, "lista circolare", "tp", "end")
    f.testo(630, 141, "una coda per priorità", "tp")
    return f


def turno():
    f = Fig(860, 230)
    x0, w = 60, 380
    for y, n in ((42, "H"), (92, "A"), (142, "B")):
        f.testo(20, y + 18, n, "tb")
        f.linea(x0, y + 28, x0 + 2 * w + 20, y + 28, "lg")
    for k in (0, 1):
        x = x0 + k * w
        f.rett(x, 142, 38, 28, "kr")
        f.rett(x + 38, 42, 38, 28, "hw")
        f.rett(x + 76, 92, w - 76, 28, "us", "A conserva la CPU fino al tick", tcls="tp")
        f.linea(x, 30, x, 186, "lt")
        f.testo(x + 4, 22, "tick: ruota, tocca a B", "tp")
        f.testo(x + 82, 60, "H finisce: B è in fondo, tocca ad A", "tp")
        f.testo(x + 44, 160, "B interrotto dopo 100 µs", "tp")
    f.linea(x0 + 2 * w, 30, x0 + 2 * w, 186, "lt")
    for k in range(3):
        f.testo(x0 + k * w, 206, f"{k} ms", "tp", "middle")
    return f
