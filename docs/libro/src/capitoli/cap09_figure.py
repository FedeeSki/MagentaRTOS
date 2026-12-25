from figure import Fig


def apertura():
    """Tacche regolari e un segnale che scivola"""
    f = Fig(520, 250)
    for i in range(11):
        x = 10 + i * 49
        f.via(f"M{x} 40V100", "ap3", False)
        d = 10 + i * 53
        if d < 515:
            f.via(f"M{d} 150V210", "ap2", False)
    f.linea(10, 125, 510, 125, "ap1")
    return f


def attesa():
    f = Fig(860, 230)
    x0, u = 60, 240
    for k in range(4):
        x = x0 + k * u
        f.linea(x, 34, x, 166 if k == 1 else 190, "lt")
        f.testo(x, 24, f"tick {k}", "tp", "middle")
    a, b = x0 + 0.1 * u, x0 + 0.9 * u
    f.rett(a, 56, 2 * u - 0.1 * u, 40, "kr", "OS_Delay(2) = 1,9 tick")
    f.rett(b, 128, 2 * u - 0.9 * u, 40, "kr", "OS_Delay(2) = 1,1 tick")
    f.testo(a, 114, "chiamata dopo 0,1 tick", "tp")
    f.testo(b, 186, "chiamata dopo 0,9 tick", "tp")
    f.testo(x0 + 2 * u + 10, 80, "risveglio al tick 2", "tp")
    f.testo(x0 + 2 * u + 10, 152, "risveglio al tick 2", "tp")
    return f
