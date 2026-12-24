from figure import Fig


def apertura():
    """Scadenze regolari, un lavoro che le precede"""
    f = Fig(520, 250)
    for i in range(5):
        x = 10 + i * 120
        f.via(f"M{x} 30V220", "ap3", False)
        if i < 4:
            f.linea(x + 8 + i * 9, 125, x + 78 + i * 9, 125, "ap2")
    f.linea(10, 220, 510, 220, "ap1")
    return f


def confronto():
    f = Fig(860, 300)
    u, x0 = 48, 130
    righe = (("Priorità fisse", "11222112221122"), ("EDF", "11222211222211"))
    for r, (n, s) in enumerate(righe):
        y = 30 + r * 120
        f.testo(0, y + 26, n, "tb")
        i = 0
        while i < len(s):
            j = i
            while j < len(s) and s[j] == s[i]:
                j += 1
            f.rett(x0 + i * u, y, (j - i) * u, 42, "hw" if s[i] == "1" else "us", "motore" if s[i] == "1" else "sensore")
            i = j
        f.linea(x0 + 7 * u, y - 16, x0 + 7 * u, y, "lk")
        f.linea(x0 + 7 * u, y + 42, x0 + 7 * u, y + 56, "lk")
        f.testo(x0 + 7 * u + 6, y - 6, "scadenza del sensore: " + ("manca 1 ms" if r == 0 else "già concluso"), "tp")
        for t in (0, 5, 10):
            f.freccia(x0 + t * u, y + 66, x0 + t * u, y + 46, "lh")
    for t in (0, 2, 5, 6, 7, 8, 10, 12, 14):
        f.testo(x0 + t * u, 244, str(t), "tp", "middle")
    f.testo(x0, 276, "Frecce: attivazioni del motore, ogni 5 ms. Il sensore si attiva a 0 e a 7.", "tp")
    return f
