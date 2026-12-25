from figure import Fig


def apertura():
    """Chiavi e serrature"""
    f = Fig(520, 250)
    for i in range(4):
        for j in range(3):
            x, y = 130 + i * 80, 50 + j * 65
            f.rett(x, y, 56, 46, "kr" if (i + j) % 3 == 0 else "vu")
    f.linea(20, 73, 100, 73, "ap1")
    f.linea(20, 138, 100, 138, "ap2")
    f.linea(20, 203, 100, 203, "ap3")
    return f


def matrice():
    f = Fig(860, 270)
    x0, y0, w, h = 160, 50, 170, 44
    col = ("semaforo S", "coda Q", "piedino 14", "riavvio")
    rig = ("task A", "task B", "amministratore")
    celle = (("segnala", "invia", "", ""), ("attende", "riceve", "scrive", ""), ("", "distrugge", "", "esegue"))
    for i, c in enumerate(col):
        f.testo(x0 + i * w + w / 2, y0 - 12, c, "tb", "middle")
    for j, r in enumerate(rig):
        f.testo(x0 - 14, y0 + j * h + 28, r, "tb", "end")
        for i, v in enumerate(celle[j]):
            f.rett(x0 + i * w, y0 + j * h, w, h, "us" if v else "vu", v or None)
    f.rett(x0 + w - 4, y0 - 4, w + 8, 3 * h + 8, "lk")
    f.rett(x0 - 4, y0 + h - 4, 4 * w + 8, h + 8, "lh")
    f.testo(x0 + w + w / 2, y0 + 3 * h + 30, "colonna: ACL di Q", "tp", "middle")
    f.testo(x0 + 4 * w, y0 + 3 * h + 56, "riga: capability di B", "tp", "end")
    return f
