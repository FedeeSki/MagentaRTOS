from figure import Fig


def apertura():
    """Regioni recintate"""
    f = Fig(520, 250)
    f.linea(10, 210, 510, 210, "ap3")
    for x, w, h, c in ((30, 130, 150, "ap1"), (200, 90, 100, "ap2"), (330, 160, 170, "ap1")):
        f.linea(x, 210, x, 210 - h, c)
        f.linea(x, 210 - h, x + w, 210 - h, c)
        f.linea(x + w, 210 - h, x + w, 210, c)
    return f


def regioni():
    f = Fig(860, 300)
    f.testo(20, 20, "flash", "tb")
    f.rett(20, 34, 560, 52, "kr", "codice e costanti", "regione 0: lettura ed esecuzione")
    f.rett(580, 34, 260, 52, "vu", "segreti del kernel", "non coperti")
    f.testo(20, 130, "SRAM", "tb")
    x = 20
    for w, c, n, s in ((150, "vu", "dati del kernel", "non coperti"), (130, "us", "pila di A", "regione 1: RW"),
                       (130, "vu", "pila di B", "non coperta"), (130, "us", "dati di A", "regione 2: RW"),
                       (140, "hw", "condiviso A e B", "regione 3: RW"), (140, "vu", "dati di B", "non coperti")):
        f.rett(x, 144, w, 56, c, n, s)
        x += w
    f.testo(20, 244, "periferiche", "tb")
    f.rett(20, 252, 200, 44, "us", "UART1", "regione 4")
    f.rett(220, 252, 620, 44, "vu", "tutte le altre", "non coperte")
    return f
