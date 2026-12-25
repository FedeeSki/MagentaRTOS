from figure import Fig


def apertura():
    """Due estremi, una conversazione firmata, un estraneo fuori"""
    f = Fig(520, 250)
    f.rett(40, 60, 90, 130, "us")
    f.rett(390, 60, 90, 130, "kr")
    for y in (85, 115, 145):
        f.linea(130, y, 390, y, "ap1")
    f.linea(130, 170, 390, 170, "ap3")
    f.rett(235, 205, 50, 34, "vu")
    f.linea(260, 205, 260, 176, "ap2")
    return f


def messaggi():
    f = Fig(860, 400)
    f.rett(40, 10, 160, 34, "us", "client")
    f.rett(660, 10, 160, 34, "kr", "server")
    f.linea(120, 44, 120, 385, "l")
    f.linea(740, 44, 740, 385, "l")
    riga = [(74, 0, "versione, elenco di algoritmi"), (104, 1, "versione, elenco di algoritmi"), (134, 0, "A"),
            (164, 1, "chiave pubblica, B, firma di H, NEWKEYS"), (194, 0, "NEWKEYS")]
    cif = [(244, 0, "utente, chiave pubblica, firma sulla sessione"), (274, 1, "accesso concesso"),
           (304, 0, "apri un canale, avvia la shell"), (334, 1, "conferma"), (364, 0, "dati, nei due versi")]
    f.rett(130, 212, 600, 166, "hw")
    for y, d, s in riga + cif:
        x1, x2 = (126, 734) if d == 0 else (734, 126)
        f.freccia(x1, y, x2, y, "l" if y < 200 else "lh")
        f.testo(430, y - 6, s, "t", "middle")
    f.testo(850, 134, "in chiaro", "tp", "end")
    f.testo(850, 300, "cifrato", "tp", "end")
    return f


def confine():
    f = Fig(860, 230)
    f.rett(20, 70, 120, 70, "us", "rete", "ostile")
    f.rett(210, 20, 370, 180, "kr")
    f.testo(395, 44, "privilegiato", "tp", "middle")
    f.rett(230, 60, 160, 90, "kr", "server SSH", "parser, chiavi")
    f.rett(440, 60, 120, 90, "kr", "console 1", "due buffer")
    f.rett(660, 60, 180, 90, "us", "shell SSH", "task utente, priorità 3")
    f.freccia(142, 105, 226, 105, "lk")
    f.freccia(392, 105, 436, 105)
    f.freccia(562, 105, 656, 105)
    f.testo(184, 92, "cifrato", "tp", "middle")
    f.testo(415, 92, "testo", "tp", "middle")
    f.testo(620, 92, "syscall", "tp", "middle")
    f.testo(395, 182, "un difetto qui compromette il kernel", "tp", "middle")
    f.testo(750, 182, "qui restano i poteri del task", "tp", "middle")
    return f
