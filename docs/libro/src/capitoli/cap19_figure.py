from figure import Fig


def apertura():
    """Un blocco nuovo accanto al vecchio, un solo puntatore che si sposta"""
    f = Fig(520, 250)
    for i in range(6):
        f.rett(40 + i * 76, 150, 60, 60, "vu" if i in (1, 5) else "us")
    f.rett(268, 150, 60, 60, "kr")
    f.rett(150, 30, 60, 50, "vu")
    f.linea(180, 82, 145, 146, "ap3")
    f.linea(190, 82, 290, 146, "ap1")
    f.linea(10, 214, 510, 214, "ap2")
    return f


def inode():
    f = Fig(860, 340)
    f.rett(20, 30, 190, 40, "kr", "inode")
    voci = (("tipo, dimensione, date", "us"), ("12 puntatori diretti", "us"), ("indiretto", "us"), ("doppio indiretto", "us"), ("triplo indiretto", "us"))
    for i, (s, c) in enumerate(voci):
        f.rett(20, 70 + i * 44, 190, 44, c, s, tcls="t")
    f.rett(620, 40, 90, 40, "hw", "dati")
    f.via("M212 136H240V60H616", "l")
    f.testo(420, 50, "48 KB", "tp", "middle")
    f.rett(330, 118, 110, 40, "vu", "1024 punt.")
    f.via("M212 180H285V138H326", "l")
    f.rett(620, 118, 90, 40, "hw", "dati")
    f.freccia(442, 138, 616, 138)
    f.testo(530, 128, "+ 4 MB", "tp", "middle")
    f.rett(270, 204, 110, 40, "vu", "1024 punt.")
    f.freccia(212, 224, 266, 224)
    f.rett(430, 204, 110, 40, "vu", "1024 punt.")
    f.freccia(382, 224, 426, 224)
    f.rett(620, 204, 90, 40, "hw", "dati")
    f.freccia(542, 224, 616, 224)
    f.testo(580, 214, "+ 4 GB", "tp", "middle")
    f.via("M212 268H300V300H616", "l")
    f.rett(620, 280, 90, 40, "hw", "dati")
    f.testo(450, 290, "tre livelli di blocchi di indirizzi: + 4 TB", "tp", "middle")
    return f


def partizione():
    f = Fig(860, 290)
    seq = ("16", "17", "18", "11", "12", "13", "14", "15")
    for i, s in enumerate(seq):
        x = 20 + i * 58
        f.rett(x, 60, 54, 54, "kr" if s == "18" else "us", s)
        f.testo(x + 27, 132, str(i), "tp", "middle")
    f.testo(247, 30, "anello di 8 superblock", "tb", "middle")
    f.testo(163, 50, "valido", "tp", "middle")
    for i in range(6):
        x = 500 + i * 58
        f.rett(x, 60, 54, 54, "hw" if i in (0, 1, 3) else "vu")
        f.testo(x + 27, 132, ("8", "9", "10", "11", "…", "127")[i], "tp", "middle")
    f.testo(672, 30, "120 settori di dati", "tb", "middle")
    f.via("M163 140V176", "lk")
    f.rett(20, 180, 430, 44, "kr", "64 inode, tabella dei 128 settori, sequenza, CRC", tcls="t")
    f.via("M701 140V176", "lh")
    f.rett(500, 180, 344, 44, "hw", "intestazione 16 B, dati fino a 4080 B", tcls="t")
    f.testo(20, 262, "Il prossimo commit scriverà 19 nello slot 3, sopra il più vecchio.", "tp")
    return f


def riscrittura():
    f = Fig(860, 320)
    for y, t in ((20, "prima del commit"), (175, "dopo il commit")):
        dopo = y > 100
        f.testo(20, y + 22, t, "tb")
        f.rett(190, y, 150, 50, "us" if dopo else "kr", "superblock 7", "superato" if dopo else "valido")
        f.rett(380, y, 150, 50, "kr" if dopo else "vu", "superblock 8" if dopo else "slot successivo", "valido" if dopo else "più vecchio")
        f.rett(190, y + 90, 150, 44, "vu" if dopo else "hw", "settore 8", "libero, intatto" if dopo else "contenuto vecchio")
        f.rett(380, y + 90, 150, 44, "hw", "settore 9", "contenuto nuovo")
        if dopo:
            f.freccia(455, y + 52, 455, y + 86, "lk")
        else:
            f.freccia(265, y + 52, 265, y + 86, "lk")
        f.righe(570, y + 28, ["I dati nuovi sono scritti,", "ma nessuno li indica."] if not dopo else ["Una sola scrittura ha cambiato", "il contenuto del file."], "t")
    return f
