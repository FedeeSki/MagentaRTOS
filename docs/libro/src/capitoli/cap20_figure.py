from figure import Fig


def apertura():
    """Segmenti in viaggio, uno manca"""
    f = Fig(520, 250)
    f.linea(60, 30, 60, 225, "ap3")
    f.linea(460, 30, 460, 225, "ap3")
    for i in range(5):
        y = 45 + i * 34
        if i == 2:
            f.linea(60, y, 240, y + 14, "ap2")
            f.rett(246, y + 4, 26, 22, "vu")
        else:
            f.linea(60, y, 460, y + 30, "ap1")
    return f


def incapsula():
    f = Fig(860, 230)
    f.rett(330, 20, 380, 40, "us", "dati dell'applicazione", "fino a 1460")
    f.rett(230, 74, 100, 40, "kr", "TCP", "20")
    f.rett(330, 74, 380, 40, "us")
    f.rett(130, 128, 100, 40, "kr", "IP", "20")
    f.rett(230, 128, 100, 40, "kr")
    f.rett(330, 128, 380, 40, "us")
    f.rett(30, 182, 100, 40, "hw", "Ethernet", "14")
    f.rett(130, 182, 100, 40, "kr")
    f.rett(230, 182, 100, 40, "kr")
    f.rett(330, 182, 380, 40, "us")
    f.rett(710, 182, 70, 40, "hw", "CRC", "4")
    return f


def finestra():
    f = Fig(860, 190)
    zone = ((30, 200, "us", "riscontrati"), (230, 200, "kr", "inviati, in viaggio"), (430, 160, "hw", "inviabili subito"), (590, 240, "vu", "non ancora"))
    for x, w, c, s in zone:
        f.rett(x, 70, w, 50, c, s, tcls="t")
    f.via("M230 58V44H590V58", "l", False)
    f.testo(410, 34, "finestra W", "tb", "middle")
    f.freccia(230, 160, 230, 126)
    f.testo(230, 178, "primo non riscontrato", "tp", "middle")
    f.freccia(430, 160, 430, 126)
    f.testo(430, 178, "prossimo da inviare", "tp", "middle")
    return f


def percorso():
    f = Fig(860, 270)
    b = ((10, 130, "hw", "chip radio", "memoria limitata"), (185, 150, "kr", "Task_Cyw43", "priorità 14"),
         (400, 150, "kr", "tcpip_thread", "priorità 12"), (640, 200, "kr", "Task_NetSsh", "priorità 6"))
    for x, w, c, a, s in b:
        f.rett(x, 70, w, 60, c, a, s)
    for x1, x2, s in ((142, 181, "DMA"), (337, 396, "puntatore"), (552, 636, "puntatore")):
        f.freccia(x1, 100, x2, 100, "lk")
        f.testo((x1 + x2) / 2 - 2, 60, s, "tp", "middle")
    f.testo(260, 40, "copia nel pbuf", "tp", "middle")
    f.testo(740, 40, "copia con recv", "tp", "middle")
    for x, s in ((75, ["chip pieno"]), (260, ["pool di 24", "esaurito"]), (366, ["8 messaggi", "esauriti"]), (475, ["somma errata,", "porta chiusa"]), (620, ["coda del socket", "piena (UDP)"])):
        f.freccia(x, 136, x, 186, "l")
        f.righe(x, 206, s, "tp", "middle")
    f.testo(850, 256, "in basso: dove si scarta", "tp", "end")
    return f
