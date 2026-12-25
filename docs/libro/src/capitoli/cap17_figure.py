from figure import Fig


def apertura():
    """Un blocco caduto, gli altri in piedi"""
    f = Fig(520, 250)
    for x in (30, 130, 330, 430):
        f.rett(x, 80, 60, 130, "vu")
    f.linea(215, 205, 305, 120, "ap1")
    f.linea(245, 220, 320, 150, "ap2")
    f.linea(10, 212, 510, 212, "ap3")
    return f


def strade():
    f = Fig(860, 330)
    f.rett(300, 10, 260, 46, "us", "eccezione di guasto")
    f.rett(300, 92, 260, 58, "kr", "contenibile?", "tutte le condizioni")
    f.freccia(430, 58, 430, 88)
    f.rett(20, 190, 330, 52, "us", "ripulisci il task", "mutex, oggetti, file, dati")
    f.rett(510, 190, 330, 52, "vu", "arma il watchdog", "pila di emergenza")
    f.via("M298 121H185V186", "lk")
    f.via("M562 121H675V186", "l")
    f.testo(240, 112, "sì", "tp", "middle")
    f.testo(620, 112, "no, o non si sa", "tp", "middle")
    f.rett(20, 270, 155, 50, "hw", "riparte", "dopo un'attesa")
    f.rett(195, 270, 155, 50, "vu", "quarantena")
    f.freccia(98, 244, 98, 266)
    f.freccia(272, 244, 272, 266)
    f.rett(510, 270, 330, 50, "kr", "riavvio", "record in SRAM non inizializzata")
    f.freccia(675, 244, 675, 266)
    return f
