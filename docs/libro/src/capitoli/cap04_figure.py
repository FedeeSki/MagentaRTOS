from figure import Fig


def apertura():
    """Tre flussi che si alternano sulla stessa linea del tempo"""
    f = Fig(520, 250)
    tratti = ((10, 90, 0), (90, 190, 1), (190, 240, 2), (240, 340, 0), (340, 400, 1), (400, 500, 2))
    for y in (50, 125, 200):
        f.linea(10, y, 500, y, "ap1")
    prec = None
    for a, b, r in tratti:
        y = (50, 125, 200)[r]
        if prec is not None:
            f.linea(a, prec, a, y, "ap3")
        f.linea(a, y, b, y, "ap2")
        prec = y
    return f


def modelli():
    f = Fig(860, 300)
    def flusso(x, y, n):
        f.rett(x, y, 74, 50, "kr", n, "stack")
    f.testo(130, 18, "Due processi", "tb", "middle")
    for i, x in enumerate((0, 136)):
        f.rett(x, 34, 124, 200, "us")
        flusso(x + 25, 48, "thread")
        f.righe(x + 62, 130, ("codice", "dati e heap", "file aperti"), "tp", "middle", 20)
        f.testo(x + 62, 222, "indirizzi propri", "tp", "middle")
    f.testo(430, 18, "Un processo, due thread", "tb", "middle")
    f.rett(310, 34, 240, 200, "us")
    flusso(336, 48, "thread")
    flusso(450, 48, "thread")
    f.righe(430, 130, ("codice", "dati e heap", "file aperti"), "tp", "middle", 20)
    f.testo(430, 222, "tutto condiviso", "tp", "middle")
    f.testo(730, 18, "Due task di MagentaRTOS", "tb", "middle")
    for x in (600, 736):
        f.rett(x, 34, 124, 120, "us")
        flusso(x + 25, 48, "task")
        f.testo(x + 62, 130, "dati propri", "tp", "middle")
    f.rett(600, 168, 260, 66, "us", "codice in Flash", "stessi indirizzi per tutti")
    f.testo(130, 262, "protetti dalla MMU", "t", "middle")
    f.testo(430, 262, "nessuna protezione interna", "t", "middle")
    f.testo(730, 262, "protetti dalla MPU", "t", "middle")
    return f


def stati():
    f = Fig(860, 380)
    f.rett(180, 150, 150, 56, "kr", "READY", "in coda")
    f.rett(520, 150, 150, 56, "kr", "RUNNING", "in coda")
    f.rett(350, 20, 150, 56, "us", "SLEEPING", "attende un istante")
    f.rett(350, 290, 150, 56, "us", "BLOCKED", "attende un evento")
    f.rett(740, 150, 120, 56, "vu", "TERMINATED", tcls="tb")
    f.freccia(90, 178, 176, 178)
    f.testo(84, 182, "creazione", "t", "end")
    f.freccia(332, 166, 516, 166)
    f.testo(425, 158, "scelto dallo scheduler", "tp", "middle")
    f.freccia(518, 192, 334, 192)
    f.testo(425, 211, "prelazione, OS_Yield", "tp", "middle")
    f.via("M595 148V48H504")
    f.testo(585, 100, "OS_Delay", "tp", "end")
    f.via("M346 48H255V146")
    f.testo(245, 100, "ritardo scaduto", "tp", "end")
    f.via("M595 208V318H504")
    f.testo(606, 262, "risorsa non disponibile", "tp")
    f.via("M346 318H255V210")
    f.testo(245, 262, "evento o tempo scaduto", "tp", "end")
    f.freccia(672, 178, 736, 178)
    f.testo(704, 168, "fine", "tp", "middle")
    f.via("M650 148V6H425V16", "lt")
    f.testo(660, 100, "guasto con riavvio", "tp")
    return f
