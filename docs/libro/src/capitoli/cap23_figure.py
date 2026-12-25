from figure import Fig


def apertura():
    """Un albero di espressione che diventa una fila di istruzioni"""
    f = Fig(520, 250)
    nodi = ((180, 40, "kr"), (110, 105, "us"), (250, 105, "kr"), (200, 170, "us"), (300, 170, "us"))
    for a, b in ((0, 1), (0, 2), (2, 3), (2, 4)):
        f.linea(nodi[a][0], nodi[a][1] + 20, nodi[b][0], nodi[b][1], "ap3")
    for x, y, c in nodi:
        f.rett(x - 20, y, 40, 34, c, r=17)
    f.linea(330, 120, 375, 120, "ap1")
    for i, c in enumerate(("us", "us", "us", "kr", "kr")):
        f.rett(395, 35 + i * 36, 90, 28, c)
    return f


def fasi():
    f = Fig(860, 230)
    nomi = (("lessicale", "simboli"), ("sintattica", "albero"), ("semantica", "nomi e tipi"), ("ottimizzazione", "albero o grafo"), ("generazione", "istruzioni"))
    f.testo(10, 45, "testo", "t")
    for i, (a, s) in enumerate(nomi):
        x = 65 + i * 160
        f.rett(x, 14, 138, 56, "us", a, s)
        f.freccia(x - 20 if i else 48, 42, x - 3, 42)
    f.rett(65, 130, 458, 56, "kr", "una sola passata", "legge un simbolo, controlla, emette")
    f.rett(545, 130, 138, 56, "vu", "solo costanti")
    f.rett(705, 130, 138, 56, "hw", "bytecode")
    f.freccia(525, 158, 541, 158)
    f.freccia(685, 158, 701, 158)
    f.testo(10, 215, "mcc", "tb")
    f.testo(65, 215, "nessun albero: ciò che è stato letto è già tradotto", "tp")
    return f


def memoria():
    f = Fig(860, 250)
    f.testo(120, 24, "sorgente, 4 KB", "tb", "middle")
    f.testo(400, 24, "codice, 4 KB", "tb", "middle")
    f.testo(690, 24, "esecuzione, 4 KB", "tb", "middle")
    f.rett(20, 40, 200, 170, "us", "testo del programma", "i nomi restano qui")
    f.rett(300, 40, 200, 110, "kr", "768 istruzioni", "3072 byte")
    f.rett(300, 150, 200, 30, "kr", "costanti e stringhe", tcls="t")
    f.rett(300, 180, 200, 30, "vu", "libero", tcls="t")
    f.rett(580, 40, 220, 60, "kr", "globali, righe, output")
    f.rett(580, 100, 110, 85, "us", "tabelle", "compilazione")
    f.rett(690, 100, 110, 85, "hw", "stack", "esecuzione")
    f.rett(580, 185, 220, 25, "vu", "libero", tcls="t")
    f.testo(690, 234, "gli stessi 2048 byte, prima e dopo", "tp", "middle")
    return f
