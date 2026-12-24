from figure import Fig


def apertura():
    """Un muro con un solo varco"""
    f = Fig(520, 250)
    f.via("M260 10V95", "ap2", False)
    f.via("M260 155V240", "ap2", False)
    f.via("M20 125H500", "ap3", False)
    for y in (45, 205):
        f.via(f"M20 {y}H235", "ap1", False)
    return f


def percorso():
    f = Fig(860, 400)
    f.testo(170, 18, "Task, non privilegiato", "tb", "middle")
    f.testo(660, 18, "Kernel, privilegiato", "tb", "middle")
    f.linea(415, 28, 415, 390, "lt")
    f.rett(30, 40, 280, 50, "us", "OS_SemWait(h, 100)", "R0 = h, R1 = 100")
    f.rett(30, 116, 280, 44, "us", "svc #15", tcls="tb")
    f.freccia(170, 92, 170, 112)
    f.rett(520, 116, 280, 44, "hw", "salva 8 registri, cambia modo", tcls="t")
    f.freccia(312, 138, 516, 138, "lh")
    f.rett(520, 184, 280, 44, "kr", "controlla il frame, legge 15", tcls="t")
    f.rett(520, 252, 280, 44, "kr", "controlla ed esegue", tcls="t")
    f.rett(520, 320, 280, 44, "kr", "frame.R0 = esito", tcls="t")
    for y in (162, 230, 298):
        f.freccia(660, y, 660, y + 18)
    f.rett(30, 320, 280, 44, "us", "riprende con R0 = esito", tcls="t")
    f.freccia(516, 342, 314, 342, "lh")
    f.testo(405, 128, "eccezione", "tp", "end")
    f.testo(425, 332, "ritorno", "tp")
    return f
