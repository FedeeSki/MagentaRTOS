from figure import Fig


def apertura():
    """Due flussi che si alternano sulla stessa CPU"""
    f = Fig(520, 250)
    for y in (62, 188):
        f.linea(0, y, 520, y, "ap1")
    x = 0
    for i, w in enumerate((92, 70, 118, 84, 96)):
        y = 62 if i % 2 == 0 else 188
        f.via(f"M{x} {y}h{w}", "ap2", False)
        x += w
        if i < 4:
            f.via(f"M{x} {y}C{x+14} {y} {x} {250-y} {x+14} {250-y}", "ap3", False)
            x += 14
    return f


def illusione():
    f = Fig(860, 330)
    f.testo(0, 18, "Ciò che ogni task percepisce", "tb")
    for i, n in enumerate("ABC"):
        y = 34 + i * 36
        f.testo(0, y + 18, f"Task {n}")
        f.rett(70, y, 780, 26, "us", "esecuzione continua, registri e stack propri", tcls="tp")
    f.testo(0, 178, "Ciò che accade sulla CPU", "tb")
    seq = [("A", 110), ("B", 74), ("A", 92), ("C", 150), ("B", 96), ("A", 154)]
    x = 70
    for i, (n, w) in enumerate(seq):
        f.rett(x, 200 + "ABC".index(n) * 30, w, 26, "us", n)
        x += w
        if i < len(seq) - 1:
            f.rett(x, 196, 14, 96, "kr")
            x += 14
    for i, n in enumerate("ABC"):
        f.testo(0, 218 + i * 30, f"Task {n}")
    f.freccia(70, 306, 850, 306)
    f.testo(850, 324, "tempo", "tp", "end")
    f.testo(70, 324, "Magenta: il kernel salva un contesto e ne ripristina un altro", "tp")
    return f


def modi():
    f = Fig(860, 300)
    f.testo(130, 16, "Thread mode", "tb", "middle")
    f.testo(700, 16, "Handler mode", "tb", "middle")
    f.rett(0, 30, 260, 110, "us")
    f.righe(16, 56, ["Non privilegiato"], "tb")
    f.righe(16, 80, ["Task utente", "Stack: PSP", "CONTROL.nPRIV = 1"])
    f.rett(0, 170, 260, 110, "kr")
    f.righe(16, 196, ["Privilegiato"], "tb")
    f.righe(16, 220, ["Avvio (MSP), Idle e driver (PSP)", "CONTROL.nPRIV = 0"])
    f.rett(560, 30, 280, 250, "kr")
    f.righe(576, 56, ["Sempre privilegiato"], "tb")
    f.righe(576, 82, ["Gestori di SVC, SysTick, PendSV,", "interruzioni e guasti", "", "Stack: sempre MSP", "IPSR = numero dell'eccezione"])
    f.freccia(260, 66, 556, 66, "lh")
    f.testo(408, 56, "SVC, interruzione, guasto", "t", "middle")
    f.freccia(560, 108, 264, 108, "lh")
    f.testo(408, 128, "BX LR con EXC_RETURN", "t", "middle")
    f.freccia(260, 206, 556, 206, "lh")
    f.freccia(560, 244, 264, 244, "lh")
    f.testo(408, 196, "stesse regole", "tp", "middle")
    return f


def frame():
    f = Fig(860, 470)
    y0, h = 40, 24
    f.testo(210, 18, "Frame di base: 8 parole, 32 byte", "tb", "middle")
    f.testo(630, 18, "Frame esteso: 26 parole, 104 byte", "tb", "middle")
    base = ["xPSR", "PC di ritorno", "LR", "R12", "R3", "R2", "R1", "R0"]
    # base
    f.rett(110, y0, 200, 24, "us", "dati del task", tcls="tp")
    for i, r in enumerate(base):
        y = y0 + 24 + i * h
        f.rett(110, y, 200, h, "hw", r, tcls="tm")
        f.testo(100, y + 16, f"+{28 - i*4}", "tm", "end")
    yb = y0 + 24 + 8 * h
    f.freccia(360, yb, 314, yb)
    f.testo(366, yb + 5, "PSP dopo", "t")
    f.freccia(360, y0 + 24, 314, y0 + 24)
    f.testo(366, y0 + 29, "PSP prima", "t")
    # esteso
    f.rett(530, y0, 200, 24, "us", "dati del task", tcls="tp")
    for i, (r, o) in enumerate((("riservata", 100), ("FPSCR", 96), ("S15", 92), ("…", None), ("S0", 32))):
        y = y0 + 24 + i * h
        f.rett(530, y, 200, h, "vu", r, tcls="tm")
        if o is not None:
            f.testo(520, y + 16, f"+{o}", "tm", "end")
    for i, r in enumerate(base):
        y = y0 + 24 + (5 + i) * h
        f.rett(530, y, 200, h, "hw", r, tcls="tm")
        f.testo(520, y + 16, f"+{28 - i*4}", "tm", "end")
    ye = y0 + 24 + 13 * h
    f.graffa(738, y0 + 26, y0 + 22 + 5 * h, ["spazio riservato,", "scritto solo se", "serve (lazy)"])
    f.graffa(738, y0 + 26 + 5 * h, ye - 2, ["scritto", "subito"])
    f.freccia(780, ye + 14, 700, ye + 4)
    f.testo(784, ye + 20, "PSP dopo")
    f.freccia(40, 300, 40, 60)
    f.testo(20, 326, "indirizzi", "tp")
    f.testo(20, 342, "crescenti", "tp")
    f.testo(110, 400, "Ordine fisso, stabilito dall'architettura.", "t")
    f.testo(110, 420, "PC e xPSR salvati permettono di riprendere", "t")
    f.testo(110, 440, "da qualunque istruzione.", "t")
    return f


def excret():
    f = Fig(860, 250)
    campi = [("31…24", "0xFF", "prefisso", 130), ("23…7", "1…1", "riservati", 120), ("6", "S", "", 76), ("5", "DCRS", "", 76), ("4", "FType", "", 90),
             ("3", "Mode", "", 90), ("2", "SPSEL", "", 90), ("1", "0", "", 60), ("0", "ES", "", 76)]
    x = 20
    pos = {}
    for b, n, s, w in campi:
        att = n in ("FType", "Mode", "SPSEL")
        f.testo(x + w / 2, 18, b, "tp", "middle")
        f.rett(x, 28, w, 42, "hw" if att else "us", n, s or None)
        pos[n] = x + w / 2
        x += w
    for n, y, r in (("FType", 116, "0 = frame esteso con FPU, 1 = frame di base"),
                    ("Mode", 150, "0 = Handler mode, 1 = Thread mode"),
                    ("SPSEL", 184, "0 = il frame è su MSP, 1 = il frame è su PSP")):
        f.via(f"M{pos[n]} 72V{y-4}H{pos['FType']-70}", "l", False)
        f.testo(pos["FType"] - 76, y, f"{n}: {r}", "t", "end")
    f.testo(20, 232, "0xFFFFFFFD = Thread, PSP, senza FPU", "tm")
    f.testo(450, 232, "0xFFFFFFED = Thread, PSP, con FPU", "tm")
    return f


def priorita():
    f = Fig(860, 316)
    righe = [("0x80", "IRQ hardware (USB, valore predefinito dell'SDK)", "hw"), ("0xA0", "SVCall e IRQ che usano il kernel", "kr"),
             ("0xC0", "SysTick", "kr"), ("0xE0", "PendSV", "kr"), ("—", "Codice dei task (Thread mode)", "us")]
    f.testo(0, 20, "Più urgente", "tp")
    for i, (p, n, c) in enumerate(righe):
        y = 32 + i * 50 + (14 if i > 0 else 0)
        f.testo(0, y + 25, p, "tm")
        f.rett(60, y, 430, 38, c, n, tcls="t")
    f.linea(0, 81, 850, 81, "lt")
    f.testo(850, 74, "BASEPRI = 0xA0", "tm", "end")
    f.graffa(510, 34, 68, ["interrompe anche le", "sezioni critiche del kernel"])
    f.graffa(510, 98, 232, ["sospeso finché il kernel", "è in sezione critica"])
    f.testo(0, 306, "Meno urgente", "tp")
    return f


def annidamento():
    f = Fig(860, 330)
    liv = {"IRQ": 40, "SysTick": 90, "PendSV": 140, "Task A": 200, "Task B": 250}
    for n, y in liv.items():
        f.testo(0, y + 20, n, "tb" if "Task" in n else "t")
        f.linea(84, y + 30, 850, y + 30, "lg")

    def b(n, x1, x2, c, t=None):
        f.rett(x1, liv[n], x2 - x1, 28, c, t, tcls="tp")
    b("Task A", 90, 200, "us", "esegue")
    b("SysTick", 212, 262, "kr")
    b("IRQ", 262, 372, "hw", "gestore")
    b("SysTick", 372, 452, "kr", "conclude")
    b("PendSV", 464, 590, "kr", "cambio")
    b("Task B", 602, 850, "us", "esegue")
    for x in (206, 596):
        f.linea(x, 34, x, 284, "lt")
    f.testo(206, 26, "salvataggio", "tp", "middle")
    f.testo(596, 26, "ripristino", "tp", "middle")
    f.freccia(424, 118, 470, 138, "lk")
    f.testo(612, 150, "tail-chaining: nessun ripristino", "tp")
    f.testo(612, 166, "e risalvataggio intermedio", "tp")
    f.testo(214, 166, "PENDSVSET = 1", "tm")
    f.freccia(236, 152, 236, 122, "lk")
    f.freccia(84, 306, 850, 306)
    f.testo(850, 324, "tempo", "tp", "end")
    return f


def modelli():
    f = Fig(860, 350)
    f.testo(0, 18, "Modello a processi (Unix, Linux)", "tb")
    f.testo(450, 18, "Modello a interruzioni (MagentaRTOS)", "tb")
    for i, n in enumerate("ABC"):
        x = i * 128
        f.rett(x, 40, 110, 80, "us", f"Stack utente {n}", tcls="tp")
        f.rett(x, 170, 110, 80, "kr", f"Stack kernel {n}", tcls="tp")
        f.freccia(x + 55, 122, x + 55, 166, "lh")
    f.via("M55 254V276H183V258", "lk")
    f.testo(119, 294, "il cambio scambia gli stack kernel", "tp", "start")
    for i, n in enumerate("ABC"):
        x = 450 + i * 136
        f.rett(x, 40, 118, 80, "us", f"Stack {n}", "+ contesto salvato")
        f.via(f"M{x+59} 122V146", "lh", False)
    f.via("M509 146H781", "lh", False)
    f.freccia(645, 146, 645, 166, "lh")
    f.rett(450, 170, 390, 80, "kr", "Un solo stack del kernel (MSP)", "vuoto al momento del cambio")
    f.via("M509 38V28H645V37", "lk")
    f.testo(0, 330, "Un thread può sospendersi dentro il kernel.", "t")
    f.testo(450, 330, "Una system call termina prima del cambio.", "t")
    return f


def pila():
    f = Fig(860, 400)
    x, w = 250, 230
    f.rett(x, 30, w, 70, "us", "dati del task")
    f.rett(x, 100, w, 74, "hw", "frame hardware", "32 oppure 104 byte")
    f.rett(x, 174, w, 56, "kr", "S16–S31", "64 byte, solo con FPU")
    f.rett(x, 230, w, 46, "kr", "R4–R11, R12, LR", "40 byte")
    f.rett(x, 276, w, 40, "vu", "libero", tcls="tp")
    f.rett(x, 316, w, 58, "us", "riserva di 104 byte")
    f.testo(x - 14, 35, "stack_base + dimensione", "tm", "end")
    f.freccia(x - 100, 174, x - 6, 174)
    f.testo(x - 106, 179, "PSP visto da PendSV", "t", "end")
    f.freccia(x - 100, 276, x - 6, 276)
    f.testo(x - 106, 281, "TCB.stackPtr", "tm", "end")
    f.freccia(x - 100, 316, x - 6, 316, "lk")
    f.testo(x - 106, 321, "PSPLIM", "tm", "end")
    f.testo(x - 14, 379, "stack_base", "tm", "end")
    f.graffa(x + w + 8, 102, 172, ["scritto dall'hardware", "controllato da PSPLIM"])
    f.graffa(x + w + 8, 176, 274, ["scritto dal kernel tramite R0", "non controllato da PSPLIM"])
    f.graffa(x + w + 8, 318, 372, ["anche se SP arriva a PSPLIM,", "il salvataggio resta nello stack"])
    return f


def misure():
    f = Fig(860, 290)
    dati = [("Ingresso in un'interruzione", 18, 0, "hw"), ("System call minima", 116, 0, "kr"), ("PendSV: cambio di contesto", 265, 70, "kr"),
            ("OS_Yield: SVC + PendSV", 351, 70, "kr")]
    k = 1.12
    for i, (n, c, fpu, cls) in enumerate(dati):
        y = 20 + i * 54
        f.testo(0, y + 21, n)
        f.rett(220, y, c * k, 32, cls)
        x = 220 + c * k
        if fpu:
            f.rett(x, y, fpu * k, 32, "vu", "FPU", tcls="tp")
            x += fpu * k
        f.testo(x + 10, y + 21, f"{c}" + (f" ({c + fpu} con FPU)" if fpu else ""), "tb")
    for c in range(0, 401, 100):
        f.linea(220 + c * k, 236, 220 + c * k, 242)
        f.testo(220 + c * k, 260, f"{c}", "tp", "middle")
    f.linea(220, 236, 220 + 400 * k, 236)
    f.testo(220 + 200 * k, 282, "cicli a 150 MHz (150 cicli = 1 µs)", "tp", "middle")
    return f
