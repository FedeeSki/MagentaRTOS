#!/usr/bin/env python3
"""Capitolo 24: quanti guasti introdotti apposta nel kernel vengono scoperti dai test sul PC.

Dalla radice:  python3 docs/libro/src/misure/cap24_mutazioni.py
Ogni mutante cambia un solo operatore in una copia di un sorgente; il repository non viene toccato.
Un mutante il cui file oggetto e' identico all'originale viene scartato. Le ragioni sono due, contate
a parte: la riga e' esclusa dal preprocessore sul PC, oppure il compilatore produce lo stesso codice.
Poi le stesse prove girano con gcov, per sapere se le righe dei sopravvissuti vengono eseguite.
Con -v elenca i sopravvissuti (con * quelli su righe mai eseguite).
"""
import os
import re
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

RADICE = Path(__file__).resolve().parents[4]
SRC = RADICE / "Magenta/rtos/src"
BERSAGLI = ["os_fifo.c", "os_sync.c", "os_kernel.c"]
COMUNI = ["os_kernel", "os_fault_core", "os_sync", "os_fifo", "os_time", "os_syscall", "os_fmt", "os_mpu"]
PROVE = ["test_kernel_host", "test_ipc_host", "test_l3_adversarial_host"]
CAMBI = {"==": "!=", "!=": "==", "<=": "<", ">=": ">", "<": "<=", ">": ">=", "&&": "||", "||": "&&"}
OPERATORE = re.compile(r"(?<= )(==|!=|<=|>=|&&|\|\||<|>)(?= |$)")
CFLAGS = ["-O1", "-w", "-fsanitize=address,undefined", "-fno-sanitize-recover=all", "-DMAGENTA_HOST_TEST",
          f"-I{RADICE}/Magenta/rtos/inc", f"-I{RADICE}/Magenta/rtos/port", f"-I{SRC}"]


def mutanti(nome):
    """(file, riga, colonna, nuovo operatore) per ogni operatore fuori da commenti e direttive"""
    testo = (SRC / nome).read_text()
    # commenti e stringhe diventano spazi, conservando righe e colonne
    pulito = re.sub(r'/\*.*?\*/|//[^\n]*|"(?:\\.|[^"\\\n])*"',
                    lambda m: re.sub(r"[^\n]", " ", m.group(0)), testo, flags=re.S)
    for i, riga in enumerate(pulito.split("\n")):
        if riga.lstrip().startswith("#"):
            continue
        for m in OPERATORE.finditer(riga):
            yield nome, i, m.start(), CAMBI[m.group(1)]


def compila(dove, sorgente):
    """Il nome relativo rende identici gli oggetti di sorgenti equivalenti compilati in cartelle diverse"""
    sorgente = Path(sorgente)
    ogg = dove / (sorgente.stem + ".o")
    subprocess.run(["gcc", *CFLAGS, "-c", sorgente.name, "-o", str(ogg)], cwd=sorgente.parent, check=True,
                   capture_output=True)
    return ogg


def esegui(dove, oggetti, prove_ogg):
    """None se tutte le prove passano, altrimenti il nome della prima che fallisce"""
    for prova, ogg in prove_ogg.items():
        exe = dove / prova
        subprocess.run(["gcc", "-fsanitize=address,undefined", str(ogg), *map(str, oggetti), "-o", str(exe)],
                       check=True, capture_output=True)
        try:
            r = subprocess.run([str(exe)], capture_output=True, timeout=20)
        except subprocess.TimeoutExpired:
            return prova
        if r.returncode != 0:
            return prova
    return None


def righe_eseguite(dove):
    """{file: righe eseguite almeno una volta dall'insieme delle prove}"""
    dove.mkdir()
    opzioni = ["-O0", "--coverage", *CFLAGS[1:]]
    oggetti = []
    for n in COMUNI:
        oggetti.append(dove / f"{n}.o")
        subprocess.run(["gcc", *opzioni, "-c", str(SRC / f"{n}.c"), "-o", str(oggetti[-1])], check=True,
                       capture_output=True)
    for p in PROVE:
        subprocess.run(["gcc", *opzioni, str(RADICE / f"Magenta/tests/host/{p}.c"), *map(str, oggetti),
                        "-o", str(dove / p)], cwd=dove, check=True, capture_output=True)
        subprocess.run([str(dove / p)], check=True, capture_output=True)
    esito = {}
    for nome in BERSAGLI:
        testo = subprocess.run(["gcov", "--stdout", str(dove / nome.replace(".c", ".o"))], cwd=dove, check=True,
                               capture_output=True, text=True).stdout
        esito[nome] = {int(m.group(2)) for m in re.finditer(r"^ *([0-9]+)\*?: *([0-9]+):", testo, re.M)}
    return esito


def main():
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        base = {n: compila(tmp, SRC / f"{n}.c") for n in COMUNI}
        prove = {p: compila(tmp, RADICE / f"Magenta/tests/host/{p}.c") for p in PROVE}
        if esegui(tmp, base.values(), prove):
            sys.exit("le prove falliscono già senza mutazioni")

        def prova_mutante(k_m):
            k, (nome, i, col, nuovo) = k_m
            dove = tmp / f"m{k}"
            dove.mkdir()
            righe = (SRC / nome).read_text().split("\n")
            vecchio = OPERATORE.match(righe[i], col).group(1)
            righe[i] = righe[i][:col] + nuovo + righe[i][col + len(vecchio):]
            (dove / nome).write_text("\n".join(righe))
            try:
                ogg = compila(dove, dove / nome)
            except subprocess.CalledProcessError:
                return nome, i + 1, vecchio, nuovo, "non compila"
            if ogg.read_bytes() == base[Path(nome).stem].read_bytes():
                # se compila anche con un simbolo senza senso, il preprocessore scarta la riga
                righe[i] = righe[i][:col] + "@" + righe[i][col + len(nuovo):]
                (dove / nome).write_text("\n".join(righe))
                try:
                    compila(dove, dove / nome)
                except subprocess.CalledProcessError:
                    return nome, i + 1, vecchio, nuovo, "identico"
                return nome, i + 1, vecchio, nuovo, "escluso sul PC"
            oggetti = [ogg if n == Path(nome).stem else o for n, o in base.items()]
            return nome, i + 1, vecchio, nuovo, esegui(dove, oggetti, prove) or "sopravvive"

        tutti = [m for nome in BERSAGLI for m in mutanti(nome)]
        with ThreadPoolExecutor(max_workers=max(1, (os.cpu_count() or 4) - 4)) as es:
            esiti = list(es.map(prova_mutante, enumerate(tutti)))

        eseguite = righe_eseguite(tmp / "gcov")

    if "-v" in sys.argv:
        for nome, riga, v, n, esito in esiti:
            if esito == "sopravvive":
                print(f"  {nome}:{riga}  {v} -> {n}{'' if riga in eseguite[nome] else '  *'}")
    scartati = ("non compila", "identico", "escluso sul PC")
    for stato in scartati:
        print(f"scartati, {stato}: {sum(e[4] == stato for e in esiti)}")
    print(f"{'file':14}{'mutanti':>9}{'scoperti':>10}{'sopravvivono':>14}{'mai eseguiti':>14}{'punteggio':>11}")
    for nome in BERSAGLI + ["totale"]:
        mie = [e for e in esiti if nome in ("totale", e[0]) and e[4] not in scartati]
        vivi = sum(e[4] == "sopravvive" for e in mie)
        fuori = sum(e[4] == "sopravvive" and e[1] not in eseguite[e[0]] for e in mie)
        print(f"{nome:14}{len(mie):9}{len(mie) - vivi:10}{vivi:14}{fuori:14}{100 * (len(mie) - vivi) / len(mie):10.1f}%")


main()
