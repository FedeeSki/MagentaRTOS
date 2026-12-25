#!/usr/bin/env python3
"""Genera il libro in HTML statico:  python3 docs/libro/src/genera.py

Usa solo la libreria standard. Nei capitoli si scrive HTML con poche aggiunte:
  <h2 id="x">, <h3>                   numerati da soli
  <div class="def|teo|alg|ese|nota" id="x" data-titolo="...">   riquadri numerati
  <figure id="x" data-fig="nome">     schema prodotto dalla funzione `nome` in capitoli/capNN_figure.py
  <figure id="x" data-sim="file">     simulatore interattivo risorse/file.js
  <table id="x"><caption>             tabelle numerate
  {{codice file="..." da="regex" a="regex" prima="N" titolo="..."}}   codice preso dai sorgenti del kernel
  $...$  $$...$$  formule   [@chiave] citazioni   [[id]] rimandi   [[cap:8]] rimando a un capitolo
La generazione si ferma se un rimando, una citazione o un frammento di codice non esiste più.
"""
import importlib.util
import re
import sys
from html import escape, unescape
from pathlib import Path

QUI = Path(__file__).resolve().parent
USCITA, REPO = QUI.parent, QUI.parents[2]
sys.path.insert(0, str(QUI))
sys.dont_write_bytecode = True
from bibliografia import FONTI  # noqa: E402
from formule import mathml  # noqa: E402
from indice import APPENDICI, PARTI, SOTTOTITOLO, TITOLO  # noqa: E402

NOMI = {"def": "Definizione", "teo": "Proposizione", "alg": "Algoritmo", "ese": "Esempio", "nota": "Nota"}
CAPITOLI = [(n, t, p, pt) for p, pt, cc in PARTI for n, t in cc]
ESISTE = {n for n, *_ in CAPITOLI if (QUI / f"capitoli/cap{n:02}.html").exists()}
GITHUB = "https://github.com/FedeeSki/MagentaRTOS/blob/main/"


def errore(msg):
    sys.exit("ERRORE: " + msg)


# --------------------------------------------------------------------------- codice
CHIAVI_C = r"\b(?:static|inline|const|volatile|void|if|else|while|for|do|return|struct|typedef|extern|sizeof|bool|true|false|NULL|switch|case|break|default|continue|uint8_t|uint16_t|uint32_t|uint64_t|int32_t|uintptr_t|size_t|char|int|unsigned|os_\w+_t)\b"
CHIAVI_S = r"^\s*[A-Z][A-Z0-9.]+\b"


def colora(src, asm):
    pezzi = r"(?P<c>/\*.*?\*/|//[^\n]*)|(?P<s>\"(?:\\.|[^\"\\])*\")|(?P<k>%s)|(?P<n>#?\b0x[0-9A-Fa-f]+[UL]*\b|\b\d+[UL]*\b|#\d+)" % (
        CHIAVI_S if asm else CHIAVI_C)
    out, i = [], 0
    for m in re.finditer(pezzi, src, re.S | re.M):
        out.append(escape(src[i:m.start()], False))
        t = escape(m.group(0), False)
        g = m.lastgroup
        if g == "k":
            corpo = t.lstrip()
            t = t[:len(t) - len(corpo)] + f"<b>{corpo}</b>"
        elif g == "c":
            t = "\n".join(f"<i>{r}</i>" for r in t.split("\n"))
        else:
            t = f'<span class="n">{t}</span>'
        out.append(t)
        i = m.end()
    return "".join(out) + escape(src[i:], False)


def codice(m):
    a = dict(re.findall(r'(\w+)="([^"]*)"', m.group(1)))
    righe = (REPO / a["file"]).read_text().split("\n")

    def trova(chiave, da):
        ii = [i for i in range(da, len(righe)) if re.search(unescape(a[chiave]), righe[i])]
        if not ii:
            errore(f'{a["file"]}: "{a[chiave]}" non si trova più')
        return ii
    ini = trova("da", 0)
    if len(ini) != 1:
        errore(f'{a["file"]}: "{a["da"]}" compare {len(ini)} volte')
    ini = ini[0]
    fin = trova("a", ini)[0] if "a" in a else ini
    ini -= int(a.get("prima", 0))  # righe da includere sopra quella trovata
    corpo = righe[ini:fin + 1]
    marg = min((len(r) - len(r.lstrip()) for r in corpo if r.strip()), default=0)
    asm = a["file"].endswith(".s")
    testo = colora("\n".join(r[marg:] for r in corpo), asm)
    if asm:  # le etichette restano a margine
        testo = re.sub(r"(?m)^(\w+:)", r"<b>\1</b>", testo)
    n = f'righe {ini+1}–{fin+1}' if fin > ini else f"riga {ini+1}"
    url = f'{GITHUB}{a["file"]}#L{ini+1}-L{fin+1}'
    return (f'<figure class="codice"><figcaption>{a.get("titolo", "")} '
            f'<a href="{url}">{a["file"].split("/")[-1]}, {n}</a></figcaption>'
            f'<pre tabindex="0"><code>{testo}</code></pre></figure>')


# --------------------------------------------------------------------------- testo
def fuori_dal_codice(html, f):
    """Applica f solo fuori da pre, code, svg e script"""
    parti = re.split(r"(<(pre|code|svg|script)\b.*?</\2>)", html, flags=re.S)
    return "".join(f(x) if i % 3 == 0 else (x if i % 3 == 1 else "") for i, x in enumerate(parti))


def elabora(html, n, figure=None):
    """Restituisce (html, sezioni). n = numero del capitolo, o None nelle appendici."""
    rif, sez = {}, []
    cont = {}
    pre = f"{n}." if n else ""

    def num(tipo):
        cont[tipo] = cont.get(tipo, 0) + 1
        return f"{pre}{cont[tipo]}"

    def registra(ident, testo):
        if ident:
            if ident in rif:
                errore(f"cap. {n}: id ripetuto {ident}")
            rif[ident] = testo

    html = re.sub(r"\{\{codice\s+(.*?)\}\}", codice, html, flags=re.S)

    h = [0, 0]

    def titolo(m):
        liv, attr, t = int(m.group(1)), m.group(2), m.group(3)
        if "data-libero" in attr or n is None:
            i = re.search(r'id="([^"]+)"', attr)
            if liv == 2 and i:
                sez.append((i.group(1), "", t))
            return m.group(0).replace(" data-libero", "")
        if liv == 2:
            h[0] += 1
            h[1] = 0
            v = f"{n}.{h[0]}"
        else:
            h[1] += 1
            v = f"{n}.{h[0]}.{h[1]}"
        i = re.search(r'id="([^"]+)"', attr)
        ident = i.group(1) if i else "s" + v.replace(".", "-")
        registra(ident, f"§ {v}")
        if liv == 2:
            sez.append((ident, v, t))
        return f'<h{liv} id="{ident}"><span class="num">{v}</span> {t}</h{liv}>'
    html = re.sub(r"<h([23])([^>]*)>(.*?)</h\1>", titolo, html, flags=re.S)

    def riquadro(m):
        tipo, attr = m.group(1), m.group(2)
        i = re.search(r'id="([^"]+)"', attr)
        t = re.search(r'data-titolo="([^"]*)"', attr)
        testa = NOMI[tipo]
        if tipo != "nota":
            v = num(tipo)
            testa += " " + v
            registra(i and i.group(1), f"{NOMI[tipo].lower()} {v}")
        ident = f' id="{i.group(1)}"' if i else ""
        return (f'<div class="riq {tipo}"{ident}><p class="testa"><b>{testa}</b>'
                + (f" {t.group(1)}" if t else "") + "</p>")
    html = re.sub(r'<div class="(def|teo|alg|ese|nota)"([^>]*)>', riquadro, html)

    def figura(m):
        ident, tipo, nome, did = m.groups()
        v = num("fig")
        registra(ident, f"figura {v}")
        did = f"<figcaption><b>Figura {v}</b> {did}</figcaption>"
        if tipo == "fig":
            f = getattr(figure, nome, None) or errore(f"schema {nome} mancante")
            corpo = f'<div class="scorri" tabindex="0">{f().svg(re.sub("<[^>]+>|[$]", "", m.group(4)).strip())}</div>'
        else:
            corpo = (f'<div class="sim" id="sim-{nome}"><p>Questo simulatore richiede JavaScript.</p></div>'
                     f'<script src="risorse/{nome}.js" defer></script>')
        return f'<figure id="{ident}">{corpo}{did}</figure>'
    html = re.sub(r'<figure id="([^"]+)" data-(fig|sim)="([^"]+)">(.*?)</figure>', figura, html, flags=re.S)

    def tabella(m):
        v = num("tab")
        registra(m.group(1), f"tabella {v}")
        return (f'<div class="scorri" tabindex="0"><table id="{m.group(1)}"><caption><b>Tabella {v}</b> {m.group(2)}</caption>'
                f'{m.group(3)}</table></div>')
    html = re.sub(r'<table id="([^"]+)">\s*<caption>(.*?)</caption>(.*?)</table>', tabella, html, flags=re.S)

    def testo(s):
        s = re.sub(r"\$\$(.+?)\$\$", lambda m: f'<div class="formula">{mathml(m.group(1), True)}</div>', s, flags=re.S)
        s = re.sub(r"\$([^$]+?)\$", lambda m: mathml(m.group(1)), s)

        def cita(m):
            out = []
            for k in re.findall(r"@([\w-]+)", m.group(0)):
                if k not in FONTI:
                    errore(f"citazione sconosciuta: {k}")
                usate.add(k)
                out.append(f'<a href="bibliografia.html#{k}">{FONTI[k][0]}</a>')
            return '<span class="cita">[' + "; ".join(out) + "]</span>"
        s = re.sub(r"\[@[^\]]+\]", cita, s)

        def rimando(m):
            k = m.group(1)
            if k.startswith("cap:"):
                c = int(k[4:])
                return f'<a href="cap{c:02}.html">capitolo {c}</a>' if c in ESISTE else f"capitolo {c}"
            if k not in rif:
                errore(f"cap. {n}: rimando sconosciuto {k}")
            return f'<a href="#{k}">{rif[k]}</a>'
        return re.sub(r"\[\[([\w:-]+)\]\]", rimando, s)
    return fuori_dal_codice(html, testo), sez


usate = set()


# --------------------------------------------------------------------------- pagine
def menu(corrente, sez):
    out = [f'<a class="casa" href="index.html"{" aria-current=page" if corrente == "index" else ""}>{TITOLO}</a>',
           '<label class="cerca">Cerca nel libro<input id="cerca" type="search" autocomplete="off"></label>'
           '<ul id="esiti" hidden></ul>']
    for p, pt, cc in PARTI:
        out.append(f"<h2>Parte {p}. {pt}</h2><ol>")
        for c, t in cc:
            if c in ESISTE:
                qui = corrente == f"cap{c:02}"
                out.append(f'<li><a href="cap{c:02}.html"{" aria-current=page" if qui else ""}>'
                           f'<span class="num">{c}</span>{t}</a>')
                if qui:
                    out.append("<ol class=sez>" + "".join(f'<li><a href="#{i}">{v} {tt}</a></li>' for i, v, tt in sez) + "</ol>")
                out.append("</li>")
            else:
                out.append(f'<li class="futuro"><span class="num">{c}</span>{t}</li>')
        out.append("</ol>")
    out.append("<h2>Appendici</h2><ol>")
    for i, t in APPENDICI:
        out.append(f'<li><a href="{i}.html"{" aria-current=page" if corrente == i else ""}>{t}</a></li>')
    return "".join(out) + "</ol>"


def pagina(nome, titolo, testata, corpo, sez=(), piede=""):
    html = f"""<!DOCTYPE html>
<html lang="it">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{re.sub('<[^>]+>', '', titolo)}</title>
<link rel="stylesheet" href="risorse/libro.css">
<script>try{{const t=localStorage.getItem('tema');if(t)document.documentElement.dataset.theme=t}}catch(e){{}}</script>
<script src="risorse/ricerca.js" defer></script>
<script src="risorse/libro.js" defer></script>
</head>
<body>
<a class="salta" href="#testo">Vai al testo</a>
<div class="barra"><button id="apri" aria-expanded="false" aria-controls="menu">Indice</button><button id="tema">Tema scuro</button></div>
<nav id="menu" aria-label="Indice del libro">{menu(nome, sez)}</nav>
<main id="testo">
{testata}
<article>
{corpo}
</article>
{piede}
</main>
</body>
</html>
"""
    (USCITA / f"{nome}.html").write_text(html)


def modulo(percorso):
    spec = importlib.util.spec_from_file_location(percorso.stem, percorso)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def voci_ricerca(file, titolo, html):
    """Una voce per sezione: [indirizzo, titolo, testo]"""
    out = []
    for pezzo in re.split(r"(?=<h2 )", html):
        i = re.match(r'<h2 id="([^"]+)">(.*?)</h2>', pezzo, re.S)
        puro = re.sub(r"<(script|svg|math)\b.*?</\1>", " ", pezzo, flags=re.S)
        puro = unescape(re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", puro))).strip()
        if puro:
            t = unescape(re.sub(r"<[^>]+>", "", i.group(2))) if i else titolo
            out.append([file + (f"#{i.group(1)}" if i else ""), t, puro])
    return out


def controlla_syscall(html):
    """La tabella delle system call deve coincidere con l'header del kernel"""
    intestazione = (REPO / "Magenta/rtos/inc/os_syscall.h").read_text()
    vere = {int(n): k for k, n in re.findall(r"^#define SYSCALL_(\w+)\s+(\d+)U", intestazione, re.M)}
    scritte = {int(n): k for n, k in re.findall(r"<tr><td>(\d+)</td><td><code>(\w+)</code>", html)}
    if vere != scritte:
        errore(f"appendice syscall: differenze con os_syscall.h: {sorted(set(vere.items()) ^ set(scritte.items()))}")


def main():
    import json
    ricerca = []
    ordine = sorted(ESISTE)
    for n, titolo, parte, nome_parte in CAPITOLI:
        if n not in ESISTE:
            continue
        sorg = (QUI / f"capitoli/cap{n:02}.html").read_text()
        pf = QUI / f"capitoli/cap{n:02}_figure.py"
        figure = modulo(pf) if pf.exists() else None
        som = re.search(r'<div class="sommario">(.*?)</div>', sorg, re.S)
        sorg = sorg.replace(som.group(0), "", 1)
        corpo, sez = elabora(sorg, n, figure)
        ap = figure.apertura().svg("") if hasattr(figure, "apertura") else ""
        ap = ap.replace('role="img" aria-label=""', 'aria-hidden="true"')
        testata = (f'<header class="apertura"><div><p class="parte">Parte {parte}. {nome_parte}</p>'
                   f'<h1><span>{n}</span> {titolo}</h1>{som.group(1).strip()}</div>{ap}</header>')
        k = ordine.index(n)
        nav = ""
        for j, cls, et in ((k - 1, "prec", "Capitolo precedente"), (k + 1, "succ", "Capitolo successivo")):
            if 0 <= j < len(ordine):
                c = ordine[j]
                nav += f'<a class="{cls}" href="cap{c:02}.html">{et}: {dict((x[0], x[1]) for x in CAPITOLI)[c]}</a>'
        pagina(f"cap{n:02}", f"{n}. {titolo}", testata, corpo, sez, f'<nav class="piede">{nav}</nav>' if nav else "")
        ricerca += voci_ricerca(f"cap{n:02}.html", titolo, corpo)

    # Appendici scritte a mano (soluzioni e bibliografia si costruiscono sotto)
    for nome, titolo in APPENDICI:
        p = QUI / f"appendici/{nome}.html"
        if not p.exists():
            continue
        sorg = p.read_text()
        if nome == "syscall":
            controlla_syscall(sorg)
        corpo, sez = elabora(sorg, None)
        pagina(nome, titolo, f'<header class="sobria"><h1>{titolo}</h1></header>', corpo, sez)
        ricerca += voci_ricerca(f"{nome}.html", titolo, corpo)

    # Soluzioni
    corpo = ""
    for n, titolo, *_ in CAPITOLI:
        p = QUI / f"soluzioni/cap{n:02}.html"
        if n in ESISTE and p.exists():
            corpo += f'<h2 id="cap{n:02}" data-libero>{n}. {titolo}</h2>\n' + p.read_text()
    corpo, sez = elabora(corpo, None)
    pagina("soluzioni", "Soluzioni degli esercizi", '<header class="sobria"><h1>Soluzioni degli esercizi</h1>'
           "<p>Provate a risolvere l'esercizio prima di leggere la risposta: la maggior parte dell'apprendimento avviene lì.</p></header>", corpo)

    # Bibliografia: solo le fonti citate
    voci = "".join(f'<li id="{k}"><b>[{FONTI[k][0]}]</b> {FONTI[k][1]}</li>' for k in sorted(usate, key=lambda k: FONTI[k][0].lower()))
    pagina("bibliografia", "Bibliografia", '<header class="sobria"><h1>Bibliografia</h1></header>', f'<ul class="fonti">{voci}</ul>')

    # Copertina e indice generale
    idx = (QUI / "introduzione.html").read_text()
    elenco = ""
    for p, pt, cc in PARTI:
        righe = "".join(
            f'<li><a href="cap{c:02}.html"><span class="num">{c}</span>{t}</a></li>' if c in ESISTE else
            f'<li class="futuro"><span class="num">{c}</span>{t}</li>' for c, t in cc)
        elenco += f"<section><h3>Parte {p}. {pt}</h3><ol>{righe}</ol></section>"
    corpo, _ = elabora(idx.replace("{{indice}}", f'<div class="indice">{elenco}</div>'), None)
    pagina("index", TITOLO, f'<header class="apertura copertina"><div><h1>{TITOLO}</h1><p>{SOTTOTITOLO}</p></div></header>', corpo)

    (USCITA / "risorse/ricerca.js").write_text("const RICERCA=" + json.dumps(ricerca, ensure_ascii=False, separators=(",", ":")) + ";\n")
    parole = sum(len(v[2].split()) for v in ricerca)
    print(f"Libro generato: {len(ESISTE)} capitoli su {len(CAPITOLI)}, circa {parole} parole, {len(usate)} fonti citate.")


main()
