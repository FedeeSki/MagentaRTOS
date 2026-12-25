"""Piccola libreria per gli schemi del libro: produce SVG che seguono il tema della pagina.

Convenzione dei colori, uguale in tutto il libro:
  hw = azione dell'hardware (ciano)   kr = kernel (magenta)   us = codice utente (grigio)   vu = vuoto
"""
from html import escape


class Fig:
    creati = 0

    def __init__(self, w, h):
        self.w, self.h, self.p = w, h, []
        Fig.creati += 1
        self.n = Fig.creati  # identificatori delle frecce diversi in ogni schema

    def rett(self, x, y, w, h, cls="us", testo=None, sotto=None, r=0, tcls=""):
        self.p.append(f'<rect class="{cls}" x="{x}" y="{y}" width="{w}" height="{h}" rx="{r}"/>')
        if testo is not None:
            cy = y + h / 2 + (4.5 if sotto is None else -4)
            self.testo(x + w / 2, cy, testo, tcls or "tb", "middle")
        if sotto is not None:
            self.testo(x + w / 2, y + h / 2 + 13, sotto, "tp", "middle")

    def testo(self, x, y, s, cls="t", a="start"):
        self.p.append(f'<text class="{cls}" x="{x}" y="{y}" text-anchor="{a}">{escape(s)}</text>')

    def righe(self, x, y, righe, cls="t", a="start", passo=17):
        for i, s in enumerate(righe):
            self.testo(x, y + i * passo, s, cls, a)

    def linea(self, x1, y1, x2, y2, cls="l"):
        self.p.append(f'<line class="{cls}" x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}"/>')

    def freccia(self, x1, y1, x2, y2, cls="l"):
        self.via(f"M{x1} {y1}L{x2} {y2}", cls)

    def via(self, d, cls="l", punta=True):
        m = {"lh": "ph", "lk": "pk"}.get(cls.split()[0], "pi")
        self.p.append(f'<path class="{cls}" d="{d}"' + (f' marker-end="url(#{m}{self.n})"' if punta else "") + "/>")

    def graffa(self, x, y1, y2, testo, verso=1, cls="t"):
        """Parentesi verticale con etichetta a destra (verso=1) o a sinistra (-1)"""
        self.via(f"M{x} {y1}h{6*verso}V{y2}h{-6*verso}", "l", False)
        righe = testo if isinstance(testo, list) else [testo]
        y = (y1 + y2) / 2 + 4.5 - (len(righe) - 1) * 8.5
        self.righe(x + 13 * verso, y, righe, cls, "start" if verso > 0 else "end")

    def svg(self, etichetta):
        frecce = "".join(
            f'<marker id="{i}{self.n}" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="7" markerHeight="7" '
            f'orient="auto-start-reverse"><path class="{c}" d="M0 0L8 4L0 8z"/></marker>'
            for i, c in (("pi", "fi"), ("ph", "fh"), ("pk", "fk")))
        return (f'<svg viewBox="-1 -1 {self.w + 2} {self.h + 2}" role="img" aria-label="{escape(etichetta, True)}">'
                f'<defs>{frecce}</defs>{"".join(self.p)}</svg>')
