"""Da un sottoinsieme di LaTeX a MathML, che i browser disegnano senza librerie."""
import re
from html import escape

SIMB = {"lt": "&lt;", "gt": "&gt;", "le": "≤", "ge": "≥", "ne": "≠", "cdot": "·", "wedge": "∧", "vee": "∨", "times": "×", "in": "∈", "notin": "∉", "to": "→", "infty": "∞",
        "approx": "≈", "forall": "∀", "exists": "∃", "land": "∧", "lor": "∨", "neg": "¬", "subseteq": "⊆", "cup": "∪",
        "cap": "∩", "setminus": "∖", "ldots": "…", "pm": "±", "equiv": "≡", "Rightarrow": "⇒", "iff": "⇔", "emptyset": "∅",
        "oplus": "⊕", "lceil": "⌈", "rceil": "⌉", "lfloor": "⌊", "rfloor": "⌋", "{": "{", "}": "}", "%": "%", "mid": "|", "ll": "≪", "gg": "≫"}
GRECHE = dict(zip("alpha beta gamma delta epsilon eta theta lambda mu pi rho sigma tau phi omega Delta Sigma Omega Phi Pi Theta varphi".split(),
                  "αβγδεηθλμπρστφωΔΣΩΦΠΘφ"))
GRANDI = {"sum": "∑", "prod": "∏", "max": "max", "min": "min", "lim": "lim"}
TOK = re.compile(r"\\[A-Za-z]+|\\[{},; %]|\d+(?:,\d+)?|[A-Za-z]|\S")


class _Lettore:
    def __init__(self, s, blocco):
        self.s, self.blocco, self.i = s, blocco, 0

    def prossimo(self):
        while self.i < len(self.s) and self.s[self.i].isspace():
            self.i += 1
        m = TOK.match(self.s, self.i)
        return m.group(0) if m else None

    def testo_graffe(self):
        self.prossimo()
        j = self.s.index("}", self.i)
        t = self.s[self.i + 1:j]
        self.i = j + 1
        return t

    def atomo(self):
        t = self.prossimo()
        if t is None:
            raise ValueError("formula incompleta: " + self.s)
        self.i += len(t)
        if t == "{":
            return self.fila("}")
        if t[0] == "\\":
            n = t[1:]
            if n in ("text", "mathrm"):
                return f"<mtext>{escape(self.testo_graffe())}</mtext>"
            if n == "frac":
                return f"<mfrac>{self.atomo()}{self.atomo()}</mfrac>"
            if n == "sqrt":
                return f"<msqrt>{self.atomo()}</msqrt>"
            if n in (",", ";", " ", "quad", "qquad"):
                return f'<mspace width="{ {",": ".17em", ";": ".28em", " ": ".3em", "quad": "1em", "qquad": "2em"}[n] }"/>'
            if n in GRANDI:
                return f'<mo movablelimits="{"false" if self.blocco else "true"}">{GRANDI[n]}</mo>'
            if n in GRECHE:
                return f"<mi>{GRECHE[n]}</mi>"
            if n == "bmod":
                return '<mo lspace=".25em" rspace=".25em">mod</mo>'
            if n in ("log", "ln"):
                return f'<mi>{n}</mi><mspace width=".17em"/>'
            if n in SIMB:
                return f"<mo>{SIMB[n]}</mo>"
            raise ValueError(f"comando sconosciuto {t} in: {self.s}")
        if t[0].isdigit():
            return f"<mn>{t}</mn>"
        if t.isalpha():
            return f"<mi>{t}</mi>"
        return f"<mo>{escape({'-': '−', '*': '∗'}.get(t, t))}</mo>"

    def fila(self, fine=None):
        out = []
        while (t := self.prossimo()) is not None and t != fine:
            grande = t[1:] in GRANDI
            a, giu, su = self.atomo(), None, None
            while self.prossimo() in ("_", "^"):
                c = self.prossimo()
                self.i += 1
                if c == "_":
                    giu = self.atomo()
                else:
                    su = self.atomo()
            v = ("munder", "mover", "munderover") if grande and self.blocco else ("msub", "msup", "msubsup")
            if giu and su:
                a = f"<{v[2]}>{a}{giu}{su}</{v[2]}>"
            elif giu:
                a = f"<{v[0]}>{a}{giu}</{v[0]}>"
            elif su:
                a = f"<{v[1]}>{a}{su}</{v[1]}>"
            out.append(a)
        if fine:
            if t is None:
                raise ValueError("graffa non chiusa: " + self.s)
            self.i += 1
        return "<mrow>" + "".join(out) + "</mrow>"


def mathml(s, blocco=False):
    s = s.replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&")
    return f'<math display="{"block" if blocco else "inline"}">{_Lettore(s, blocco).fila()}</math>'
