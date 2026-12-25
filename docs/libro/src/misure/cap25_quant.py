#!/usr/bin/env python3
"""Capitolo 25: una piccola rete su segnali sintetici di vibrazione, in virgola mobile e a interi.

Uso, dalla radice del repository:  python3 docs/libro/src/misure/cap25_quant.py
Serve solo numpy. L'inferenza quantizzata usa esclusivamente aritmetica intera.
"""
import numpy as np

N = 128                     # campioni di una finestra
CLASSI = ("rumore", "normale", "impulsi", "armoniche")
RNG = np.random.default_rng(1)


def segnali(n):
    """n finestre per classe, con frequenza, fase, ampiezza e rumore casuali"""
    t = np.arange(N)
    x = RNG.normal(0, 0.35, (4, n, N))
    f = RNG.uniform(0.02, 0.08, (n, 1))
    fase = RNG.uniform(0, 2 * np.pi, (n, 1))
    a = RNG.uniform(0.4, 1.0, (n, 1))
    onda = 2 * np.pi * f * t + fase
    x[1] += a * np.sin(onda)
    passo = RNG.integers(14, 30, n)
    for i in range(n):
        for k in range(RNG.integers(0, passo[i]), N, passo[i]):
            coda = np.arange(min(8, N - k))
            x[2, i, k:k + len(coda)] += 2.5 * a[i, 0] * np.exp(-coda / 2.0) * np.cos(2.0 * coda)
    x[3] += a * (np.sin(onda) + 0.6 * np.sin(3 * onda))
    return x.reshape(4 * n, N)[..., None], np.repeat(np.arange(4), n)


# Rete: convoluzione, ReLU, convoluzione, ReLU, media globale, strato denso
FORME = ((9, 1, 8), (5, 8, 16))        # (nucleo, canali in ingresso, canali in uscita), passo 2


def finestre(x, k):
    """(lotto, lunghezza, canali) -> (lotto, uscite, k, canali)"""
    return np.lib.stride_tricks.sliding_window_view(x, k, axis=1)[:, ::2].transpose(0, 1, 3, 2)


def avanti(p, x):
    memo, a = [], x
    for (k, cin, cout), w, b in zip(FORME, p[0:4:2], p[1:4:2]):
        v = finestre(a, k)
        z = np.tensordot(v, w, axes=2) + b
        memo.append((a.shape, v, z))
        a = np.maximum(z, 0)
    m = a.mean(axis=1)
    return m @ p[4] + p[5], memo, a, m


def gradiente(p, x, y):
    s, memo, ultimo, m = avanti(p, x)
    e = np.exp(s - s.max(1, keepdims=True))
    d = e / e.sum(1, keepdims=True)
    d[np.arange(len(y)), y] -= 1
    d /= len(y)
    g = [None] * 6
    g[4], g[5] = m.T @ d, d.sum(0)
    d = np.repeat((d @ p[4].T)[:, None, :], ultimo.shape[1], 1) / ultimo.shape[1]
    for i in (1, 0):
        forma, v, z = memo[i]
        d = d * (z > 0)
        g[2 * i] = np.tensordot(v, d, axes=((0, 1), (0, 1)))
        g[2 * i + 1] = d.sum((0, 1))
        if i:
            indietro = np.zeros(forma)
            parti = np.tensordot(d, p[2 * i], axes=((2,), (2,)))      # (lotto, uscite, k, canali in ingresso)
            for j in range(FORME[i][0]):
                indietro[:, j:j + 2 * d.shape[1]:2] += parti[:, :, j]
            d = indietro
    return g


def addestra(x, y, passi=1200):
    p = []
    for k, cin, cout in FORME:
        p += [RNG.normal(0, np.sqrt(2 / (k * cin)), (k, cin, cout)), np.zeros(cout)]
    p += [RNG.normal(0, 0.25, (16, 4)), np.zeros(4)]
    m, v = [0 * a for a in p], [0 * a for a in p]
    for t in range(1, passi + 1):
        i = RNG.integers(0, len(y), 64)
        for j, g in enumerate(gradiente(p, x[i], y[i])):
            m[j] = 0.9 * m[j] + 0.1 * g
            v[j] = 0.999 * v[j] + 0.001 * g * g
            p[j] -= 0.01 * (m[j] / (1 - 0.9 ** t)) / (np.sqrt(v[j] / (1 - 0.999 ** t)) + 1e-8)
    return p


# ---- quantizzazione ----
def scala_attivazione(lo, hi, bit):
    """r = s (q - z), con q intero con segno a 'bit' bit; lo zero reale è rappresentato esattamente"""
    lo, hi = min(lo, 0.0), max(hi, 0.0)
    qmin, qmax = -(1 << (bit - 1)), (1 << (bit - 1)) - 1
    s = (hi - lo) / (qmax - qmin)
    return s, int(round(qmin - lo / s))


def quantizza(x, s, z, bit):
    return np.clip(np.round(x / s) + z, -(1 << (bit - 1)), (1 << (bit - 1)) - 1).astype(np.int64)


def moltiplicatore(m):
    """m ~= m0 * 2^-n, con m0 intero in [2^30, 2^31)"""
    mantissa, esp = np.frexp(m)
    return np.round(mantissa * (1 << 31)).astype(np.int64), (31 - esp).astype(np.int64)


def riscala(acc, m0, n):
    return (acc * m0 + (np.int64(1) << (n - 1))) >> n


class Rete:
    def __init__(self, p, calibra, bit, per_canale=True):
        _, memo, ultimo, m = avanti(p, calibra)
        uscite = avanti(p, calibra)[0]
        vere = [calibra, np.maximum(memo[0][2], 0), ultimo, uscite]
        self.bit = bit
        self.att = [scala_attivazione(a.min(), a.max(), bit) for a in vere]
        qp = (1 << (bit - 1)) - 1
        self.strati = []
        for i in range(3):
            w, b = p[2 * i], p[2 * i + 1]
            assi = tuple(range(w.ndim - 1))
            picco = np.abs(w).max(axis=assi) if per_canale else np.full(w.shape[-1], np.abs(w).max())
            sw = picco / qp
            sin, sout = self.att[i][0], self.att[i + 1][0]
            self.strati.append((np.round(w / sw).astype(np.int64), np.round(b / (sin * sw)).astype(np.int64),
                                *moltiplicatore(sin * sw / sout)))

    def __call__(self, x):
        bit = self.bit
        qmin, qmax = -(1 << (bit - 1)), (1 << (bit - 1)) - 1
        a = quantizza(x, *self.att[0], bit)
        for i in range(2):
            w, b, m0, n = self.strati[i]
            acc = np.tensordot(finestre(a, FORME[i][0]) - self.att[i][1], w, axes=2) + b
            z = self.att[i + 1][1]
            a = np.clip(riscala(acc, m0, n) + z, z, qmax)              # ReLU: sotto z c'è lo zero reale
        media = (a.sum(1) + a.shape[1] // 2) // a.shape[1]
        w, b, m0, n = self.strati[2]
        acc = (media - self.att[2][1]) @ w + b
        return np.clip(riscala(acc, m0, n) + self.att[3][1], qmin, qmax)


def accuratezza(uscite, y):
    return 100 * np.mean(uscite.argmax(1) == y)


def main():
    x, y = segnali(1500)
    xp, yp = segnali(2000)
    p = addestra(x, y)
    calibra = x[RNG.choice(len(y), 500, replace=False)]
    lunghezze = (128, 60, 28)
    mac = lunghezze[1] * 8 * 9 + lunghezze[2] * 16 * 8 * 5 + 16 * 4
    pesi = sum(a.size for a in p[0::2])
    print(f"MAC per inferenza {mac}, pesi {pesi}, polarizzazioni {sum(a.size for a in p[1::2])}")
    print(f"byte del modello: float {4 * sum(a.size for a in p)}, int8 {pesi + 4 * sum(a.size for a in p[1::2])}")
    print(f"accuratezza su {len(yp)} finestre mai viste")
    print(f"  float                      {accuratezza(avanti(p, xp)[0], yp):6.2f}%")
    for nome, rete in (("int8, scala per canale", Rete(p, calibra, 8)),
                       ("int8, scala per tensore", Rete(p, calibra, 8, False)),
                       ("int6, per canale", Rete(p, calibra, 6)),
                       ("int4, per canale", Rete(p, calibra, 4)),
                       ("int3, per canale", Rete(p, calibra, 3))):
        print(f"  {nome:26} {accuratezza(rete(xp), yp):6.2f}%")
    disturbo = calibra.copy()
    disturbo[0, 5, 0] = 60.0                    # un solo campione anomalo nella calibrazione
    print(f"  int8, calibrata con un campione anomalo {accuratezza(Rete(p, disturbo, 8)(xp), yp):6.2f}%")


if __name__ == "__main__":
    main()
