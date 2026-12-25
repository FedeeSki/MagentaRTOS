#!/usr/bin/env python3
"""Capitolo 25: dove mettere i tensori di attivazione in un unico blocco di memoria.

Uso:  python3 docs/libro/src/misure/cap25_arena.py
Un tensore e' (byte, primo passo, ultimo passo): occupa memoria solo in quell'intervallo.
"""
import itertools
import random

RETI = {
    # La rete di cap25_quant.py: ingresso, due convoluzioni, media, uscita
    "catena": [(128, 0, 0), (480, 0, 1), (448, 1, 2), (16, 2, 3), (4, 3, 3)],
    # Un blocco residuo: il tensore 1 resta vivo finche' non viene sommato al passo 3
    "residuo": [(1024, 0, 0), (4096, 0, 3), (8192, 1, 2), (4096, 2, 3), (4096, 3, 4), (64, 4, 4)],
}


def primo_posto(tensori, ordine):
    """Nell'ordine dato, ogni tensore va all'indirizzo piu' basso libero per tutta la sua vita"""
    posto = {}
    for i in ordine:
        s, a, b = tensori[i]
        occupati = sorted((posto[j], posto[j] + tensori[j][0]) for j in posto
                          if tensori[j][1] <= b and a <= tensori[j][2])
        base = 0
        for inizio, fine in occupati:
            if base + s <= inizio:
                break
            base = max(base, fine)
        posto[i] = base
    return posto


def altezza(tensori, posto):
    return max(posto[i] + tensori[i][0] for i in posto)


def golosa(tensori):
    return altezza(tensori, primo_posto(tensori, sorted(range(len(tensori)), key=lambda i: -tensori[i][0])))


def limite(tensori):
    """Il massimo, sui passi, dei byte vivi insieme: nessuna assegnazione puo' fare meglio"""
    return max(sum(s for s, a, b in tensori if a <= t <= b) for t in range(max(b for _, _, b in tensori) + 1))


def ottima(tensori):
    """Prova tutti gli ordini: uno di essi da' l'assegnazione migliore"""
    return min(altezza(tensori, primo_posto(tensori, o)) for o in itertools.permutations(range(len(tensori))))


def main():
    print(f"{'rete':10}{'uno dopo l altro':>18}{'golosa':>8}{'ottima':>8}{'limite':>8}   (byte)")
    for nome, t in RETI.items():
        print(f"{nome:10}{sum(s for s, _, _ in t):18}{golosa(t):8}{ottima(t):8}{limite(t):8}")

    random.seed(1)
    casi, peggiori, sopra, massimo, esempio = 2000, 0, 0, 1.0, None
    for _ in range(casi):
        t = []
        for _ in range(7):
            a = random.randrange(6)
            t.append((random.randint(1, 16), a, min(5, a + random.randrange(3))))
        g, o = golosa(t), ottima(t)
        peggiori += g > o
        sopra += o > limite(t)
        if g / o > massimo:
            massimo, esempio = g / o, (t, g, o)
    print(f"\n{casi} casi a caso di 7 tensori: golosa non ottima in {peggiori}, "
          f"ottima sopra il limite in {sopra}; peggior rapporto golosa/ottima {massimo:.2f}")
    print("caso peggiore (tensori, golosa, ottima):", esempio)


if __name__ == "__main__":
    main()
