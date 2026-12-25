# Sistemi operativi e real-time

Libro di studio in HTML. Si apre `index.html` con un browser, anche senza rete.

| Percorso | Contenuto |
|---|---|
| `src/indice.py` | Parti e capitoli |
| `src/capitoli/` | Testo e schemi di ogni capitolo |
| `src/soluzioni/` | Soluzioni degli esercizi |
| `src/appendici/` | Assembly, system call, storia e decisioni, glossario |
| `src/bibliografia.py` | Fonti |
| `src/misure/` | Programmi usati per le misure, in gran parte eseguiti su PC |
| `risorse/` | Stile, caratteri, simulatori |

Le pagine `*.html` e `risorse/ricerca.js` sono generate: si modificano i file in `src/` e poi si esegue

```bash
python3 docs/libro/src/genera.py
```

Il codice citato è estratto dai sorgenti del kernel. Se un frammento, un rimando o una fonte non esiste più, o se la tabella delle system call non coincide con `os_syscall.h`, la generazione si ferma e indica il problema.
