/* Capitolo 23: dalle espressioni al codice a stack, un passo alla volta */
{
  const box = document.getElementById('sim-sim23');
  const ESPR = ['2 + 3 * 4', '9 - 4 - 1', '(1 + 2) * 3', '8 / (4 - 2) + 7'];
  const PREC = { '+': 11, '-': 11, '*': 12, '/': 12 };
  const NOME = { '+': 'ADD', '-': 'SUB', '*': 'MUL', '/': 'DIV' };
  const FA = { '+': (a, b) => a + b, '-': (a, b) => a - b, '*': (a, b) => a * b, '/': (a, b) => Math.trunc(a / b) };
  let quale = 0, tok, passi, codice, stack, n, pc;
  box.innerHTML = `<div class="com"><button type="button" class="pri" data-p>Passo</button><button type="button" data-e>Altra espressione</button>
    <button type="button" data-v>Ricomincia</button></div>
    <div class="passo" aria-live="polite"></div><div class="scorri" tabindex="0"><table class="cache"></table></div>`;
  const b = (s) => box.querySelector(s);

  /* Compila una volta sola, annotando ogni passo: { i: simbolo corrente, ins, titolo, testo } */
  function compila(testo) {
    tok = testo.match(/\d+|\S/g);
    const p = [];
    let i = 0;
    const elemento = () => {
      if (tok[i] === '(') {
        p.push({ i, titolo: 'Parentesi aperta', testo: 'Si ricomincia con min = 1: dentro è ammesso ogni operatore.' });
        i++; espressione(1);
        p.push({ i, titolo: 'Parentesi chiusa', testo: 'L’espressione interna è finita, e il suo codice è già stato emesso.' });
        i++;
      } else {
        p.push({ i, ins: ['PUSH', +tok[i]], titolo: `Numero ${tok[i]}`, testo: 'Si emette subito l’istruzione che lo mette sullo stack.' });
        i++;
      }
    };
    const espressione = (min) => {
      elemento();
      for (;;) {
        const o = tok[i], q = PREC[o];
        if (!q) return;
        if (q < min) {
          p.push({ i, titolo: `«${o}» ha precedenza ${q}, minore di ${min}`, testo: 'Non appartiene a questa parte: si torna a chi ha chiamato.' });
          return;
        }
        p.push({ i, titolo: `«${o}» ha precedenza ${q}, almeno ${min}`, testo: `Si legge la parte destra accettando solo da ${q + 1} in su.` });
        i++;
        espressione(q + 1);
        p.push({ i: Math.min(i, tok.length), ins: [NOME[o], o], titolo: `Parte destra finita: si emette ${NOME[o]}`, testo: 'I due operandi sono già in cima allo stack, in quest’ordine.' });
      }
    };
    espressione(1);
    return p;
  }
  function disegna(titolo, testo, cor) {
    b('.passo').innerHTML = `<b>${titolo}</b><p>${testo}</p>`;
    b('[data-p]').disabled = n >= passi.length && pc >= codice.length;
    const t = tok.map((x, i) => (i === cor ? `<b>[${x}]</b>` : x)).join(' ');
    b('table').innerHTML = `<tbody><tr><th scope="row">Testo</th><td class="us">${t}</td></tr>
      <tr><th scope="row">Codice</th><td class="kr">${codice.map(([x, y], i) => { const s = x === 'PUSH' ? `PUSH ${y}` : x; return pc > 0 && i === pc - 1 ? `<b>[${s}]</b>` : s; }).join(' · ') || '—'}</td></tr>
      <tr><th scope="row">Stack</th><td class="hw">${stack.join(' , ') || '—'}</td></tr></tbody>`;
  }
  function passo() {
    if (n < passi.length) {
      const s = passi[n++];
      if (s.ins) codice.push(s.ins);
      disegna(s.titolo, s.testo, s.i);
      return;
    }
    const [x, y] = codice[pc++];
    if (x === 'PUSH') { stack.push(y); disegna(`Esecuzione: PUSH ${y}`, 'Il valore va in cima.'); } else {
      const d = stack.pop(), a = stack.pop();
      stack.push(FA[y](a, d));
      disegna(`Esecuzione: ${x}`, `${a} ${y} ${d} = ${stack[stack.length - 1]}. Due valori in meno, uno in più.${pc === codice.length ? ' Sullo stack resta solo il risultato.' : ''}`);
    }
  }
  function via() {
    passi = compila(ESPR[quale]); codice = []; stack = []; n = pc = 0;
    disegna('Compilazione', 'Si parte da ESPRESSIONE(1), sul primo simbolo.', 0);
  }
  b('[data-p]').onclick = passo; b('[data-v]').onclick = via;
  b('[data-e]').onclick = () => { quale = (quale + 1) % ESPR.length; via(); };
  via();
}
