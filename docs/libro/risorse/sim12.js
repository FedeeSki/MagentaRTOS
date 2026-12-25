/* Capitolo 12: tre protocolli di accesso ai lock, su un solo core e a priorità fisse */
{
  const box = document.getElementById('sim-sim12');
  /* Programma: c = un istante di calcolo, +X acquisisce, -X rilascia */
  const CASI = {
    'Inversione': [['H', 3, 2, 'c +R c c -R'], ['M', 2, 3, 'c c c c c c'], ['L', 1, 0, 'c +R c c c c -R c']],
    'Ordine opposto': [['H', 2, 2, 'c +B c +A c -A -B'], ['L', 1, 0, 'c +A c c +B c -B -A c']],
    'Catena': [['H', 3, 2, '+A c -A +B c -B'], ['M', 2, 1, '+A c c c -A'], ['L', 1, 0, '+B c c c -B']],
  };
  const PROT = ['Nessuno', 'Ereditarietà', 'Tetto immediato'];

  function simula(caso, prot) {
    const T = CASI[caso].map(([n, p, a, s]) => ({ n, p, a, ops: s.split(' '), pc: 0, held: [], wait: null, fine: null, righe: [] }));
    const tetto = {};
    T.forEach((x) => x.ops.forEach((o) => { if (o[0] === '+') tetto[o.slice(1)] = Math.max(tetto[o.slice(1)] || 0, x.p); }));
    const owner = (r) => T.find((x) => x.held.includes(r));
    function eff(x, visti = []) {
      let p = x.p;
      if (prot === 'Tetto immediato') x.held.forEach((r) => { p = Math.max(p, tetto[r]); });
      if (prot === 'Ereditarietà' && !visti.includes(x)) T.forEach((y) => { if (y.wait && x.held.includes(y.wait)) p = Math.max(p, eff(y, [...visti, x])); });
      return p;
    }
    let cur = null, t = 0, stallo = false;
    while (t < 40 && T.some((x) => x.fine === null)) {
      let scelto = null;
      for (;;) {
        const pronti = T.filter((x) => x.fine === null && x.a <= t && !x.wait);
        scelto = null;
        pronti.forEach((x) => { if (!scelto || eff(x) > eff(scelto) || (eff(x) === eff(scelto) && x === cur)) scelto = x; });
        if (!scelto) break;
        const op = scelto.ops[scelto.pc];
        if (op === 'c') break;
        const r = op.slice(1);
        if (op[0] === '+') {
          if (owner(r)) { scelto.wait = r; continue; }
          scelto.held.push(r);
        } else {
          scelto.held.splice(scelto.held.indexOf(r), 1);
          let w = null;
          T.forEach((x) => { if (x.wait === r && (!w || eff(x) > eff(w))) w = x; });
          if (w) { w.wait = null; w.held.push(r); w.pc++; if (w.pc === w.ops.length) w.fine = t; }
        }
        cur = scelto;
        scelto.pc++;
        if (scelto.pc === scelto.ops.length) scelto.fine = t;
      }
      if (!scelto && T.every((x) => x.fine !== null || x.wait) && T.some((x) => x.wait)) { stallo = true; break; }
      if (!T.some((x) => x.fine === null)) break;
      T.forEach((x) => {
        if (x === scelto) x.righe.push({ c: x.held.length ? 'hw' : 'kr', s: x.held.join('') || '▮' });
        else x.righe.push({ c: '', s: x.wait && x.fine === null ? '…' : '' });
      });
      if (scelto) {
        cur = scelto;
        scelto.pc++;
        if (scelto.pc === scelto.ops.length) scelto.fine = t + 1;
      }
      t++;
    }
    return { T, t, stallo, tetto };
  }

  box.innerHTML = `<div class="com"><label>Situazione <select>${Object.keys(CASI).map((c) => `<option>${c}</option>`).join('')}</select></label>
    <label>Protocollo <select>${PROT.map((c) => `<option>${c}</option>`).join('')}</select></label></div>
    <div class="passo" aria-live="polite"></div><div class="scorri" tabindex="0"><table class="cache"></table></div>`;
  const [sc, sp] = box.querySelectorAll('select');
  const propri = (x) => x.ops.filter((o) => o === 'c').length;
  function disegna() {
    const { T, t, stallo } = simula(sc.value, sp.value), H = T[0];
    const msg = stallo ? ['Deadlock', `Al tempo ${t} tutti i task rimasti attendono un lock posseduto da un altro di loro.`]
      : [`H termina al tempo ${H.fine}`, `Arriva al tempo ${H.a} e calcola per ${propri(H)} istanti: per colpa di task meno urgenti ne perde ${H.fine - H.a - propri(H)}.`];
    box.querySelector('.passo').innerHTML = `<b>${msg[0]}</b><p>${msg[1]} Le lettere indicano i lock posseduti, i puntini l’attesa.</p>`;
    box.querySelector('table').innerHTML = `<thead><tr><th>Task</th>${H.righe.map((_, i) => `<th>${i}</th>`).join('')}</tr></thead><tbody>`
      + T.map((x) => `<tr><th scope="row">${x.n}</th>${x.righe.map((r) => `<td class="${r.c}">${r.s}</td>`).join('')}</tr>`).join('') + '</tbody>';
  }
  sc.onchange = sp.onchange = disegna;
  disegna();
}
