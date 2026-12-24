/* Capitolo 7: confronto tra politiche di scheduling su un carico modificabile */
{
  const box = document.getElementById('sim-sim07');
  const iniziale = [[0, 7], [2, 4], [4, 1], [5, 4]];
  const politiche = ['FIFO', 'SJF', 'SRTF', 'Round Robin'];

  function simula(lavori, pol, q) {
    const P = lavori.map(([a, c], i) => ({ i, a, c, r: c, s: null, f: null }));
    const coda = [], g = [];
    let t = 0, cur = null, u = 0;
    while (P.some((p) => p.f === null)) {
      P.forEach((p) => { if (p.a === t) coda.push(p); });             // gli arrivi precedono chi ha finito il quanto
      if (cur && pol === 'Round Robin' && u === q) { coda.push(cur); cur = null; }
      if (cur && pol === 'SRTF' && coda.some((p) => p.r < cur.r)) { coda.push(cur); cur = null; }
      if (!cur && coda.length) {
        let k = 0;
        if (pol === 'SJF' || pol === 'SRTF') coda.forEach((p, i) => { if (p.r < coda[k].r || (p.r === coda[k].r && p.a < coda[k].a)) k = i; });
        cur = coda.splice(k, 1)[0]; u = 0;
      }
      if (cur) {
        if (cur.s === null) cur.s = t;
        g.push(cur.i); cur.r--; u++;
        if (cur.r === 0) { cur.f = t + 1; cur = null; }
      } else g.push(-1);
      t++;
    }
    return { P, g };
  }

  box.innerHTML = `<div class="com"><label>Politica <select>${politiche.map((p) => `<option>${p}</option>`).join('')}</select></label>
    <label>Quanto <select>${[1, 2, 3, 4].map((v) => `<option${v === 2 ? ' selected' : ''}>${v}</option>`).join('')}</select></label>
    <button type="button">Ripristina</button></div>
    <div class="scorri" tabindex="0"><table class="cache dati"></table></div><div class="passo" aria-live="polite"></div>
    <div class="scorri" tabindex="0"><table class="cache linea"></table></div>`;
  const [sp, sq] = box.querySelectorAll('select'), dati = box.querySelector('.dati');
  let L = iniziale.map((x) => x.slice());
  const cls = ['us', 'kr', 'hw', ''];
  const num = (v) => v.toFixed(2).replace('.', ',');

  function modulo() {
    dati.innerHTML = `<thead><tr><th>Task</th>${L.map((_, i) => `<th>P${i + 1}</th>`).join('')}</tr></thead><tbody>
      ${['Arrivo', 'Durata'].map((n, k) => `<tr><th scope="row">${n}</th>${L.map((l, i) => `<td><input type="number" aria-label="${n} di P${i + 1}" min="${k}" max="12" value="${l[k]}" data-i="${i}" data-k="${k}" style="width:4em"></td>`).join('')}</tr>`).join('')}</tbody>`;
    dati.querySelectorAll('input').forEach((e) => {
      e.oninput = () => {
        const v = Number(e.value), k = Number(e.dataset.k);
        if (e.value !== '' && Number.isInteger(v) && v >= k && v <= 12) { L[e.dataset.i][k] = v; disegna(); }
      };
    });
  }
  function disegna() {
    sq.disabled = sp.value !== 'Round Robin';
    const { P, g } = simula(L, sp.value, Number(sq.value)), m = (f) => num(P.reduce((s, p) => s + f(p), 0) / P.length);
    box.querySelector('.passo').innerHTML = `<b>Medie</b><p>Completamento ${m((p) => p.f - p.a)}, risposta ${m((p) => p.s - p.a)}, attesa ${m((p) => p.f - p.a - p.c)}.</p>`;
    box.querySelector('.linea').innerHTML = `<thead><tr>${g.map((_, t) => `<th>${t}</th>`).join('')}</tr></thead><tbody><tr>${g.map((i) => (i < 0 ? '<td>–</td>' : `<td class="${cls[i]}">P${i + 1}</td>`)).join('')}</tr></tbody>`;
  }
  sp.onchange = sq.onchange = disegna;
  box.querySelector('button').onclick = () => { L = iniziale.map((x) => x.slice()); modulo(); disegna(); };
  modulo(); disegna();
}
