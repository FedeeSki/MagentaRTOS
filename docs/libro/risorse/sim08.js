/* Capitolo 8: Rate Monotonic ed EDF su tre task periodici, con analisi del tempo di risposta */
{
  const box = document.getElementById('sim-sim08');
  const esempi = { 'Esempio del testo': [[1, 4], [2, 6], [3, 12]], 'Due task, 97%': [[2, 5], [4, 7], [0, 10]], 'Armonici, 100%': [[1, 2], [1, 4], [2, 8]], 'Sovraccarico': [[2, 4], [2, 6], [3, 8]] };
  const MAX = 48;
  const mcd = (a, b) => (b ? mcd(b, a % b) : a);
  let L = esempi['Esempio del testo'].map((x) => x.slice());

  function simula(edf, fine) {
    const code = L.map(() => []), g = [], mancate = [];           // per ogni task, i lavori pendenti
    for (let t = 0; t < fine; t++) {
      L.forEach(([c, T], i) => { if (c && t % T === 0) code[i].push({ r: c, d: t + T, avviso: false }); });
      code.forEach((q, i) => q.forEach((j) => { if (t >= j.d && !j.avviso) { j.avviso = true; mancate.push([i, j.d]); } }));
      const k = L.map((_, i) => i).filter((i) => code[i].length);
      if (!k.length) { g.push(-1); continue; }
      const val = (i) => (edf ? code[i][0].d : L[i][1]);
      const i = k.reduce((a, b) => (val(b) < val(a) ? b : a));
      g.push(i);
      if (--code[i][0].r === 0) code[i].shift();
    }
    code.forEach((q, i) => q.forEach((j) => { if (fine >= j.d && !j.avviso) mancate.push([i, j.d]); }));
    return { g, mancate };
  }
  function risposta(i) {
    const piu = L.filter((l, j) => j !== i && l[0] && (l[1] < L[i][1] || (l[1] === L[i][1] && j < i)));
    for (let r = L[i][0]; ;) {
      const n = L[i][0] + piu.reduce((s, [c, T]) => s + Math.ceil(r / T) * c, 0);
      if (n > L[i][1]) return null;
      if (n === r) return r;
      r = n;
    }
  }
  box.innerHTML = `<div class="com"><label>Esempio <select>${Object.keys(esempi).map((e) => `<option>${e}</option>`).join('')}</select></label></div>
    <div class="scorri" tabindex="0"><table class="cache dati"></table></div><div class="passo" aria-live="polite"></div>
    <div class="scorri" tabindex="0"><table class="cache linea"></table></div>`;
  const cls = ['hw', 'us', 'kr'], s = box.querySelector('select'), dati = box.querySelector('.dati');
  function modulo() {
    dati.innerHTML = `<thead><tr><th>Task</th><th>Durata</th><th>Periodo</th><th>Risposta con RM</th></tr></thead><tbody>${L.map((l, i) => `<tr><th scope="row">${i + 1}</th>${[0, 1].map((k) => `<td><input type="number" aria-label="${k ? 'Periodo' : 'Durata'} del task ${i + 1}" min="${k}" max="12" value="${l[k]}" data-i="${i}" data-k="${k}" style="width:4em"></td>`).join('')}<td class="r"></td></tr>`).join('')}</tbody>`;
    dati.querySelectorAll('input').forEach((e) => {
      e.oninput = () => {
        const v = Number(e.value), k = Number(e.dataset.k);
        if (e.value !== '' && Number.isInteger(v) && v >= k && v <= 12) { L[e.dataset.i][k] = v; disegna(); }
      };
    });
  }
  function disegna() {
    const att = L.filter((l) => l[0]), H = att.reduce((a, l) => (a * l[1]) / mcd(a, l[1]), 1), fine = Math.min(H, MAX);
    const U = att.reduce((a, [c, T]) => a + c / T, 0), n = att.length, lim = n ? n * (2 ** (1 / n) - 1) : 1;
    dati.querySelectorAll('.r').forEach((e, i) => { const r = L[i][0] ? risposta(i) : 0; e.textContent = !L[i][0] ? '–' : r === null ? 'oltre il periodo' : r; });
    const pc = (v) => (100 * v).toFixed(1).replace('.', ',') + '%', ris = [simula(false, fine), simula(true, fine)];
    const dice = ({ mancate: m }) => (m.length ? `${m.length === 1 ? 'una scadenza mancata' : m.length + ' scadenze mancate'}, la prima a ${Math.min(...m.map((x) => x[1]))}` : (H > MAX ? `nessuna scadenza mancata nei primi ${MAX} istanti` : 'nessuna scadenza mancata'));
    box.querySelector('.passo').innerHTML = `<b>Utilizzazione ${pc(U)}, limite di Liu e Layland ${pc(lim)}</b><p>RM: ${dice(ris[0])}. EDF: ${dice(ris[1])}. ${H > MAX ? `Sono mostrati i primi ${MAX} istanti di ${H}.${U > 1 ? ' Con utilizzazione oltre il 100% una scadenza verrà comunque mancata.' : ''}` : `Lo schema si ripete ogni ${H}${U > 1 ? ', ma il ritardo si accumula' : ''}.`}</p>`;
    const t = box.querySelector('.linea');
    t.style.minWidth = `${90 + fine * 30}px`;
    t.innerHTML = `<colgroup><col style="width:90px"></colgroup><thead><tr><th></th>${ris[0].g.map((_, i) => `<th>${i}</th>`).join('')}</tr></thead><tbody>${['RM', 'EDF'].map((nome, p) => `<tr><th scope="row">${nome}</th>${ris[p].g.map((i) => (i < 0 ? '<td>–</td>' : `<td class="${cls[i]}">${i + 1}</td>`)).join('')}</tr>`).join('')}</tbody>`;
  }
  s.onchange = () => { L = esempi[s.value].map((x) => x.slice()); modulo(); disegna(); };
  modulo(); disegna();
}
