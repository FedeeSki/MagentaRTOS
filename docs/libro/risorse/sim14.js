/* Capitolo 14: sostituzione delle pagine con FIFO, LRU, Clock e OPT */
{
  const box = document.getElementById('sim-sim14');
  const SUCC = {
    'Anomalia di Belady': '123412512345',
    'Programma con località': '70120304230321201701',
    'Ciclo di quattro pagine': '123412341234',
  };
  const opz = (v) => v.map((x) => `<option>${x}</option>`).join('');
  box.innerHTML = `<div class="com"><label>Successione <select data-s>${opz(Object.keys(SUCC))}</select></label>
    <label>Algoritmo <select data-a>${opz(['FIFO', 'LRU', 'Clock', 'OPT'])}</select></label>
    <label>Frame <select data-n>${opz([3, 4, 5])}</select></label></div>
    <div class="passo" aria-live="polite"></div><div class="scorri" tabindex="0"><table class="cache"></table></div>`;
  const sel = [...box.querySelectorAll('select')];

  function esegui(s, alg, n) {
    const f = [], rif = [], uso = {}, colonne = [];
    let testa = 0, lancetta = 0, guasti = 0;
    s.forEach((p, t) => {
      let i = f.indexOf(p);
      const guasto = i < 0;
      if (guasto) {
        guasti++;
        if (f.length < n) i = f.length;
        else if (alg === 'FIFO') { i = testa; testa = (testa + 1) % n; }
        else if (alg === 'Clock') {
          while (rif[lancetta]) { rif[lancetta] = 0; lancetta = (lancetta + 1) % n; }
          i = lancetta; lancetta = (lancetta + 1) % n;
        } else {
          const prossimo = (x) => { const k = s.indexOf(x, t + 1); return k < 0 ? 1e9 : k; };
          const peso = (x) => (alg === 'LRU' ? -uso[x] : prossimo(x));
          i = f.reduce((m, x, j) => (peso(x) > peso(f[m]) ? j : m), 0);
        }
        f[i] = p;
      }
      uso[p] = t;
      rif[i] = 1;
      colonne.push({ p, i, guasto, f: [...f], rif: [...rif] });
    });
    return { colonne, guasti };
  }
  function disegna() {
    const [ns, alg, nf] = sel.map((e) => e.value);
    const n = +nf, s = [...SUCC[ns]];
    const { colonne, guasti } = esegui(s, alg, n);
    box.querySelector('.passo').innerHTML = `<b>${guasti} guasti su ${s.length} richieste</b>
      <p>In alto la pagina richiesta. La casella colorata è quella appena caricata, quella del secondo colore è stata trovata.${alg === 'Clock' ? ' L’asterisco indica il bit di riferimento a 1.' : ''}</p>`;
    const righe = Array.from({ length: n }, (_, r) => `<tr><th scope="row">Frame ${r + 1}</th>${colonne.map((c) =>
      `<td class="${c.i === r ? (c.guasto ? 'kr' : 'hw') : ''}">${c.f[r] === undefined ? '' : c.f[r] + (alg === 'Clock' && c.rif[r] ? '*' : '')}</td>`).join('')}</tr>`);
    box.querySelector('table').innerHTML = `<thead><tr><th>Richiesta</th>${s.map((p) => `<th>${p}</th>`).join('')}</tr></thead>
      <tbody>${righe.join('')}<tr><th scope="row">Guasto</th>${colonne.map((c) => `<td>${c.guasto ? '●' : ''}</td>`).join('')}</tr></tbody>`;
  }
  sel.forEach((e) => { e.onchange = disegna; });
  disegna();
}
