/* Capitolo 25: disporre i tensori in un'arena */
{
  const box = document.getElementById('sim-sim25');
  /* [nome, byte, primo passo, ultimo passo] */
  const GRAFI = [
    { nome: 'La rete della prova', t: [['ingresso', 128, 0, 0], ['conv 1', 480, 0, 1], ['conv 2', 448, 1, 2], ['media', 16, 2, 3], ['uscita', 4, 3, 3]] },
    { nome: 'Blocco residuo', t: [['ingresso', 1024, 0, 0], ['scorciatoia', 4096, 0, 3], ['espansa', 8192, 1, 2], ['ridotta', 4096, 2, 3], ['somma', 4096, 3, 4], ['uscita', 64, 4, 4]] },
    { nome: 'Un caso in cui l’ordine per dimensione sbaglia', t: [['a', 9, 2, 3], ['b', 13, 3, 5], ['c', 10, 0, 2], ['d', 2, 3, 3], ['e', 3, 4, 4], ['f', 7, 1, 3], ['g', 15, 5, 5]] },
  ];
  const CRITERI = ['uno dopo l’altro', 'primo posto, nell’ordine del grafo', 'primo posto, dal più grande', 'il migliore tra tutti gli ordini'];
  let g = 0, c = 0;
  box.innerHTML = `<div class="com"><button type="button" class="pri" data-c>Cambia criterio</button>
    <button type="button" data-g>Altro grafo</button></div><div class="passo" aria-live="polite"></div>
    <div class="scorri" tabindex="0"><table class="cache"></table></div>`;
  const b = (s) => box.querySelector(s);
  const vivi = (x, y) => x[2] <= y[3] && y[2] <= x[3];
  function primoPosto(t, ordine) {
    const posto = [], posti = [];
    for (const i of ordine) {
      let base = 0;
      const occupati = posti.filter((j) => vivi(t[i], t[j])).map((j) => [posto[j], posto[j] + t[j][1]]).sort((p, q) => p[0] - q[0]);
      for (const [inizio, fine] of occupati) { if (base + t[i][1] <= inizio) break; base = Math.max(base, fine); }
      posto[i] = base; posti.push(i);
    }
    return posto;
  }
  const altezza = (t, posto) => Math.max(...t.map((x, i) => posto[i] + x[1]));
  function* ordini(resto, fatti = []) {
    if (!resto.length) yield fatti;
    for (const i of resto) yield* ordini(resto.filter((j) => j !== i), [...fatti, i]);
  }
  function assegna(t) {
    const tutti = t.map((_, i) => i);
    if (c === 0) { let n = 0; return t.map((x) => (n += x[1]) - x[1]); }
    if (c === 1) return primoPosto(t, tutti);
    if (c === 2) return primoPosto(t, [...tutti].sort((i, j) => t[j][1] - t[i][1]));
    let migliore;
    for (const o of ordini(tutti)) {
      const p = primoPosto(t, o);
      if (!migliore || altezza(t, p) < altezza(t, migliore)) migliore = p;
    }
    return migliore;
  }
  function disegna() {
    const { nome, t } = GRAFI[g], posto = assegna(t), arena = altezza(t, posto);
    const passi = Math.max(...t.map((x) => x[3])) + 1;
    const limite = Math.max(...Array.from({ length: passi }, (_, k) => t.filter((x) => x[2] <= k && k <= x[3]).reduce((s, x) => s + x[1], 0)));
    b('.passo').innerHTML = `<b>${nome}: ${CRITERI[c]}</b><p>Arena di ${arena} byte; limite inferiore ${limite}${
      arena === limite ? ', raggiunto.' : `, superato di ${arena - limite}.`}</p>`;
    b('table').innerHTML = `<thead><tr><th scope="col">Tensore (byte)</th>${Array.from({ length: passi }, (_, k) => `<th scope="col">passo ${k}</th>`).join('')}</tr></thead>
      <tbody>${t.map((x, i) => `<tr><th scope="row">${x[0]} (${x[1]})</th>${Array.from({ length: passi }, (_, k) =>
        (x[2] <= k && k <= x[3] ? `<td class="${i % 2 ? 'kr' : 'hw'}">${posto[i]}–${posto[i] + x[1] - 1}</td>` : '<td></td>')).join('')}</tr>`).join('')}</tbody>`;
  }
  b('[data-c]').onclick = () => { c = (c + 1) % CRITERI.length; disegna(); };
  b('[data-g]').onclick = () => { g = (g + 1) % GRAFI.length; disegna(); };
  disegna();
}
