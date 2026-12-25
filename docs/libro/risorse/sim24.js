/* Capitolo 24: intrecci di due task, a mano e tutti insieme */
{
  const box = document.getElementById('sim-sim24');
  /* Ogni passo: [testo, funzione(stato) che restituisce il nuovo valore di pc, o null se non può avanzare] */
  const PROVE = [
    { nome: 'Contatore senza protezione', inizio: { c: 0, a: 0, b: 0 },
      task: [0, 1].map((i) => [
        ['legge il contatore', (s) => { s['ab'[i]] = s.c; return 1; }],
        ['scrive il valore letto + 1', (s) => { s.c = s['ab'[i]] + 1; return 2; }]]),
      vede: (s) => `contatore = ${s.c}`, errore: (s) => s.c !== 2, male: 'il contatore vale 1 invece di 2' },
    { nome: 'Controllare, poi addormentarsi', inizio: { c: 0, d: 0, letto: 0 },
      task: [[
        ['A legge se c’è un dato', (s) => { s.letto = s.c; return 1; }],
        ['A, se non ce n’era, si addormenta', (s) => { if (s.letto) return 3; s.d = 1; return 2; }],
        ['A aspetta di essere svegliato', (s) => (s.d ? null : 3)]], [
        ['B deposita il dato', (s) => { s.c = 1; return 1; }],
        ['B sveglia chi dorme', (s) => { s.d = 0; return 2; }]]],
      vede: (s) => `dato ${s.c ? 'presente' : 'assente'}, A ${s.d ? 'dorme' : 'sveglio'}`,
      errore: (s) => s.pc[0] < s.fine[0], male: 'A dorme per sempre, con il dato già presente' },
    { nome: 'Lo stesso, controllo e sonno atomici', inizio: { c: 0, d: 0 },
      task: [[
        ['A controlla e, se serve, si addormenta', (s) => { if (s.c) return 2; s.d = 1; return 1; }],
        ['A aspetta di essere svegliato', (s) => (s.d ? null : 2)]], [
        ['B deposita il dato', (s) => { s.c = 1; return 1; }],
        ['B sveglia chi dorme', (s) => { s.d = 0; return 2; }]]],
      vede: (s) => `dato ${s.c ? 'presente' : 'assente'}, A ${s.d ? 'dorme' : 'sveglio'}`,
      errore: (s) => s.pc[0] < s.fine[0], male: 'A dorme per sempre' },
  ];
  let q = 0, stato, storia;
  box.innerHTML = `<div class="com"><button type="button" class="pri" data-a>Passo di A</button>
    <button type="button" class="pri" data-b>Passo di B</button><button type="button" data-t>Tutti gli intrecci</button>
    <button type="button" data-e>Altro programma</button><button type="button" data-v>Ricomincia</button></div>
    <div class="passo" aria-live="polite"></div><div class="scorri" tabindex="0"><table class="cache"></table></div>`;
  const b = (s) => box.querySelector(s);
  const nuovo = () => ({ ...PROVE[q].inizio, pc: [0, 0], fine: PROVE[q].task.map((t) => t.length) });
  const copia = (s) => ({ ...s, pc: [...s.pc] });
  function avanza(s, i) {
    const p = PROVE[q].task[i][s.pc[i]];
    if (!p) return null;
    const t = copia(s), pc = p[1](t);
    if (pc === null) return null;
    t.pc[i] = pc;
    return t;
  }
  const fermo = (s) => !avanza(s, 0) && !avanza(s, 1);
  function disegna(titolo, testo) {
    const v = PROVE[q];
    b('[data-a]').disabled = !avanza(stato, 0); b('[data-b]').disabled = !avanza(stato, 1);
    b('.passo').innerHTML = `<b>${titolo}</b><p>${testo}</p>`;
    b('table').innerHTML = `<tbody>${[0, 1].map((i) => `<tr><th scope="row">Task ${'AB'[i]}</th><td class="${i ? 'kr' : 'us'}">${
      v.task[i].map((p, k) => (k === stato.pc[i] ? `<b>[${p[0]}]</b>` : p[0])).join(' · ')}</td></tr>`).join('')}
      <tr><th scope="row">Stato</th><td class="hw">${v.vede(stato)}</td></tr>
      <tr><th scope="row">Eseguiti</th><td>${storia.join(' ') || '—'}</td></tr></tbody>`;
  }
  function passo(i) {
    stato = avanza(stato, i); storia.push('AB'[i]);
    const v = PROVE[q];
    if (!fermo(stato)) disegna(`Passo di ${'AB'[i]}`, 'Scegliere chi esegue il prossimo.');
    else disegna(v.errore(stato) ? 'Errore' : 'Fine corretta', v.errore(stato) ? `Con l’ordine ${storia.join('')}: ${v.male}.` : 'Con quest’ordine va tutto bene. Provare un altro.');
  }
  function tutti() {
    let buoni = 0, cattivi = 0, esempio = '';
    const visita = (s, via) => {
      let mosso = false;
      [0, 1].forEach((i) => { const t = avanza(s, i); if (t) { mosso = true; visita(t, via + 'AB'[i]); } });
      if (!mosso) { if (PROVE[q].errore(s)) { cattivi++; esempio ||= via; } else buoni++; }
    };
    visita(nuovo(), '');
    disegna(`${buoni + cattivi} intrecci, ${cattivi} ${cattivi === 1 ? 'sbagliato' : 'sbagliati'}`, cattivi ? `Un ordine che fallisce: ${esempio}. Ripeterlo a mano.` : 'Nessun ordine porta a un errore.');
  }
  function via() { stato = nuovo(); storia = []; disegna(PROVE[q].nome, 'Far avanzare i due task nell’ordine che si vuole.'); }
  b('[data-a]').onclick = () => passo(0); b('[data-b]').onclick = () => passo(1); b('[data-t]').onclick = tutti;
  b('[data-v]').onclick = via; b('[data-e]').onclick = () => { q = (q + 1) % PROVE.length; via(); };
  via();
}
