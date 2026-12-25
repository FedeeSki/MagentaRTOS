/* Capitolo 19: togliere la corrente durante una riscrittura, sul posto o con copy-on-write */
{
  const box = document.getElementById('sim-sim19');
  const META = '½';
  const PIANI = [
    { nome: 'Sul posto', passi: [[2, 'cancella'], [2, 'B1'], [3, 'cancella'], [3, 'B2']] },
    { nome: 'Copy-on-write', passi: [[4, 'cancella'], [4, 'B1'], [5, 'cancella'], [5, 'B2'], [1, 'cancella'], [1, 'seq 8 → 10, 11']] },
  ];
  const COL = ['superblock 0', 'superblock 1', 'settore 8', 'settore 9', 'settore 10', 'settore 11'];
  let modo = 1, fatto, celle, spento;
  box.innerHTML = `<div class="com"><button type="button" class="pri" data-a>Passo</button><button type="button" data-t>Togli la corrente</button>
    <button type="button" data-v>Ricomincia</button><button type="button" data-m></button></div>
    <div class="passo" aria-live="polite"></div><div class="scorri" tabindex="0"><table class="cache"></table></div>`;
  const ba = box.querySelector('[data-a]'), bt = box.querySelector('[data-t]'), bm = box.querySelector('[data-m]');

  function disegna(titolo, testo) {
    const fine = fatto >= PIANI[modo].passi.length;
    ba.disabled = spento || fine;
    bt.disabled = spento;
    bm.textContent = `Passa a: ${PIANI[1 - modo].nome.toLowerCase()}`;
    box.querySelector('.passo').innerHTML = `<b>${titolo}</b><p>${testo}</p>`;
    const classe = (v, i) => (v === '' || v === 'libero' ? '' : v.includes(META) ? 'us' : i < 2 ? 'kr' : 'hw');
    box.querySelector('table').innerHTML = `<thead><tr>${COL.map((c) => `<th scope="col">${c}</th>`).join('')}</tr></thead>
      <tbody><tr>${celle.map((v, i) => `<td class="${classe(v, i)}">${v || 'vuoto'}</td>`).join('')}</tr></tbody>`;
  }
  function applica(meta) {
    const [c, cosa] = PIANI[modo].passi[fatto];
    if (meta) celle[c] = cosa === 'cancella' ? `${META} cancellato` : `${META} ${cosa}`;
    else celle[c] = cosa === 'cancella' ? '' : cosa;
    return `${cosa === 'cancella' ? 'Cancellazione' : 'Scrittura'} del ${COL[c]}`;
  }
  function passo() {
    const t = applica(false);
    fatto++;
    const fine = fatto === PIANI[modo].passi.length;
    let testo = modo ? 'Il superblock 0 indica ancora i settori 8 e 9, intatti.' : 'Il vecchio contenuto di questo settore non esiste più.';
    if (fine) testo = modo ? 'Commit: da qui vale il nuovo contenuto. I settori 8 e 9 sono liberi.' : 'Il nuovo contenuto è completo.';
    disegna(t, testo);
  }
  function taglia() {
    const fine = fatto === PIANI[modo].passi.length;
    const dove = fine ? 'a operazione finita' : `durante: ${applica(true).toLowerCase()}`;
    spento = true;
    let esito;
    if (fine) esito = 'Al riavvio si legge B1 B2: il contenuto nuovo.';
    else if (modo) esito = `Al riavvio ${fatto >= 4 ? 'la CRC scarta il superblock 1 e ' : ''}si monta il superblock 0, sequenza 7. Si legge A1 A2: il contenuto vecchio, intero.`;
    else esito = `Al riavvio si trova «${celle[2] || 'vuoto'}» seguito da «${celle[3] || 'vuoto'}»: né il vecchio né il nuovo.`;
    disegna(`Corrente tolta ${dove}`, esito);
  }
  function via() {
    fatto = 0; spento = false;
    celle = ['seq 7 → 8, 9', modo ? 'il più vecchio' : 'non usato', 'A1', 'A2', 'libero', 'libero'];
    disegna(PIANI[modo].nome, 'Il file contiene A1 A2 e deve diventare B1 B2.');
  }
  ba.onclick = passo;
  bt.onclick = taglia;
  box.querySelector('[data-v]').onclick = via;
  bm.onclick = () => { modo = 1 - modo; via(); };
  via();
}
