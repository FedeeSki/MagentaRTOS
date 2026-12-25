/* Capitolo 22: disciplina di linea, modalità canonica e raw */
{
  const box = document.getElementById('sim-sim22');
  let raw = false, riga, letto, schermo;
  const TASTI = [['l', 'l'], ['s', 's'], ['x', 'x'], ['Cancella', 'canc'], ['Invio', 'invio'], ['Ctrl+C', 'c'], ['Ctrl+D', 'd']];
  box.innerHTML = `<div class="com">${TASTI.map(([n, k], i) => `<button type="button"${i === 0 ? ' class="pri"' : ''} data-k="${k}">${n}</button>`).join('')}
    <button type="button" data-m></button><button type="button" data-v>Ricomincia</button></div>
    <div class="passo" aria-live="polite"></div><div class="scorri" tabindex="0"><table class="cache"></table></div>`;
  const b = (s) => box.querySelector(s);

  function disegna(titolo, testo) {
    b('[data-m]').textContent = `Modalità: ${raw ? 'raw' : 'canonica'}`;
    b('.passo').innerHTML = `<b>${titolo}</b><p>${testo}</p>`;
    b('table').innerHTML = `<tbody>
      <tr><th scope="row">Schermo</th><td class="hw">${schermo || '—'}</td></tr>
      <tr><th scope="row">Riga nel kernel</th><td class="kr">${riga || '—'}</td></tr>
      <tr><th scope="row">Letture del programma</th><td class="us">${letto.length ? letto.map((x) => `[${x}]`).join(' ') : '—'}</td></tr></tbody>`;
  }
  function tasto(k) {
    const byte = { canc: '127', invio: '13', c: '3', d: '4' }[k] || k;
    if (raw) {
      letto.push(byte);
      disegna('Il byte passa subito al programma', `La lettura restituisce ${byte}. Nessuna eco, nessun segnale: decide il programma.`);
      return;
    }
    if (k === 'canc') {
      if (!riga) { disegna('Riga già vuota', 'Il kernel non ha nulla da cancellare. Il programma non lo saprà mai.'); return; }
      riga = riga.slice(0, -1); schermo = schermo.slice(0, -1);
      disegna('Il kernel corregge la riga', 'Il programma non vedrà né il carattere né la cancellazione.');
    } else if (k === 'invio') {
      letto.push(`${riga}\\n`); riga = ''; schermo += '⏎';
      disegna('La riga viene consegnata', 'La lettura che era in attesa restituisce l’intera riga, con il carattere di fine riga.');
    } else if (k === 'c') {
      riga = ''; schermo += '^C';
      disegna('SIGINT al gruppo in primo piano', 'La riga in corso viene scartata. Il programma non legge alcun byte: riceve un segnale, che di norma lo termina.');
    } else if (k === 'd') {
      if (riga) { letto.push(riga); riga = ''; disegna('Consegna senza fine riga', 'Ctrl+D consegna ciò che c’è. Non è una fine del file, perché la lettura ha restituito dei byte.'); } else { letto.push('0 byte'); disegna('Una lettura da zero byte', 'La riga era vuota: il programma lo interpreta come fine dell’ingresso.'); }
    } else {
      riga += k; schermo += k;
      disegna('Eco e attesa', 'Il kernel mostra il carattere e lo conserva. Il programma sta ancora aspettando.');
    }
  }
  function via() {
    riga = ''; letto = []; schermo = '';
    disegna(raw ? 'Il programma riceve ogni tasto' : 'Il kernel raccoglie una riga', 'Un programma è in attesa su una lettura.');
  }
  for (const t of box.querySelectorAll('[data-k]')) t.onclick = () => tasto(t.dataset.k);
  b('[data-m]').onclick = () => { raw = !raw; via(); };
  b('[data-v]').onclick = via;
  via();
}
