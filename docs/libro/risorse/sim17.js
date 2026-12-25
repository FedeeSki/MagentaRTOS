/* Capitolo 17: riavvio, attesa crescente e quarantena */
{
  const box = document.getElementById('sim-sim17');
  const LIMITE = 3, FINESTRA = 10;
  let ora, conto, ultimo, fermo, totale, storia;
  box.innerHTML = `<div class="com"><button type="button" class="pri" data-g>Guasto</button><button type="button" data-t="1">Passa 1 s</button>
    <button type="button" data-t="10">Passa 10 s</button><button type="button" data-v>Ricomincia</button></div>
    <div class="passo" aria-live="polite"></div><div class="scorri" tabindex="0"><table class="cache"></table></div>`;
  const bg = box.querySelector('[data-g]');

  function disegna(titolo, testo) {
    bg.disabled = fermo;
    box.querySelector('.passo').innerHTML = `<b>${titolo}</b><p>${testo}</p>`;
    const riga = (n, v, c = '') => `<tr><th scope="row">${n}</th><td class="${c}">${v}</td></tr>`;
    box.querySelector('table').innerHTML = `<tbody>${riga('Tempo', `${ora} s`)}${riga('Stato', fermo ? 'in quarantena' : 'in esecuzione', fermo ? 'kr' : 'hw')}
      ${riga('Guasti recenti', `${conto} (limite ${LIMITE})`)}${riga('Guasti totali', totale)}${riga('Istanti dei guasti', storia.join(', ') || 'nessuno')}</tbody>`;
  }
  function guasto() {
    const azzera = conto === 0 || ora - ultimo >= FINESTRA;
    conto = azzera ? 1 : conto + 1;
    const distanza = ultimo === null ? '' : `Dall’ultimo guasto sono passati ${ora - ultimo} s: il conteggio ${azzera ? 'riparte da 1' : 'sale'}. `;
    ultimo = ora;
    totale++;
    storia.push(`${ora} s`);
    if (conto > LIMITE) {
      fermo = true;
      disegna('Quarantena', `${distanza}Il limite è superato: il task non riparte più.`);
    } else {
      disegna(`Riparte dopo ${50 * conto} ms`, `${distanza}Domini privati e pila vengono azzerati.`);
    }
  }
  function via() {
    ora = 0; conto = 0; ultimo = null; fermo = false; totale = 0; storia = [];
    disegna('Task riavviabile appena creato', 'Limite di 3 riavvii, finestra di 10 secondi.');
  }
  bg.onclick = guasto;
  box.querySelectorAll('[data-t]').forEach((b) => {
    b.onclick = () => { ora += +b.dataset.t; disegna(`Sono passati ${b.dataset.t} s`, fermo ? 'La quarantena non scade.' : 'Il conteggio si rivaluta solo al prossimo guasto.'); };
  });
  box.querySelector('[data-v]').onclick = via;
  via();
}
