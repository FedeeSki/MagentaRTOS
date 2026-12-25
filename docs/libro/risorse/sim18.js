/* Capitolo 18: quanta CPU prende la ricezione con tre politiche */
{
  const box = document.getElementById('sim-sim18');
  const PASSO = 2500, MAX = 35000, QUOTA = 0.6;
  let arrivi = 5000, scelta = 0;
  const NOMI = ['A: un’interruzione per pacchetto', 'B: maschera e interroga', 'C: come B, con budget del 60%'];
  box.innerHTML = `<div class="com"><button type="button" data-p="1" class="pri">Più arrivi</button><button type="button" data-p="-1">Meno arrivi</button>
    ${['A', 'B', 'C'].map((n, i) => `<button type="button" data-s="${i}" aria-pressed="false">Politica ${n}</button>`).join('')}</div>
    <div class="passo" aria-live="polite"></div><div class="scorri" tabindex="0"><table class="cache"></table></div>`;
  const pc = (v) => `${Math.round(v * 100)}%`;
  const num = (v) => Math.round(v).toLocaleString('it-IT');

  function calcola(l, s) {
    if (s === 0) {
      const irq = Math.min(1, l * 30e-6), fatti = Math.min(l, (1 - irq) / 70e-6);
      return { irq, task: fatti * 70e-6, fatti };
    }
    const tetto = s === 1 ? 1 : QUOTA;
    const task = Math.min(tetto, l * 100e-6);
    return { irq: Math.min(l * 10e-6, tetto - task), task, fatti: task / 100e-6 };
  }
  function disegna() {
    const r = calcola(arrivi, scelta), libera = Math.max(0, 1 - r.irq - r.task);
    let testo;
    if (r.fatti < 1) testo = 'Livelock: la CPU riceve soltanto. Nessun pacchetto viene elaborato fino in fondo.';
    else if (arrivi - r.fatti < 1) testo = 'Il carico è sostenuto: tutti i pacchetti vengono elaborati.';
    else if (scelta === 0) testo = 'Oltre la saturazione, ogni pacchetto in più toglie tempo all’elaborazione di quelli già ricevuti.';
    else if (scelta === 1) testo = 'I pacchetti in eccesso si perdono nel dispositivo senza costare CPU. Alle applicazioni non resta però nulla.';
    else testo = 'Il driver si ferma al 60%. Si elaborano meno pacchetti, ma le applicazioni continuano a girare.';
    box.querySelector('.passo').innerHTML = `<b>${NOMI[scelta]}</b><p>${testo}</p>`;
    const riga = (n, v, c = '') => `<tr><th scope="row">${n}</th><td class="${c}">${v}</td></tr>`;
    box.querySelector('table').innerHTML = `<tbody>${riga('Arrivati al secondo', num(arrivi))}${riga('Elaborati al secondo', num(r.fatti), 'kr')}
      ${riga('Persi al secondo', num(arrivi - r.fatti))}${riga('CPU nelle interruzioni', pc(r.irq), 'hw')}${riga('CPU nel task del driver', pc(r.task), 'kr')}
      ${riga('CPU per le applicazioni', pc(libera), 'us')}</tbody>`;
    box.querySelectorAll('[data-s]').forEach((b) => b.setAttribute('aria-pressed', String(+b.dataset.s === scelta)));
    box.querySelector('[data-p="1"]').disabled = arrivi >= MAX;
    box.querySelector('[data-p="-1"]').disabled = arrivi <= PASSO;
  }
  box.querySelectorAll('[data-p]').forEach((b) => { b.onclick = () => { arrivi = Math.min(MAX, Math.max(PASSO, arrivi + PASSO * +b.dataset.p)); disegna(); }; });
  box.querySelectorAll('[data-s]').forEach((b) => { b.onclick = () => { scelta = +b.dataset.s; disegna(); }; });
  disegna();
}
