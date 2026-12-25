/* Capitolo 13: coda di messaggi con consegna diretta e promozione del mittente in attesa */
{
  const box = document.getElementById('sim-sim13');
  const N = 2;
  const PRIO = { 'S1': 10, 'S2': 20 };
  let coda, attesa, ricevente, conta, ricevuti, msg;
  box.innerHTML = `<div class="com"><button type="button" class="pri" data-s="S1">S1 invia</button><button type="button" class="pri" data-s="S2">S2 invia</button>
    <button type="button" class="pri" data-r>R riceve</button><button type="button" data-v>Ricomincia</button></div>
    <div class="passo" aria-live="polite"></div><div class="scorri" tabindex="0"><table class="cache"></table></div>`;
  const bs = [...box.querySelectorAll('[data-s]')], br = box.querySelector('[data-r]');

  function invia(s) {
    const m = `${s}-${++conta[s]}`;
    if (ricevente && !coda.length) {
      ricevente = false; ricevuti.push(m);
      msg = [`Consegna diretta di ${m}`, 'R era in attesa: il messaggio passa nel suo buffer senza entrare nella coda.'];
    } else if (coda.length < N) {
      coda.push(m);
      msg = [`${m} entra nella coda`, 'C’era un posto libero: il mittente prosegue.'];
    } else {
      attesa.push({ s, m });
      msg = [`${s} attende`, `La coda è piena: ${m} resta nel buffer di ${s}.`];
    }
    disegna();
  }
  function ricevi() {
    if (!coda.length) {
      ricevente = true;
      msg = ['R attende', 'La coda è vuota: il ricevente si sospende.'];
    } else {
      const m = coda.shift();
      ricevuti.push(m);
      msg = [`R riceve ${m}`, 'È il messaggio più vecchio della coda.'];
      if (attesa.length) {
        let k = 0;
        attesa.forEach((a, i) => { if (PRIO[a.s] > PRIO[attesa[k].s]) k = i; });
        const [a] = attesa.splice(k, 1);
        coda.push(a.m);
        msg[1] += ` Il posto liberato va a ${a.m}, del mittente in attesa più urgente, ${a.s}, che torna pronto.`;
      }
    }
    disegna();
  }
  function disegna() {
    bs.forEach((b) => { b.disabled = attesa.some((a) => a.s === b.dataset.s); });
    br.disabled = ricevente;
    box.querySelector('.passo').innerHTML = `<b>${msg[0]}</b><p>${msg[1]}</p>`;
    const riga = (n, v, c = '') => `<tr><th scope="row">${n}</th><td class="${c}">${v}</td></tr>`;
    box.querySelector('table').innerHTML = `<tbody>${Array.from({ length: N }, (_, i) => riga(i ? 'Coda, posto successivo' : 'Coda, prossimo a uscire', coda[i] || 'libero', coda[i] ? 'kr' : '')).join('')}
      ${riga('Mittenti in attesa', attesa.map((a) => `${a.s} (${a.m})`).join(', ') || 'nessuno')}
      ${riga('Ricevente R', ricevente ? 'in attesa' : 'pronto', ricevente ? 'hw' : '')}
      ${riga('Ricevuti', ricevuti.slice(-8).join(', ') || 'nessuno')}</tbody>`;
  }
  function via() {
    coda = []; attesa = []; ricevente = false; conta = { S1: 0, S2: 0 }; ricevuti = [];
    msg = ['Coda vuota, due posti', 'S1 ha priorità 10, S2 priorità 20.'];
    disegna();
  }
  bs.forEach((b) => { b.onclick = () => invia(b.dataset.s); });
  br.onclick = ricevi;
  box.querySelector('[data-v]').onclick = via;
  via();
}
