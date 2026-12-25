/* Capitolo 20: finestra di quattro segmenti, riscontri cumulativi, ritrasmissione rapida e timer */
{
  const box = document.getElementById('sim-sim20');
  const N = 10, W = 4;
  let base, prossimo, atteso, avuti, volo, dup, timer, inviati;
  box.innerHTML = `<div class="com"><button type="button" class="pri" data-i>Invia</button><button type="button" data-c>Consegna il primo in viaggio</button>
    <button type="button" data-p>Perdilo</button><button type="button" data-t>Scade il timer</button><button type="button" data-v>Ricomincia</button></div>
    <div class="passo" aria-live="polite"></div><div class="scorri" tabindex="0"><table class="cache"></table></div>`;
  const b = (s) => box.querySelector(s);

  function disegna(titolo, testo) {
    b('[data-i]').disabled = prossimo >= N || prossimo >= base + W;
    b('[data-c]').disabled = b('[data-p]').disabled = !volo.length;
    b('[data-t]').disabled = base >= prossimo || volo.length > 0;
    b('.passo').innerHTML = `<b>${titolo}</b><p>${testo}</p>`;
    let invio = '', arrivo = '';
    for (let i = 0; i < N; i++) {
      const s = i < base ? ['us', 'riscontrato'] : volo.includes(i) ? ['hw', 'in viaggio'] : i < prossimo ? ['kr', 'in attesa'] : i < base + W ? ['', 'inviabile'] : ['', '—'];
      invio += `<td class="${s[0]}">${s[1]}</td>`;
      arrivo += i < atteso ? '<td class="us">consegnato</td>' : avuti.has(i) ? '<td class="hw">conservato</td>' : '<td>—</td>';
    }
    b('table').innerHTML = `<thead><tr><td></td>${[...Array(N).keys()].map((i) => `<th scope="col">${i}</th>`).join('')}</tr></thead>
      <tbody><tr><th scope="row">Invio</th>${invio}</tr><tr><th scope="row">Arrivo</th>${arrivo}</tr></tbody>`;
    if (base >= N) b('.passo').innerHTML = `<b>Tutto riscontrato</b><p>${N} segmenti consegnati con ${inviati} invii.</p>`;
  }
  function invia() {
    volo.push(prossimo); inviati++;
    const s = prossimo++;
    disegna(`Inviato il segmento ${s}`, prossimo >= base + W ? 'La finestra è piena: bisogna attendere un riscontro.' : `In viaggio o in attesa: ${prossimo - base} su ${W}.`);
  }
  function consegna() {
    const s = volo.shift();
    avuti.add(s);
    while (avuti.has(atteso)) atteso++;
    if (atteso > base) {
      base = atteso; dup = 0;
      disegna(`Arriva ${s}, riscontro ${atteso}`, 'Il bordo della finestra avanza.');
    } else if (s < base) {
      disegna(`Arriva di nuovo ${s}`, `Era già stato ricevuto. Il ricevente ripete il riscontro ${atteso}.`);
    } else {
      dup++;
      if (dup === 3) {
        volo.push(base); inviati++;
        disegna(`Arriva ${s}, terzo riscontro ripetuto`, `Tre duplicati bastano: il segmento ${base} viene ritrasmesso subito, senza attendere il timer.`);
      } else disegna(`Arriva ${s}, ma manca ${atteso}`, `Il segmento viene conservato e si ripete il riscontro ${atteso}. Duplicati: ${dup}.`);
    }
  }
  function perdi() {
    const s = volo.shift();
    disegna(`Il segmento ${s} è andato perso`, 'Nessuno lo sa ancora: chi invia nota solo che il riscontro non arriva.');
  }
  function scade() {
    timer++; dup = 0;
    volo.push(base); inviati++;
    disegna('Il timer è scaduto', `Si ritrasmette il segmento ${base}, il primo non riscontrato. Attese del timer: ${timer}.`);
  }
  function via() {
    base = prossimo = atteso = dup = timer = inviati = 0;
    avuti = new Set(); volo = [];
    disegna('Dieci segmenti, finestra di quattro', 'Il riscontro indica il prossimo segmento atteso.');
  }
  b('[data-i]').onclick = invia; b('[data-c]').onclick = consegna; b('[data-p]').onclick = perdi; b('[data-t]').onclick = scade; b('[data-v]').onclick = via;
  via();
}
