/* Capitolo 9: ruota dei timer a due livelli, senza spostamenti tra livelli */
{
  const box = document.getElementById('sim-sim09');
  const N = 8;                       // posizioni per livello; granularità 1 e 8 tick
  let ora, prossimo, ruote, msg;

  function inizio() {
    ora = 0; prossimo = 1;
    ruote = [0, 1].map(() => Array.from({ length: N }, () => []));
    msg = 'Nessun timer attivo.';
  }
  function inserisci(d) {
    const fine = ora + d, n = 'T' + prossimo++;
    if (d < N) {
      ruote[0][fine % N].push({ n, fine, scatta: fine });
      msg = `${n}: attesa ${d}, livello 0, posizione ${fine} mod 8 = ${fine % N}. Scadrà esattamente a ${fine}.`;
    } else {
      const g = Math.ceil(fine / N);  // arrotondato per eccesso: mai in anticipo
      ruote[1][g % N].push({ n, fine, scatta: g * N });
      msg = `${n}: attesa ${d}, livello 1, granularità 8. Richiesto per ${fine}, scatterà a ${g * N}${g * N > fine ? `, con ${g * N - fine} tick di ritardo` : ''}.`;
    }
  }
  function tick() {
    ora++;
    const scaduti = ruote[0][ora % N].splice(0);
    if (ora % N === 0) scaduti.push(...ruote[1][(ora / N) % N].splice(0));
    msg = scaduti.length ? `Istante ${ora}: scadono ${scaduti.map((t) => `${t.n} (richiesto per ${t.fine})`).join(', ')}.`
      : `Istante ${ora}: esaminata la posizione ${ora % N} del livello 0, vuota${ora % N === 0 ? `, e la ${(ora / N) % N} del livello 1` : ''}.`;
  }
  box.innerHTML = `<div class="com"><label>Attesa <select>${[1, 3, 7, 8, 13, 20, 37, 50].map((v) => `<option${v === 3 ? ' selected' : ''}>${v}</option>`).join('')}</select></label>
    <button type="button">Inserisci</button><button type="button" class="pri">Avanza di 1 tick</button><button type="button">Ricomincia</button></div>
    <div class="passo" aria-live="polite"></div><div class="scorri" tabindex="0"><table class="cache"></table></div>`;
  const s = box.querySelector('select'), [ins, av, ri] = box.querySelectorAll('button');
  function disegna() {
    box.querySelector('.passo').innerHTML = `<b>Istante ${ora}</b><p>${msg}</p>`;
    const cur = [ora % N, Math.floor(ora / N) % N];
    box.querySelector('table').innerHTML = `<thead><tr><th>Posizione</th>${ruote[0].map((_, i) => `<th>${i}</th>`).join('')}</tr></thead><tbody>${ruote.map((r, l) => `<tr><th scope="row">Livello ${l}</th>${r.map((q, i) => `<td class="${i === cur[l] ? 'kr' : q.length ? 'us' : ''}">${q.length ? q.map((t) => t.n).join(' ') : '–'}</td>`).join('')}</tr>`).join('')}</tbody>`;
  }
  ins.onclick = () => { inserisci(Number(s.value)); disegna(); };
  av.onclick = () => { tick(); disegna(); };
  ri.onclick = () => { inizio(); disegna(); };
  inizio(); disegna();
}
