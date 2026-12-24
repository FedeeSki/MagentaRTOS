/* Capitolo 4: stati di tre task a priorità diversa, un semaforo e il tempo */
{
  const box = document.getElementById('sim-sim04');
  let T, sem, ora, msg;
  const pronti = () => T.filter((t) => t.s === 'READY' || t.s === 'RUNNING');
  const corr = () => T.find((t) => t.s === 'RUNNING');

  function pianifica(testo) {
    const c = corr(), n = pronti().reduce((a, b) => (b.p > a.p ? b : a));
    if (c && c !== n) { c.s = 'READY'; testo += ` ${n.n} è più urgente di ${c.n}: lo sostituisce.`; }
    else if (!c) testo += ` Lo scheduler sceglie ${n.n}.`;
    n.s = 'RUNNING';
    msg = testo;
  }
  function inizio() {
    T = [{ n: 'A', p: 3 }, { n: 'B', p: 2 }, { n: 'Idle', p: 0 }].map((t) => ({ ...t, s: 'READY', fino: 0 }));
    sem = 0; ora = 0;
    pianifica('I task sono stati creati, tutti READY.');
  }
  const azioni = {
    'OS_Delay(3)': () => { const c = corr(); c.s = 'SLEEPING'; c.fino = ora + 3; pianifica(`${c.n} attende l’istante ${c.fino} ed esce dalla coda.`); },
    'Attendi semaforo': () => {
      const c = corr();
      if (sem > 0) { sem--; pianifica(`Il semaforo era disponibile: ${c.n} prosegue senza bloccarsi.`); }
      else { c.s = 'BLOCKED'; pianifica(`Il semaforo vale 0: ${c.n} si blocca ed esce dalla coda.`); }
    },
    'Termina': () => { const c = corr(); c.s = 'TERMINATED'; pianifica(`${c.n} termina e non verrà più eseguito.`); },
    'Interruzione: segnala': () => {
      const w = T.filter((t) => t.s === 'BLOCKED').sort((a, b) => b.p - a.p)[0];
      if (w) { w.s = 'READY'; pianifica(`Il semaforo sveglia ${w.n}, che torna READY.`); }
      else { sem++; pianifica('Nessuno attende: il semaforo ricorda il segnale.'); }
    },
    'Passa 1 tick': () => {
      ora++;
      const w = T.filter((t) => t.s === 'SLEEPING' && t.fino <= ora);
      w.forEach((t) => { t.s = 'READY'; });
      pianifica(w.length ? `Istante ${ora}: ritardo scaduto per ${w.map((t) => t.n).join(' e ')}.` : `Istante ${ora}: nessun ritardo scaduto.`);
    },
  };
  box.innerHTML = `<div class="com">${Object.keys(azioni).map((a) => `<button type="button">${a}</button>`).join('')}<button type="button" class="pri">Ricomincia</button></div>
    <div class="passo" aria-live="polite"></div><div class="scorri" tabindex="0"><table class="cache"></table></div>`;
  const b = [...box.querySelectorAll('button')];
  function disegna() {
    const c = corr();
    b.slice(0, 3).forEach((x) => { x.disabled = c.n === 'Idle'; });   // Idle non può attendere né terminare
    box.querySelector('.passo').innerHTML = `<span class="chi kr">In esecuzione: ${c.n}</span><b>Istante ${ora}, semaforo ${sem}</b><p>${msg}</p>`;
    box.querySelector('table').innerHTML = `<thead><tr><th>Task</th><th>Priorità</th><th>Stato</th><th>Coda dei pronti</th><th>Attesa</th></tr></thead><tbody>${T.map((t) => {
      const q = t.s === 'READY' || t.s === 'RUNNING';
      return `<tr><th scope="row">${t.n}</th><td>${t.p}</td><td class="${t.s === 'RUNNING' ? 'kr' : q ? 'us' : ''}">${t.s}</td><td>${q ? 'sì' : 'no'}</td><td>${t.s === 'SLEEPING' ? 'istante ' + t.fino : t.s === 'BLOCKED' ? 'semaforo' : '–'}</td></tr>`;
    }).join('')}</tbody>`;
  }
  Object.values(azioni).forEach((f, i) => { b[i].onclick = () => { f(); disegna(); }; });
  b[5].onclick = () => { inizio(); disegna(); };
  inizio(); disegna();
}
