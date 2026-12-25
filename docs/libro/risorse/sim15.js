/* Capitolo 15: quale regione della MPU decide un accesso */
{
  const box = document.getElementById('sim-sim15');
  const ZONE = {
    'Codice in flash': { da: 'flash' }, 'Segreti in flash': { da: 'segreti' }, 'Dati del kernel': { da: 'kernel' },
    'Pila di A': { da: 'pilaA' }, 'Pila di B': { da: 'pilaB' }, 'Dati di A': { da: 'datiA' },
    'Buffer condiviso': { da: 'comune' }, 'Registri di UART1': { da: 'uart' }, 'Indirizzo 0': { da: 'zero' },
  };
  const REG_A = { pilaA: [1, 'rw'], datiA: [2, 'rw'], comune: [3, 'rw'], uart: [4, 'rw'] };
  const REG_B = { pilaB: [1, 'rw'], comune: [2, 'r'] };
  const TASK = {
    'Task A': { reg: REG_A }, 'Task B': { reg: REG_B },
    'Kernel in una system call di A': { reg: REG_A, priv: true },
    'Kernel in una system call di B': { reg: REG_B, priv: true },
  };
  const OP = { 'leggere': 'r', 'scrivere': 'w', 'eseguire': 'x' };
  const opz = (v) => Object.keys(v).map((x) => `<option>${x}</option>`).join('');
  box.innerHTML = `<div class="com"><label>Chi <select data-t>${opz(TASK)}</select></label>
    <label>Vuole <select data-o>${opz(OP)}</select></label><label>Dove <select data-z>${opz(ZONE)}</select></label></div>
    <div class="passo" aria-live="polite"></div><div class="scorri" tabindex="0"><table class="cache"></table></div>`;
  const [st, so, sz] = box.querySelectorAll('select');

  function decidi(chi, z, op) {
    const { reg, priv } = TASK[chi];
    if (z === 'flash') {
      if (op === 'w') return [false, 'La regione 0 è in sola lettura, anche per il kernel.'];
      return [true, 'Regione 0: lettura ed esecuzione.'];
    }
    if (reg[z]) {
      const [n, p] = reg[z];
      if (op === 'x') return [false, `Regione ${n}: i dati non si eseguono${priv ? ', nemmeno dal kernel' : ''}.`];
      if (!p.includes(op)) return [false, `Regione ${n}: sola lettura${priv ? ', anche per il kernel' : ''}.`];
      return [true, `Regione ${n}: ${p === 'rw' ? 'lettura e scrittura' : 'sola lettura'}.`];
    }
    if (!priv) return [false, z === 'segreti' ? 'La regione 0 finisce prima dei segreti e nessun’altra li copre.' : 'Nessuna regione del task copre l’indirizzo.'];
    if (z === 'uart' && op === 'x') return [false, 'La mappa di fondo non permette di eseguire dalle periferiche.'];
    return [true, 'Nessuna regione copre l’indirizzo e il codice è privilegiato: la mappa di fondo non lo vieta.'];
  }
  function disegna() {
    const chi = st.value, z = ZONE[sz.value].da, op = OP[so.value];
    const [ok, perche] = decidi(chi, z, op);
    box.querySelector('.passo').innerHTML = `<b>${ok ? 'Permesso' : 'Guasto'}</b><p>${perche}</p>`;
    const righe = Object.entries(ZONE).map(([nome, v]) => `<tr><th scope="row">${nome}</th>${Object.values(OP).map((o) => {
      const si = decidi(chi, v.da, o)[0];
      return `<td class="${v.da === z && o === op ? (si ? 'hw' : 'kr') : ''}">${si ? 'sì' : 'no'}</td>`;
    }).join('')}</tr>`);
    box.querySelector('table').innerHTML = `<thead><tr><th></th>${Object.keys(OP).map((o) => `<th>${o}</th>`).join('')}</tr></thead><tbody>${righe.join('')}</tbody>`;
  }
  [st, so, sz].forEach((e) => { e.onchange = disegna; });
  disegna();
}
