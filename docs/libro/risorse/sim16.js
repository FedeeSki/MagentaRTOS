/* Capitolo 16: i controlli che il kernel compie su una richiesta, in ordine */
{
  const box = document.getElementById('sim-sim16');
  const BASE = ['IPC_CREATE', 'IPC_LOOKUP', 'GPIO'];
  const CHI = {
    'Task utente': { cap: BASE, priv: false, pieni: 0 },
    'Task utente con quota esaurita': { cap: BASE, priv: false, pieni: 4 },
    'Task senza capability': { cap: [], priv: false, pieni: 0 },
    'Task utente amministratore': { cap: [...BASE, 'IPC_ADMIN', 'REBOOT', 'FAULT_VIEW', 'NET_INFO'], priv: false, pieni: 0 },
    'Task privilegiato': { cap: null, priv: true, pieni: 0 },
  };
  const ha = (c) => [`ha la capability ${c}`, (t) => t.priv || t.cap.includes(c)];
  const nonRis = ['l’oggetto non è riservato al kernel', (t) => t.priv];
  const si = (testo) => [testo, () => true];
  const OP = {
    'Cercare per nome un semaforo altrui': [ha('IPC_LOOKUP'), si('l’oggetto non è riservato al kernel')],
    'Creare un semaforo': [si('nel pool c’è posto'), ha('IPC_CREATE'), ['è sotto la quota di 4 oggetti', (t) => t.priv || t.pieni < 4], si('resta libera la riserva di 4 posti')],
    'Segnalare un semaforo altrui con l’handle indovinato': [si('l’handle indica un oggetto esistente'), si('l’oggetto non è riservato al kernel'), ['il task ha creato l’oggetto o lo ha trovato per nome', (t) => t.priv]],
    'Trovare per nome un semaforo altrui, poi segnalarlo': [ha('IPC_LOOKUP'), si('l’handle indica un oggetto esistente'), si('l’oggetto non è riservato al kernel'), si('il task ha creato l’oggetto o lo ha trovato per nome')],
    'Segnalare un oggetto riservato al kernel': [si('l’handle indica un oggetto esistente'), nonRis],
    'Distruggere l’oggetto di un altro task': [si('l’oggetto non è riservato al kernel'), ['è il creatore o ha IPC_ADMIN', (t) => t.priv || t.cap.includes('IPC_ADMIN')]],
    'Distruggere un oggetto condiviso nato all’avvio': [si('l’oggetto non è riservato al kernel'), ['ha privilegio: senza, gli oggetti dell’avvio non si distruggono', (t) => t.priv]],
    'Accendere il piedino 14': [ha('GPIO'), ['il piedino è nella maschera del task', () => true]],
    'Accendere il piedino 23 (radio)': [ha('GPIO'), ['il piedino è nella maschera del task', (t) => t.priv]],
    'Riavviare la scheda': [ha('REBOOT')],
    'Leggere il registro dei guasti': [ha('FAULT_VIEW')],
  };
  const opz = (v) => Object.keys(v).map((x) => `<option>${x}</option>`).join('');
  box.innerHTML = `<div class="com"><label>Chi <select data-t>${opz(CHI)}</select></label><label>Richiesta <select data-o>${opz(OP)}</select></label></div>
    <div class="passo" aria-live="polite"></div><div class="scorri" tabindex="0"><table class="cache"></table></div>`;
  const [st, so] = box.querySelectorAll('select');
  function disegna() {
    const t = CHI[st.value];
    let fermo = false;
    const righe = OP[so.value].map(([testo, prova]) => {
      const esito = fermo ? 'non eseguito' : prova(t) ? 'passa' : 'rifiuta';
      const cls = esito === 'passa' ? 'hw' : esito === 'rifiuta' ? 'kr' : '';
      if (esito === 'rifiuta') fermo = true;
      return `<tr><th scope="row">${testo}</th><td class="${cls}">${esito}</td></tr>`;
    });
    box.querySelector('.passo').innerHTML = `<b>${fermo ? 'Richiesta rifiutata' : 'Richiesta accolta'}</b>
      <p>${t.priv ? 'Il codice privilegiato supera i controlli sui permessi.' : 'Permessi del task: ' + (t.cap.join(', ') || 'nessuno') + '.'}</p>`;
    box.querySelector('table').innerHTML = `<thead><tr><th>Controllo</th><th>Esito</th></tr></thead><tbody>${righe.join('')}</tbody>`;
  }
  [st, so].forEach((e) => { e.onchange = disegna; });
  disegna();
}
