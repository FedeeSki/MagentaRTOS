/* Capitolo 11: buffer limitato con tre semafori, un passo alla volta */
{
  const box = document.getElementById('sim-sim11');
  const N = 2, NOMI = ['P1', 'P2', 'C1', 'C2'];
  let s, t, buf, prox, scambio = false, msg;
  box.innerHTML = `<div class="com">${NOMI.map((n, i) => `<button type="button" class="pri" data-t="${i}">${n}</button>`).join('')}
    <button type="button" data-r>Ricomincia</button><label><input type="checkbox">Scambia le due Wait</label></div>
    <div class="passo" aria-live="polite"></div>
    <div class="scorri" tabindex="0"><table class="cache"></table></div>`;
  const bt = [...box.querySelectorAll('[data-t]')];

  /* Programma di ogni task: coppie operazione, semaforo */
  function programma(i) {
    const mio = i < 2 ? 'liberi' : 'pieni', altro = i < 2 ? 'pieni' : 'liberi';
    const w = [['Wait', mio], ['Wait', 'accesso']];
    if (scambio) w.reverse();
    return [...w, [i < 2 ? 'Inserisce' : 'Preleva', ''], ['Post', 'accesso'], ['Post', altro]];
  }
  function avanti(i) {
    const [op, sem] = programma(i)[t[i].k], x = s[sem];
    if (op === 'Wait' && x.n === 0) {
      x.q.push(i); t[i].fermo = sem;
      msg = [`${NOMI[i]} attende ${sem}`, 'Il contatore vale 0: il task si sospende.'];
    } else {
      if (op === 'Wait') { x.n--; msg = [`${NOMI[i]}: Wait(${sem})`, 'Il contatore era positivo: il task prosegue.']; }
      if (op === 'Inserisce') { buf.push(prox); msg = [`${NOMI[i]} inserisce ${prox}`, 'È l’unico nella sezione protetta.']; prox++; }
      if (op === 'Preleva') { const v = buf.shift(); msg = [`${NOMI[i]} preleva ${v}`, 'È l’unico nella sezione protetta.']; }
      if (op === 'Post') {
        if (x.q.length) {
          const j = x.q.shift();
          t[j].fermo = null; t[j].k++;
          msg = [`${NOMI[i]}: Post(${sem})`, `L’unità passa direttamente a ${NOMI[j]}, che torna pronto.`];
        } else { x.n++; msg = [`${NOMI[i]}: Post(${sem})`, 'Nessuno attende: il contatore aumenta.']; }
      }
      t[i].k = (t[i].k + 1) % 5;
    }
    disegna();
  }
  function disegna() {
    const bloccati = t.every((x) => x.fermo);
    if (bloccati) msg = ['Deadlock', 'Tutti attendono un’unità che solo un altro task in attesa potrebbe fornire.'];
    bt.forEach((b, i) => { b.disabled = !!t[i].fermo; });
    box.querySelector('.passo').innerHTML = `<b>${msg[0]}</b><p>${msg[1]}</p>`;
    const nomi = (q) => q.map((i) => NOMI[i]).join(', ') || '–';
    box.querySelector('table').innerHTML = `<thead><tr><th>Semaforo</th><th>Contatore</th><th>In attesa</th><th>Task</th><th>Prossimo passo</th></tr></thead><tbody>`
      + NOMI.map((n, i) => {
        const k = ['liberi', 'pieni', 'accesso'][i], [op, sem] = programma(i)[t[i].k];
        const sx = k ? `<th scope="row">${k}</th><td>${s[k].n}</td><td>${nomi(s[k].q)}</td>` : `<th scope="row">buffer</th><td colspan="2">${buf.join(', ') || 'vuoto'}</td>`;
        return `<tr>${sx}<th scope="row">${n}</th><td class="${t[i].fermo ? 'hw' : 'kr'}">${t[i].fermo ? `attende ${t[i].fermo}` : sem ? `${op}(${sem})` : op}</td></tr>`;
      }).join('') + '</tbody>';
  }
  function via() {
    s = { liberi: { n: N, q: [] }, pieni: { n: 0, q: [] }, accesso: { n: 1, q: [] } };
    t = NOMI.map(() => ({ k: 0, fermo: null })); buf = []; prox = 1;
    msg = ['Buffer vuoto, due posti liberi', 'Ogni pulsante esegue il prossimo passo di un task.'];
    disegna();
  }
  bt.forEach((b, i) => { b.onclick = () => avanti(i); });
  box.querySelector('[data-r]').onclick = via;
  box.querySelector('input').onchange = (e) => { scambio = e.target.checked; via(); };
  via();
}
